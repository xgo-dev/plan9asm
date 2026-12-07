package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func isNativeStateOp(spec asm.OpSpec) bool {
	return spec.LLVMOp == "native_selector" || spec.LLVMOp == "native_state_read"
}

func nativeStateMemOperand(op asm.Operand) bool {
	return op.Kind == asm.OpFP || op.Kind == asm.OpMem || op.Kind == asm.OpSym &&
		!strings.HasPrefix(op.Sym, "$") && strings.HasSuffix(op.Sym, "(SB)")
}

// x86's Go assembler spells this move MOVW but emits opcode 8C without
// an operand-size prefix. It writes a 32-bit GPR or a 16-bit memory slot.
func nativeSegmentMove(ins asm.Instr) (asm.OpSpec, bool) {
	if !strings.EqualFold(string(ins.Op), "MOVW") || len(ins.Args) != 2 {
		return asm.OpSpec{}, false
	}
	segment := nativeSegmentName(ins.Args[0])
	if segment == "" {
		return asm.OpSpec{}, false
	}
	return asm.OpSpec{Op: "MOVW", Width: 32, Effect: asm.EffectWriteOnly,
		LLVMOp: "native_state_read", InlineAsm: segment}, true
}

func nativeSegmentName(arg asm.Operand) string {
	var name string
	switch arg.Kind {
	case asm.OpReg:
		name = string(arg.Reg)
	case asm.OpIdent:
		name = arg.Ident
	}
	switch strings.ToUpper(name) {
	case "CS", "DS", "ES", "SS", "FS", "GS":
		return "%" + strings.ToLower(name)
	}
	return ""
}

func nativeSegmentPush(ins asm.Instr) string {
	switch ins.Op {
	case "PUSHW", "PUSHL", "PUSHQ":
		if len(ins.Args) == 1 {
			return nativeSegmentName(ins.Args[0])
		}
	}
	return ""
}

func validateNativeSegmentPush(goarch, triple, segment, op string) error {
	if (goarch == "386" && op == "PUSHQ") || (goarch == "amd64" && op == "PUSHL") ||
		(goarch == "amd64" && segment != "%fs" && segment != "%gs") {
		return fmt.Errorf("%s: unsupported %s of %s", goarch, op, segment)
	}
	if !matchesX86Target(goarch, triple) {
		return fmt.Errorf("%w: %s requires an explicit native %s target", asm.ErrProbeNeedsContext, op, goarch)
	}
	return nil
}

func (c *amd64Ctx) lowerNativeSegmentPush(op, segment string) error {
	if err := validateNativeSegmentPush(c.goarch, c.targetTriple, segment, op); err != nil {
		return err
	}
	if op == "PUSHL" {
		// IA-32 processors can either write a zero-extended selector or
		// leave the high half of the four-byte stack slot unchanged. Seed
		// a hardware stack slot with the virtual slot and perform the push
		// at its native width. The inline asm restores ESP before exiting.
		ptr, ptrTy, err := c.ptrFromMem(asm.MemRef{Base: asm.SP, Off: -4})
		if err != nil {
			return err
		}
		old, result := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load i32, %s %s, align 1\n", old, ptrTy, ptr)
		fmt.Fprintf(c.b, "  %%%s = call i32 asm sideeffect %q, %q(i32 %%%s)\n", result,
			"pushl $1; leal 4(%esp), %esp; pushl "+segment+"; popl $0", "=r,r,~{memory}", old)
		return c.pushI32("%" + result)
	}
	word := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call i16 asm sideeffect %q, \"=r\"()\n", word, "movw "+segment+", $0")
	if op == "PUSHW" {
		return c.pushI16("%" + word)
	}
	wide := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = zext i16 %%%s to i64\n", wide, word)
	c.pushI64("%" + wide)
	return nil
}

func nativeTableRead(op asm.Op) bool {
	return op == "SGDT" || op == "SIDT"
}

func nativeStateReadBytes(spec asm.OpSpec, dst asm.Operand, goarch string) int64 {
	if dst.Kind == asm.OpReg {
		return int64(spec.Width / 8)
	}
	if nativeTableRead(spec.Op) {
		if goarch == "386" {
			return 6
		}
		return 10
	}
	return 2
}

func nativeStateMayPreserveUpper32(spec asm.OpSpec, goarch string) bool {
	return goarch == "amd64" && spec.LLVMOp == "native_state_read" &&
		spec.Width == 32 && spec.InlineAsm == ""
}

func validateNativeStateRead(spec asm.OpSpec, ins asm.Instr, goarch, triple string) error {
	if goarch == "386" && spec.Width == 64 {
		return fmt.Errorf("%s: unsupported instruction %s in this x86 mode", goarch, ins.Raw)
	}
	if !matchesX86Target(goarch, triple) {
		return fmt.Errorf("%w: %s requires an explicit native %s target", asm.ErrProbeNeedsContext, spec.Op, goarch)
	}
	if len(ins.Args) == 1 {
		dst := ins.Args[0]
		if nativeStateMemOperand(dst) ||
			!nativeTableRead(spec.Op) && dst.Kind == asm.OpReg && isX86TLSBaseReg(dst.Reg, goarch) {
			return nil
		}
	}
	return fmt.Errorf("%s: unsupported operand form for %s: %q", goarch, spec.Op, ins.Raw)
}

// The processor or OS enforces UMIP. Keep the native instruction and its
// exception behavior, including when the translated destination is dead.
func (c *amd64Ctx) lowerNativeStateRead(spec asm.OpSpec, ins asm.Instr) error {
	if err := validateNativeStateRead(spec, ins, c.goarch, c.targetTriple); err != nil {
		return err
	}
	dst := ins.Args[0]
	name := strings.ToLower(string(spec.Op))
	if !nativeTableRead(spec.Op) {
		if strings.HasPrefix(name, "smsw") {
			name = "smsw"
		} else {
			name = strings.TrimRight(name, "wlq")
		}
	}
	if dst.Kind == asm.OpReg {
		if nativeStateMayPreserveUpper32(spec, c.goarch) {
			old, err := c.loadReg(dst.Reg)
			if err != nil {
				return err
			}
			// Linux UMIP emulation can update only the low 32 bits of the
			// interrupted register. Tie the full output to the same input
			// so native execution and the kernel handler see the old bits.
			result := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = call i64 asm sideeffect %q, %q(i64 %s)\n",
				result, name+"l ${0:k}", "=r,0,~{memory}", old)
			return c.storeReg(dst.Reg, "%"+result)
		}
		ty := x86LLVMIntType(spec.Width)
		suffix := "w"
		switch ty {
		case asm.I32:
			suffix = "l"
		case asm.I64:
			suffix = "q"
		}
		instruction := name + suffix + " $0"
		if spec.InlineAsm != "" {
			instruction = "movl " + spec.InlineAsm + ", $0"
		}
		result := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, \"=r,~{memory}\"()\n", result, ty, instruction)
		return c.storeRegSized(dst.Reg, ty, "%"+result)
	}
	ptr, ptrTy, segment, err := c.nativeStateMem(dst, nativeStateReadBytes(spec, dst, c.goarch), true)
	if err != nil {
		return err
	}
	if !nativeTableRead(spec.Op) {
		name += "w"
	}
	instruction := name + " " + segment + "($0)"
	if spec.InlineAsm != "" {
		instruction = "movw " + spec.InlineAsm + ", " + segment + "($0)"
	}
	fmt.Fprintf(c.b, "  call void asm sideeffect %q, \"r,~{memory}\"(%s %s)\n", instruction, ptrTy, ptr)
	return nil
}
