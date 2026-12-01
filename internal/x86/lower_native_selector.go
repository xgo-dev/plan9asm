package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// FuncUsesNativeStateOps reports host-state instructions that need ABI0 checking
// even in a function without results.
func FuncUsesNativeStateOps(fn asm.Func) bool {
	if usesFXSpill(fn) {
		return true
	}
	for _, ins := range fn.Instrs {
		if _, ok := nativeSegmentMove(ins); ok || nativeSegmentPush(ins) != "" {
			return true
		}
		if spec, ok := OpTable.Lookup(ins.Op); ok && isNativeStateOp(spec) {
			return true
		}
	}
	return false
}

// Selector queries inspect the target process's current descriptor tables and
// privilege level. The legacy traps likewise need the native exception vector.
func validateNativeSelector(spec asm.OpSpec, ins asm.Instr, goarch, triple string) error {
	if goarch != "386" && (ins.Op == "ARPL" || ins.Op == "INTO" || ins.Op == "BOUNDW" || ins.Op == "BOUNDL") ||
		goarch == "386" && spec.Width == 64 {
		return fmt.Errorf("%s: unsupported instruction %s in this x86 mode", goarch, ins.Raw)
	}
	if !matchesX86Target(goarch, triple) {
		return fmt.Errorf("%w: %s requires an explicit native %s target", asm.ErrProbeNeedsContext, ins.Op, goarch)
	}

	args := ins.Args
	reg := func(o asm.Operand) bool {
		return o.Kind == asm.OpReg && (o.Reg == asm.SP || isX86TLSBaseReg(o.Reg, goarch))
	}
	dstReg := func(o asm.Operand) bool { return reg(o) && o.Reg != asm.SP }
	ok := false
	switch ins.Op {
	case "INTO":
		ok = len(args) == 0
	case "BOUNDW", "BOUNDL":
		ok = len(args) == 2 && reg(args[0]) && nativeStateMemOperand(args[1])
	case "ARPL":
		ok = len(args) == 2 && reg(args[0]) && (dstReg(args[1]) || nativeStateMemOperand(args[1]))
	case "VERR", "VERW":
		ok = len(args) == 1 && (reg(args[0]) || nativeStateMemOperand(args[0]))
	default:
		ok = len(args) == 2 && (reg(args[0]) || nativeStateMemOperand(args[0])) && dstReg(args[1])
	}
	if !ok {
		return fmt.Errorf("%s: unsupported operand form for %s: %q", goarch, ins.Op, ins.Raw)
	}
	return nil
}

func (c *amd64Ctx) lowerNativeSelector(spec asm.OpSpec, ins asm.Instr) error {
	if err := validateNativeSelector(spec, ins, c.goarch, c.targetTriple); err != nil {
		return err
	}
	args := ins.Args
	switch ins.Op {
	case "INTO":
		value := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = select i1 %s, i8 127, i8 0\n", value, c.loadFlag(c.flagsOFSlot))
		fmt.Fprintf(c.b, "  call i8 asm sideeffect %q, %q(i8 %%%s)\n",
			"addb $$1, %al; into", "={al},0,~{flags},~{memory}", value)
		return nil
	case "BOUNDW", "BOUNDL":
		ty := x86LLVMIntType(spec.Width)
		index, err := c.evalIntSized(args[0], ty)
		if err != nil {
			return err
		}
		p, ptrType, segment, err := c.nativeStateMem(args[1], int64(spec.Width/4), false)
		if err != nil {
			return err
		}
		// LLVM's integrated assembler has no BOUND mnemonic. Encode
		// BOUND AX/EAX, [ECX] with the normal operand/segment prefixes.
		bytes := ".byte "
		switch segment {
		case "%fs:":
			bytes += "0x64, "
		case "%gs:":
			bytes += "0x65, "
		}
		if spec.Width == 16 {
			bytes += "0x66, "
		}
		fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(%s %s, %s %s)\n",
			bytes+"0x62, 0x01", "{ax},{cx},~{memory}", ty, index, ptrType, p)
		return nil
	}

	selector, err := c.evalIntSized(args[0], asm.I16)
	if err != nil {
		return err
	}
	result := c.newTmp()
	switch ins.Op {
	case "VERR", "VERW":
		fmt.Fprintf(c.b, "  %%%s = call i8 asm sideeffect %q, %q(i16 %s)\n",
			result, strings.ToLower(string(ins.Op))+" $1; setz $0", "=q,r,~{flags},~{memory}", selector)
		c.storeNativeSelectorZF("%" + result)
	case "ARPL":
		dst := args[1]
		if dst.Kind == asm.OpReg {
			old, err := c.evalIntSized(dst, asm.I16)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.b, "  %%%s = call { i16, i8 } asm sideeffect %q, %q(i16 %s, i16 %s)\n",
				result, "arpl $3, $0; setz $1", "=r,=q,0,r,~{flags}", old, selector)
			value, flag := c.nativeSelectorPair(asm.I16, result)
			c.storeNativeSelectorZF(flag)
			return c.storeRegSized(dst.Reg, asm.I16, value)
		}
		p, ptrType, segment, err := c.nativeStateMem(dst, 2, true)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.b, "  %%%s = call i8 asm sideeffect %q, %q(i16 %s, %s %s)\n",
			result, "arpl $1, "+segment+"($2); setz $0", "=q,r,r,~{flags},~{memory}", selector, ptrType, p)
		c.storeNativeSelectorZF("%" + result)
	default:
		dst := args[1].Reg
		fullType := asm.I64
		if c.goarch == "386" {
			fullType = asm.I32
		}
		old, err := c.evalIntSized(args[1], fullType)
		if err != nil {
			return err
		}
		operand := "$0"
		switch spec.Width {
		case 16:
			operand = "${0:w}"
		case 32:
			operand = "${0:k}"
		}
		// Tie the whole destination to its old value: on failure even a
		// 32-bit query on amd64 preserves its upper half.
		fmt.Fprintf(c.b, "  %%%s = call { %s, i8 } asm sideeffect %q, %q(%s %s, i16 %s)\n",
			result, fullType, strings.ToLower(string(ins.Op))+" $3, "+operand+"; setz $1",
			"=r,=q,0,r,~{flags},~{memory}", fullType, old, selector)
		value, flag := c.nativeSelectorPair(fullType, result)
		c.storeNativeSelectorZF(flag)
		return c.storeRegSized(dst, fullType, value)
	}
	return nil
}

func (c *amd64Ctx) nativeStateMem(op asm.Operand, width int64, write bool) (ptr, ptrType, segment string, err error) {
	if op.Kind == asm.OpFP {
		if c.classicFrame != "" {
			if write {
				c.markFPResultRangeAddrTaken(op.FPOffset, width)
			}
			return c.classicFramePtr(op.FPOffset), "ptr", "", nil
		}
		if alloca, ty, ok := c.fpResultAlloca(op.FPOffset); ok && width > 0 && x86ABI0SlotBytes(ty, c.goarch) >= width {
			if write {
				c.markFPResultAddrTaken(op.FPOffset)
			}
			return alloca, "ptr", "", nil
		}
		return "", "", "", fmt.Errorf("%w: native x86 instruction needs an addressable FP frame", asm.ErrProbeNeedsContext)
	}
	ptr, ptrType, err = c.resolveMemPtr(op)
	switch ptrType {
	case "ptr addrspace(256)":
		segment = "%gs:"
	case "ptr addrspace(257)":
		segment = "%fs:"
	}
	return
}

func (c *amd64Ctx) nativeSelectorPair(ty asm.LLVMType, result string) (value, flag string) {
	v, z := c.newTmp(), c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = extractvalue { %s, i8 } %%%s, 0\n", v, ty, result)
	fmt.Fprintf(c.b, "  %%%s = extractvalue { %s, i8 } %%%s, 1\n", z, ty, result)
	return "%" + v, "%" + z
}

func (c *amd64Ctx) storeNativeSelectorZF(value string) {
	z := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = trunc i8 %s to i1\n", z, value)
	fmt.Fprintf(c.b, "  store i1 %%%s, ptr %s\n", z, c.flagsZSlot)
}
