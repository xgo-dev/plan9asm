package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// SVE structure loads deinterleave memory into a vector tuple; stores perform
// the inverse. One predicate bit guards all fields of a structure.
func (c *arm64Ctx) lowerSVEStructure(spec asm.OpSpec, ins asm.Instr) error {
	count, bits := int(spec.SubOp), int(spec.Width)
	isStore := spec.Effect == asm.EffectReadOnly
	if len(ins.Args) != 3 {
		return fmt.Errorf("arm64 %s expects a vector tuple, predicate and address: %q", spec.Op, ins.Raw)
	}
	address, tuple := ins.Args[0], ins.Args[2]
	if isStore {
		address, tuple = tuple, address
	}
	p, ok := sveMemoryPredicate(ins.Args[1], !isStore)
	if !ok {
		return fmt.Errorf("arm64 %s has invalid governing predicate: %q", spec.Op, ins.Raw)
	}
	if tuple.Kind != asm.OpRegList || len(tuple.RegList) != count {
		return fmt.Errorf("arm64 %s expects %d successive Z registers: %q", spec.Op, count, ins.Raw)
	}
	var regs [4]int
	for i, reg := range tuple.RegList {
		z, width, ok := svePlainZ(string(reg))
		if !ok || width != bits || (i != 0 && z != (regs[i-1]+1)%32) {
			return fmt.Errorf("arm64 %s expects %d successive Z registers with %d-bit elements: %q", spec.Op, count, bits, ins.Raw)
		}
		regs[i] = z
	}
	if !sveStructureAddress(address, count, bits) {
		return fmt.Errorf("arm64 %s expects a scalar base with an element index or a MUL VL displacement: %q", spec.Op, ins.Raw)
	}
	// Go spells the displacement in vector lengths. Its assembler encodes
	// (VL*N) as imm4=N/count, so the byte factor here is one vector length.
	mem, err := c.sveEvalMemPtr(address, 16)
	if err != nil {
		return err
	}
	lanes := 128 / bits
	quad := ""
	if bits == 128 {
		// LLVM uses a byte vector for each member of a quadword tuple and
		// takes the uncompressed architectural predicate.
		quad = "q"
		bits, lanes = 8, 16
	}
	pred := fmt.Sprintf("<vscale x %d x i1> %s", lanes, c.svePredToI1Vec(p, lanes))
	op := fmt.Sprintf("ld%d%s.sret", count, quad)
	if isStore {
		op = fmt.Sprintf("st%d%s", count, quad)
	}
	return c.sveMemoryTuple(op, regs[:count], bits, pred, mem.ptr, isStore)
}

func (c *arm64Ctx) sveMemoryTuple(op string, regs []int, bits int, pred, ptr string, isStore bool) error {
	lanes := 128 / bits
	vec := fmt.Sprintf("<vscale x %d x i%d>", lanes, bits)
	intrinsic := fmt.Sprintf("@llvm.aarch64.sve.%s.nxv%di%d", op, lanes, bits)
	if isStore {
		args := make([]string, 0, len(regs)+2)
		for _, z := range regs {
			value, err := c.sveLoadTypedZ(z, vec)
			if err != nil {
				return err
			}
			args = append(args, vec+" "+value)
		}
		args = append(args, pred, "ptr "+ptr)
		fmt.Fprintf(c.b, "  call void %s(%s)\n", intrinsic, strings.Join(args, ", "))
		return nil
	}

	tupleTy := "{ " + strings.Repeat(vec+", ", len(regs)-1) + vec + " }"
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s %s(%s, ptr %s)\n", result, tupleTy, intrinsic, pred, ptr)
	for i, z := range regs {
		lane := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractvalue %s %%%s, %d\n", lane, tupleTy, result, i)
		if err := c.sveStoreTypedZ(z, vec, "%"+lane); err != nil {
			return err
		}
	}
	return nil
}

func sveMemoryPredicate(operand asm.Operand, zeroing bool) (int, bool) {
	text := strings.ReplaceAll(strings.ToUpper(arm64OpText(operand)), "/", ".")
	p, _, _, ok := arm64ParsePReg(text)
	name := fmt.Sprintf("P%d", p)
	if zeroing {
		name += ".Z"
	}
	return p, ok && p <= 7 && text == name
}

func sveStructureAddress(address asm.Operand, count, bits int) bool {
	mem := address.Mem
	if address.Kind != asm.OpMem || mem.Off != 0 || mem.Sym != "" || mem.IndexExt != "" || mem.Segment != "" || mem.GoTLSOffset || mem.Base == asm.ZR || !sveScalarRegister(mem.Base, true) {
		return false
	}
	if mem.Index != "" {
		// The parser stores unscaled (index)(base) pairs in either order.
		// Addition is commutative, including the form with an RSP base.
		return mem.OffRaw == "" && mem.Scale == int64(bits/8) &&
			mem.Index != asm.ZR && sveScalarRegister(mem.Index, mem.Scale == 1) &&
			!(sveStackRegister(mem.Base) && sveStackRegister(mem.Index))
	}
	if mem.OffRaw == "" {
		return true
	}
	vl, ok := sveParseVLMult(mem.OffRaw)
	n := int64(count)
	return ok && vl%n == 0 && vl/n >= -8 && vl/n <= 7
}

func (c *arm64Ctx) sveLoadTypedZ(z int, ty string) (string, error) {
	v, err := c.loadZIdx(z)
	if err != nil {
		return "", err
	}
	if ty == "<vscale x 16 x i8>" {
		return v, nil
	}
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = bitcast <vscale x 16 x i8> %s to %s\n", t, v, ty)
	return "%" + t, nil
}

func (c *arm64Ctx) sveStoreTypedZ(z int, ty, value string) error {
	if ty != "<vscale x 16 x i8>" {
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast %s %s to <vscale x 16 x i8>\n", t, ty, value)
		value = "%" + t
	}
	return c.storeZIdx(z, value)
}
