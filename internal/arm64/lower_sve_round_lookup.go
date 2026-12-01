package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerSVEPredicatedFloat(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid element arrangement, predicate or tied operands: %q", ins.Op, ins.Raw)
	abs := ins.Op == "ZFAMAX" || ins.Op == "ZFAMIN"
	count := 3
	if abs {
		count = 4
	}
	if len(ins.Args) != count {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[count-1]))
	if !ok || bits != 32 && bits != 64 && (!abs || bits != 16) {
		return bad
	}
	shape := sveIntShape(bits)
	src, ok := sveZOperand(ins.Args[0], shape)
	if !ok {
		return bad
	}
	p, merge := svePGOperand(ins.Args[count-2], 'M')
	if abs {
		lhs, ok := sveZOperand(ins.Args[1], shape)
		if !ok || lhs != dst || !merge {
			return bad
		}
	} else if !merge {
		var zero bool
		p, zero = svePGOperand(ins.Args[1], 'Z')
		if !zero {
			return bad
		}
	}
	lane := sveLaneLetter(shape)
	name := strings.ToLower(string(ins.Op[1:]))
	code := fmt.Sprintf("%s $0.%c, $1/z, $2.%c", name, lane, lane)
	if abs {
		code = fmt.Sprintf("%s $0.%c, $1/m, $0.%c, $2.%c", name, lane, lane, lane)
	} else if merge {
		code = fmt.Sprintf("%s $0.%c, $1/m, $2.%c", name, lane, lane)
	}
	return c.lowerSVEPredicatedFPNative(code, dst, src, p, shape, shape, merge)
}

// Order instruction execution with explicit FPCR and FPSR accesses.
func (c *arm64Ctx) lowerSVEPredicatedFPNative(code string, dst, src, pred int, out, in sveIntShape, tied bool) error {
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: arm64 native SVE floating-point instruction requires a native AArch64 target", asm.ErrProbeNeedsContext)
	}
	input, err := c.sveLoadTypedZ(src, in.vec())
	if err != nil {
		return err
	}
	pg := "<vscale x 16 x i1> " + c.svePredToI1Vec(pred, 16)
	constraints := "=w,@3Upl,w"
	args := pg + ", " + in.vec() + " " + input
	if tied {
		old, err := c.sveLoadTypedZ(dst, out.vec())
		if err != nil {
			return err
		}
		constraints += ",0"
		args += ", " + out.vec() + " " + old
	}
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, %q(%s)\n", result, out.vec(), code, constraints+",~{memory}", args)
	return c.sveStoreTypedZ(dst, out.vec(), "%"+result)
}

// FCVTNT/FCVTXNT and BFCVTNT preserve the bottom half of active
// elements even in the zeroing form. The native instruction distinguishes
// those bits from the inactive elements it clears.
func (c *arm64Ctx) lowerSVEZeroNarrow(ins asm.Instr, p int) error {
	bad := fmt.Errorf("arm64 %s invalid narrowing operands: %q", ins.Op, ins.Raw)
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[2]))
	if !ok || bits != 16 && bits != 32 {
		return bad
	}
	switch ins.Op {
	case "ZBFCVT", "ZBFCVTNT":
		if bits != 16 {
			return bad
		}
	case "ZFCVTXNT":
		if bits != 32 {
			return bad
		}
	}
	in, out := sveIntShape(bits*2), sveIntShape(bits)
	src, ok := sveZOperand(ins.Args[0], in)
	if !ok {
		return bad
	}
	code := fmt.Sprintf("%s $0.%c, $1/z, $2.%c", strings.ToLower(string(ins.Op[1:])), sveLaneLetter(out), sveLaneLetter(in))
	return c.lowerSVEPredicatedFPNative(code, dst, src, p, out, in, ins.Op != "ZBFCVT")
}

func (c *arm64Ctx) lowerSVEFindPredicate(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects a shaped predicate, a controlling predicate and an X register: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	data, bits, ok := svePlainPredicate(arm64OpText(ins.Args[0]))
	guardText := arm64OpText(ins.Args[1])
	guard, width, mode, guardOK := arm64ParsePReg(guardText)
	dst := ins.Args[2]
	if !ok || !guardOK || width != 0 || mode != 0 || guardText != fmt.Sprintf("P%d", guard) ||
		dst.Kind != asm.OpReg || dst.Reg != asm.ZR && !sveScalarRegister(dst.Reg, false) {
		return bad
	}
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: arm64 %s requires a native AArch64 target", asm.ErrProbeNeedsContext, ins.Op)
	}
	name := strings.ToLower(string(ins.Op[1:]))
	code := fmt.Sprintf("%s $0, $1, $2.%c", name, sveLaneLetter(sveIntShape(bits)))
	const ty = "<vscale x 16 x i1>"
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call i64 asm %q, \"=r,@3Upa,@3Upa\"(%s %s, %s %s)\n",
		result, code, ty, c.svePredToI1Vec(guard, 16), ty, c.svePredToI1Vec(data, 16))
	return c.storeReg(dst.Reg, "%"+result)
}

func (c *arm64Ctx) lowerSVESmallLookup(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid lookup table or index lane: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[2]))
	if !ok || bits != 8 && bits != 16 {
		return bad
	}
	list := ins.Args[1]
	if list.Kind != asm.OpRegList || len(list.RegList) == 0 || len(list.RegList) > 2 {
		return bad
	}
	name := strings.ToLower(string(ins.Op[1:]))
	maxLane := bits / 2
	if name == "luti4" {
		maxLane = bits / 4
	}
	shape := sveIntShape(bits)
	indexText := strings.ToUpper(arm64OpText(ins.Args[0]))
	index, laneBits, lane, ok := arm64ParseZReg(indexText)
	if !ok || laneBits != 0 || lane < 0 || lane >= maxLane || indexText != fmt.Sprintf("Z%d[%d]", index, lane) {
		return bad
	}
	first, firstBits, ok := svePlainZ(string(list.RegList[0]))
	if !ok || firstBits != bits {
		return bad
	}
	ty := shape.vec()
	table, err := c.sveLoadTypedZ(first, ty)
	if err != nil {
		return err
	}
	const indexType = "<vscale x 16 x i8>"
	indices, err := c.sveLoadTypedZ(index, indexType)
	if err != nil {
		return err
	}
	var result string
	switch {
	case len(list.RegList) == 2:
		second, secondBits, ok := svePlainZ(string(list.RegList[1]))
		if !ok || secondBits != bits || name != "luti4" || bits != 16 || second != (first+1)%32 {
			return bad
		}
		other, err := c.sveLoadTypedZ(second, ty)
		if err != nil {
			return err
		}
		result = c.sveIntrinsic(ty, "luti4.lane.x2."+shape.suffix(), ty+" "+table, ty+" "+other, indexType+" "+indices, fmt.Sprintf("i32 %d", lane))
	case name == "luti4" && bits == 16:
		if !c.nativeAArch64 {
			return fmt.Errorf("%w: arm64 %s single-register .H form requires a native AArch64 target", asm.ErrProbeNeedsContext, ins.Op)
		}
		// The single-register halfword table requires VL >= 256.
		// Preserve the instruction in its original control-flow path.
		tmp := c.newTmp()
		code := fmt.Sprintf("luti4 $0.h, { $1.h }, $2[%d]", lane)
		fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, \"=w,w,w\"(%s %s, %s %s)\n", tmp, ty, code, ty, table, indexType, indices)
		result = "%" + tmp
	default:
		result = c.sveIntrinsic(ty, name+".lane."+shape.suffix(), ty+" "+table, indexType+" "+indices, fmt.Sprintf("i32 %d", lane))
	}
	return c.sveStoreTypedZ(dst, ty, result)
}
