package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerSVEComplex(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid rotation or complex operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 4 && len(ins.Args) != 5 {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[len(ins.Args)-1]))
	op := strings.ToLower(string(ins.Op[1:]))
	floating := strings.HasPrefix(op, "f")
	add := strings.HasSuffix(op, "cadd")
	dot := ins.Op == "ZCDOT"
	imm := ins.Args[0]
	if !ok || bits > 64 || floating && bits < 16 || dot && bits < 32 || imm.Kind != asm.OpImm || imm.ImmRaw != "" {
		return bad
	}
	valid := imm.Imm >= 0 && imm.Imm < 360 && imm.Imm%90 == 0
	if ins.Op == "ZFTMAD" {
		valid = imm.Imm >= 0 && imm.Imm <= 7
	}
	if !valid || add && imm.Imm != 90 && imm.Imm != 270 {
		return bad
	}
	if floating && c.explicitFPEnvironment {
		return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, ins.Op)
	}
	out := sveNumberShape{bits: sveIntShape(bits), fp: floating}
	in := out
	if dot {
		in.bits /= 4
	}
	ty := out.vec()
	data := ins.Args[1 : len(ins.Args)-1]
	var args []string
	predicated := len(data) == 3
	if predicated {
		p, ok := svePGOperand(data[2], 'M')
		if !floating || !ok || ins.Op == "ZFTMAD" {
			return bad
		}
		args = append(args, out.bits.mask()+" "+c.svePredToI1Vec(p, out.bits.lanes()))
		data = data[:2]
	}
	if floating && (ins.Op == "ZFCADD") != predicated && add {
		return bad
	}
	old, err := c.sveLoadTypedZ(dst, ty)
	if err != nil {
		return err
	}
	args = append(args, ty+" "+old)
	left, tied, err := c.sveTypedInput(data[1], in.bits, in.vec())
	if err != nil {
		return bad
	}
	if add || ins.Op == "ZFTMAD" {
		if dst != tied {
			return bad
		}
	} else {
		args = append(args, left)
	}
	right, width, lane, ok := arm64ParseZReg(arm64OpText(data[0]))
	if !ok || width != int(in.bits) {
		return bad
	}
	if lane >= 0 {
		limit := in.bits.lanes() / 2
		if dot {
			limit = out.bits.lanes()
		}
		regLimit := 7
		if in.bits == 32 || dot && in.bits == 16 {
			regLimit = 15
		}
		if add || predicated || ins.Op == "ZFTMAD" || in.bits != 16 && in.bits != 32 && !dot || lane >= limit || right > regLimit {
			return bad
		}
		if !strings.EqualFold(arm64OpText(data[0]), fmt.Sprintf("Z%d.%c[%d]", right, sveLaneLetter(in.bits)-'a'+'A', lane)) {
			return bad
		}
		op += ".lane"
	} else if _, ok := sveZOperand(data[0], in.bits); !ok || ins.Op == "ZFCMLA" && !predicated {
		return bad
	}
	if !floating && !dot || ins.Op == "ZFTMAD" {
		op += ".x"
	}
	v, err := c.sveLoadTypedZ(right, in.vec())
	if err != nil {
		return err
	}
	args = append(args, in.vec()+" "+v)
	if lane >= 0 {
		args = append(args, fmt.Sprintf("i32 %d", lane))
	}
	args = append(args, fmt.Sprintf("i32 %d", imm.Imm))
	return c.sveStoreTypedZ(dst, ty, c.sveIntrinsic(ty, op+"."+out.suffix(), args...))
}

func (c *arm64Ctx) lowerSVEBFloat(ins asm.Instr) error {
	if len(ins.Args) == 3 && (ins.Op == "ZBFCVT" || ins.Op == "ZBFCVTNT") {
		if pred, ok := svePGOperand(ins.Args[1], 'Z'); ok {
			return c.lowerSVEZeroNarrow(ins, pred)
		}
	}
	bad := fmt.Errorf("arm64 %s invalid bfloat16 operand arrangement: %q", ins.Op, ins.Raw)
	if c.explicitFPEnvironment {
		return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, ins.Op)
	}
	if len(ins.Args) != 3 && len(ins.Args) != 4 {
		return bad
	}
	const shape sveIntShape = 16
	const ty = "<vscale x 8 x bfloat>"
	dst, ok := sveZOperand(ins.Args[len(ins.Args)-1], shape)
	if !ok {
		return bad
	}
	name := "f" + strings.ToLower(string(ins.Op[3:]))
	if ins.Op == "ZBFCVT" || ins.Op == "ZBFCVTNT" {
		if len(ins.Args) != 3 {
			return bad
		}
		p, ok := svePGOperand(ins.Args[1], 'M')
		if !ok {
			return bad
		}
		src, _, err := c.sveTypedInput(ins.Args[0], 32, "<vscale x 4 x float>")
		if err != nil {
			return bad
		}
		old, err := c.sveLoadTypedZ(dst, ty)
		if err != nil {
			return err
		}
		res := c.sveIntrinsic(ty, name+".bf16f32.v2", ty+" "+old, "<vscale x 4 x i1> "+c.svePredToI1Vec(p, 4), src)
		return c.sveStoreTypedZ(dst, ty, res)
	}
	data := ins.Args[:len(ins.Args)-1]
	fma := name == "fmla" || name == "fmls"
	predicated := len(data) == 3
	var args []string
	if predicated {
		p, ok := svePGOperand(data[2], 'M')
		if !ok || name == "fclamp" {
			return bad
		}
		args = append(args, shape.mask()+" "+c.svePredToI1Vec(p, shape.lanes()))
		data = data[:2]
	}
	if fma || name == "fclamp" {
		old, err := c.sveLoadTypedZ(dst, ty)
		if err != nil {
			return err
		}
		args = append(args, ty+" "+old)
	}
	left, l, err := c.sveTypedInput(data[1], shape, ty)
	if err != nil || predicated && !fma && dst != l {
		return bad
	}
	right, rightBits, lane, ok := arm64ParseZReg(arm64OpText(data[0]))
	if !ok || rightBits != 16 {
		return bad
	}
	rightTy := ty
	if name == "fscale" {
		rightTy = shape.vec()
	}
	if lane >= 0 {
		if predicated || !fma && name != "fmul" || right > 7 || lane >= 8 ||
			!strings.EqualFold(arm64OpText(data[0]), fmt.Sprintf("Z%d.H[%d]", right, lane)) {
			return bad
		}
		name += ".lane"
	} else {
		if _, ok := sveZOperand(data[0], shape); !ok {
			return bad
		}
		if !predicated && name != "fclamp" {
			if fma || name != "fadd" && name != "fsub" && name != "fmul" {
				return bad
			}
			args = append(args, shape.mask()+" "+c.sveAllTruePred(shape.lanes()))
		}
	}
	v, err := c.sveLoadTypedZ(right, rightTy)
	if err != nil {
		return err
	}
	args = append(args, left, rightTy+" "+v)
	if lane >= 0 {
		args = append(args, fmt.Sprintf("i32 %d", lane))
	}
	result := c.sveIntrinsic(ty, name+".nxv8bf16", args...)
	return c.sveStoreTypedZ(dst, ty, result)
}
