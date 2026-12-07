package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

var sveFP8WideningOps = map[asm.Op]bool{
	"ZF1CVT": true, "ZF2CVT": true, "ZF1CVTLT": true, "ZF2CVTLT": true,
	"ZBF1CVT": true, "ZBF2CVT": true, "ZBF1CVTLT": true, "ZBF2CVTLT": true,
}

// sveFP8Feature distinguishes FP8 from the older FP16/FP32 mnemonics that
// share the same Go spelling.
func sveFP8Feature(op asm.Op, operands []asm.Operand) string {
	if sveFP8WideningOps[op] || op == "ZBFCVTN" || op == "ZFCVTN" || op == "ZFCVTNB" ||
		(op == "ZFCVTNT" && len(operands) == 2 && operands[0].Kind == asm.OpRegList) {
		return "+fp8"
	}
	switch op {
	case "ZFDOT", "ZFMLALB", "ZFMLALT", "ZFMLALLBB", "ZFMLALLBT", "ZFMLALLTB", "ZFMLALLTT", "ZFMMLA":
	default:
		return ""
	}
	if len(operands) != 3 {
		return ""
	}
	_, input, _, ok := arm64ParseZReg(arm64OpText(operands[0]))
	if !ok || input != 8 {
		return ""
	}
	_, output, _ := svePlainZ(arm64OpText(operands[2]))
	switch op {
	case "ZFDOT":
		if output == 16 {
			return "+fp8dot2"
		}
		return "+fp8dot4"
	case "ZFMLALB", "ZFMLALT", "ZFMLALLBB", "ZFMLALLBT", "ZFMLALLTB", "ZFMLALLTT":
		return "+fp8fma"
	case "ZFMMLA":
		if output == 16 {
			return "+f8f16mm"
		}
		return "+f8f32mm"
	}
	return ""
}

// SVEFP8TargetFeatures returns the LLVM features for the actual FP8 form.
func SVEFP8TargetFeatures(op asm.Op, operands []asm.Operand) string {
	if feature := sveFP8Feature(op, operands); feature != "" {
		if feature == "+fp8" {
			return "+sve2,+fp8"
		}
		return "+sve2,+fp8," + feature
	}
	return ""
}

func (c *arm64Ctx) lowerSVEFP8Convert(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid FP8 conversion operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 2 {
		return bad
	}
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: arm64 %s requires a native AArch64 target", asm.ErrProbeNeedsContext, ins.Op)
	}
	name := strings.ToLower(string(ins.Op[1:]))
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[1]))
	if !ok {
		return bad
	}
	const vec = "<vscale x 16 x i8>"
	if sveFP8WideningOps[ins.Op] {
		src, ok := sveZOperand(ins.Args[0], 8)
		if !ok || bits != 16 {
			return bad
		}
		value, err := c.sveLoadTypedZ(src, vec)
		if err != nil {
			return err
		}
		code := fmt.Sprintf("%s $0.h, $1.b", name)
		return c.emitSVEFP8(dst, code, "=w,w", vec+" "+value)
	}

	width := sveIntShape(16)
	if ins.Op == "ZFCVTNB" || ins.Op == "ZFCVTNT" {
		width = 32
	}
	first, second, ok := sveZPair(ins.Args[0], width)
	if !ok || first%2 != 0 || bits != 8 {
		return bad
	}
	a, err := c.sveLoadTypedZ(first, vec)
	if err != nil {
		return err
	}
	b, err := c.sveLoadTypedZ(second, vec)
	if err != nil {
		return err
	}
	// The encoding requires an aligned consecutive register pair. The
	// clobbers keep unrelated inputs and the result out of the scratch pair.
	constraints := "=w,w,w"
	args := vec + " " + a + ", " + vec + " " + b
	if ins.Op == "ZFCVTNT" {
		old, err := c.sveLoadTypedZ(dst, vec)
		if err != nil {
			return err
		}
		constraints += ",0"
		args += ", " + vec + " " + old
	}
	lane := sveLaneLetter(width)
	code := fmt.Sprintf("mov z0.d, $1.d; mov z1.d, $2.d; %s $0.b, { z0.%c, z1.%c }", name, lane, lane)
	return c.emitSVEFP8(dst, code, constraints+",~{z0},~{z1}", args)
}

func (c *arm64Ctx) lowerSVEFP8Product(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid FP8 multiply operands or index lane: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: arm64 %s requires a native AArch64 target", asm.ErrProbeNeedsContext, ins.Op)
	}
	dst, width, ok := svePlainZ(arm64OpText(ins.Args[2]))
	if !ok || width != 16 && width != 32 {
		return bad
	}
	laneCount := 0
	switch ins.Op {
	case "ZFDOT":
		laneCount = 128 / width
	case "ZFMLALB", "ZFMLALT":
		if width != 16 {
			return bad
		}
		laneCount = 16
	case "ZFMLALLBB", "ZFMLALLBT", "ZFMLALLTB", "ZFMLALLTT":
		if width != 32 {
			return bad
		}
		laneCount = 16
	case "ZFMMLA":
	default:
		return bad
	}
	left, leftOK := sveZOperand(ins.Args[1], 8)
	rightText := arm64OpText(ins.Args[0])
	right, bits, lane, rightOK := arm64ParseZReg(rightText)
	if !leftOK || !rightOK || bits != 8 {
		return bad
	}
	laneSuffix, rightClass := "", "w"
	if lane < 0 {
		if _, ok := sveZOperand(ins.Args[0], 8); !ok {
			return bad
		}
	} else {
		if lane >= laneCount || right > 7 || !strings.EqualFold(rightText, fmt.Sprintf("Z%d.B[%d]", right, lane)) {
			return bad
		}
		laneSuffix, rightClass = fmt.Sprintf("[%d]", lane), "y"
	}
	const vec = "<vscale x 16 x i8>"
	old, err := c.sveLoadTypedZ(dst, vec)
	if err != nil {
		return err
	}
	a, err := c.sveLoadTypedZ(left, vec)
	if err != nil {
		return err
	}
	b, err := c.sveLoadTypedZ(right, vec)
	if err != nil {
		return err
	}
	code := fmt.Sprintf("%s $0.%c, $2.b, $3.b%s", strings.ToLower(string(ins.Op[1:])), sveLaneLetter(sveIntShape(width)), laneSuffix)
	args := vec + " " + old + ", " + vec + " " + a + ", " + vec + " " + b
	return c.emitSVEFP8(dst, code, "=w,0,w,"+rightClass, args)
}

func (c *arm64Ctx) emitSVEFP8(dest int, code, constraints, args string) error {
	// FP8 operations depend on FPMR and may update FPSR. Order them with
	// explicit reads and writes of floating-point system registers.
	const ty = "<vscale x 16 x i8>"
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, %q(%s)\n", result, ty, code, constraints+",~{memory}", args)
	return c.sveStoreTypedZ(dest, ty, "%"+result)
}
