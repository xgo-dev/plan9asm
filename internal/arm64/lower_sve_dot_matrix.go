package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerSVEDotMatrix(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid multiply or matrix operand arrangement: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	dest, width, ok := svePlainZ(arm64OpText(ins.Args[2]))
	right, inBits, lane, rightOK := arm64ParseZReg(arm64OpText(ins.Args[0]))
	if !ok || !rightOK || (width != 32 && width != 64) {
		return bad
	}
	out := sveIntShape(width)
	in := sveIntShape(inBits)
	name := strings.ToLower(string(ins.Op[1:]))
	outNumber := sveNumberShape{bits: out}
	inNumber := sveNumberShape{bits: in}
	laneLimit, regLimit := 0, 7
	mangle := ""
	laneSuffix := ".lane"
	finalSuffix := ""
	switch ins.Op {
	case "ZSDOT", "ZUDOT", "ZUSDOT", "ZSUDOT":
		if in == 8 && out == 32 || in == 16 && out == 64 && (ins.Op == "ZSDOT" || ins.Op == "ZUDOT") {
			laneLimit = out.lanes()
			if in == 16 {
				regLimit = 15
			}
		} else if in == 16 && out == 32 && (ins.Op == "ZSDOT" || ins.Op == "ZUDOT") {
			laneLimit, finalSuffix = 4, ".x2"
		} else {
			return bad
		}
		if ins.Op == "ZSUDOT" && lane < 0 {
			return bad
		}
		mangle = "." + out.suffix()
	case "ZSMMLA", "ZUMMLA", "ZUSMMLA":
		if out != 32 || in != 8 {
			return bad
		}
		mangle = "." + out.suffix()
	case "ZBFDOT", "ZBFMMLA", "ZBFMLALB", "ZBFMLALT", "ZBFMLSLB", "ZBFMLSLT":
		if out != 32 || in != 16 {
			return bad
		}
		outNumber.fp = true
		if ins.Op != "ZBFMMLA" {
			laneLimit = 4
		}
		if ins.Op == "ZBFMLALB" || ins.Op == "ZBFMLALT" || ins.Op == "ZBFMLSLB" || ins.Op == "ZBFMLSLT" {
			laneLimit = 8
		}
		if ins.Op != "ZBFMLSLB" && ins.Op != "ZBFMLSLT" {
			laneSuffix = ".lane.v2"
		}
	case "ZFMLALB", "ZFMLALT", "ZFMLSLB", "ZFMLSLT", "ZFDOT":
		if out != 32 || in != 16 {
			return bad
		}
		outNumber.fp, inNumber.fp = true, true
		laneLimit = 8
		mangle = "." + outNumber.suffix()
		if ins.Op == "ZFDOT" {
			laneLimit, finalSuffix = 4, ".x2"
		}
	case "ZFMMLA":
		if in != out {
			return bad
		}
		outNumber.fp, inNumber.fp = true, true
		mangle = "." + outNumber.suffix() + "." + inNumber.suffix()
	}
	if outNumber.fp && c.explicitFPEnvironment {
		return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, ins.Op)
	}
	ty, inTy := outNumber.vec(), inNumber.vec()
	if strings.HasPrefix(name, "bf") {
		inTy = "<vscale x 8 x bfloat>"
	}
	actualRight := arm64OpText(ins.Args[0])
	if lane >= 0 {
		expected := fmt.Sprintf("Z%d.%c[%d]", right, sveLaneLetter(in)-'a'+'A', lane)
		if lane >= laneLimit || right > regLimit || !strings.EqualFold(actualRight, expected) {
			return bad
		}
		name += laneSuffix
	} else if _, ok := sveZOperand(ins.Args[0], in); !ok {
		return bad
	}
	left, _, err := c.sveTypedInput(ins.Args[1], in, inTy)
	if err != nil {
		return bad
	}
	v, err := c.sveLoadTypedZ(right, inTy)
	if err != nil {
		return err
	}
	old, err := c.sveLoadTypedZ(dest, ty)
	if err != nil {
		return err
	}
	if ins.Op == "ZFMMLA" && out == 64 {
		if !c.nativeAArch64 {
			return fmt.Errorf("%w: arm64 ZFMMLA .D requires a native AArch64 target", asm.ErrProbeNeedsContext)
		}
		// The .D instruction is unallocated below 256 bits. The
		// intrinsic alone would allow LLVM to eliminate a dead result.
		result := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect \"fmmla $0.d, $2.d, $3.d\", \"=w,0,w,w\"(%s %s, %s, %s %s)\n",
			result, ty, ty, old, left, inTy, v)
		return c.sveStoreTypedZ(dest, ty, "%"+result)
	}
	args := []string{ty + " " + old, left, inTy + " " + v}
	if lane >= 0 {
		args = append(args, fmt.Sprintf("i32 %d", lane))
	}
	res := c.sveIntrinsic(ty, name+finalSuffix+mangle, args...)
	return c.sveStoreTypedZ(dest, ty, res)
}
