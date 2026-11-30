package arm64

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

type sveFPForm uint8

const (
	sveFPUnary sveFPForm = iota
	sveFPBinary
	sveFPMergedUnary
	sveFPTiedBinary
	sveFPMultiplyAdd
	sveFPConvert
	sveFPImmediate
)

func sveFPOpSpecs() []asm.OpSpec {
	var specs []asm.OpSpec
	for _, group := range []struct {
		form sveFPForm
		ops  string
	}{
		{sveFPUnary, "FEXPA FRECPE FRSQRTE"},
		{sveFPBinary, "FRECPS FRSQRTS FTSMUL FTSSEL"},
		{sveFPMergedUnary, "FRECPX FLOGB"},
		{sveFPTiedBinary, "FABD FDIVR FSUBR FMULX FSCALE FADDP FMAXP FMAXNMP FMINP FMINNMP"},
		{sveFPMultiplyAdd, "FNMAD FNMSB FNMLA FNMLS"},
		{sveFPConvert, "FCVT FCVTLT FCVTNT FCVTX FCVTXNT SCVTF UCVTF FCVTZS FCVTZU"},
		{sveFPImmediate, "FCPY FDUP"},
	} {
		for _, name := range strings.Fields(group.ops) {
			specs = append(specs, asm.OpSpec{Op: asm.Op("Z" + name), Family: asm.FamilyFP, Effect: asm.EffectReadWrite,
				LLVMOp: "sve_fp_data", SubOp: uint16(group.form)})
		}
	}
	return specs
}

type sveNumberShape struct {
	bits sveIntShape
	fp   bool
}

func (s sveNumberShape) elem() string {
	if s.fp {
		return sveFloatTy(int(s.bits))
	}
	return s.bits.elem()
}

func (s sveNumberShape) vec() string {
	return fmt.Sprintf("<vscale x %d x %s>", s.bits.lanes(), s.elem())
}

func (s sveNumberShape) code() string {
	prefix := "i"
	if s.fp {
		prefix = "f"
	}
	return prefix + strconv.Itoa(int(s.bits))
}

func (s sveNumberShape) suffix() string {
	return fmt.Sprintf("nxv%d%s", s.bits.lanes(), s.code())
}

func (c *arm64Ctx) markFPEnvironmentAccess(ins asm.Instr) {
	if (ins.Op != "MRS" && ins.Op != "MSR") || len(ins.Args) != 2 {
		return
	}
	sys := ins.Args[0]
	if ins.Op == "MSR" {
		sys = ins.Args[1]
	}
	switch strings.ToUpper(CanonicalSysReg(arm64OpText(sys))) {
	case "FPCR", "FPSR", "S3_3_C4_C4_0", "S3_3_C4_C4_1":
		c.explicitFPEnvironment = true
	}
}

func (c *arm64Ctx) lowerSVEFPData(form sveFPForm, ins asm.Instr) error {
	if len(ins.Args) == 3 && (ins.Op == "ZFCVTNT" || ins.Op == "ZFCVTXNT") {
		if pred, ok := svePGOperand(ins.Args[1], 'Z'); ok {
			return c.lowerSVEZeroNarrow(ins, pred)
		}
	}
	bad := fmt.Errorf("arm64 %s invalid floating-point operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) < 2 {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[len(ins.Args)-1]))
	if !ok || sveFloatTy(bits) == "" {
		return bad
	}
	data := ins.Args[:len(ins.Args)-1]
	name := strings.ToLower(string(ins.Op[1:]))
	if c.explicitFPEnvironment && form != sveFPImmediate && name != "fexpa" && name != "ftssel" {
		return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, ins.Op)
	}
	fp := sveNumberShape{bits: sveIntShape(bits), fp: true}
	integer := sveNumberShape{bits: fp.bits}
	out := fp
	var shapes []sveNumberShape
	var pg string
	acc, tie, zero := false, false, false
	suffix := fp.suffix()

	switch form {
	case sveFPUnary:
		shapes = []sveNumberShape{fp}
		if name == "fexpa" {
			shapes[0] = integer
		}
		name += ".x"
	case sveFPBinary:
		shapes = []sveNumberShape{fp, fp}
		if name == "ftsmul" || name == "ftssel" {
			shapes[1] = integer
		}
		name += ".x"
	case sveFPMergedUnary:
		if len(data) != 2 {
			return bad
		}
		mode := byte('M')
		if _, z := svePGOperand(data[1], 'Z'); z {
			mode, zero = 'Z', true
		}
		p, ok := svePGOperand(data[1], mode)
		if !ok {
			return bad
		}
		if name == "flogb" {
			out = integer
		}
		shapes, acc = []sveNumberShape{fp}, true
		pg = fp.bits.mask() + " " + c.svePredToI1Vec(p, fp.bits.lanes())
		data = data[:1]
	case sveFPTiedBinary, sveFPMultiplyAdd:
		if len(data) != 3 {
			return bad
		}
		p, ok := svePGOperand(data[2], 'M')
		if !ok {
			return bad
		}
		pg = fp.bits.mask() + " " + c.svePredToI1Vec(p, fp.bits.lanes())
		data = data[:2]
		shapes = []sveNumberShape{fp, fp}
		tie, acc = form == sveFPTiedBinary, form == sveFPMultiplyAdd
		if name == "fscale" {
			shapes[1] = integer
		}
	case sveFPConvert:
		return c.lowerSVEFPConvert(ins, dst, fp.bits, name)
	case sveFPImmediate:
		return c.lowerSVEFPImmediate(ins, dst, fp)
	}
	if len(shapes) != len(data) {
		return bad
	}
	var args []string
	if pg != "" && form != sveFPMergedUnary {
		args = append(args, pg)
	}
	if acc {
		old := "zeroinitializer"
		if !zero {
			var err error
			old, err = c.sveLoadTypedZ(dst, out.vec())
			if err != nil {
				return err
			}
		}
		args = append(args, out.vec()+" "+old)
	}
	if form == sveFPMergedUnary {
		args = append(args, pg)
	}
	for i, shape := range shapes {
		operand := data[len(data)-1-i]
		if name == "fsubr" && i == 1 && operand.Kind == asm.OpImm {
			f, ok := sveFloatImmediate(operand)
			if !ok || (f != 0.5 && f != 1) {
				return bad
			}
			v := c.sveSplatVal(shape.bits.lanes(), shape.elem(), fmt.Sprintf("%.8e", f))
			args = append(args, shape.vec()+" "+v)
			continue
		}
		z, ok := sveZOperand(operand, shape.bits)
		if !ok || (tie && i == 0 && z != dst) {
			return bad
		}
		v, err := c.sveLoadTypedZ(z, shape.vec())
		if err != nil {
			return err
		}
		args = append(args, shape.vec()+" "+v)
	}
	res := c.sveIntrinsic(out.vec(), name+"."+suffix, args...)
	return c.sveStoreTypedZ(dst, out.vec(), res)
}

func (c *arm64Ctx) lowerSVEFPConvert(ins asm.Instr, dst int, dstBits sveIntShape, name string) error {
	bad := fmt.Errorf("arm64 %s invalid conversion width or predicate: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	z, srcBits, ok := svePlainZ(arm64OpText(ins.Args[0]))
	if !ok || sveFloatTy(srcBits) == "" {
		return bad
	}
	src := sveNumberShape{bits: sveIntShape(srcBits), fp: name != "scvtf" && name != "ucvtf"}
	out := sveNumberShape{bits: dstBits, fp: name != "fcvtzs" && name != "fcvtzu"}
	pgShape := dstBits
	if src.bits > pgShape {
		pgShape = src.bits
	}
	pred := ins.Args[1]
	p, merge := svePGOperand(pred, 'M')
	if !merge {
		p, ok = svePGOperand(pred, 'Z')
		if !ok {
			return bad
		}
	}
	switch name {
	case "fcvt":
		ok = src.bits != dstBits
	case "fcvtlt":
		ok = dstBits == src.bits*2
	case "fcvtnt":
		ok = src.bits == dstBits*2 && merge
	case "fcvtx":
		ok = src.bits == 64 && dstBits == 32
	case "fcvtxnt":
		ok = src.bits == 64 && dstBits == 32 && merge
	default:
		// Mixed-width integer conversions use word or doubleword integers.
		ok = src.bits == dstBits || src.fp && dstBits >= 32 || out.fp && src.bits >= 32
	}
	if !ok {
		return bad
	}
	mangled := name + "." + out.code() + src.code()
	if src.bits == dstBits {
		mangled = name + "." + out.suffix() + "." + src.suffix()
	}
	old := "zeroinitializer"
	if merge {
		var err error
		old, err = c.sveLoadTypedZ(dst, out.vec())
		if err != nil {
			return err
		}
	}
	value, err := c.sveLoadTypedZ(z, src.vec())
	if err != nil {
		return err
	}
	pg := pgShape.mask() + " " + c.svePredToI1Vec(p, pgShape.lanes())
	result := c.sveIntrinsic(out.vec(), mangled, out.vec()+" "+old, pg, src.vec()+" "+value)
	return c.sveStoreTypedZ(dst, out.vec(), result)
}

func sveFloatImmediate(op asm.Operand) (float64, bool) {
	if op.Kind != asm.OpImm || op.ImmRaw != "" {
		return 0, false
	}
	f := math.Float64frombits(uint64(op.Imm))
	frac, exp := math.Frexp(f)
	return f, exp >= -2 && exp <= 5 && math.Abs(frac) >= 0.5 && math.Abs(frac) < 1 && frac*32 == math.Trunc(frac*32)
}

func (c *arm64Ctx) lowerSVEFPImmediate(ins asm.Instr, dst int, shape sveNumberShape) error {
	bad := fmt.Errorf("arm64 %s expects an encodable floating-point immediate: %q", ins.Op, ins.Raw)
	count := 2
	if ins.Op == "ZFCPY" {
		count = 3
	}
	if len(ins.Args) != count {
		return bad
	}
	f, ok := sveFloatImmediate(ins.Args[0])
	if !ok {
		return bad
	}
	res := c.sveSplatVal(shape.bits.lanes(), shape.elem(), fmt.Sprintf("%.8e", f))
	if count == 3 {
		p, ok := svePGOperand(ins.Args[1], 'M')
		if !ok {
			return bad
		}
		old, err := c.sveLoadTypedZ(dst, shape.vec())
		if err != nil {
			return err
		}
		merged := c.newTmp()
		pg := c.svePredToI1Vec(p, shape.bits.lanes())
		fmt.Fprintf(c.b, "  %%%s = select %s %s, %s %s, %s %s\n", merged, shape.bits.mask(), pg, shape.vec(), res, shape.vec(), old)
		res = "%" + merged
	}
	return c.sveStoreTypedZ(dst, shape.vec(), res)
}
