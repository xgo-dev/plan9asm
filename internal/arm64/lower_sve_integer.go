package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

type sveIntForm uint8

const (
	sveIntBinary sveIntForm = iota
	sveIntAccumulate
	sveIntWidenPair
	sveIntWidenAccumulate
	sveIntWide
	sveIntWidenShift
	sveIntNarrowUnary
	sveIntNarrowUnaryTop
	sveIntNarrowPair
	sveIntNarrowPairTop
	sveIntNarrowShift
	sveIntNarrowShiftTop
	sveIntAccumulateShift
	sveIntPredUnary
	sveIntPredBinary
	sveIntPredShift
	sveIntPredLong
	sveIntUnpack
	sveIntPredAccumulate
	sveIntReverseShift
	sveIntMulHigh
	sveIntReverseSub
	sveIntHistCount
)

type sveIntSpec struct {
	form    sveIntForm
	sve2    bool
	minBits int
	maxBits int
}

func newSVEIntSpecs() map[asm.Op]sveIntSpec {
	specs := make(map[asm.Op]sveIntSpec)
	add := func(form sveIntForm, sve2 bool, minBits, maxBits int, ops string) {
		for _, op := range strings.Fields(ops) {
			specs[asm.Op("Z"+strings.ToUpper(op))] = sveIntSpec{form, sve2, minBits, maxBits}
		}
	}
	add(sveIntBinary, true, 8, 64, "sqdmulh sqrdmulh")
	add(sveIntBinary, true, 8, 8, "pmul histseg")
	add(sveIntAccumulate, true, 8, 64, "saba uaba sqrdmlah sqrdmlsh eorbt eortb")
	add(sveIntAccumulate, true, 32, 64, "adclb adclt sbclb sbclt")
	add(sveIntBinary, true, 8, 64, "bdep bext bgrp")
	add(sveIntWidenPair, true, 16, 64, "saddlb saddlt saddlbt uaddlb uaddlt ssublb ssublt ssublbt ssubltb usublb usublt sabdlb sabdlt uabdlb uabdlt smullb smullt umullt")
	add(sveIntWidenPair, true, 16, 64, "sqdmullb sqdmullt")
	add(sveIntWidenAccumulate, true, 16, 64, "sabalb sabalt uabalb uabalt smlalb smlalt smlslb smlslt umlalb umlalt umlslb umlslt")
	add(sveIntWidenAccumulate, true, 16, 64, "sqdmlalb sqdmlalt sqdmlalbt sqdmlslb sqdmlslt sqdmlslbt")
	add(sveIntWide, true, 16, 64, "saddwb saddwt uaddwb uaddwt ssubwb ssubwt usubwb usubwt")
	add(sveIntWidenShift, true, 16, 64, "sshllb sshllt ushllb ushllt")
	add(sveIntNarrowUnary, true, 8, 32, "sqxtnb sqxtunb uqxtnb")
	add(sveIntNarrowUnaryTop, true, 8, 32, "sqxtnt sqxtunt uqxtnt")
	add(sveIntNarrowPair, true, 8, 32, "addhnb raddhnb subhnb rsubhnb")
	add(sveIntNarrowPairTop, true, 8, 32, "addhnt raddhnt subhnt rsubhnt")
	add(sveIntNarrowShift, true, 8, 32, "shrnb rshrnb sqshrnb sqrshrnb uqshrnb uqrshrnb sqshrunb sqrshrunb")
	add(sveIntNarrowShiftTop, true, 8, 32, "shrnt rshrnt sqshrnt sqrshrnt uqshrnt uqrshrnt sqshrunt sqrshrunt")
	add(sveIntAccumulateShift, true, 8, 64, "sli sri ssra usra srsra ursra")
	add(sveIntPredUnary, false, 8, 64, "cls cnot")
	add(sveIntPredUnary, false, 16, 64, "revb sxtb uxtb")
	add(sveIntPredUnary, false, 32, 64, "revh sxth uxth")
	add(sveIntPredUnary, false, 64, 64, "revw sxtw uxtw")
	add(sveIntPredUnary, true, 8, 64, "sqabs sqneg")
	add(sveIntPredUnary, true, 32, 32, "urecpe ursqrte")
	add(sveIntPredBinary, false, 8, 64, "sabd uabd")
	add(sveIntPredBinary, false, 32, 64, "sdiv sdivr udiv udivr")
	add(sveIntPredBinary, true, 8, 64, "addp smaxp sminp umaxp uminp shadd shsub shsubr srhadd uhadd uhsub uhsubr urhadd suqadd usqadd sqsubr uqsubr sqrshl sqshl srshl uqrshl uqshl urshl")
	add(sveIntPredShift, false, 8, 64, "asrd")
	add(sveIntPredShift, true, 8, 64, "sqshlu srshr urshr")
	add(sveIntPredLong, true, 16, 64, "sadalp uadalp")
	add(sveIntUnpack, false, 16, 64, "sunpkhi sunpklo uunpkhi uunpklo")
	add(sveIntPredAccumulate, false, 8, 64, "mla mls mad msb")
	add(sveIntReverseShift, false, 8, 64, "asrr lslr lsrr")
	add(sveIntReverseShift, true, 8, 64, "sqrshlr sqshlr srshlr uqrshlr uqshlr urshlr")
	add(sveIntMulHigh, false, 8, 64, "smulh umulh")
	add(sveIntReverseSub, false, 8, 64, "subr")
	add(sveIntHistCount, true, 32, 64, "histcnt")
	return specs
}

var sveIntSpecs = newSVEIntSpecs()

// SVEIntUsesSVE2 reports whether a supported integer data operation needs SVE2.
func SVEIntUsesSVE2(op asm.Op) bool { return sveIntSpecs[op].sve2 }

func sveIntOpSpecs() []asm.OpSpec {
	specs := make([]asm.OpSpec, 0, len(sveIntSpecs))
	for op := range sveIntSpecs {
		specs = append(specs, asm.OpSpec{Op: op, Family: asm.FamilyVecBinOp, Effect: asm.EffectReadWrite, LLVMOp: "sve_integer"})
	}
	return specs
}

type sveIntShape int

func (s sveIntShape) lanes() int     { return 128 / int(s) }
func (s sveIntShape) elem() string   { return fmt.Sprintf("i%d", s) }
func (s sveIntShape) vec() string    { return fmt.Sprintf("<vscale x %d x i%d>", s.lanes(), s) }
func (s sveIntShape) suffix() string { return fmt.Sprintf("nxv%di%d", s.lanes(), s) }
func (s sveIntShape) mask() string   { return fmt.Sprintf("<vscale x %d x i1>", s.lanes()) }

func (c *arm64Ctx) sveIntrinsic(ty, name string, args ...string) string {
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.%s(%s)\n", result, ty, name, strings.Join(args, ", "))
	return "%" + result
}

func sveZOperand(op asm.Operand, shape sveIntShape) (int, bool) {
	reg, width, ok := svePlainZ(arm64OpText(op))
	return reg, ok && width == int(shape)
}

func svePGOperand(op asm.Operand, wantMode byte) (int, bool) {
	name := strings.ReplaceAll(strings.ToUpper(arm64OpText(op)), "/", ".")
	p, width, mode, ok := arm64ParsePReg(name)
	plain := fmt.Sprintf("P%d", p)
	if wantMode != 0 {
		plain += "." + string(wantMode)
	}
	return p, ok && p < 8 && width == 0 && mode == wantMode && name == plain
}

func sveIntegerLaneOperand(op asm.Op, arg asm.Operand, shape sveIntShape, widening bool) (int, int, bool) {
	switch op {
	case "ZMLA", "ZMLS", "ZSQDMULH", "ZSQRDMULH", "ZSQRDMLAH", "ZSQRDMLSH",
		"ZSMULLB", "ZSMULLT", "ZUMULLT", "ZSQDMULLB", "ZSQDMULLT",
		"ZSMLALB", "ZSMLALT", "ZSMLSLB", "ZSMLSLT", "ZUMLALB", "ZUMLALT", "ZUMLSLB", "ZUMLSLT",
		"ZSQDMLALB", "ZSQDMLALT", "ZSQDMLSLB", "ZSQDMLSLT":
	default:
		return 0, 0, false
	}
	name := strings.ToUpper(arm64OpText(arg))
	reg, bits, lane, ok := arm64ParseZReg(name)
	if !ok || lane < 0 || bits != int(shape) || bits < 16 || lane >= shape.lanes() {
		return 0, 0, false
	}
	// The register field is wider for doubleword lanes and for
	// widening word lane operations.
	maxReg := 7
	if bits == 64 || bits == 32 && widening {
		maxReg = 15
	}
	arrangement := map[int]byte{16: 'H', 32: 'S', 64: 'D'}[bits]
	return reg, lane, reg <= maxReg && name == fmt.Sprintf("Z%d.%c[%d]", reg, arrangement, lane)
}

func (c *arm64Ctx) lowerSVEInteger(ins asm.Instr) error {
	spec := sveIntSpecs[ins.Op]
	badShape := func() error {
		return fmt.Errorf("arm64 %s invalid element arrangement or operand form: %q", ins.Op, ins.Raw)
	}
	if len(ins.Args) < 2 {
		return badShape()
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[len(ins.Args)-1]))
	if !ok || bits < spec.minBits || bits > spec.maxBits {
		return badShape()
	}
	out := sveIntShape(bits)
	name := strings.ToLower(string(ins.Op[1:]))
	data := ins.Args[:len(ins.Args)-1]
	var sources []sveIntShape
	var acc, tied bool
	var predicate, immediate bool
	var immMin, immMax int64
	mangle := out
	switch spec.form {
	case sveIntBinary:
		sources = []sveIntShape{out, out}
	case sveIntAccumulate:
		sources, acc = []sveIntShape{out, out}, true
	case sveIntWidenPair, sveIntWidenAccumulate:
		sources, acc = []sveIntShape{out / 2, out / 2}, spec.form == sveIntWidenAccumulate
	case sveIntWide:
		sources = []sveIntShape{out, out / 2}
	case sveIntWidenShift:
		sources, immediate = []sveIntShape{out / 2}, true
		immMax = int64(bits/2 - 1)
	case sveIntNarrowUnary, sveIntNarrowUnaryTop:
		mangle = out * 2
		sources, acc = []sveIntShape{mangle}, spec.form == sveIntNarrowUnaryTop
	case sveIntNarrowPair, sveIntNarrowPairTop:
		mangle = out * 2
		sources, acc = []sveIntShape{mangle, mangle}, spec.form == sveIntNarrowPairTop
	case sveIntNarrowShift, sveIntNarrowShiftTop:
		mangle = out * 2
		sources, acc, immediate = []sveIntShape{mangle}, spec.form == sveIntNarrowShiftTop, true
		immMin, immMax = 1, int64(bits)
	case sveIntAccumulateShift:
		sources, acc, immediate = []sveIntShape{out}, true, true
		immMin, immMax = 1, int64(bits)
		if name == "sli" {
			immMin, immMax = 0, int64(bits-1)
		}
	case sveIntPredUnary:
		sources, acc, predicate = []sveIntShape{out}, true, true
	case sveIntPredBinary:
		sources, tied, predicate = []sveIntShape{out, out}, true, true
	case sveIntPredShift:
		sources, tied, predicate, immediate = []sveIntShape{out}, true, true, true
		immMin, immMax = 1, int64(bits)
		if name == "sqshlu" {
			immMin, immMax = 0, int64(bits-1)
		}
	case sveIntPredLong:
		sources, acc, predicate = []sveIntShape{out / 2}, true, true
	case sveIntUnpack:
		sources = []sveIntShape{out / 2}
	case sveIntPredAccumulate:
		sources, acc = []sveIntShape{out, out}, true
		predicate = len(data) == 3
		if !predicate && name != "mla" && name != "mls" {
			return badShape()
		}
	case sveIntReverseShift:
		sources, tied, predicate = []sveIntShape{out, out}, true, true
		name = strings.TrimSuffix(name, "r")
	case sveIntMulHigh:
		sources = []sveIntShape{out, out}
		predicate = len(data) == 3
		tied = predicate
	case sveIntReverseSub:
		sources = []sveIntShape{out, out}
		if len(data) == 2 && data[0].Kind == asm.OpImm {
			return c.lowerSVEReverseSubImmediate(ins, dst, out)
		}
		tied, predicate = true, true
	case sveIntHistCount:
		sources, predicate = []sveIntShape{out, out}, true
	}
	var pg, imm string
	zeroing := false
	if predicate {
		if len(data) == 0 {
			return badShape()
		}
		pred := data[len(data)-1]
		mode := byte('M')
		if spec.form == sveIntHistCount {
			mode = 'Z'
		} else if spec.form == sveIntPredUnary {
			if _, ok := svePGOperand(pred, 'Z'); ok {
				mode, zeroing = 'Z', true
			}
		}
		p, ok := svePGOperand(pred, mode)
		if !ok {
			return badShape()
		}
		data = data[:len(data)-1]
		pg = out.mask() + " " + c.svePredToI1Vec(p, out.lanes())
	} else if spec.form == sveIntMulHigh {
		pg = out.mask() + " " + c.sveAllTruePred(out.lanes())
	}
	if immediate {
		if len(data) == 0 || data[0].Kind != asm.OpImm || data[0].ImmRaw != "" ||
			data[0].Imm < immMin || data[0].Imm > immMax {
			return fmt.Errorf("arm64 %s shift must be in [%d, %d]: %q", ins.Op, immMin, immMax, ins.Raw)
		}
		imm = "i32 " + strconv.FormatInt(data[0].Imm, 10)
		data = data[1:]
	}
	if len(data) != len(sources) {
		return badShape()
	}
	var args []string
	if pg != "" && spec.form != sveIntPredUnary {
		args = append(args, pg)
	}
	if acc {
		old := "zeroinitializer"
		if !zeroing {
			var err error
			old, err = c.sveLoadTypedZ(dst, out.vec())
			if err != nil {
				return err
			}
		}
		args = append(args, out.vec()+" "+old)
	}
	if spec.form == sveIntPredUnary {
		args = append(args, pg)
	}
	var laneArg string
	var values []string
	for i, shape := range sources {
		// Go spells the second machine operand first.
		in := data[len(data)-1-i]
		reg, ok := sveZOperand(in, shape)
		if !ok && i == 1 && !predicate {
			var lane int
			reg, lane, ok = sveIntegerLaneOperand(ins.Op, in, shape, shape < out)
			if ok {
				name += ".lane"
				laneArg = fmt.Sprintf("i32 %d", lane)
			}
		}
		if !ok && i == 1 && in.Kind == asm.OpImm && (name == "sqshl" || name == "uqshl") {
			if in.ImmRaw != "" || in.Imm < 0 || in.Imm >= int64(bits) {
				return badShape()
			}
			v := c.sveSplatVal(out.lanes(), out.elem(), strconv.FormatInt(in.Imm, 10))
			values = append(values, out.vec()+" "+v)
			continue
		}
		if !ok || (tied && i == 0 && reg != dst) {
			return badShape()
		}
		value, err := c.sveLoadTypedZ(reg, shape.vec())
		if err != nil {
			return err
		}
		values = append(values, shape.vec()+" "+value)
	}
	if spec.form == sveIntPredAccumulate && !predicate && laneArg == "" {
		return badShape()
	}
	if spec.form == sveIntReverseShift {
		args = append(args, values[1], values[0])
	} else {
		args = append(args, values...)
	}
	if laneArg != "" {
		args = append(args, laneArg)
	}
	if immediate {
		args = append(args, imm)
	}
	if name == "bdep" || name == "bext" || name == "bgrp" {
		name += ".x"
	}
	result := c.sveIntrinsic(out.vec(), name+"."+mangle.suffix(), args...)
	if spec.form == sveIntReverseShift {
		merged := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = select %s, %s %s, %s\n", merged, pg, out.vec(), result, values[0])
		result = "%" + merged
	}
	return c.sveStoreTypedZ(dst, out.vec(), result)
}

func (c *arm64Ctx) lowerSVEReverseSubImmediate(ins asm.Instr, dst int, out sveIntShape) error {
	src, ok := sveZOperand(ins.Args[1], out)
	imm := ins.Args[0].Imm
	max := int64(255)
	if out >= 16 && imm%256 == 0 {
		max *= 256
	}
	if !ok || src != dst || ins.Args[0].ImmRaw != "" || imm < 0 || imm > max {
		return fmt.Errorf("arm64 ZSUBR expects an encodable imm8 and a tied vector: %q", ins.Raw)
	}
	value, err := c.sveLoadTypedZ(src, out.vec())
	if err != nil {
		return err
	}
	lhs := c.sveSplatVal(out.lanes(), out.elem(), strconv.FormatInt(imm, 10))
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = sub %s %s, %s\n", result, out.vec(), lhs, value)
	return c.sveStoreTypedZ(dst, out.vec(), "%"+result)
}
