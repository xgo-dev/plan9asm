package arm64

import (
	"fmt"
	"math"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func arm64NEONLoHi(op string, base asm.OpSpec, hiReadWrite bool) []asm.OpSpec {
	lo, hi := base, base
	lo.Op, hi.Op = asm.Op(op), asm.Op(op+"2")
	hi.LLVMOp = base.LLVMOp + "2"
	if lo.Effect == asm.EffectNone {
		lo.Effect = asm.EffectWriteOnly
	}
	if hiReadWrite {
		hi.Effect = asm.EffectReadWrite
	} else if hi.Effect == asm.EffectNone {
		hi.Effect = lo.Effect
	}
	return []asm.OpSpec{lo, hi}
}

// arm64NEONSpecs declaratively models AArch64 NEON/ASIMD instructions so one
// lane-geometry engine lowers all `.B8/.B16/.H4/.H8/.S2/.S4/.D2` shapes cleanly.
var arm64NEONSpecs = asm.MergeOpSpecs(
	// Widening / narrowing / long Lo+Hi pairs
	arm64NEONLoHi("VSXTL", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, LLVMOp: "widen"}, false),
	arm64NEONLoHi("VUXTL", asm.OpSpec{Family: asm.FamilyVecShuffle, LLVMOp: "widen"}, false),
	arm64NEONLoHi("VSSHLL", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, LLVMOp: "shll"}, false),
	arm64NEONLoHi("VUSHLL", asm.OpSpec{Family: asm.FamilyVecShuffle, LLVMOp: "shll"}, false),
	arm64NEONLoHi("VSMULL", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, ThreeOp: true, LLVMOp: "mull"}, false),
	arm64NEONLoHi("VUMULL", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, LLVMOp: "mull"}, false),
	arm64NEONLoHi("VSMLAL", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "mlal"}, true),
	arm64NEONLoHi("VUMLAL", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "mlal"}, true),
	arm64NEONLoHi("VSMLSL", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "mlsl"}, true),
	arm64NEONLoHi("VUMLSL", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "mlsl"}, true),
	arm64NEONLoHi("VUADDW", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, LLVMOp: "uaddw"}, false),
	arm64NEONLoHi("VXTN", asm.OpSpec{Family: asm.FamilyVecShuffle, LLVMOp: "xtn"}, true),
	arm64NEONLoHi("VSQXTN", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, Saturating: true, LLVMOp: "xtn"}, true),
	arm64NEONLoHi("VUQXTN", asm.OpSpec{Family: asm.FamilyVecShuffle, Saturating: true, LLVMOp: "xtn"}, true),
	arm64NEONLoHi("VSQXTUN", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, Saturating: true, LLVMOp: "xtun"}, true),
	arm64NEONLoHi("VSHRN", asm.OpSpec{Family: asm.FamilyVecShuffle, LLVMOp: "shrn"}, true),
	arm64NEONLoHi("VFCVTL", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, LLVMOp: "fcvtl"}, false),
	arm64NEONLoHi("VFCVTN", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, LLVMOp: "fcvtn"}, true),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "vldnr"}, "VLD1R", "VLD2R", "VLD3R", "VLD4R"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "vldn"}, "VLD2", "VLD3", "VLD4"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectReadOnly, LLVMOp: "vstn"}, "VST2", "VST3", "VST4"),
	[]asm.OpSpec{
		// Integer unary
		{Op: "VABS", Family: asm.FamilyVecUnary, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "abs"},
		{Op: "VSQABS", Family: asm.FamilyVecUnary, Signed: true, Saturating: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqabs"},
		{Op: "VNEG", Family: asm.FamilyVecUnary, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "neg"},
		{Op: "VSQNEG", Family: asm.FamilyVecUnary, Signed: true, Saturating: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqneg"},
		{Op: "VNOT", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "not"},
		{Op: "VCLZ", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "clz"},
		{Op: "VCLS", Family: asm.FamilyVecUnary, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "cls"},
		{Op: "VCNT", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "ctpop"},
		{Op: "VRBIT", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "bitreverse"},
		{Op: "VREV16", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "rev16"},
		{Op: "VREV32", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "rev32"},
		{Op: "VREV64", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "rev64"},
		// Integer binary
		{Op: "VADD", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "vadd"},
		{Op: "VSUB", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sub"},
		{Op: "VMUL", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mul"},
		{Op: "VAND", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "bit_and"},
		{Op: "VORR", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "bit_or"},
		{Op: "VEOR", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "bit_xor"},
		{Op: "VBIC", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "bic"},
		{Op: "VORN", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "orn"},
		{Op: "VSMAX", Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "smax"},
		{Op: "VSMIN", Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "smin"},
		{Op: "VUMAX", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "umax"},
		{Op: "VUMIN", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "umin"},
		{Op: "VSQADD", Family: asm.FamilyVecBinOp, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sadd.sat"},
		{Op: "VUQADD", Family: asm.FamilyVecBinOp, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "uadd.sat"},
		{Op: "VSQSUB", Family: asm.FamilyVecBinOp, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "ssub.sat"},
		{Op: "VUQSUB", Family: asm.FamilyVecBinOp, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "usub.sat"},
		{Op: "VSHADD", Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "shadd"},
		{Op: "VUHADD", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "uhadd"},
		{Op: "VSRHADD", Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "srhadd"},
		{Op: "VURHADD", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "urhadd"},
		{Op: "VCMTST", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "cmtst"},
		{Op: "VBSL", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "bsl"},
		{Op: "VBIT", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "bit"},
		{Op: "VBIF", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "bif"},
		{Op: "VMLA", Family: asm.FamilyVecFMA, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "mla"},
		{Op: "VMLS", Family: asm.FamilyVecFMA, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "mls"},
		// Integer compare (reg-reg or $0)
		{Op: "VCMEQ", Family: asm.FamilyCompare, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "eq"},
		{Op: "VCMGE", Family: asm.FamilyCompare, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sge"},
		{Op: "VCMGT", Family: asm.FamilyCompare, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sgt"},
		{Op: "VCMLE", Family: asm.FamilyCompare, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sle"},
		{Op: "VCMLT", Family: asm.FamilyCompare, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "slt"},
		{Op: "VCMHI", Family: asm.FamilyCompare, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "ugt"},
		{Op: "VCMHS", Family: asm.FamilyCompare, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "uge"},
		// Integer shifts
		{Op: "VSSHL", Family: asm.FamilyVecShift, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sshl"},
		{Op: "VUSHL", Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "ushl"},
		{Op: "VSQSHL", Family: asm.FamilyVecShift, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqshl"},
		{Op: "VUQSHL", Family: asm.FamilyVecShift, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "uqshl"},
		{Op: "VSSHR", Family: asm.FamilyVecShift, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ashr"},
		{Op: "VSRSHR", Family: asm.FamilyVecShift, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "srshr"},
		{Op: "VSLI", Family: asm.FamilyVecShift, Effect: asm.EffectReadWrite, LLVMOp: "sli"},
		{Op: "VUSRA", Family: asm.FamilyVecShift, Effect: asm.EffectReadWrite, LLVMOp: "usra"},
		// Float binary / unary / FMA / cmp / cvt
		{Op: "VFADD", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "fadd"},
		{Op: "VFSUB", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "fsub"},
		{Op: "VFMUL", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "fmul"},
		{Op: "VFDIV", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "fdiv"},
		{Op: "VFMAX", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "maximum"},
		{Op: "VFMIN", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "minimum"},
		{Op: "VFMAXNM", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "maxnum"},
		{Op: "VFMINNM", Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "minnum"},
		{Op: "VFABS", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fabs"},
		{Op: "VFNEG", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fneg"},
		{Op: "VFSQRT", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqrt"},
		{Op: "VFRINTM", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "floor"},
		{Op: "VFRINTN", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "roundeven"},
		{Op: "VFRINTP", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "ceil"},
		{Op: "VFRINTZ", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "trunc"},
		{Op: "VFCVTZS", Family: asm.FamilyVecUnary, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "fptosi"},
		{Op: "VFCVTZU", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fptoui"},
		{Op: "VSCVTF", Family: asm.FamilyVecUnary, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "sitofp"},
		{Op: "VUCVTF", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "uitofp"},
		{Op: "VFMLA", Family: asm.FamilyVecFMA, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "fmla"},
		{Op: "VFMLS", Family: asm.FamilyVecFMA, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "fmls"},
		{Op: "VFCMEQ", Family: asm.FamilyCompare, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "oeq"},
		{Op: "VFCMGE", Family: asm.FamilyCompare, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "oge"},
		{Op: "VFCMGT", Family: asm.FamilyCompare, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "ogt"},
		{Op: "VFCMLE", Family: asm.FamilyCompare, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "ole"},
		{Op: "VFCMLT", Family: asm.FamilyCompare, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "olt"},
		// Pairwise, reductions, permutes
		{Op: "VADDV", Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_add"},
		{Op: "VSMAXV", Family: asm.FamilyVecShuffle, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_smax"},
		{Op: "VSMINV", Family: asm.FamilyVecShuffle, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_smin"},
		{Op: "VUMAXV", Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_umax"},
		{Op: "VUMINV", Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_umin"},
		{Op: "VFMAXV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_fmax"},
		{Op: "VFMINV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_fmin"},
		{Op: "VFMAXNMV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_fmaxnm"},
		{Op: "VFMINNMV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "reduce_fminnm"},
		{Op: "VADDP", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_add"},
		{Op: "VSMAXP", Family: asm.FamilyVecShuffle, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_smax"},
		{Op: "VSMINP", Family: asm.FamilyVecShuffle, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_smin"},
		{Op: "VUMAXP", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_umax"},
		{Op: "VUMINP", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_umin"},
		{Op: "VFADDP", Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_fadd"},
		{Op: "VFMAXP", Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_fmax"},
		{Op: "VFMINP", Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_fmin"},
		{Op: "VFMAXNMP", Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_fmaxnm"},
		{Op: "VFMINNMP", Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pair_fminnm"},
		{Op: "VZIP1", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "zip1"},
		{Op: "VZIP2", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "zip2"},
		{Op: "VTRN1", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "trn1"},
		{Op: "VTRN2", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "trn2"},
		{Op: "VUZP1", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "uzp1"},
		{Op: "VUZP2", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "uzp2"},
		{Op: "VTBL", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "tbl"},
		{Op: "VTBX", Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "tbx"},
		// Immediate vector moves
		{Op: "VMOVS", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "vmovimm"},
		{Op: "VMOVD", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "vmovimm"},
		{Op: "VMOVQ", Family: asm.FamilyMove, Width: 128, Effect: asm.EffectWriteOnly, LLVMOp: "vmovimm"},
	},
)

var arm64NEONTable = asm.NewOpTable(arm64NEONSpecs)

type neonShape struct {
	lanes    int
	elemBits int
	half64   bool
	float    bool
}

func (s neonShape) elemTy() string {
	if s.float {
		if s.elemBits == 32 {
			return "float"
		}
		return "double"
	}
	return fmt.Sprintf("i%d", s.elemBits)
}

func (s neonShape) vecTy() string     { return fmt.Sprintf("<%d x %s>", s.lanes, s.elemTy()) }
func (s neonShape) fullLanes() int    { return 128 / s.elemBits }
func (s neonShape) fullVecTy() string { return fmt.Sprintf("<%d x %s>", s.fullLanes(), s.elemTy()) }

func (s neonShape) intrSuffix() string {
	if s.float {
		return fmt.Sprintf("v%df%d", s.lanes, s.elemBits)
	}
	return fmt.Sprintf("v%di%d", s.lanes, s.elemBits)
}

func parseNEONShape(r asm.Reg, isFloat bool) neonShape {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	if dot := strings.IndexByte(s, '.'); dot >= 0 && dot+1 < len(s) {
		switch s[dot+1:] {
		case "B8":
			return neonShape{lanes: 8, elemBits: 8, half64: true}
		case "B16":
			return neonShape{lanes: 16, elemBits: 8}
		case "H4":
			return neonShape{lanes: 4, elemBits: 16, half64: true}
		case "H8":
			return neonShape{lanes: 8, elemBits: 16}
		case "S2":
			return neonShape{lanes: 2, elemBits: 32, half64: true, float: isFloat}
		case "S4":
			return neonShape{lanes: 4, elemBits: 32, float: isFloat}
		case "D2":
			return neonShape{lanes: 2, elemBits: 64, float: isFloat}
		case "D1":
			return neonShape{lanes: 1, elemBits: 64, half64: true, float: isFloat}
		}
	}
	if isFloat {
		return neonShape{lanes: 4, elemBits: 32, float: true}
	}
	return neonShape{lanes: 2, elemBits: 64}
}

func neonRangeMask(start, count int) string {
	m := make([]string, count)
	for i := 0; i < count; i++ {
		m[i] = fmt.Sprintf("i32 %d", start+i)
	}
	return "<" + strings.Join(m, ", ") + ">"
}

func (c *arm64Ctx) loadVShape(r asm.Reg, sh neonShape) (string, error) {
	raw, err := c.loadVReg(r)
	if err != nil {
		return "", err
	}
	em, fullTy, cur := asm.NewIREmitter(c.b, c.newTmp), sh.fullVecTy(), raw
	if fullTy != "<16 x i8>" {
		cur = em.Bitcast("<16 x i8>", raw, fullTy)
	}
	if !sh.half64 {
		return cur, nil
	}
	return em.Shuffle(fullTy, cur, "poison", fmt.Sprintf("<%d x i32>", sh.lanes), neonRangeMask(0, sh.lanes)), nil
}

func (c *arm64Ctx) storeVShape(dst asm.Reg, val string, sh neonShape) error {
	em, fullTy, cur := asm.NewIREmitter(c.b, c.newTmp), sh.fullVecTy(), val
	if sh.half64 {
		fullN := sh.fullLanes()
		mask := make([]string, fullN)
		for i := 0; i < fullN; i++ {
			if i < sh.lanes {
				mask[i] = fmt.Sprintf("i32 %d", i)
			} else {
				mask[i] = fmt.Sprintf("i32 %d", sh.lanes)
			}
		}
		cur = em.Shuffle(sh.vecTy(), val, "zeroinitializer", fmt.Sprintf("<%d x i32>", fullN), "<"+strings.Join(mask, ", ")+">")
	}
	if fullTy != "<16 x i8>" {
		cur = em.Bitcast(fullTy, cur, "<16 x i8>")
	}
	return c.storeVReg(dst, cur)
}

func (c *arm64Ctx) lowerVecDeclarative(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := arm64NEONTable.Lookup(op)
	if !found {
		return false, false, nil
	}
	switch spec.Family {
	case asm.FamilyMove:
		return true, false, c.lowerNEONMoveStruct(spec, postInc, ins)
	case asm.FamilyVecUnary:
		return true, false, c.lowerNEONUnary(spec, ins)
	case asm.FamilyVecBinOp:
		return true, false, c.lowerNEONBinOp(spec, ins)
	case asm.FamilyVecFMA:
		return true, false, c.lowerNEONFMA(spec, ins)
	case asm.FamilyCompare:
		return true, false, c.lowerNEONCompare(spec, ins)
	case asm.FamilyVecShift:
		return true, false, c.lowerNEONShift(spec, ins)
	case asm.FamilyVecShuffle:
		return true, false, c.lowerNEONShuffleWidenReduce(spec, ins)
	}
	return false, false, nil
}

func (c *arm64Ctx) lowerNEONMoveStruct(spec asm.OpSpec, postInc bool, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	storePair64 := func(reg asm.Reg, lo, hi string) error {
		v := em.InsertElem("<2 x i64>", em.InsertElem("<2 x i64>", "undef", "i64", lo, "i32", "0"), "i64", hi, "i32", "1")
		return c.storeVReg(reg, em.Bitcast("<2 x i64>", v, "<16 x i8>"))
	}
	switch spec.LLVMOp {
	case "vmovimm":
		if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpSym && ins.Args[1].Kind == asm.OpReg {
			s := strings.TrimSpace(ins.Args[0].Sym)
			if strings.HasPrefix(s, "$") {
				imm := int64(0)
				if iv, ok := arm64ParseDollarInt64(s); ok {
					imm = iv
				} else if fv, ok := arm64ParseDollarFloatFlex(s); ok {
					if spec.Width == 32 {
						imm = int64(uint32(math.Float32bits(float32(fv))))
					} else {
						imm = int64(math.Float64bits(fv))
					}
				}
				return storePair64(ins.Args[1].Reg, fmt.Sprintf("%d", imm), "0")
			}
			p, err := c.ptrFromSB(s)
			if err != nil {
				return err
			}
			if spec.Width == 128 {
				return c.storeVReg(ins.Args[1].Reg, em.LoadAlign("<16 x i8>", p, 1))
			}
			if spec.Width == 32 {
				return storePair64(ins.Args[1].Reg, em.ZExt("i32", em.LoadAlign("i32", p, 1), "i64"), "0")
			}
			return storePair64(ins.Args[1].Reg, em.LoadAlign("i64", p, 1), "0")
		}
		if spec.Width == 128 {
			if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpImm || ins.Args[2].Kind != asm.OpReg {
				return fmt.Errorf("arm64 VMOVQ expects $lo, $hi, Vdst: %q", ins.Raw)
			}
			return storePair64(ins.Args[2].Reg, fmt.Sprintf("%d", ins.Args[0].Imm), fmt.Sprintf("%d", ins.Args[1].Imm))
		}
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects $imm, Vdst: %q", spec.Op, ins.Raw)
		}
		imm := ins.Args[0].Imm
		if spec.Width == 32 {
			imm = int64(uint32(imm))
		}
		return storePair64(ins.Args[1].Reg, fmt.Sprintf("%d", imm), "0")

	case "vldn", "vldnr":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpMem || ins.Args[1].Kind != asm.OpRegList || len(ins.Args[1].RegList) == 0 {
			return fmt.Errorf("arm64 %s expects mem, [V...]: %q", spec.Op, ins.Raw)
		}
		n, sh := len(ins.Args[1].RegList), parseNEONShape(ins.Args[1].RegList[0], false)
		elemBytes := sh.elemBits / 8
		addr, err := c.neonStructureAddress(ins.Args[0].Mem, postInc)
		if err != nil {
			return err
		}
		loadAt := func(off int) string {
			ak := addr
			if off > 0 {
				ak = em.Bin("add", "i64", addr, fmt.Sprintf("%d", off))
			}
			return em.LoadAlign(sh.elemTy(), em.IntToPtr("i64", ak), 1)
		}
		if spec.LLVMOp == "vldnr" {
			for k, reg := range ins.Args[1].RegList {
				if err := c.storeVShape(reg, em.Splat(sh.vecTy(), sh.elemTy(), loadAt(k*elemBytes), sh.lanes), sh); err != nil {
					return err
				}
			}
			return c.neonStructureWriteback(ins.Args[0].Mem, postInc, int64(n*elemBytes))
		}
		vecs := make([]string, n)
		for k := range vecs {
			vecs[k] = "undef"
		}
		for lane := 0; lane < sh.lanes; lane++ {
			for k := 0; k < n; k++ {
				vecs[k] = em.InsertElem(sh.vecTy(), vecs[k], sh.elemTy(), loadAt((lane*n+k)*elemBytes), "i32", fmt.Sprintf("%d", lane))
			}
		}
		for k, reg := range ins.Args[1].RegList {
			if err := c.storeVShape(reg, vecs[k], sh); err != nil {
				return err
			}
		}
		return c.neonStructureWriteback(ins.Args[0].Mem, postInc, int64(n*sh.lanes*elemBytes))

	case "vstn":
		if len(ins.Args) != 2 {
			return fmt.Errorf("arm64 %s expects [V...], mem: %q", spec.Op, ins.Raw)
		}
		listArg, memArg := ins.Args[0], ins.Args[1]
		if listArg.Kind == asm.OpMem && memArg.Kind == asm.OpRegList {
			listArg, memArg = memArg, listArg
		}
		if listArg.Kind != asm.OpRegList || len(listArg.RegList) == 0 || memArg.Kind != asm.OpMem {
			return fmt.Errorf("arm64 %s expects [V...], mem: %q", spec.Op, ins.Raw)
		}
		n, sh := len(listArg.RegList), parseNEONShape(listArg.RegList[0], false)
		elemBytes := sh.elemBits / 8
		addr, err := c.neonStructureAddress(memArg.Mem, postInc)
		if err != nil {
			return err
		}
		vecs := make([]string, n)
		for k, reg := range listArg.RegList {
			if vecs[k], err = c.loadVShape(reg, sh); err != nil {
				return err
			}
		}
		for lane := 0; lane < sh.lanes; lane++ {
			for k := 0; k < n; k++ {
				ak := addr
				if off := (lane*n + k) * elemBytes; off > 0 {
					ak = em.Bin("add", "i64", addr, fmt.Sprintf("%d", off))
				}
				ex := em.ExtractElem(sh.vecTy(), vecs[k], "i32", fmt.Sprintf("%d", lane))
				fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", sh.elemTy(), ex, em.IntToPtr("i64", ak))
			}
		}
		return c.neonStructureWriteback(memArg.Mem, postInc, int64(n*sh.lanes*elemBytes))
	}
	return fmt.Errorf("arm64: unhandled NEON move %s", spec.Op)
}

func (c *arm64Ctx) lowerNEONUnary(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vsrc, Vdst: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	srcFloat := spec.Float && spec.LLVMOp != "sitofp" && spec.LLVMOp != "uitofp"
	dstFloat := spec.Float && spec.LLVMOp != "fptosi" && spec.LLVMOp != "fptoui"
	srcSh, dstSh := parseNEONShape(ins.Args[0].Reg, srcFloat), parseNEONShape(ins.Args[1].Reg, dstFloat)
	src, err := c.loadVShape(ins.Args[0].Reg, srcSh)
	if err != nil {
		return err
	}
	vty, suf := srcSh.vecTy(), srcSh.intrSuffix()
	var out string
	switch spec.LLVMOp {
	case "abs", "clz":
		intr := "@llvm.abs." + suf
		if spec.LLVMOp == "clz" {
			intr = "@llvm.ctlz." + suf
		}
		out = em.Call(vty, intr, fmt.Sprintf("%s %s, i1 false", vty, src))
	case "sqabs":
		neg := em.Call(vty, "@llvm.ssub.sat."+suf, fmt.Sprintf("%s zeroinitializer, %s %s", vty, vty, src))
		out = em.SelectVec(fmt.Sprintf("<%d x i1>", srcSh.lanes), em.ICmp("slt", vty, src, "zeroinitializer"), vty, neg, src)
	case "neg":
		out = em.Bin("sub", vty, "zeroinitializer", src)
	case "sqneg":
		out = em.Call(vty, "@llvm.ssub.sat."+suf, fmt.Sprintf("%s zeroinitializer, %s %s", vty, vty, src))
	case "not":
		out = em.Bin("xor", vty, src, neonSplatInt(srcSh, -1))
	case "cls":
		wM1 := neonSplatInt(srcSh, int64(srcSh.elemBits-1))
		diff := em.Bin("xor", vty, src, em.Bin("ashr", vty, src, wM1))
		lz := em.Call(vty, "@llvm.ctlz."+suf, fmt.Sprintf("%s %s, i1 false", vty, diff))
		out = em.SelectVec(fmt.Sprintf("<%d x i1>", srcSh.lanes), em.ICmp("eq", vty, diff, "zeroinitializer"), vty, wM1, em.Bin("sub", vty, lz, neonSplatInt(srcSh, 1)))
	case "ctpop", "bitreverse", "fabs", "sqrt", "floor", "roundeven", "ceil", "trunc":
		out = em.Call(vty, fmt.Sprintf("@llvm.%s.%s", spec.LLVMOp, suf), fmt.Sprintf("%s %s", vty, src))
	case "rev16", "rev32", "rev64":
		group := map[string]int{"rev16": 16, "rev32": 32, "rev64": 64}[spec.LLVMOp] / srcSh.elemBits
		if group < 2 {
			return fmt.Errorf("invalid %s element size", spec.Op)
		}
		mask := make([]string, srcSh.lanes)
		for i := 0; i < srcSh.lanes; i++ {
			mask[i] = fmt.Sprintf("i32 %d", i^(group-1))
		}
		out = em.Shuffle(vty, src, "poison", fmt.Sprintf("<%d x i32>", srcSh.lanes), "<"+strings.Join(mask, ", ")+">")
	case "fneg":
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = fneg %s %s\n", t, vty, src)
		out = "%" + t
	case "fptosi", "fptoui":
		out = c.floatToInt(spec.Signed, dstSh.vecTy(), dstSh.intrSuffix(), vty, suf, src)
	case "sitofp", "uitofp":
		out = em.Cast(spec.LLVMOp, vty, src, dstSh.vecTy())
	default:
		return fmt.Errorf("arm64: unhandled NEON unary %s", spec.Op)
	}
	return c.storeVShape(ins.Args[1].Reg, out, dstSh)
}

func (c *arm64Ctx) lowerNEONBinOp(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if (spec.LLVMOp == "bic" || spec.LLVMOp == "bit_or") && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpImm && ins.Args[1].Kind == asm.OpReg {
		mode := "bic"
		if spec.LLVMOp == "bit_or" {
			mode = "or"
		}
		return c.lowerARM64NEONImmBitwise(mode, ins.Args[0].Imm, ins.Args[1].Reg)
	}
	if spec.LLVMOp == "bit_and" || spec.LLVMOp == "bit_or" || spec.LLVMOp == "bit_xor" {
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects reg, reg, reg: %q", spec.Op, ins.Raw)
		}
		a, err := c.loadVReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		b, err := c.loadVReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		return c.storeVReg(ins.Args[2].Reg, em.Bin(strings.TrimPrefix(spec.LLVMOp, "bit_"), "<16 x i8>", a, b))
	}
	if spec.LLVMOp == "vadd" {
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[0].Kind != asm.OpReg || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 VADD expects reg, reg or reg, reg, reg: %q", ins.Raw)
		}
		if len(ins.Args) == 2 && !strings.Contains(string(ins.Args[0].Reg), ".") && !strings.Contains(string(ins.Args[1].Reg), ".") {
			sv, err := c.loadVReg(ins.Args[0].Reg)
			if err != nil {
				return err
			}
			dv, err := c.loadVReg(ins.Args[1].Reg)
			if err != nil {
				return err
			}
			s0 := em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", sv, "<2 x i64>"), "i32", "0")
			d0 := em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", dv, "<2 x i64>"), "i32", "0")
			v := em.InsertElem("<2 x i64>", em.InsertElem("<2 x i64>", "undef", "i64", em.Bin("add", "i64", d0, s0), "i32", "0"), "i64", "0", "i32", "1")
			return c.storeVReg(ins.Args[1].Reg, em.Bitcast("<2 x i64>", v, "<16 x i8>"))
		}
		dstArg := ins.Args[len(ins.Args)-1]
		lhsArg := dstArg
		if len(ins.Args) == 3 {
			if ins.Args[1].Kind != asm.OpReg {
				return fmt.Errorf("arm64 VADD expects reg, reg, reg: %q", ins.Raw)
			}
			lhsArg = ins.Args[1]
		}
		sh := parseNEONShape(dstArg.Reg, false)
		if !strings.Contains(string(dstArg.Reg), ".") {
			if strings.Contains(string(ins.Args[0].Reg), ".") {
				sh = parseNEONShape(ins.Args[0].Reg, false)
			} else if len(ins.Args) == 3 {
				sh = neonShape{lanes: 4, elemBits: 32}
			}
		}
		rhs, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return err
		}
		lhs, err := c.loadVShape(lhsArg.Reg, sh)
		if err != nil {
			return err
		}
		return c.storeVShape(dstArg.Reg, em.Bin("add", sh.vecTy(), lhs, rhs), sh)
	}

	if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[0].Kind != asm.OpReg || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vsrc1, [Vsrc2,] Vdst: %q", spec.Op, ins.Raw)
	}
	dstArg := ins.Args[len(ins.Args)-1]
	lhsArg := dstArg
	if len(ins.Args) == 3 {
		if ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vsrc1, Vsrc2, Vdst: %q", spec.Op, ins.Raw)
		}
		lhsArg = ins.Args[1]
	}
	sh := parseNEONShape(dstArg.Reg, spec.Float)
	vty := sh.vecTy()
	rhs, err := c.loadVShape(ins.Args[0].Reg, sh)
	if err != nil {
		return err
	}
	lhs, err := c.loadVShape(lhsArg.Reg, sh)
	if err != nil {
		return err
	}
	var out string
	switch spec.LLVMOp {
	case "sub", "mul", "fadd", "fsub", "fmul", "fdiv":
		out = em.Bin(spec.LLVMOp, vty, lhs, rhs)
	case "bic", "orn":
		opName := "and"
		if spec.LLVMOp == "orn" {
			opName = "or"
		}
		out = em.Bin(opName, vty, lhs, em.Bin("xor", vty, rhs, neonSplatInt(sh, -1)))
	case "smax", "smin", "umax", "umin":
		pred := map[string]string{"smax": "sgt", "smin": "slt", "umax": "ugt", "umin": "ult"}[spec.LLVMOp]
		out = em.SelectVec(fmt.Sprintf("<%d x i1>", sh.lanes), em.ICmp(pred, vty, lhs, rhs), vty, lhs, rhs)
	case "sadd.sat", "uadd.sat", "ssub.sat", "usub.sat", "maximum", "minimum", "maxnum", "minnum":
		out = em.Call(vty, fmt.Sprintf("@llvm.%s.%s", spec.LLVMOp, sh.intrSuffix()), fmt.Sprintf("%s %s, %s %s", vty, lhs, vty, rhs))
	case "shadd", "uhadd", "srhadd", "urhadd":
		wSh := neonShape{lanes: sh.lanes, elemBits: sh.elemBits * 2}
		wTy, extOp, shiftOp := wSh.vecTy(), "zext", "lshr"
		if spec.Signed {
			extOp, shiftOp = "sext", "ashr"
		}
		cur := em.Bin("add", wTy, em.Cast(extOp, vty, lhs, wTy), em.Cast(extOp, vty, rhs, wTy))
		if strings.Contains(spec.LLVMOp, "rh") {
			cur = em.Bin("add", wTy, cur, neonSplatInt(wSh, 1))
		}
		out = em.Trunc(wTy, em.Bin(shiftOp, wTy, cur, neonSplatInt(wSh, 1)), vty)
	case "cmtst":
		out = em.SExt(fmt.Sprintf("<%d x i1>", sh.lanes), em.ICmp("ne", vty, em.Bin("and", vty, lhs, rhs), "zeroinitializer"), vty)
	case "bsl", "bit", "bif":
		dstV, err := c.loadVShape(ins.Args[2].Reg, sh)
		if err != nil {
			return err
		}
		// Plan 9 VBSL/VBIT/VBIF Vm, Vn, Vd encodes ARM64 bsl/bit/bif Vd, Vn, Vm
		// where rhs = Vm (ins.Args[0]) and lhs = Vn (ins.Args[1]):
		//   BSL: (Vd & Vn) | (~Vd & Vm)
		//   BIT: (Vm & Vn) | (~Vm & Vd)
		//   BIF: (Vm & Vd) | (~Vm & Vn)
		mask, onOne, onZero := dstV, lhs, rhs
		if spec.LLVMOp == "bit" {
			mask, onOne, onZero = rhs, lhs, dstV
		} else if spec.LLVMOp == "bif" {
			mask, onOne, onZero = rhs, dstV, lhs
		}
		out = em.Bin("or", vty, em.Bin("and", vty, onOne, mask), em.Bin("and", vty, onZero, em.Bin("xor", vty, mask, neonSplatInt(sh, -1))))
	default:
		return fmt.Errorf("arm64: unhandled NEON binop %s", spec.Op)
	}
	return c.storeVShape(dstArg.Reg, out, sh)
}

func (c *arm64Ctx) lowerNEONFMA(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Va, Vb, Vdst: %q", spec.Op, ins.Raw)
	}
	em, sh := asm.NewIREmitter(c.b, c.newTmp), parseNEONShape(ins.Args[2].Reg, spec.Float)
	vty := sh.vecTy()
	a, err := c.loadVShape(ins.Args[0].Reg, sh)
	if err != nil {
		return err
	}
	b, err := c.loadVShape(ins.Args[1].Reg, sh)
	if err != nil {
		return err
	}
	dst, err := c.loadVShape(ins.Args[2].Reg, sh)
	if err != nil {
		return err
	}
	if spec.Float {
		if spec.LLVMOp == "fmls" {
			na := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = fneg %s %s\n", na, vty, a)
			a = "%" + na
		}
		return c.storeVShape(ins.Args[2].Reg, em.Call(vty, "@llvm.fma."+sh.intrSuffix(), fmt.Sprintf("%s %s, %s %s, %s %s", vty, a, vty, b, vty, dst)), sh)
	}
	binOp := "add"
	if spec.LLVMOp != "mla" {
		binOp = "sub"
	}
	return c.storeVShape(ins.Args[2].Reg, em.Bin(binOp, vty, dst, em.Bin("mul", vty, a, b)), sh)
}

func (c *arm64Ctx) lowerNEONCompare(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects src1/$0, Vsrc2, Vdst: %q", spec.Op, ins.Raw)
	}
	if spec.LLVMOp == "eq" && ins.Args[0].Kind != asm.OpReg && ins.Args[0].Kind != asm.OpImm {
		return fmt.Errorf("arm64 VCMEQ expects reg/$0, reg, reg: %q", ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	sh, dstSh := parseNEONShape(ins.Args[1].Reg, spec.Float), parseNEONShape(ins.Args[2].Reg, false)
	if spec.LLVMOp == "eq" && ins.Args[0].Kind == asm.OpReg {
		sh = dstSh
	}
	lhs, err := c.loadVShape(ins.Args[1].Reg, sh)
	if err != nil {
		return err
	}
	rhs := "zeroinitializer"
	if ins.Args[0].Kind == asm.OpReg {
		if rhs, err = c.loadVShape(ins.Args[0].Reg, sh); err != nil {
			return err
		}
	}
	var cmp string
	if spec.Float {
		cmp = em.FCmp(spec.LLVMOp, sh.vecTy(), lhs, rhs)
	} else {
		cmp = em.ICmp(spec.LLVMOp, sh.vecTy(), lhs, rhs)
	}
	return c.storeVShape(ins.Args[2].Reg, em.SExt(fmt.Sprintf("<%d x i1>", sh.lanes), cmp, dstSh.vecTy()), dstSh)
}

func (c *arm64Ctx) lowerNEONVariableShift(spec asm.OpSpec, ins asm.Instr, sh neonShape, src string) error {
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: %s needs native AArch64 shift semantics", asm.ErrProbeNeedsContext, spec.Op)
	}
	vty := sh.vecTy()
	operands := []string{vty + " " + src}
	elem := map[int]string{8: "b", 16: "h", 32: "s", 64: "d"}[sh.elemBits]
	reg := func(i int) string {
		if sh.lanes == 1 {
			return fmt.Sprintf("${%d:%s}", i, elem)
		}
		return fmt.Sprintf("$%d.%d%s", i, sh.lanes, elem)
	}
	var shift string
	cons := "=w,w"
	switch arg := ins.Args[0]; arg.Kind {
	case asm.OpReg:
		if spec.Op == "VSQSHLU" {
			return fmt.Errorf("arm64 %s needs an immediate", spec.Op)
		}
		if neonShiftShape(arg.Reg) != sh {
			return fmt.Errorf("arm64 %s incompatible shift lanes: %q", spec.Op, ins.Raw)
		}
		amount, err := c.loadVShape(arg.Reg, sh)
		if err != nil {
			return err
		}
		operands, cons, shift = append(operands, vty+" "+amount), cons+",w", reg(2)
	case asm.OpImm:
		if !spec.Saturating || spec.LLVMOp == "var_rshl" || arg.ImmRaw != "" || arg.Imm < 0 || arg.Imm >= int64(sh.elemBits) {
			return fmt.Errorf("arm64 %s invalid immediate: %q", spec.Op, ins.Raw)
		}
		shift = fmt.Sprintf("#%d", arg.Imm)
	default:
		return fmt.Errorf("arm64 %s invalid shift: %q", spec.Op, ins.Raw)
	}
	tmp := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect \"%s %s, %s, %s\", %q(%s)\n", tmp, vty, strings.ToLower(strings.TrimPrefix(string(spec.Op), "V")), reg(0), reg(1), shift, cons, strings.Join(operands, ", "))
	return c.storeVShape(ins.Args[2].Reg, "%"+tmp, sh)
}

func (c *arm64Ctx) lowerNEONShift(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects shift, Vsrc, Vdst: %q", spec.Op, ins.Raw)
	}
	sh := neonShiftShape(ins.Args[2].Reg)
	if neonShiftShape(ins.Args[1].Reg) != sh {
		return fmt.Errorf("arm64 %s incompatible lane shapes: %q", spec.Op, ins.Raw)
	}
	em, vty := asm.NewIREmitter(c.b, c.newTmp), sh.vecTy()
	src, err := c.loadVShape(ins.Args[1].Reg, sh)
	if err != nil {
		return err
	}
	if spec.ThreeOp || spec.LLVMOp == "var_rshl" || spec.LLVMOp == "sqshlu" {
		return c.lowerNEONVariableShift(spec, ins, sh, src)
	}
	count := ins.Args[0]
	lower, upper := int64(1), int64(sh.elemBits)
	if spec.LLVMOp == "sli" {
		lower, upper = 0, int64(sh.elemBits-1)
	}
	if count.Kind != asm.OpImm || count.ImmRaw != "" || count.Imm < lower || count.Imm > upper {
		return fmt.Errorf("arm64 %s invalid shift count: %q", spec.Op, ins.Raw)
	}
	amount := count.Imm
	if amount == int64(sh.elemBits) {
		amount--
	}
	shiftVec := neonSplatInt(sh, amount)
	var out string
	switch spec.LLVMOp {
	case "ashr", "srshr", "usra", "imm_rshr":
		out = "zeroinitializer"
		if spec.Signed || count.Imm != int64(sh.elemBits) {
			op := "lshr"
			if spec.Signed {
				op = "ashr"
			}
			out = em.Bin(op, vty, src, shiftVec)
		}
		if spec.LLVMOp == "srshr" || spec.SubOp&1 != 0 {
			bit := em.Bin("and", vty, em.Bin("lshr", vty, src, neonSplatInt(sh, count.Imm-1)), neonSplatInt(sh, 1))
			out = em.Bin("add", vty, out, bit)
		}
		if spec.Effect == asm.EffectReadWrite {
			dst, err := c.loadVShape(ins.Args[2].Reg, sh)
			if err != nil {
				return err
			}
			out = em.Bin("add", vty, dst, out)
		}
	case "sli":
		dstV, err := c.loadVShape(ins.Args[2].Reg, sh)
		if err != nil {
			return err
		}
		out = em.Bin("or", vty, em.Bin("shl", vty, src, shiftVec), em.Bin("and", vty, dstV, neonSplatInt(sh, int64((uint64(1)<<uint(ins.Args[0].Imm))-1))))
	default:
		return fmt.Errorf("arm64: unhandled NEON shift %s", spec.Op)
	}
	return c.storeVShape(ins.Args[2].Reg, out, sh)
}

func (c *arm64Ctx) emitNEONCombine(em asm.IREmitter, kind string, sh neonShape, a, b string) string {
	elemTy := sh.elemTy()
	switch kind {
	case "add":
		return em.Bin("add", elemTy, a, b)
	case "fadd":
		return em.Bin("fadd", elemTy, a, b)
	case "smax", "smin", "umax", "umin":
		pred := map[string]string{"smax": "sgt", "smin": "slt", "umax": "ugt", "umin": "ult"}[kind]
		return em.Select(em.ICmp(pred, elemTy, a, b), elemTy, a, b)
	default:
		intr := map[string]string{"fmax": "maximum", "fmin": "minimum", "fmaxnm": "maxnum", "fminnm": "minnum"}[kind]
		return em.Call(elemTy, fmt.Sprintf("@llvm.%s.f%d", intr, sh.elemBits), fmt.Sprintf("%s %s, %s %s", elemTy, a, elemTy, b))
	}
}

func (c *arm64Ctx) lowerNEONShuffleWidenReduce(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch {
	case strings.HasPrefix(spec.LLVMOp, "reduce_"):
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vsrc, Vdst: %q", spec.Op, ins.Raw)
		}
		sh := parseNEONShape(ins.Args[0].Reg, spec.Float)
		src, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return err
		}
		kind, cur := strings.TrimPrefix(spec.LLVMOp, "reduce_"), em.ExtractElem(sh.vecTy(), src, "i32", "0")
		for i := 1; i < sh.lanes; i++ {
			cur = c.emitNEONCombine(em, kind, sh, cur, em.ExtractElem(sh.vecTy(), src, "i32", fmt.Sprintf("%d", i)))
		}
		dstSh := neonShape{lanes: sh.fullLanes(), elemBits: sh.elemBits, float: sh.float}
		return c.storeVShape(ins.Args[1].Reg, em.InsertElem(dstSh.vecTy(), "zeroinitializer", sh.elemTy(), cur, "i32", "0"), dstSh)

	case strings.HasPrefix(spec.LLVMOp, "pair_"):
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", spec.Op, ins.Raw)
		}
		sh := parseNEONShape(ins.Args[2].Reg, spec.Float)
		if spec.LLVMOp == "pair_add" && !strings.Contains(string(ins.Args[2].Reg), ".") {
			if strings.Contains(string(ins.Args[0].Reg), ".") {
				sh = parseNEONShape(ins.Args[0].Reg, false)
			} else if strings.Contains(string(ins.Args[1].Reg), ".") {
				sh = parseNEONShape(ins.Args[1].Reg, false)
			}
		}
		b, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return err
		}
		a, err := c.loadVShape(ins.Args[1].Reg, sh)
		if err != nil {
			return err
		}
		kind, cur, half := strings.TrimPrefix(spec.LLVMOp, "pair_"), "undef", sh.lanes/2
		for i := 0; i < sh.lanes; i++ {
			src, idx := a, i*2
			if i >= half {
				src, idx = b, (i-half)*2
			}
			e0 := em.ExtractElem(sh.vecTy(), src, "i32", fmt.Sprintf("%d", idx))
			e1 := em.ExtractElem(sh.vecTy(), src, "i32", fmt.Sprintf("%d", idx+1))
			cur = em.InsertElem(sh.vecTy(), cur, sh.elemTy(), c.emitNEONCombine(em, kind, sh, e0, e1), "i32", fmt.Sprintf("%d", i))
		}
		return c.storeVShape(ins.Args[2].Reg, cur, sh)

	case spec.LLVMOp == "zip1" || spec.LLVMOp == "zip2" || spec.LLVMOp == "trn1" || spec.LLVMOp == "trn2" || spec.LLVMOp == "uzp1" || spec.LLVMOp == "uzp2":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", spec.Op, ins.Raw)
		}
		sh := parseNEONShape(ins.Args[2].Reg, false)
		b, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return err
		}
		a, err := c.loadVShape(ins.Args[1].Reg, sh)
		if err != nil {
			return err
		}
		mask := make([]string, sh.lanes)
		for i := 0; i < sh.lanes; i++ {
			var idx int
			switch spec.LLVMOp {
			case "zip1", "zip2":
				idx = i/2 + (i%2)*sh.lanes
				if spec.LLVMOp == "zip2" {
					idx += sh.lanes / 2
				}
			case "trn1":
				idx = i + (i%2)*(sh.lanes-1)
			case "trn2":
				idx = i + 1 + (i%2)*(sh.lanes-1)
			case "uzp1":
				idx = i * 2
			case "uzp2":
				idx = i*2 + 1
			}
			mask[i] = fmt.Sprintf("i32 %d", idx)
		}
		return c.storeVShape(ins.Args[2].Reg, em.Shuffle(sh.vecTy(), a, b, fmt.Sprintf("<%d x i32>", sh.lanes), "<"+strings.Join(mask, ", ")+">"), sh)

	case spec.LLVMOp == "tbx" || spec.LLVMOp == "tbl":
		return c.lowerTableLookup(ins, spec.LLVMOp == "tbx")
	}
	return c.lowerNEONWidenNarrow(spec, ins)
}

func (c *arm64Ctx) lowerNEONWidenNarrow(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	base, isHigh := strings.TrimSuffix(spec.LLVMOp, "2"), strings.HasSuffix(spec.LLVMOp, "2")
	extractHalf := func(reg asm.Reg, sh neonShape, high bool) (string, neonShape, error) {
		v, err := c.loadVShape(reg, sh)
		if err != nil {
			return "", neonShape{}, err
		}
		if sh.half64 {
			return v, sh, nil
		}
		halfLanes, start := sh.lanes/2, 0
		if high {
			start = halfLanes
		}
		sub := em.Shuffle(sh.vecTy(), v, "poison", fmt.Sprintf("<%d x i32>", halfLanes), neonRangeMask(start, halfLanes))
		return sub, neonShape{lanes: halfLanes, elemBits: sh.elemBits, half64: true, float: sh.float}, nil
	}
	extOp := "zext"
	if spec.Signed {
		extOp = "sext"
	}

	switch base {
	case "widen", "fcvtl":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vsrc, Vdst: %q", spec.Op, ins.Raw)
		}
		srcSh, dstSh := parseNEONShape(ins.Args[0].Reg, spec.Float), parseNEONShape(ins.Args[1].Reg, spec.Float)
		hv, hSh, err := extractHalf(ins.Args[0].Reg, srcSh, isHigh)
		if err != nil {
			return err
		}
		op := extOp
		if spec.Float {
			op = "fpext"
		}
		return c.storeVShape(ins.Args[1].Reg, em.Cast(op, hSh.vecTy(), hv, dstSh.vecTy()), dstSh)

	case "shll":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects $imm, Vsrc, Vdst: %q", spec.Op, ins.Raw)
		}
		srcSh, dstSh := parseNEONShape(ins.Args[1].Reg, false), parseNEONShape(ins.Args[2].Reg, false)
		hv, hSh, err := extractHalf(ins.Args[1].Reg, srcSh, isHigh)
		if err != nil {
			return err
		}
		out := em.Cast(extOp, hSh.vecTy(), hv, dstSh.vecTy())
		if ins.Args[0].Imm > 0 {
			out = em.Bin("shl", dstSh.vecTy(), out, neonSplatInt(dstSh, ins.Args[0].Imm))
		}
		return c.storeVShape(ins.Args[2].Reg, out, dstSh)

	case "mull", "mlal", "mlsl":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Va, Vb, Vdst: %q", spec.Op, ins.Raw)
		}
		srcSh, dstSh := parseNEONShape(ins.Args[0].Reg, false), parseNEONShape(ins.Args[2].Reg, false)
		ha, hSh, err := extractHalf(ins.Args[0].Reg, srcSh, isHigh)
		if err != nil {
			return err
		}
		hb, _, err := extractHalf(ins.Args[1].Reg, srcSh, isHigh)
		if err != nil {
			return err
		}
		out := em.Bin("mul", dstSh.vecTy(), em.Cast(extOp, hSh.vecTy(), ha, dstSh.vecTy()), em.Cast(extOp, hSh.vecTy(), hb, dstSh.vecTy()))
		if base == "mlal" || base == "mlsl" {
			acc, err := c.loadVShape(ins.Args[2].Reg, dstSh)
			if err != nil {
				return err
			}
			binOp := "add"
			if base == "mlsl" {
				binOp = "sub"
			}
			out = em.Bin(binOp, dstSh.vecTy(), acc, out)
		}
		return c.storeVShape(ins.Args[2].Reg, out, dstSh)

	case "uaddw":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vnarrow, Vwide, Vdst: %q", spec.Op, ins.Raw)
		}
		nSh, wSh := parseNEONShape(ins.Args[0].Reg, false), parseNEONShape(ins.Args[2].Reg, false)
		hn, hSh, err := extractHalf(ins.Args[0].Reg, nSh, isHigh)
		if err != nil {
			return err
		}
		wv, err := c.loadVShape(ins.Args[1].Reg, wSh)
		if err != nil {
			return err
		}
		return c.storeVShape(ins.Args[2].Reg, em.Bin("add", wSh.vecTy(), wv, em.ZExt(hSh.vecTy(), hn, wSh.vecTy())), wSh)

	case "xtn", "xtun", "shrn", "fcvtn":
		var srcOp, dstOp asm.Operand
		var shiftAmt int64
		if base == "shrn" {
			if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
				return fmt.Errorf("arm64 %s expects $imm, Vsrc, Vdst: %q", spec.Op, ins.Raw)
			}
			shiftAmt, srcOp, dstOp = ins.Args[0].Imm, ins.Args[1], ins.Args[2]
		} else {
			if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
				return fmt.Errorf("arm64 %s expects Vsrc, Vdst: %q", spec.Op, ins.Raw)
			}
			srcOp, dstOp = ins.Args[0], ins.Args[1]
		}
		srcSh, dstSh := parseNEONShape(srcOp.Reg, spec.Float), parseNEONShape(dstOp.Reg, spec.Float)
		if srcSh.elemBits != 2*dstSh.elemBits {
			return fmt.Errorf("arm64 %s has invalid narrowing widths: %q", spec.Op, ins.Raw)
		}
		if spec.Saturating && c.nativeAArch64 {
			if srcSh.half64 || dstSh.half64 == isHigh {
				return fmt.Errorf("arm64 %s has invalid narrowing arrangements: %q", spec.Op, ins.Raw)
			}
			return c.lowerNativeSaturatingNarrow(spec, srcOp.Reg, dstOp.Reg, srcSh, dstSh, isHigh)
		}
		sv, err := c.loadVShape(srcOp.Reg, srcSh)
		if err != nil {
			return err
		}
		if base == "shrn" && shiftAmt > 0 {
			sv = em.Bin("lshr", srcSh.vecTy(), sv, neonSplatInt(srcSh, shiftAmt))
		}
		halfSh, castOp := neonShape{lanes: srcSh.lanes, elemBits: dstSh.elemBits, half64: true, float: spec.Float}, "trunc"
		if spec.Float {
			castOp = "fptrunc"
		} else if spec.Saturating {
			// Saturate src lanes to destination narrow range before truncation:
			//   VSQXTN* : signed -> signed   [-2^(w-1), 2^(w-1)-1]
			//   VSQXTUN*: signed -> unsigned [0, 2^w - 1]
			//   VUQXTN* : unsigned -> unsigned [0, 2^w - 1]
			orig := sv
			srcTy := srcSh.vecTy()
			maskTy := fmt.Sprintf("<%d x i1>", srcSh.lanes)
			if base == "xtun" {
				loV := neonSplatInt(srcSh, 0)
				hiV := neonSplatInt(srcSh, (int64(1)<<uint(dstSh.elemBits))-1)
				ltMask := em.ICmp("slt", srcTy, orig, loV)
				gtMask := em.ICmp("sgt", srcTy, orig, hiV)
				sv = em.SelectVec(maskTy, ltMask, srcTy, loV, orig)
				sv = em.SelectVec(maskTy, gtMask, srcTy, hiV, sv)
			} else if spec.Signed {
				loV := neonSplatInt(srcSh, -(int64(1) << uint(dstSh.elemBits-1)))
				hiV := neonSplatInt(srcSh, (int64(1)<<uint(dstSh.elemBits-1))-1)
				ltMask := em.ICmp("slt", srcTy, orig, loV)
				gtMask := em.ICmp("sgt", srcTy, orig, hiV)
				sv = em.SelectVec(maskTy, ltMask, srcTy, loV, orig)
				sv = em.SelectVec(maskTy, gtMask, srcTy, hiV, sv)
			} else {
				hiV := neonSplatInt(srcSh, (int64(1)<<uint(dstSh.elemBits))-1)
				gtMask := em.ICmp("ugt", srcTy, orig, hiV)
				sv = em.SelectVec(maskTy, gtMask, srcTy, hiV, orig)
			}
		}
		narrow := em.Cast(castOp, srcSh.vecTy(), sv, halfSh.vecTy())
		if !isHigh {
			return c.storeVShape(dstOp.Reg, narrow, halfSh)
		}
		oldLow, _, err := extractHalf(dstOp.Reg, dstSh, false)
		if err != nil {
			return err
		}
		fullN := halfSh.lanes * 2
		joined := em.Shuffle(halfSh.vecTy(), oldLow, narrow, fmt.Sprintf("<%d x i32>", fullN), neonRangeMask(0, fullN))
		return c.storeVShape(dstOp.Reg, joined, neonShape{lanes: fullN, elemBits: dstSh.elemBits, float: spec.Float})
	}
	return fmt.Errorf("arm64: unhandled NEON widen/narrow %s", spec.Op)
}

// lowerNativeSaturatingNarrow keeps the vector result and the FPSR.QC
// side effect on the same ordered instruction, including in callees that
// never read FPSR themselves.
func (c *arm64Ctx) lowerNativeSaturatingNarrow(spec asm.OpSpec, src, dst asm.Reg, srcSh, dstSh neonShape, high bool) error {
	source, err := c.loadVReg(src)
	if err != nil {
		return err
	}
	const ty = "<16 x i8>"
	args, constraints, srcOperand := ty+" "+source, "=w,w,~{memory}", 1
	if high {
		old, err := c.loadVReg(dst)
		if err != nil {
			return err
		}
		args, constraints, srcOperand = ty+" "+old+", "+args, "=w,0,w,~{memory}", 2
	}
	lane := map[int]string{8: "b", 16: "h", 32: "s", 64: "d"}
	op := strings.ToLower(strings.TrimPrefix(string(spec.Op), "V"))
	code := fmt.Sprintf("%s $0.%d%s, $%d.%d%s", op, dstSh.lanes, lane[dstSh.elemBits], srcOperand, srcSh.lanes, lane[srcSh.elemBits])
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, %q(%s)\n", result, ty, code, constraints, args)
	return c.storeVReg(dst, "%"+result)
}

func neonSplatInt(sh neonShape, val int64) string {
	elems := make([]string, sh.lanes)
	for i := range elems {
		elems[i] = fmt.Sprintf("i%d %d", sh.elemBits, val)
	}
	return "<" + strings.Join(elems, ", ") + ">"
}
