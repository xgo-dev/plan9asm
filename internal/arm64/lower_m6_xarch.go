package arm64

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func arm64SubLoHi(op string, base asm.OpSpec, hiBit uint16, hiRW bool) []asm.OpSpec {
	lo, hi := base, base
	lo.Op, hi.Op = asm.Op(op), asm.Op(op+"2")
	hi.SubOp |= hiBit
	if hiRW {
		hi.Effect = asm.EffectReadWrite
	}
	return []asm.OpSpec{lo, hi}
}

func arm64SULoHi(sOp, uOp string, base asm.OpSpec, hiBit uint16, hiRW bool) []asm.OpSpec {
	var out []asm.OpSpec
	for _, p := range arm64SUPair(sOp, uOp, base) {
		out = append(out, arm64SubLoHi(string(p.Op), p, hiBit, hiRW)...)
	}
	return out
}

func arm64FPSplat(sh neonShape, lit string) string {
	elems := make([]string, sh.lanes)
	for i := range elems {
		elems[i] = sh.elemTy() + " " + lit
	}
	return "<" + strings.Join(elems, ", ") + ">"
}

// M6 complete ARM64 tail closure: ADRP/MOVP*, unprivileged/unscaled loads & stores,
// x/arch NEON widening/narrowing/ABA/ABD/rounding/saturating/shift-accum/estimate ops,
// and remaining x/arch scalar/vector FP ops.
var arm64M6Specs = asm.MergeOpSpecs(
	arm64RoundingSpecs("FCVT", "W", asm.OpSpec{Family: asm.FamilyFP, Width: 32, Effect: asm.EffectWriteOnly}, "fcvtiw_"),
	arm64RoundingSpecs("VFCVT", "", asm.OpSpec{Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly}, "vfcvti_"),
	arm64SubLoHi("VFCVTXN", asm.OpSpec{Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "vfcvtxn"}, 1, true),
	arm64SubLoHi("VADDHN", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "addhn"}, 4, true),
	arm64SubLoHi("VSUBHN", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "addhn"}, 4, true),
	arm64SubLoHi("VRADDHN", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 2, Effect: asm.EffectWriteOnly, LLVMOp: "addhn"}, 4, true),
	arm64SubLoHi("VRSUBHN", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 3, Effect: asm.EffectWriteOnly, LLVMOp: "addhn"}, 4, true),
	arm64SUPair("VSABD", "VUABD", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "abd"}),
	arm64SUPair("VSABA", "VUABA", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 1, Effect: asm.EffectReadWrite, LLVMOp: "abd"}),
	arm64SULoHi("VSABDL", "VUABDL", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 2, Effect: asm.EffectWriteOnly, LLVMOp: "abd"}, 4, false),
	arm64SULoHi("VSABAL", "VUABAL", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 3, Effect: asm.EffectReadWrite, LLVMOp: "abd"}, 4, false),
	arm64SULoHi("VSADDL", "VUADDL", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "widen_as"}, 4, false),
	arm64SULoHi("VSSUBL", "VUSUBL", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "widen_as"}, 4, false),
	arm64SULoHi("VSADDW", "VUADDW", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 2, Effect: asm.EffectWriteOnly, LLVMOp: "widen_as"}, 4, false),
	arm64SULoHi("VSSUBW", "VUSUBW", asm.OpSpec{Family: asm.FamilyVecBinOp, SubOp: 3, Effect: asm.EffectWriteOnly, LLVMOp: "widen_as"}, 4, false),
	arm64SubLoHi("VSHLL", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "vshll"}, 1, false),
	arm64SUPair("VSHSUB", "VUHSUB", asm.OpSpec{Family: asm.FamilyVecBinOp, Effect: asm.EffectWriteOnly, LLVMOp: "hsub"}),
	arm64SUPair("VSADDLP", "VUADDLP", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "addlp"}),
	arm64SUPair("VSADALP", "VUADALP", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 1, Effect: asm.EffectReadWrite, LLVMOp: "addlp"}),
	arm64SUPair("VSRSHL", "VURSHL", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "var_rshl"}),
	arm64SUPair("VSQRSHL", "VUQRSHL", asm.OpSpec{Family: asm.FamilyVecShift, Saturating: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "var_rshl"}),
	arm64SUPair("VSRSRA", "VURSRA", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 3, Effect: asm.EffectReadWrite, LLVMOp: "imm_rshr"}),
	arm64SubLoHi("VRSHRN", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SubLoHi("VSQSHRN", asm.OpSpec{Family: asm.FamilyVecShift, Signed: true, Saturating: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SubLoHi("VUQSHRN", asm.OpSpec{Family: asm.FamilyVecShift, Saturating: true, SubOp: 4, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SubLoHi("VSQRSHRN", asm.OpSpec{Family: asm.FamilyVecShift, Signed: true, Saturating: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SubLoHi("VUQRSHRN", asm.OpSpec{Family: asm.FamilyVecShift, Saturating: true, SubOp: 5, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SubLoHi("VSQSHRUN", asm.OpSpec{Family: asm.FamilyVecShift, Signed: true, Saturating: true, SubOp: 4, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SubLoHi("VSQRSHRUN", asm.OpSpec{Family: asm.FamilyVecShift, Signed: true, Saturating: true, SubOp: 5, Effect: asm.EffectWriteOnly, LLVMOp: "shrn_ext"}, 2, true),
	arm64SUPair("VSUQADD", "VUSQADD", asm.OpSpec{Family: asm.FamilyVecBinOp, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "mixed_qadd"}),
	[]asm.OpSpec{
		{Op: "ADRP", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "adrp"},
		{Op: "MOVP", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "movp"},
		{Op: "MOVPD", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "movp"},
		{Op: "MOVPW", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "movp"},
		{Op: "MOVPS", Family: asm.FamilyMove, Width: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "movp"},
		{Op: "MOVPSW", Family: asm.FamilyMove, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "movp"},
		{Op: "MOVPQ", Family: asm.FamilyMove, Width: 128, Effect: asm.EffectWriteOnly, LLVMOp: "vpair"},
		{Op: "VLDNP", Family: asm.FamilyMove, Width: 128, Effect: asm.EffectWriteOnly, LLVMOp: "vldnp"},
		{Op: "VSTNP", Family: asm.FamilyMove, Width: 128, Effect: asm.EffectReadOnly, LLVMOp: "vstnp"},
		{Op: "LDTR", Family: asm.FamilyMove, Width: 64, SrcWidth: 64, Effect: asm.EffectWriteOnly, LLVMOp: "ld_u"},
		{Op: "LDTRW", Family: asm.FamilyMove, Width: 32, SrcWidth: 32, Effect: asm.EffectWriteOnly, LLVMOp: "ld_u"},
		{Op: "LDTRSW", Family: asm.FamilyMove, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_s"},
		{Op: "LDTRH", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Effect: asm.EffectWriteOnly, LLVMOp: "ld_u"},
		{Op: "LDTRSH", Family: asm.FamilyMove, Width: 64, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_s"},
		{Op: "LDTRSHW", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_sw"},
		{Op: "LDTRBW", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Effect: asm.EffectWriteOnly, LLVMOp: "ld_u"},
		{Op: "LDTRSB", Family: asm.FamilyMove, Width: 64, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_s"},
		{Op: "LDTRSBW", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_sw"},
		{Op: "STTR", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectReadOnly, LLVMOp: "st_u"},
		{Op: "STTRW", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectReadOnly, LLVMOp: "st_u"},
		{Op: "STTRHW", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectReadOnly, LLVMOp: "st_u"},
		{Op: "STTRBW", Family: asm.FamilyMove, Width: 8, Effect: asm.EffectReadOnly, LLVMOp: "st_u"},
		{Op: "LDURBW", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Effect: asm.EffectWriteOnly, LLVMOp: "ld_u"},
		{Op: "LDURHW", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Effect: asm.EffectWriteOnly, LLVMOp: "ld_u"},
		{Op: "LDURSB", Family: asm.FamilyMove, Width: 64, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_s"},
		{Op: "LDURSBW", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_sw"},
		{Op: "LDURSH", Family: asm.FamilyMove, Width: 64, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_s"},
		{Op: "LDURSHW", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_sw"},
		{Op: "LDURSW", Family: asm.FamilyMove, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ld_s"},
		{Op: "VMOVI", Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "vmovi"},
		{Op: "VMVNI", Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "vmvni"},
		{Op: "VMVN", Family: asm.FamilyVecUnary, Effect: asm.EffectWriteOnly, LLVMOp: "vmvn"},
		{Op: "SMOV", Family: asm.FamilyMove, Width: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "smov"},
		{Op: "SMOVW", Family: asm.FamilyMove, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "smov"},
		{Op: "FCVTZSDD", Family: asm.FamilyFP, Width: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i_freg"},
		{Op: "FCVTZSSS", Family: asm.FamilyFP, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i_freg"},
		{Op: "FCVTZUDD", Family: asm.FamilyFP, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "f2i_freg"},
		{Op: "SCVTFDD", Family: asm.FamilyFP, Width: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f_freg"},
		{Op: "SCVTFSS", Family: asm.FamilyFP, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f_freg"},
		{Op: "UCVTFDD", Family: asm.FamilyFP, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "i2f_freg"},
		{Op: "UCVTFSS", Family: asm.FamilyFP, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "i2f_freg"},
		{Op: "FCVTXN", Family: asm.FamilyFP, Width: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvtxn_scalar"},
		{Op: "FABD", Family: asm.FamilyFP, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_abd"},
		{Op: "VFABD", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_abd"},
		{Op: "FACGE", Family: asm.FamilyCompare, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_acmp"},
		{Op: "VFACGE", Family: asm.FamilyCompare, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_acmp"},
		{Op: "FACGT", Family: asm.FamilyCompare, Float: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "fp_acmp"},
		{Op: "VFACGT", Family: asm.FamilyCompare, Float: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "fp_acmp"},
		{Op: "FCMLE", Family: asm.FamilyCompare, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_cmpz"},
		{Op: "FCMLT", Family: asm.FamilyCompare, Float: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "fp_cmpz"},
		{Op: "FABS", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_fabs"},
		{Op: "FNEG", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_fneg"},
		{Op: "FSQRT", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_sqrt"},
		{Op: "FRINTA", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_round"},
		{Op: "FRINTI", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_nearbyint"},
		{Op: "FRINTM", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_floor"},
		{Op: "FRINTN", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_roundeven"},
		{Op: "FRINTP", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_ceil"},
		{Op: "FRINTX", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_rint"},
		{Op: "FRINTZ", Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_unary_trunc"},
		{Op: "FADD", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_fadd"},
		{Op: "FSUB", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_fsub"},
		{Op: "FDIV", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_fdiv"},
		{Op: "FMAX", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_maximum"},
		{Op: "FMIN", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_minimum"},
		{Op: "FMAXNM", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_maxnum"},
		{Op: "FMINNM", Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_bin_minnum"},
		{Op: "FMLA", Family: asm.FamilyVecFMA, Float: true, SubOp: 0, Effect: asm.EffectReadWrite, LLVMOp: "fp_fma"},
		{Op: "FMLS", Family: asm.FamilyVecFMA, Float: true, SubOp: 1, Effect: asm.EffectReadWrite, LLVMOp: "fp_fma"},
		{Op: "FADDP", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_fadd"},
		{Op: "FMAXP", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_maximum"},
		{Op: "FMINP", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_minimum"},
		{Op: "FMAXNMP", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_maxnum"},
		{Op: "FMINNMP", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_minnum"},
		{Op: "FMAXV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_maximum"},
		{Op: "FMINV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_minimum"},
		{Op: "FMAXNMV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_maxnum"},
		{Op: "FMINNMV", Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fp_red_minnum"},
		{Op: "FRECPE", Family: asm.FamilyFP, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_est"},
		{Op: "VFRECPE", Family: asm.FamilyVecUnary, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_est"},
		{Op: "FRECPX", Family: asm.FamilyFP, Float: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "fp_est"},
		{Op: "FRSQRTE", Family: asm.FamilyFP, Float: true, SubOp: 2, Effect: asm.EffectWriteOnly, LLVMOp: "fp_est"},
		{Op: "VFRSQRTE", Family: asm.FamilyVecUnary, Float: true, SubOp: 2, Effect: asm.EffectWriteOnly, LLVMOp: "fp_est"},
		{Op: "FRECPS", Family: asm.FamilyFP, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_step"},
		{Op: "VFRECPS", Family: asm.FamilyVecBinOp, Float: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "fp_step"},
		{Op: "FRSQRTS", Family: asm.FamilyFP, Float: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "fp_step"},
		{Op: "VFRSQRTS", Family: asm.FamilyVecBinOp, Float: true, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "fp_step"},
		{Op: "VSADDLV", Family: asm.FamilyVecShuffle, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "addlv"},
		{Op: "VSQDMLAL2", Family: asm.FamilyVecFMA, Signed: true, SubOp: 1, Effect: asm.EffectReadWrite, LLVMOp: "sqdmul2"},
		{Op: "VSQDMLSL2", Family: asm.FamilyVecFMA, Signed: true, SubOp: 2, Effect: asm.EffectReadWrite, LLVMOp: "sqdmul2"},
		{Op: "VSQDMULL2", Family: asm.FamilyVecBinOp, Signed: true, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "sqdmul2"},
		{Op: "VURSHR", Family: asm.FamilyVecShift, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "imm_rshr"},
		{Op: "VSSRA", Family: asm.FamilyVecShift, Signed: true, SubOp: 2, Effect: asm.EffectReadWrite, LLVMOp: "imm_rshr"},
		{Op: "VSQSHLU", Family: asm.FamilyVecShift, Signed: true, Saturating: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqshlu"},
		{Op: "VURECPE", Family: asm.FamilyVecUnary, SubOp: 0, Effect: asm.EffectWriteOnly, LLVMOp: "u_est"},
		{Op: "VURSQRTE", Family: asm.FamilyVecUnary, SubOp: 1, Effect: asm.EffectWriteOnly, LLVMOp: "u_est"},
	},
)

var arm64M6Table = asm.NewOpTable(arm64M6Specs)

func (c *arm64Ctx) arm64ExtractVecLaneI64(reg asm.Reg, wantBits int) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(string(reg)))
	lb := strings.IndexByte(s, '[')
	if lb < 0 || !strings.HasSuffix(s, "]") {
		return c.loadReg(reg)
	}
	base := s[:lb]
	idx, _ := strconv.Atoi(s[lb+1 : len(s)-1])
	bits := wantBits
	if dot := strings.IndexByte(base, '.'); dot >= 0 && dot+1 < len(base) {
		switch base[dot+1] {
		case 'B':
			bits = 8
		case 'H':
			bits = 16
		case 'S':
			bits = 32
		case 'D':
			bits = 64
		}
	}
	if bits == 0 {
		bits = 64
	}
	lanes := 128 / bits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, bits)
	raw, err := c.loadVReg(asm.Reg(base))
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	el := em.ExtractElem(vecTy, em.Bitcast("<16 x i8>", raw, vecTy), "i32", strconv.Itoa(idx%lanes))
	if bits == 64 {
		return el, nil
	}
	return em.ZExt(fmt.Sprintf("i%d", bits), el, "i64"), nil
}

func (c *arm64Ctx) lowerARM64NEONImmBitwise(kind string, imm int64, dst asm.Reg) error {
	sh := parseNEONShape(dst, false)
	cur, err := c.loadVShape(dst, sh)
	if err != nil {
		return err
	}
	val, opName := imm, "or"
	if kind == "bic" {
		val, opName = ^imm, "and"
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return c.storeVShape(dst, em.Bin(opName, sh.vecTy(), cur, arm64IntSplat(sh.lanes, sh.elemBits, val)), sh)
}

func (c *arm64Ctx) lowerARM64VecFCVTInt(kind string, signed bool, fbits int64, srcOp asm.Operand, dst asm.Reg) error {
	sh := parseNEONShape(dst, true)
	if sh.elemBits != 32 && sh.elemBits != 64 {
		sh = parseNEONShape("V0.S4", true)
	}
	cur, err := c.loadVShapeOperand(srcOp, sh)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	fpTy, suf := sh.vecTy(), sh.intrSuffix()
	if fbits > 0 {
		sc := math.Ldexp(1.0, int(fbits))
		if sh.elemBits == 32 {
			sc = float64(float32(sc))
		}
		cur = em.Bin("fmul", fpTy, cur, arm64FPSplat(sh, asm.FormatLLVMFloat64Literal(sc)))
	}
	if intr := arm64RoundIntrPrefix(kind); intr != "" {
		cur = em.Call(fpTy, intr+suf, fpTy+" "+cur)
	}
	intSh := neonShape{lanes: sh.lanes, elemBits: sh.elemBits, half64: sh.half64}
	return c.storeVShape(dst, c.floatToInt(signed, intSh.vecTy(), intSh.intrSuffix(), fpTy, suf, cur), intSh)
}

func (c *arm64Ctx) lowerARM64VecIntCVTF(signed bool, fbits int64, srcOp asm.Operand, dst asm.Reg) error {
	sh := parseNEONShape(dst, false)
	if sh.elemBits != 32 && sh.elemBits != 64 {
		sh = parseNEONShape("V0.S4", false)
	}
	sv, err := c.loadVShapeOperand(srcOp, sh)
	if err != nil {
		return err
	}
	fpSh := neonShape{lanes: sh.lanes, elemBits: sh.elemBits, half64: sh.half64, float: true}
	conv := "uitofp"
	if signed {
		conv = "sitofp"
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	cur := em.Cast(conv, sh.vecTy(), sv, fpSh.vecTy())
	if fbits > 0 {
		sc := math.Ldexp(1.0, -int(fbits))
		if sh.elemBits == 32 {
			sc = float64(float32(sc))
		}
		cur = em.Bin("fmul", fpSh.vecTy(), cur, arm64FPSplat(fpSh, asm.FormatLLVMFloat64Literal(sc)))
	}
	return c.storeVShape(dst, cur, fpSh)
}

func (c *arm64Ctx) loadVHalf(r asm.Reg, elemBits int, high bool) (string, int, error) {
	fullLanes := 128 / elemBits
	halfLanes := fullLanes / 2
	fullTy := fmt.Sprintf("<%d x i%d>", fullLanes, elemBits)
	cur, err := c.loadVReg(r)
	if err != nil {
		return "", 0, err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if fullTy != "<16 x i8>" {
		cur = em.Bitcast("<16 x i8>", cur, fullTy)
	}
	off := 0
	if high {
		off = halfLanes
	}
	return em.Shuffle(fullTy, cur, "poison", fmt.Sprintf("<%d x i32>", halfLanes), neonRangeMask(off, halfLanes)), halfLanes, nil
}

func (c *arm64Ctx) storeVNarrowHalf(dst asm.Reg, halfVal string, elemBits int, high bool) error {
	fullLanes := 128 / elemBits
	halfLanes := fullLanes / 2
	halfTy := fmt.Sprintf("<%d x i%d>", halfLanes, elemBits)
	fullTy := fmt.Sprintf("<%d x i%d>", fullLanes, elemBits)
	maskTy := fmt.Sprintf("<%d x i32>", fullLanes)
	em := asm.NewIREmitter(c.b, c.newTmp)
	var merged string
	if !high {
		mask := make([]string, fullLanes)
		for i := 0; i < halfLanes; i++ {
			mask[i] = fmt.Sprintf("i32 %d", i)
		}
		for i := halfLanes; i < fullLanes; i++ {
			mask[i] = fmt.Sprintf("i32 %d", halfLanes)
		}
		merged = em.Shuffle(halfTy, halfVal, "zeroinitializer", maskTy, "<"+strings.Join(mask, ", ")+">")
	} else {
		oldLo, _, err := c.loadVHalf(dst, elemBits, false)
		if err != nil {
			return err
		}
		merged = em.Shuffle(halfTy, oldLo, halfVal, maskTy, neonRangeMask(0, fullLanes))
	}
	if fullTy != "<16 x i8>" {
		merged = em.Bitcast(fullTy, merged, "<16 x i8>")
	}
	return c.storeVReg(dst, merged)
}

func arm64ScalarOrVecShape(r asm.Reg, isFloat bool) neonShape {
	if strings.Contains(strings.ToUpper(strings.TrimSpace(string(r))), ".") {
		return parseNEONShape(r, isFloat)
	}
	return neonShape{lanes: 1, elemBits: 64, half64: true, float: isFloat}
}

func (c *arm64Ctx) lowerM6XArch(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := arm64M6Table.Lookup(op)
	if !found {
		return false, false, nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "adrp":
		return true, false, c.lowerAddress(op, ins)
	case "movp":
		return true, false, c.emitARM64PairMem(spec, op, postInc, ins, true, false, false, false)
	case "vldnp", "vstnp", "vpair":
		return true, false, c.emitARM64PairMem(spec, op, postInc, ins, false, true, spec.LLVMOp == "vstnp", spec.LLVMOp == "vldnp")

	case "ld_u", "ld_s", "ld_sw":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpMem || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects mem, Rd: %q", op, ins.Raw)
		}
		bits := int(spec.SrcWidth)
		raw64, err := c.loadMem(ins.Args[0].Mem, bits, postInc)
		if err != nil {
			return true, false, err
		}
		if spec.LLVMOp == "ld_u" {
			return true, false, c.storeReg(ins.Args[1].Reg, raw64)
		}
		ty := fmt.Sprintf("i%d", bits)
		tr := em.Trunc("i64", raw64, ty)
		if spec.LLVMOp == "ld_sw" {
			return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt("i32", em.SExt(ty, tr, "i32"), "i64"))
		}
		return true, false, c.storeReg(ins.Args[1].Reg, em.SExt(ty, tr, "i64"))

	case "st_u":
		var mem asm.MemRef
		var reg asm.Reg
		if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpMem && ins.Args[1].Kind == asm.OpReg {
			mem, reg = ins.Args[0].Mem, ins.Args[1].Reg
		} else if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpReg && ins.Args[1].Kind == asm.OpMem {
			reg, mem = ins.Args[0].Reg, ins.Args[1].Mem
		} else {
			return true, false, fmt.Errorf("arm64 %s expects mem, Rs: %q", op, ins.Raw)
		}
		v, err := c.loadReg(reg)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeMem(mem, int(spec.Width), postInc, v)

	case "vmovi", "vmvni":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects $imm, Vdst: %q", op, ins.Raw)
		}
		sh := parseNEONShape(ins.Args[1].Reg, false)
		val := ins.Args[0].Imm
		if spec.LLVMOp == "vmvni" {
			val = ^val
		}
		return true, false, c.storeVShape(ins.Args[1].Reg, arm64IntSplat(sh.lanes, sh.elemBits, val), sh)

	case "vmvn":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 VMVN expects Vsrc, Vdst: %q", ins.Raw)
		}
		sh := parseNEONShape(ins.Args[1].Reg, false)
		v, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeVShape(ins.Args[1].Reg, em.Bin("xor", sh.vecTy(), v, arm64IntSplat(sh.lanes, sh.elemBits, -1)), sh)

	case "smov":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vn.T[idx], Rd: %q", op, ins.Raw)
		}
		s, srcBits := strings.ToUpper(string(ins.Args[0].Reg)), 32
		if strings.Contains(s, ".B[") {
			srcBits = 8
		} else if strings.Contains(s, ".H[") {
			srcBits = 16
		}
		raw, err := c.arm64ExtractVecLaneI64(ins.Args[0].Reg, srcBits)
		if err != nil {
			return true, false, err
		}
		ty := fmt.Sprintf("i%d", srcBits)
		tr := em.Trunc("i64", raw, ty)
		if spec.Width == 32 {
			return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt("i32", em.SExt(ty, tr, "i32"), "i64"))
		}
		return true, false, c.storeReg(ins.Args[1].Reg, em.SExt(ty, tr, "i64"))

	case "fcvtiw_round", "fcvtiw_floor", "fcvtiw_even", "fcvtiw_ceil":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Fsrc, Rd: %q", op, ins.Raw)
		}
		v, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		rd := em.Call("double", arm64RoundIntrPrefix(spec.LLVMOp)+"f64", "double "+v)
		return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt("i32", c.floatToInt(spec.Signed, "i32", "i32", "double", "f64", rd), "i64"))

	case "f2i_freg", "i2f_freg":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Fsrc, Fdst: %q", op, ins.Raw)
		}
		if spec.LLVMOp == "f2i_freg" {
			fv, err := c.evalFP(ins.Args[0], spec.Width)
			if err != nil {
				return true, false, err
			}
			fpTy, iTy := "double", "i64"
			if spec.Width == 32 {
				fpTy, iTy = "float", "i32"
			}
			out := c.floatToInt(spec.Signed, iTy, iTy, fpTy, fmt.Sprintf("f%d", spec.Width), fv)
			if spec.Width == 32 {
				out = em.ZExt("i32", out, "i64")
			}
			return true, false, c.storeReg(ins.Args[1].Reg, out)
		}
		raw, err := c.eval64(ins.Args[0], false)
		if err != nil {
			return true, false, err
		}
		conv := "uitofp"
		if spec.Signed {
			conv = "sitofp"
		}
		if spec.Width == 32 {
			return true, false, c.storeF32(ins.Args[1], em.Cast(conv, "i32", em.Trunc("i64", raw, "i32"), "float"))
		}
		return true, false, c.storeF64(ins.Args[1], em.Cast(conv, "i64", raw, "double"))

	case "fcvtxn_scalar":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 FCVTXN expects Fsrc, Fdst: %q", ins.Raw)
		}
		v, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeF32(ins.Args[1], em.Cast("fptrunc", "double", v, "float"))

	case "vfcvti_round", "vfcvti_floor", "vfcvti_even", "vfcvti_ceil":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vsrc, Vdst: %q", op, ins.Raw)
		}
		return true, false, c.lowerARM64VecFCVTInt(spec.LLVMOp, spec.Signed, 0, ins.Args[0], ins.Args[1].Reg)

	case "vfcvtxn":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Vsrc.D2, Vdst.S2/S4: %q", op, ins.Raw)
		}
		v, err := c.loadVShape(ins.Args[0].Reg, neonShape{lanes: 2, elemBits: 64, float: true})
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeVNarrowHalf(ins.Args[1].Reg, em.Bitcast("<2 x float>", em.Cast("fptrunc", "<2 x double>", v, "<2 x float>"), "<2 x i32>"), 32, spec.SubOp != 0)

	case "addhn":
		return true, false, c.lowerARM64M6AddHN(spec, ins)
	case "abd":
		return true, false, c.lowerARM64M6ABD(spec, ins)
	case "widen_as":
		return true, false, c.lowerARM64M6WidenAS(spec, ins)
	case "vshll":
		return true, false, c.lowerARM64M6VSHLL(spec, ins)
	case "hsub":
		return true, false, c.lowerARM64M6HSub(spec, ins)
	case "addlp":
		return true, false, c.lowerARM64M6AddLP(spec, ins)
	case "addlv":
		return true, false, c.lowerARM64M6AddLV(ins)
	case "sqdmul2":
		return true, false, c.lowerARM64M6SQDMul2(spec, ins)
	case "var_rshl", "imm_rshr", "sqshlu":
		return true, false, c.lowerNEONShift(spec, ins)
	case "shrn_ext":
		return true, false, c.lowerARM64M6ShrnExt(spec, ins)
	case "mixed_qadd":
		return true, false, c.lowerARM64M6MixedQAdd(spec, ins)
	case "u_est":
		return true, false, c.lowerARM64M6UEst(spec, ins)
	default:
		if strings.HasPrefix(spec.LLVMOp, "fp_") {
			return true, false, c.lowerARM64M6FP(spec, ins)
		}
	}
	return false, false, nil
}

func (c *arm64Ctx) lowerARM64M6FP(spec asm.OpSpec, ins asm.Instr) error {
	em, op := asm.NewIREmitter(c.b, c.newTmp), spec.LLVMOp
	switch {
	case strings.HasPrefix(op, "fp_red_"):
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Vsrc, Fdst: %q", spec.Op, ins.Raw)
		}
		sh := parseNEONShape(ins.Args[0].Reg, true)
		v, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return err
		}
		acc, kind, suf := em.ExtractElem(sh.vecTy(), v, "i32", "0"), strings.TrimPrefix(op, "fp_red_"), "f32"
		if sh.elemBits == 64 {
			suf = "f64"
		}
		for i := 1; i < sh.lanes; i++ {
			eli := em.ExtractElem(sh.vecTy(), v, "i32", strconv.Itoa(i))
			if kind == "fadd" {
				acc = em.Bin("fadd", sh.elemTy(), acc, eli)
			} else {
				acc = em.Call(sh.elemTy(), fmt.Sprintf("@llvm.%s.%s", kind, suf), fmt.Sprintf("%s %s, %s %s", sh.elemTy(), acc, sh.elemTy(), eli))
			}
		}
		return c.storeFP(ins.Args[1], acc, uint16(sh.elemBits))

	case op == "fp_cmpz":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects $0, Fsrc, Fdst: %q", spec.Op, ins.Raw)
		}
		v, err := c.evalF64(ins.Args[1])
		if err != nil {
			return err
		}
		pred := "ole"
		if spec.SubOp != 0 {
			pred = "olt"
		}
		return c.storeReg(ins.Args[2].Reg, em.SExt("i1", em.FCmp(pred, "double", v, "0.0"), "i64"))

	case op == "fp_fma":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects src1, src2, dst: %q", spec.Op, ins.Raw)
		}
		var ty, suf, a, b, acc string
		var err error
		if _, isV := arm64ParseVReg(ins.Args[2].Reg); isV {
			sh := parseNEONShape(ins.Args[2].Reg, true)
			ty, suf = sh.vecTy(), sh.intrSuffix()
			if a, err = c.loadVShapeOperand(ins.Args[0], sh); err != nil {
				return err
			}
			if b, err = c.loadVShapeOperand(ins.Args[1], sh); err != nil {
				return err
			}
			if acc, err = c.loadVShape(ins.Args[2].Reg, sh); err != nil {
				return err
			}
			if spec.SubOp != 0 {
				a = em.Unary("fneg", ty, a)
			}
			return c.storeVShape(ins.Args[2].Reg, em.Call(ty, "@llvm.fma."+suf, fmt.Sprintf("%s %s, %s %s, %s %s", ty, a, ty, b, ty, acc)), sh)
		}
		w := uint16(64)
		ty, suf = "double", "f64"
		if ins.Args[0].Kind == asm.OpReg && strings.Contains(strings.ToUpper(string(ins.Args[0].Reg)), ".S[") {
			w, ty, suf = 32, "float", "f32"
		}
		if a, err = c.evalFP(ins.Args[0], w); err != nil {
			return err
		}
		if b, err = c.evalFP(ins.Args[1], w); err != nil {
			return err
		}
		if acc, err = c.evalFP(ins.Args[2], w); err != nil {
			return err
		}
		if spec.SubOp != 0 {
			a = em.Unary("fneg", ty, a)
		}
		return c.storeFP(ins.Args[2], em.Call(ty, "@llvm.fma."+suf, fmt.Sprintf("%s %s, %s %s, %s %s", ty, a, ty, b, ty, acc)), w)

	case strings.HasPrefix(op, "fp_unary_"):
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		kind, sh := strings.TrimPrefix(op, "fp_unary_"), parseNEONShape(ins.Args[1].Reg, true)
		v, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return err
		}
		var out string
		if kind == "fneg" {
			out = em.Unary("fneg", sh.vecTy(), v)
		} else {
			out = em.Call(sh.vecTy(), fmt.Sprintf("@llvm.%s.%s", kind, sh.intrSuffix()), sh.vecTy()+" "+v)
		}
		return c.storeVShape(ins.Args[1].Reg, out, sh)

	case op == "fp_est":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		if _, isV := arm64ParseVReg(ins.Args[1].Reg); isV {
			sh := parseNEONShape(ins.Args[1].Reg, true)
			cur, err := c.loadVShape(ins.Args[0].Reg, sh)
			if err != nil {
				return err
			}
			if spec.SubOp == 2 {
				cur = em.Call(sh.vecTy(), "@llvm.sqrt."+sh.intrSuffix(), sh.vecTy()+" "+cur)
			}
			return c.storeVShape(ins.Args[1].Reg, em.Bin("fdiv", sh.vecTy(), arm64FPSplat(sh, "1.0"), cur), sh)
		}
		cur, err := c.evalF64(ins.Args[0])
		if err != nil {
			return err
		}
		if spec.SubOp != 1 {
			if spec.SubOp == 2 {
				cur = em.Call("double", "@llvm.sqrt.f64", "double "+cur)
			}
			cur = em.Bin("fdiv", "double", "1.0", cur)
		}
		return c.storeF64(ins.Args[1], cur)
	}

	// Binary FP ops (scalar & vector unified): fp_abd, fp_acmp, fp_step, fp_bin_*
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects src1, src2, dst: %q", spec.Op, ins.Raw)
	}
	_, isV := arm64ParseVReg(ins.Args[2].Reg)
	var sh neonShape
	ty, suf, c2, c3, halfLit := "double", "f64", "2.0", "3.0", "0.5"
	var rhs, lhs string
	var err error
	if isV {
		sh = parseNEONShape(ins.Args[2].Reg, true)
		ty, suf = sh.vecTy(), sh.intrSuffix()
		c2, c3, halfLit = arm64FPSplat(sh, "2.0"), arm64FPSplat(sh, "3.0"), arm64FPSplat(sh, "0.5")
		if rhs, err = c.loadVShape(ins.Args[0].Reg, sh); err != nil {
			return err
		}
		if lhs, err = c.loadVShape(ins.Args[1].Reg, sh); err != nil {
			return err
		}
	} else {
		if rhs, err = c.evalF64(ins.Args[0]); err != nil {
			return err
		}
		if lhs, err = c.evalF64(ins.Args[1]); err != nil {
			return err
		}
	}
	storeOut := func(val string) error {
		if isV {
			return c.storeVShape(ins.Args[2].Reg, val, sh)
		}
		return c.storeF64(ins.Args[2], val)
	}
	switch op {
	case "fp_abd":
		return storeOut(em.Call(ty, "@llvm.fabs."+suf, ty+" "+em.Bin("fsub", ty, lhs, rhs)))
	case "fp_acmp":
		pred := "oge"
		if spec.SubOp != 0 {
			pred = "ogt"
		}
		cmp := em.FCmp(pred, ty, em.Call(ty, "@llvm.fabs."+suf, ty+" "+lhs), em.Call(ty, "@llvm.fabs."+suf, ty+" "+rhs))
		if isV {
			intSh := neonShape{lanes: sh.lanes, elemBits: sh.elemBits, half64: sh.half64}
			return c.storeVShape(ins.Args[2].Reg, em.SExt(fmt.Sprintf("<%d x i1>", sh.lanes), cmp, intSh.vecTy()), intSh)
		}
		return c.storeReg(ins.Args[2].Reg, em.SExt("i1", cmp, "i64"))
	case "fp_step":
		cLit := c2
		if spec.SubOp != 0 {
			cLit = c3
		}
		res := em.Bin("fsub", ty, cLit, em.Bin("fmul", ty, lhs, rhs))
		if spec.SubOp != 0 {
			res = em.Bin("fmul", ty, res, halfLit)
		}
		return storeOut(res)
	default:
		kind := strings.TrimPrefix(op, "fp_bin_")
		if kind == "fadd" || kind == "fsub" || kind == "fdiv" {
			return storeOut(em.Bin(kind, ty, lhs, rhs))
		}
		return storeOut(em.Call(ty, fmt.Sprintf("@llvm.%s.%s", kind, suf), fmt.Sprintf("%s %s, %s %s", ty, lhs, ty, rhs)))
	}
}

func (c *arm64Ctx) lowerARM64M6AddHN(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", spec.Op, ins.Raw)
	}
	srcSh := parseNEONShape(ins.Args[0].Reg, false)
	if srcSh.elemBits < 16 {
		srcSh = parseNEONShape("V0.H8", false)
	}
	rhs, err := c.loadVShape(ins.Args[0].Reg, srcSh)
	if err != nil {
		return err
	}
	lhs, err := c.loadVShape(ins.Args[1].Reg, srcSh)
	if err != nil {
		return err
	}
	em, opName := asm.NewIREmitter(c.b, c.newTmp), "add"
	if (spec.SubOp & 1) != 0 {
		opName = "sub"
	}
	cur := em.Bin(opName, srcSh.vecTy(), lhs, rhs)
	narrowBits := srcSh.elemBits / 2
	if (spec.SubOp & 2) != 0 {
		cur = em.Bin("add", srcSh.vecTy(), cur, arm64IntSplat(srcSh.lanes, srcSh.elemBits, int64(1)<<uint(narrowBits-1)))
	}
	tr := em.Trunc(srcSh.vecTy(), em.Bin("lshr", srcSh.vecTy(), cur, arm64IntSplat(srcSh.lanes, srcSh.elemBits, int64(narrowBits))), fmt.Sprintf("<%d x i%d>", srcSh.lanes, narrowBits))
	return c.storeVNarrowHalf(ins.Args[2].Reg, tr, narrowBits, (spec.SubOp&4) != 0)
}

func (c *arm64Ctx) lowerARM64M6ABD(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	dstSh := parseNEONShape(ins.Args[2].Reg, false)
	var a, b string
	var err error
	workSh := dstSh
	if (spec.SubOp & 2) != 0 {
		srcElem := dstSh.elemBits / 2
		if srcElem < 8 {
			srcElem = 8
		}
		aHalf, nLanes, lerr := c.loadVHalf(ins.Args[0].Reg, srcElem, (spec.SubOp&4) != 0)
		if lerr != nil {
			return lerr
		}
		bHalf, _, lerr := c.loadVHalf(ins.Args[1].Reg, srcElem, (spec.SubOp&4) != 0)
		if lerr != nil {
			return lerr
		}
		ext := "zext"
		if spec.Signed {
			ext = "sext"
		}
		halfTy := fmt.Sprintf("<%d x i%d>", nLanes, srcElem)
		workSh = neonShape{lanes: nLanes, elemBits: dstSh.elemBits}
		a, b = em.Cast(ext, halfTy, aHalf, workSh.vecTy()), em.Cast(ext, halfTy, bHalf, workSh.vecTy())
	} else {
		if a, err = c.loadVShape(ins.Args[0].Reg, workSh); err != nil {
			return err
		}
		if b, err = c.loadVShape(ins.Args[1].Reg, workSh); err != nil {
			return err
		}
	}
	pred := "ugt"
	if spec.Signed {
		pred = "sgt"
	}
	mTy := fmt.Sprintf("<%d x i1>", workSh.lanes)
	cmp := em.ICmp(pred, workSh.vecTy(), b, a)
	out := em.Bin("sub", workSh.vecTy(), em.SelectVec(mTy, cmp, workSh.vecTy(), b, a), em.SelectVec(mTy, cmp, workSh.vecTy(), a, b))
	if (spec.SubOp & 1) != 0 {
		cur, err := c.loadVShape(ins.Args[2].Reg, workSh)
		if err != nil {
			return err
		}
		out = em.Bin("add", workSh.vecTy(), cur, out)
	}
	return c.storeVShape(ins.Args[2].Reg, out, workSh)
}

func (c *arm64Ctx) lowerARM64M6WidenAS(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", spec.Op, ins.Raw)
	}
	em, dstSh := asm.NewIREmitter(c.b, c.newTmp), parseNEONShape(ins.Args[2].Reg, false)
	srcElem := dstSh.elemBits / 2
	if srcElem < 8 {
		srcElem = 8
	}
	ext := "zext"
	if spec.Signed {
		ext = "sext"
	}
	isHigh := (spec.SubOp & 4) != 0
	mHalf, nLanes, err := c.loadVHalf(ins.Args[0].Reg, srcElem, isHigh)
	if err != nil {
		return err
	}
	halfTy, workSh := fmt.Sprintf("<%d x i%d>", nLanes, srcElem), neonShape{lanes: nLanes, elemBits: dstSh.elemBits}
	me := em.Cast(ext, halfTy, mHalf, workSh.vecTy())
	var lhs string
	if (spec.SubOp & 2) != 0 {
		if lhs, err = c.loadVShape(ins.Args[1].Reg, workSh); err != nil {
			return err
		}
	} else {
		nHalf, _, err := c.loadVHalf(ins.Args[1].Reg, srcElem, isHigh)
		if err != nil {
			return err
		}
		lhs = em.Cast(ext, halfTy, nHalf, workSh.vecTy())
	}
	opName := "add"
	if (spec.SubOp & 1) != 0 {
		opName = "sub"
	}
	return c.storeVShape(ins.Args[2].Reg, em.Bin(opName, workSh.vecTy(), lhs, me), workSh)
}

func (c *arm64Ctx) lowerARM64M6VSHLL(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects $shift, Vn, Vd: %q", spec.Op, ins.Raw)
	}
	dstSh := parseNEONShape(ins.Args[2].Reg, false)
	srcElem := dstSh.elemBits / 2
	if srcElem < 8 {
		srcElem = 8
	}
	sHalf, nLanes, err := c.loadVHalf(ins.Args[1].Reg, srcElem, spec.SubOp != 0)
	if err != nil {
		return err
	}
	em, workSh := asm.NewIREmitter(c.b, c.newTmp), neonShape{lanes: nLanes, elemBits: dstSh.elemBits}
	ext := em.SExt(fmt.Sprintf("<%d x i%d>", nLanes, srcElem), sHalf, workSh.vecTy())
	amt := ins.Args[0].Imm & int64(dstSh.elemBits-1)
	return c.storeVShape(ins.Args[2].Reg, em.Bin("shl", workSh.vecTy(), ext, arm64IntSplat(nLanes, dstSh.elemBits, amt)), workSh)
}

func (c *arm64Ctx) lowerARM64M6HSub(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vm, Vn, Vd: %q", spec.Op, ins.Raw)
	}
	sh := parseNEONShape(ins.Args[2].Reg, false)
	rhs, err := c.loadVShape(ins.Args[0].Reg, sh)
	if err != nil {
		return err
	}
	lhs, err := c.loadVShape(ins.Args[1].Reg, sh)
	if err != nil {
		return err
	}
	em, wideBits := asm.NewIREmitter(c.b, c.newTmp), sh.elemBits*2
	wideTy, ext := fmt.Sprintf("<%d x i%d>", sh.lanes, wideBits), "zext"
	if spec.Signed {
		ext = "sext"
	}
	sub := em.Bin("sub", wideTy, em.Cast(ext, sh.vecTy(), lhs, wideTy), em.Cast(ext, sh.vecTy(), rhs, wideTy))
	return c.storeVShape(ins.Args[2].Reg, em.Trunc(wideTy, em.Bin("ashr", wideTy, sub, arm64IntSplat(sh.lanes, wideBits, 1)), sh.vecTy()), sh)
}

func (c *arm64Ctx) lowerARM64M6AddLP(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vn, Vd: %q", spec.Op, ins.Raw)
	}
	srcSh, dstSh := parseNEONShape(ins.Args[0].Reg, false), parseNEONShape(ins.Args[1].Reg, false)
	v, err := c.loadVShape(ins.Args[0].Reg, srcSh)
	if err != nil {
		return err
	}
	em, ext := asm.NewIREmitter(c.b, c.newTmp), "zext"
	if spec.Signed {
		ext = "sext"
	}
	evMask, odMask := make([]string, dstSh.lanes), make([]string, dstSh.lanes)
	for i := 0; i < dstSh.lanes; i++ {
		evMask[i], odMask[i] = fmt.Sprintf("i32 %d", 2*i), fmt.Sprintf("i32 %d", 2*i+1)
	}
	halfTy, mTy := fmt.Sprintf("<%d x i%d>", dstSh.lanes, srcSh.elemBits), fmt.Sprintf("<%d x i32>", dstSh.lanes)
	ev := em.Shuffle(srcSh.vecTy(), v, "poison", mTy, "<"+strings.Join(evMask, ", ")+">")
	od := em.Shuffle(srcSh.vecTy(), v, "poison", mTy, "<"+strings.Join(odMask, ", ")+">")
	out := em.Bin("add", dstSh.vecTy(), em.Cast(ext, halfTy, ev, dstSh.vecTy()), em.Cast(ext, halfTy, od, dstSh.vecTy()))
	if spec.SubOp != 0 {
		cur, err := c.loadVShape(ins.Args[1].Reg, dstSh)
		if err != nil {
			return err
		}
		out = em.Bin("add", dstSh.vecTy(), cur, out)
	}
	return c.storeVShape(ins.Args[1].Reg, out, dstSh)
}

func (c *arm64Ctx) lowerARM64M6AddLV(ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("arm64 VSADDLV expects Vn, Vd: %q", ins.Raw)
	}
	srcSh := parseNEONShape(ins.Args[0].Reg, false)
	v, err := c.loadVShape(ins.Args[0].Reg, srcSh)
	if err != nil {
		return err
	}
	em, acc := asm.NewIREmitter(c.b, c.newTmp), "0"
	for i := 0; i < srcSh.lanes; i++ {
		acc = em.Bin("add", "i64", acc, em.SExt(srcSh.elemTy(), em.ExtractElem(srcSh.vecTy(), v, "i32", strconv.Itoa(i)), "i64"))
	}
	return c.storeVShape(ins.Args[1].Reg, em.InsertElem("<1 x i64>", "zeroinitializer", "i64", acc, "i32", "0"), neonShape{lanes: 1, elemBits: 64, half64: true})
}

func (c *arm64Ctx) lowerARM64M6SQDMul2(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects src1, src2, Vd: %q", spec.Op, ins.Raw)
	}
	em, dstSh := asm.NewIREmitter(c.b, c.newTmp), parseNEONShape(ins.Args[2].Reg, false)
	srcElem := dstSh.elemBits / 2
	if srcElem < 16 {
		srcElem = 16
	}
	nLanes, halfTy := dstSh.lanes, fmt.Sprintf("<%d x i%d>", dstSh.lanes, srcElem)
	var aHalf string
	var err error
	if ins.Args[0].Kind == asm.OpReg && strings.Contains(string(ins.Args[0].Reg), "[") {
		bits, lerr := c.arm64ExtractVecLaneI64(ins.Args[0].Reg, srcElem)
		if lerr != nil {
			return lerr
		}
		elTy := fmt.Sprintf("i%d", srcElem)
		aHalf = em.Splat(halfTy, elTy, em.Trunc("i64", bits, elTy), nLanes)
	} else if aHalf, _, err = c.loadVHalf(ins.Args[0].Reg, srcElem, true); err != nil {
		return err
	}
	bHalf, _, err := c.loadVHalf(ins.Args[1].Reg, srcElem, true)
	if err != nil {
		return err
	}
	out := em.Bin("shl", dstSh.vecTy(), em.Bin("mul", dstSh.vecTy(), em.SExt(halfTy, aHalf, dstSh.vecTy()), em.SExt(halfTy, bHalf, dstSh.vecTy())), arm64IntSplat(nLanes, dstSh.elemBits, 1))
	if spec.SubOp != 0 {
		acc, err := c.loadVShape(ins.Args[2].Reg, dstSh)
		if err != nil {
			return err
		}
		intr := "@llvm.sadd.sat."
		if spec.SubOp == 2 {
			intr = "@llvm.ssub.sat."
		}
		out = em.Call(dstSh.vecTy(), intr+dstSh.intrSuffix(), fmt.Sprintf("%s %s, %s %s", dstSh.vecTy(), acc, dstSh.vecTy(), out))
	}
	return c.storeVShape(ins.Args[2].Reg, out, dstSh)
}

func (c *arm64Ctx) lowerARM64M6ShrnExt(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects $shift, Vn, Vd: %q", spec.Op, ins.Raw)
	}
	srcSh := arm64ScalarOrVecShape(ins.Args[1].Reg, false)
	if srcSh.elemBits < 16 {
		srcSh = parseNEONShape("V0.H8", false)
	}
	v, err := c.loadVShape(ins.Args[1].Reg, srcSh)
	if err != nil {
		return err
	}
	amt := ins.Args[0].Imm
	if amt < 0 {
		amt = 0
	}
	if amt >= int64(srcSh.elemBits) {
		amt = int64(srcSh.elemBits - 1)
	}
	em, shrOp := asm.NewIREmitter(c.b, c.newTmp), "lshr"
	if spec.Signed {
		shrOp = "ashr"
	}
	cur := em.Bin(shrOp, srcSh.vecTy(), v, arm64IntSplat(srcSh.lanes, srcSh.elemBits, amt))
	if (spec.SubOp&1) != 0 && amt > 0 {
		rb := em.Bin("lshr", srcSh.vecTy(), v, arm64IntSplat(srcSh.lanes, srcSh.elemBits, amt-1))
		cur = em.Bin("add", srcSh.vecTy(), cur, em.Bin("and", srcSh.vecTy(), rb, arm64IntSplat(srcSh.lanes, srcSh.elemBits, 1)))
	}
	dstBits, mTy := srcSh.elemBits/2, fmt.Sprintf("<%d x i1>", srcSh.lanes)
	if spec.Saturating {
		if (spec.SubOp & 4) != 0 {
			if spec.Signed {
				cur = em.SelectVec(mTy, em.ICmp("slt", srcSh.vecTy(), cur, "zeroinitializer"), srcSh.vecTy(), "zeroinitializer", cur)
			}
			maxVec := arm64IntSplat(srcSh.lanes, srcSh.elemBits, (int64(1)<<uint(dstBits))-1)
			cur = em.SelectVec(mTy, em.ICmp("ugt", srcSh.vecTy(), cur, maxVec), srcSh.vecTy(), maxVec, cur)
		} else {
			maxVec := arm64IntSplat(srcSh.lanes, srcSh.elemBits, (int64(1)<<uint(dstBits-1))-1)
			minVec := arm64IntSplat(srcSh.lanes, srcSh.elemBits, -(int64(1) << uint(dstBits-1)))
			cur = em.SelectVec(mTy, em.ICmp("sgt", srcSh.vecTy(), cur, maxVec), srcSh.vecTy(), maxVec, cur)
			cur = em.SelectVec(mTy, em.ICmp("slt", srcSh.vecTy(), cur, minVec), srcSh.vecTy(), minVec, cur)
		}
	}
	tr := em.Trunc(srcSh.vecTy(), cur, fmt.Sprintf("<%d x i%d>", srcSh.lanes, dstBits))
	if srcSh.lanes == 1 {
		el := em.ExtractElem(fmt.Sprintf("<1 x i%d>", dstBits), tr, "i32", "0")
		return c.storeVShape(ins.Args[2].Reg, em.InsertElem("<1 x i64>", "zeroinitializer", "i64", em.ZExt(fmt.Sprintf("i%d", dstBits), el, "i64"), "i32", "0"), neonShape{lanes: 1, elemBits: 64, half64: true})
	}
	return c.storeVNarrowHalf(ins.Args[2].Reg, tr, dstBits, (spec.SubOp&2) != 0)
}

func (c *arm64Ctx) lowerARM64M6MixedQAdd(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vn, Vd: %q", spec.Op, ins.Raw)
	}
	sh := arm64ScalarOrVecShape(ins.Args[1].Reg, false)
	src, err := c.loadVShape(ins.Args[0].Reg, sh)
	if err != nil {
		return err
	}
	dst, err := c.loadVShape(ins.Args[1].Reg, sh)
	if err != nil {
		return err
	}
	intr := "@llvm.uadd.sat."
	if spec.Signed {
		intr = "@llvm.sadd.sat."
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return c.storeVShape(ins.Args[1].Reg, em.Call(sh.vecTy(), intr+sh.intrSuffix(), fmt.Sprintf("%s %s, %s %s", sh.vecTy(), dst, sh.vecTy(), src)), sh)
}

func (c *arm64Ctx) lowerARM64M6UEst(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects Vn, Vd: %q", spec.Op, ins.Raw)
	}
	sh := parseNEONShape(ins.Args[1].Reg, false)
	v, err := c.loadVShape(ins.Args[0].Reg, sh)
	if err != nil {
		return err
	}
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: %s needs an AArch64 target", asm.ErrProbeNeedsContext, spec.Op)
	}
	if sh.elemBits != 32 || (sh.lanes != 2 && sh.lanes != 4) || parseNEONShape(ins.Args[0].Reg, false) != sh {
		return fmt.Errorf("invalid lane shape for %s: %q", spec.Op, ins.Raw)
	}
	name := "urecpe"
	if spec.SubOp != 0 {
		name = "ursqrte"
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return c.storeVShape(ins.Args[1].Reg, em.Call(sh.vecTy(), fmt.Sprintf("@llvm.aarch64.neon.%s.%s", name, sh.intrSuffix()), sh.vecTy()+" "+v), sh)
}
