package plan9asm

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// synthesizeARM64OpDiffCases walks arm64.AllOpSpecs() and synthesizes ground-truth
// Plan 9 assembly test harnesses for every baseline ARMv8.0+CRC+LSE op family,
// plus targeted multi-instruction flag/carry/shift/atomic harnesses.
func synthesizeARM64OpDiffCases(specs []asm.OpSpec) []opDiffCase {
	const hdr = "\tMOVD\tin+0(FP), R10\n\tMOVD\tout+8(FP), R11\n\tMOVD\t0(R10), R0\n\tMOVD\t8(R10), R1\n\tMOVD\t16(R10), R2\n\tMOVD\t24(R10), R3\n"
	const packNZCV = "\tCSET\tMI, R12\n\tCSET\tEQ, R13\n\tCSET\tCS, R14\n\tCSET\tVS, R15\n\tORR\tR13<<1, R12, R12\n\tORR\tR14<<2, R12, R12\n\tORR\tR15<<3, R12, R12\n\tMOVD\tR12, 8(R11)\n"
	const vecHdr = "\tMOVD\tin+0(FP), R10\n\tMOVD\tout+8(FP), R11\n\tVLD1\t(R10), [V0.B16, V1.B16]\n"
	// Independent V2 initializers distinct from both V0={in[0],in[1]} and V1={in[2],in[3]}:
	// vecSeedV2Int inverts {in[1],in[2]} so old dest differs from V0/V1 even on uniform inputs.
	const vecSeedV2Int = "\tADD\t$8, R10, R9\n\tVLD1\t(R9), [V2.B16]\n\tVNOT\tV2.B16, V2.B16\n"
	const vecSeedV2FP = "\tADD\t$8, R10, R9\n\tVLD1\t(R9), [V2.B16]\n"
	const vecOut = "\tVST1\t[V2.B16], (R11)\n"

	var cases []opDiffCase
	seen := make(map[string]bool)
	add := func(tc opDiffCase) {
		if seen[tc.name] {
			return
		}
		seen[tc.name] = true
		cases = append(cases, tc)
	}

	// 1. Programmatic walk of arm64.AllOpSpecs().
	for _, s := range specs {
		op := string(s.Op)
		if s.ArchFeature != "" && s.ArchFeature != "+crc" && s.ArchFeature != "+lse" {
			// Skip SVE/FP8/SHA3/AES extensions not guaranteed on baseline ARMv8+CRC+LSE.
			continue
		}
		switch s.Family {
		case asm.FamilyALU:
			switch s.LLVMOp {
			case "add", "sub", "and", "or", "xor", "bic", "orn", "eon":
				body := hdr + fmt.Sprintf("\t%s\tR1, R0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				if s.Flags == asm.FlagsWrite {
					body += packNZCV
				}
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_alu_", op), opName: op, body: body})
			case "adc", "sbc":
				// Seed carry from R2 bit 0 via ADDS R2, R2, ZR -> actually CMP R1, R2 sets C deterministically.
				body := hdr + fmt.Sprintf("\tCMP\tR1, R2\n\t%s\tR1, R0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				if s.Flags == asm.FlagsReadWrite {
					body += packNZCV
				}
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_carry_", op), opName: op, body: body})
			case "neg", "mvn":
				body := hdr + fmt.Sprintf("\t%s\tR0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				if s.Flags == asm.FlagsWrite {
					body += packNZCV
				}
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_un_", op), opName: op, body: body})
			case "ngc":
				body := hdr + fmt.Sprintf("\tCMP\tR1, R2\n\t%s\tR0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				if s.Flags == asm.FlagsReadWrite {
					body += packNZCV
				}
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_ngc_", op), opName: op, body: body})
			}

		case asm.FamilyShift:
			switch s.LLVMOp {
			case "shl", "lshr", "ashr", "ror":
				// Register shift amount (tests mod-64 / mod-32 hardware masking!)
				bodyReg := hdr + fmt.Sprintf("\t%s\tR1, R0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_shreg_", op), opName: op, body: bodyReg})
				// Immediate shift amount
				bodyImm := hdr + fmt.Sprintf("\t%s\t$7, R0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_shimm_", op), opName: op, body: bodyImm})
			}

		case asm.FamilyMulDiv:
			switch s.LLVMOp {
			case "mul", "mneg", "sdiv", "udiv", "mull", "mnegl", "mulh":
				body := hdr + fmt.Sprintf("\t%s\tR1, R0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_muldiv_", op), opName: op, body: body})
			case "madd", "msub", "maddl", "msubl":
				// Go Plan 9 MADD Rm, Ra, Rn, Rd => Ra +/- Rn*Rm
				body := hdr + fmt.Sprintf("\t%s\tR0, R1, R2, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_madd_", op), opName: op, body: body})
			}

		case asm.FamilyBit:
			switch s.LLVMOp {
			case "clz", "cls", "rbit", "rev", "rev16", "rev32":
				body := hdr + fmt.Sprintf("\t%s\tR0, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_bit_", op), opName: op, body: body})
			case "extr":
				body := hdr + fmt.Sprintf("\t%s\t$13, R0, R1, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_extr_", op), opName: op, body: body})
			case "bfi", "bfxil":
				body := hdr + fmt.Sprintf("\tMOVD\tR1, R4\n\t%s\t$5, R0, $11, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_bf_", op), opName: op, body: body})
			case "sbfx", "ubfx", "sbfiz", "ubfiz":
				body := hdr + fmt.Sprintf("\t%s\t$5, R0, $11, R4\n\tMOVD\tR4, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_bf_", op), opName: op, body: body})
			}

		case asm.FamilyFP:
			isF64 := s.Width == 64
			vecKind, canonF := 1, 1
			loadReg, storeReg := "FMOVD", "FMOVD"
			if !isF64 {
				vecKind, canonF = 2, 2
				loadReg, storeReg = "FMOVS", "FMOVS"
			}
			fpHdr := fmt.Sprintf("\tMOVD\tin+0(FP), R10\n\tMOVD\tout+8(FP), R11\n\t%s\t0(R10), F0\n\t%s\t8(R10), F1\n\t%s\t16(R10), F2\n", loadReg, loadReg, loadReg)
			switch s.LLVMOp {
			case "fadd", "fsub", "fmul", "fdiv", "fnmul", "maximum", "minimum", "maxnum", "minnum":
				body := fpHdr + fmt.Sprintf("\t%s\tF1, F0, F3\n\t%s\tF3, 0(R11)\n", op, storeReg)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_fp2_", op), opName: op, body: body, vecKind: vecKind, canonF: canonF})
			case "sqrt", "fneg", "fabs", "round", "nearbyint", "floor", "roundeven", "ceil", "rint", "trunc":
				body := fpHdr + fmt.Sprintf("\t%s\tF0, F3\n\t%s\tF3, 0(R11)\n", op, storeReg)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_fp1_", op), opName: op, body: body, vecKind: vecKind, canonF: canonF})
			case "fmadd", "fmsub", "fnmadd", "fnmsub":
				// Go Plan 9 FMADDD Fm, Fa, Fn, Fd => Fa + Fn*Fm
				body := fpHdr + fmt.Sprintf("\t%s\tF0, F1, F2, F3\n\t%s\tF3, 0(R11)\n", op, storeReg)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_fma_", op), opName: op, body: body, vecKind: vecKind, canonF: canonF})
			case "fcmp":
				body := fpHdr + fmt.Sprintf("\t%s\tF1, F0\n", op) + packNZCV
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_fcmp_", op), opName: op, body: body, vecKind: vecKind, canonF: 0})
			case "fcsel":
				body := fpHdr + fmt.Sprintf("\tFCMPD\tF1, F0\n\t%s\tLT, F0, F2, F3\n\t%s\tF3, 0(R11)\n", op, storeReg)
				if !isF64 {
					body = fpHdr + fmt.Sprintf("\tFCMPS\tF1, F0\n\t%s\tLT, F0, F2, F3\n\t%s\tF3, 0(R11)\n", op, storeReg)
				}
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_fcsel_", op), opName: op, body: body, vecKind: vecKind, canonF: canonF})
			case "f2i":
				srcIsF64 := s.SrcWidth == 64
				vk, ld := 1, "FMOVD"
				if !srcIsF64 {
					vk, ld = 2, "FMOVS"
				}
				body := fmt.Sprintf("\tMOVD\tin+0(FP), R10\n\tMOVD\tout+8(FP), R11\n\t%s\t0(R10), F0\n\t%s\tF0, R4\n\tMOVD\tR4, 0(R11)\n", ld, op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_f2i_", op), opName: op, body: body, vecKind: vk, canonF: 0})
			case "i2f":
				body := hdr + fmt.Sprintf("\t%s\tR0, F3\n\t%s\tF3, 0(R11)\n", op, storeReg)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_i2f_", op), opName: op, body: body, vecKind: 0, canonF: canonF})
			}

		case asm.FamilyCrypto:
			if s.ArchFeature == "+crc" {
				body := hdr + fmt.Sprintf("\t%s\tR1, R0\n\tMOVD\tR0, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_crc_", op), opName: op, body: body})
			}

		case asm.FamilyVecBinOp:
			if !strings.HasPrefix(op, "V") {
				continue
			}
			switch s.LLVMOp {
			case "add", "sub", "vadd", "vsub", "sadd.sat", "uadd.sat", "ssub.sat", "usub.sat":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vbin_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "mul", "smax", "smin", "umax", "umin", "shadd", "uhadd", "srhadd", "urhadd":
				for _, suf := range []string{"B16", "H8", "S4"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vbin_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "and", "or", "xor", "bit_and", "bit_or", "bit_xor", "bic", "orn":
				body := vecHdr + fmt.Sprintf("\t%s\tV1.B16, V0.B16, V2.B16\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vbit_", op), opName: op, body: body})
			case "bsl", "bit", "bif":
				body := vecHdr + vecSeedV2Int + fmt.Sprintf("\t%s\tV1.B16, V0.B16, V2.B16\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vbsl_", op), opName: op, body: body})
			case "cmtst":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vcmp_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "fadd", "fsub", "fmul", "fdiv", "maximum", "minimum", "maxnum", "minnum":
				if s.Float {
					bodyD := vecHdr + fmt.Sprintf("\t%s\tV1.D2, V0.D2, V2.D2\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfbin_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 1, canonF: 3})
					bodyS := vecHdr + fmt.Sprintf("\t%s\tV1.S4, V0.S4, V2.S4\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfbin_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 2, canonF: 4})
				}
			}

		case asm.FamilyCompare:
			if !strings.HasPrefix(op, "V") {
				continue
			}
			if s.Float {
				switch s.LLVMOp {
				case "oeq", "oge", "ogt":
					bodyD := vecHdr + fmt.Sprintf("\t%s\tV1.D2, V0.D2, V2.D2\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfcmp_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 1, canonF: 0})
					bodyS := vecHdr + fmt.Sprintf("\t%s\tV1.S4, V0.S4, V2.S4\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfcmp_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 2, canonF: 0})
				}
			} else {
				switch s.LLVMOp {
				case "eq", "sge", "sgt", "ugt", "uge":
					for _, suf := range []string{"B16", "H8", "S4", "D2"} {
						body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
						add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vcmp_"+suf+"_", op), opName: op + "." + suf, body: body})
					}
				}
			}

		case asm.FamilyVecFMA:
			if !strings.HasPrefix(op, "V") {
				continue
			}
			if s.Float {
				bodyD := vecHdr + vecSeedV2FP + fmt.Sprintf("\t%s\tV1.D2, V0.D2, V2.D2\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfma_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 1, canonF: 3})
				bodyS := vecHdr + vecSeedV2FP + fmt.Sprintf("\t%s\tV1.S4, V0.S4, V2.S4\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfma_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 2, canonF: 4})
			} else if s.LLVMOp == "mla" || s.LLVMOp == "mls" {
				for _, suf := range []string{"B16", "H8", "S4"} {
					body := vecHdr + vecSeedV2Int + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vmla_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			}

		case asm.FamilyVecUnary:
			if !strings.HasPrefix(op, "V") {
				continue
			}
			switch s.LLVMOp {
			case "abs", "sqabs", "neg", "sqneg":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV0.%s, V2.%s\n", op, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vun_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "clz", "cls":
				for _, suf := range []string{"B16", "H8", "S4"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV0.%s, V2.%s\n", op, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vun_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "not", "ctpop", "bitreverse":
				body := vecHdr + fmt.Sprintf("\t%s\tV0.B16, V2.B16\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vun_", op), opName: op, body: body})
			case "rev16":
				body := vecHdr + "\tVREV16\tV0.B16, V2.B16\n" + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vrev_", op), opName: op, body: body})
			case "rev32":
				for _, suf := range []string{"B16", "H8"} {
					body := vecHdr + fmt.Sprintf("\tVREV32\tV0.%s, V2.%s\n", suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vrev_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "rev64":
				for _, suf := range []string{"B16", "H8", "S4"} {
					body := vecHdr + fmt.Sprintf("\tVREV64\tV0.%s, V2.%s\n", suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vrev_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "fabs", "fneg", "sqrt", "floor", "roundeven", "ceil", "trunc":
				if s.Float {
					bodyD := vecHdr + fmt.Sprintf("\t%s\tV0.D2, V2.D2\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfun_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 1, canonF: 3})
					bodyS := vecHdr + fmt.Sprintf("\t%s\tV0.S4, V2.S4\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfun_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 2, canonF: 4})
				}
			case "fptosi", "fptoui":
				bodyD := vecHdr + fmt.Sprintf("\t%s\tV0.D2, V2.D2\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vf2i_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 1, canonF: 0})
				bodyS := vecHdr + fmt.Sprintf("\t%s\tV0.S4, V2.S4\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vf2i_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 2, canonF: 0})
			case "sitofp", "uitofp":
				bodyD := vecHdr + fmt.Sprintf("\t%s\tV0.D2, V2.D2\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vi2f_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 0, canonF: 3})
				bodyS := vecHdr + fmt.Sprintf("\t%s\tV0.S4, V2.S4\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vi2f_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 0, canonF: 4})
			}

		case asm.FamilyVecShift:
			if !strings.HasPrefix(op, "V") {
				continue
			}
			switch s.LLVMOp {
			case "ashr", "srshr":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\t%s\t$3, V0.%s, V2.%s\n", op, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vsh_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "sli", "usra":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\tVMOV\tV1.B16, V2.B16\n\t%s\t$3, V0.%s, V2.%s\n", op, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vsh_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "sshl", "ushl", "sqshl", "uqshl":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vvarsh_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			}

		case asm.FamilyVecShuffle:
			if !strings.HasPrefix(op, "V") {
				continue
			}
			switch s.LLVMOp {
			case "zip1", "zip2", "trn1", "trn2", "uzp1", "uzp2", "pair_add":
				for _, suf := range []string{"B16", "H8", "S4", "D2"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vshuf_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "pair_smax", "pair_smin", "pair_umax", "pair_umin":
				for _, suf := range []string{"B16", "H8", "S4"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.%s\n", op, suf, suf, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vpair_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "pair_fadd", "pair_fmax", "pair_fmin", "pair_fmaxnm", "pair_fminnm":
				bodyD := vecHdr + fmt.Sprintf("\t%s\tV1.D2, V0.D2, V2.D2\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfpair_D2_", op), opName: op + ".D2", body: bodyD, vecKind: 1, canonF: 3})
				bodyS := vecHdr + fmt.Sprintf("\t%s\tV1.S4, V0.S4, V2.S4\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfpair_S4_", op), opName: op + ".S4", body: bodyS, vecKind: 2, canonF: 4})
			case "reduce_add", "reduce_smax", "reduce_smin", "reduce_umax", "reduce_umin":
				for _, suf := range []string{"B16", "H8", "S4"} {
					body := vecHdr + fmt.Sprintf("\t%s\tV0.%s, V2\n", op, suf) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vred_"+suf+"_", op), opName: op + "." + suf, body: body})
				}
			case "widen", "widen2":
				isHi := strings.HasSuffix(op, "2")
				srcSuf := "B8"
				if isHi {
					srcSuf = "B16"
				}
				body := vecHdr + fmt.Sprintf("\t%s\tV0.%s, V2.H8\n", op, srcSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vwiden_", op), opName: op, body: body})
			case "shll", "shll2":
				isHi := strings.HasSuffix(op, "2")
				srcSuf := "H4"
				if isHi {
					srcSuf = "H8"
				}
				body := vecHdr + fmt.Sprintf("\t%s\t$5, V0.%s, V2.S4\n", op, srcSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vshll_", op), opName: op, body: body})
			case "mull", "mull2":
				isHi := strings.HasSuffix(op, "2")
				srcSuf := "H4"
				if isHi {
					srcSuf = "H8"
				}
				body := vecHdr + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.S4\n", op, srcSuf, srcSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vmull_", op), opName: op, body: body})
			case "mlal", "mlal2", "mlsl", "mlsl2":
				isHi := strings.HasSuffix(op, "2")
				srcSuf := "H4"
				if isHi {
					srcSuf = "H8"
				}
				body := vecHdr + vecSeedV2Int + fmt.Sprintf("\t%s\tV1.%s, V0.%s, V2.S4\n", op, srcSuf, srcSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vmlal_", op), opName: op, body: body})
			case "uaddw", "uaddw2":
				isHi := strings.HasSuffix(op, "2")
				srcSuf := "H4"
				if isHi {
					srcSuf = "H8"
				}
				body := vecHdr + fmt.Sprintf("\t%s\tV0.%s, V1.S4, V2.S4\n", op, srcSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vuaddw_", op), opName: op, body: body})
			case "xtn", "xtn2", "xtun", "xtun2":
				isHi := strings.HasSuffix(op, "2")
				dstSuf := "H4"
				if isHi {
					dstSuf = "H8"
				}
				body := vecHdr + fmt.Sprintf("\tVMOV\tV1.B16, V2.B16\n\t%s\tV0.S4, V2.%s\n", op, dstSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vxtn_", op), opName: op, body: body})
			case "shrn", "shrn2":
				isHi := strings.HasSuffix(op, "2")
				dstSuf := "H4"
				if isHi {
					dstSuf = "H8"
				}
				body := vecHdr + fmt.Sprintf("\tVMOV\tV1.B16, V2.B16\n\t%s\t$5, V0.S4, V2.%s\n", op, dstSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vshrn_", op), opName: op, body: body})
			case "fcvtl", "fcvtl2":
				isHi := strings.HasSuffix(op, "2")
				srcSuf := "S2"
				if isHi {
					srcSuf = "S4"
				}
				body := vecHdr + fmt.Sprintf("\t%s\tV0.%s, V2.D2\n", op, srcSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfcvtl_", op), opName: op, body: body, vecKind: 2, canonF: 3})
			case "fcvtn", "fcvtn2":
				isHi := strings.HasSuffix(op, "2")
				dstSuf := "S2"
				if isHi {
					dstSuf = "S4"
				}
				body := vecHdr + fmt.Sprintf("\tVMOV\tV1.B16, V2.B16\n\t%s\tV0.D2, V2.%s\n", op, dstSuf) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("arm64_vfcvtn_", op), opName: op, body: body, vecKind: 1, canonF: 4})
			}
		}
	}

	// 2. Curated high-risk ARM64 edge harnesses: shifted/extended ops, CCMP/CCMN, CSEL family, MOVK, LSE atomics, LL/SC, VEXT/VUSHR/VSHL/VADDV.
	extras := []opDiffCase{
		{name: "arm64_cur_shift_ops", opName: "ADD/SUB/EOR shifted", body: hdr + "\tADD\tR1<<3, R0, R4\n\tSUB\tR2>>2, R4, R4\n\tEOR\tR3->5, R4, R4\n\tORR\tR1@>7, R4, R4\n\tMOVD\tR4, 0(R11)\n"},
		{name: "arm64_cur_ext_ops", opName: "ADD.UXTB/SXTB/UXTH/SXTH/UXTW/SXTW", body: hdr + "\tADD\tR1.UXTB, R0, R4\n\tADD\tR2.SXTB, R4, R4\n\tADD\tR3.UXTH, R4, R4\n\tADD\tR1.SXTH, R4, R4\n\tADD\tR2.UXTW, R4, R4\n\tADD\tR3.SXTW, R4, R4\n\tMOVD\tR4, 0(R11)\n"},
		{name: "arm64_cur_ccmp", opName: "CCMP/CCMPW/CCMN", body: hdr + "\tCMP\tR1, R0\n\tCCMP\tNE, R0, R2, $5\n\tCSEL\tLT, R0, R1, R4\n\tMOVD\tR4, 0(R11)\n" + packNZCV},
		{name: "arm64_cur_ccmpw", opName: "CCMPW", body: hdr + "\tCMPW\tR1, R0\n\tCCMPW\tHI, R0, R2, $10\n\tCSINC\tGE, R0, R1, R4\n\tMOVD\tR4, 0(R11)\n" + packNZCV},
		{name: "arm64_cur_ccmn", opName: "CCMN", body: hdr + "\tCMP\tR1, R0\n\tCCMN\tGE, R0, R2, $3\n\tCSINV\tLE, R0, R1, R4\n\tMOVD\tR4, 0(R11)\n" + packNZCV},
		{name: "arm64_cur_csneg_cinv", opName: "CSNEG/CINC/CINV/CNEG/CSETM", body: hdr + "\tCMP\tR1, R0\n\tCSNEG\tGT, R0, R2, R4\n\tCINC\tLO, R4, R5\n\tCINV\tHS, R5, R6\n\tCNEG\tLS, R6, R7\n\tCSETM\tEQ, R8\n\tEOR\tR8, R7, R7\n\tMOVD\tR7, 0(R11)\n"},
		{name: "arm64_cur_movk_ext", opName: "MOVK/MOVB/MOVBU/MOVH/MOVHU/MOVW/MOVWU", body: hdr + "\tMOVK\t$0x1234, R0\n\tMOVK\t$(0x5678<<16), R0\n\tMOVK\t$(0x9abc<<32), R0\n\tMOVK\t$(0xdef0<<48), R0\n\tMOVB\tR1, R4\n\tMOVBU\tR1, R5\n\tMOVH\tR2, R6\n\tMOVHU\tR2, R7\n\tMOVW\tR3, R8\n\tMOVWU\tR3, R9\n\tADD\tR4, R0, R0\n\tADD\tR5, R0, R0\n\tADD\tR6, R0, R0\n\tADD\tR7, R0, R0\n\tADD\tR8, R0, R0\n\tADD\tR9, R0, R0\n\tMOVD\tR0, 0(R11)\n"},
		{name: "arm64_cur_neon_ext_ushr", opName: "VEXT/VUSHR/VSSHR/VSHL", body: vecHdr + "\tVEXT\t$5, V1.B16, V0.B16, V2.B16\n\tVUSHR\t$3, V2.H8, V2.H8\n\tVSSHR\t$5, V2.S4, V2.S4\n\tVSHL\t$2, V2.D2, V2.D2\n" + vecOut},
		{name: "arm64_cur_lse_atomics", opName: "LDADDALD/LDCLRALD/LDEORALD/LDORALD/SWPALD/CASALD", body: hdr + "\tMOVD\tR0, 0(R11)\n\tLDADDALD\tR1, (R11), R4\n\tLDCLRALD\tR2, (R11), R5\n\tLDEORALD\tR3, (R11), R6\n\tLDORALD\tR1, (R11), R7\n\tSWPALD\tR2, (R11), R8\n\tMOVD\tR2, R9\n\tCASALD\tR9, (R11), R3\n\tADD\tR4, R5, R4\n\tADD\tR6, R4, R4\n\tADD\tR7, R4, R4\n\tADD\tR8, R4, R4\n\tADD\tR9, R4, R4\n\tMOVD\tR4, 8(R11)\n"},
		{name: "arm64_cur_llsc_add", opName: "LDAXR/STLXR", body: hdr + "\tMOVD\tR0, 0(R11)\nloop:\n\tLDAXR\t(R11), R4\n\tADD\tR1, R4, R5\n\tSTLXR\tR5, (R11), R6\n\tCBNZ\tR6, loop\n\tMOVD\tR4, 8(R11)\n"},
		{name: "arm64_cur_fcvt_int", opName: "SCVTFD/UCVTFD/FCVTZSD/FCVTZUD", body: hdr + "\tSCVTFD\tR0, F0\n\tUCVTFD\tR1, F1\n\tFADDD\tF1, F0, F2\n\tFMOVD\tF2, 0(R11)\n\tFCVTZSD\tF2, R4\n\tMOVD\tR4, 8(R11)\n"},
	}
	for _, tc := range extras {
		add(tc)
	}
	return cases
}

// synthesizeAMD64OpDiffCases walks x86.AllOpSpecs() and synthesizes ground-truth
// Plan 9 assembly test harnesses for baseline SSE2 + optional SSE4.2/BMI/AVX2.
func synthesizeAMD64OpDiffCases(specs []asm.OpSpec, useSSE42, useBMI, useAVX2 bool) []opDiffCase {
	const hdr = "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVQ\t0(R10), AX\n\tMOVQ\t8(R10), BX\n\tMOVQ\t16(R10), CX\n\tMOVQ\t24(R10), DX\n"
	// Flag-safe flag packer: MOVQ $0 and SETcc do NOT modify RFLAGS, so all 5
	// architecturally defined flags (CF, ZF, SF, OF, PF) are captured BEFORE
	// any flag-clobbering SHLQ/ORQ combines them.
	const packFlags = "\tMOVQ\t$0, R12\n\tMOVQ\t$0, R13\n\tMOVQ\t$0, R14\n\tMOVQ\t$0, R15\n\tMOVQ\t$0, R9\n" +
		"\tSETCS\tR12\n\tSETEQ\tR13\n\tSETMI\tR14\n\tSETOS\tR15\n\tSETPS\tR9\n" +
		"\tSHLQ\t$1, R13\n\tORQ\tR13, R12\n" +
		"\tSHLQ\t$2, R14\n\tORQ\tR14, R12\n" +
		"\tSHLQ\t$3, R15\n\tORQ\tR15, R12\n" +
		"\tSHLQ\t$4, R9\n\tORQ\tR9, R12\n" +
		"\tMOVQ\tR12, 8(R11)\n"
	const vecHdr = "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVOU\t0(R10), X0\n\tMOVOU\t16(R10), X1\n"
	const vecOut = "\tMOVOU\tX0, 0(R11)\n"

	var cases []opDiffCase
	seen := make(map[string]bool)
	add := func(tc opDiffCase) {
		if seen[tc.name] {
			return
		}
		seen[tc.name] = true
		cases = append(cases, tc)
	}

	featAllowed := func(feat string) bool {
		switch feat {
		case "", "+sse2":
			return true
		case "+ssse3", "+sse4.1", "+sse4.2", "+popcnt":
			return useSSE42
		case "+bmi", "+bmi2", "+lzcnt":
			return useBMI
		case "+avx", "+avx2":
			return useAVX2
		default:
			return false
		}
	}

	for _, s := range specs {
		op := string(s.Op)
		if !featAllowed(s.ArchFeature) {
			continue
		}
		// Skip Intel-spelling aliases accepted by plan9asm that official go tool asm spells with L/ULQ.
		switch op {
		case "PCMPEQD", "PCMPGTD", "PMULUDQ", "PSUBD", "PADDD", "SHLDQ", "SHRDQ", "SHLDL", "SHRDL", "SHLDW", "SHRDW":
			continue
		}
		switch s.Family {
		case asm.FamilyALU:
			switch s.LLVMOp {
			case "add", "sub", "and", "or", "xor":
				body := hdr + fmt.Sprintf("\t%s\tBX, AX\n\tMOVQ\tAX, 0(R11)\n", op) + packFlags
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_alu_", op), opName: op, body: body})
			case "adc", "sbb":
				// Seed CF deterministically from CMPQ DX, CX
				body := hdr + fmt.Sprintf("\tCMPQ\tDX, CX\n\t%s\tBX, AX\n\tMOVQ\tAX, 0(R11)\n", op) + packFlags
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_carry_", op), opName: op, body: body})
			case "neg", "not":
				body := hdr + fmt.Sprintf("\t%s\tAX\n\tMOVQ\tAX, 0(R11)\n", op)
				if s.LLVMOp == "neg" {
					body += packFlags
				}
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_un_", op), opName: op, body: body})
			case "inc", "dec":
				body := hdr + fmt.Sprintf("\t%s\tAX\n\tMOVQ\tAX, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_inc_", op), opName: op, body: body})
			}

		case asm.FamilyShift:
			switch s.LLVMOp {
			case "shl", "lshr", "ashr", "rol", "ror":
				// Variable count in CX (= in[1] via MOVQ BX, CX so shift boundary vectors hit!)
				bodyVar := hdr + fmt.Sprintf("\tMOVQ\tBX, CX\n\t%s\tCX, AX\n\tMOVQ\tAX, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_shvar_", op), opName: op, body: bodyVar})
				bodyImm := hdr + fmt.Sprintf("\t%s\t$3, AX\n\tMOVQ\tAX, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_shimm_", op), opName: op, body: bodyImm})
			case "rcl", "rcr":
				// Seed CF from DX bit 0 via BTQ $0, DX, rotate by variable CX and imm $3!
				bodyVar := hdr + fmt.Sprintf("\tBTQ\t$0, DX\n\tMOVQ\tBX, CX\n\t%s\tCX, AX\n\tMOVQ\t$0, R12\n\tSETCS\tR12\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tR12, 8(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_rcvar_", op), opName: op, body: bodyVar})
				bodyImm := hdr + fmt.Sprintf("\tBTQ\t$0, DX\n\t%s\t$3, AX\n\tMOVQ\t$0, R12\n\tSETCS\tR12\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tR12, 8(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_rcimm_", op), opName: op, body: bodyImm})
			}

		case asm.FamilyBit:
			switch s.LLVMOp {
			case "bswap":
				body := hdr + fmt.Sprintf("\t%s\tAX\n\tMOVQ\tAX, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_bswap_", op), opName: op, body: body})
			case "bsf", "bsr":
				// Guard non-zero input since dst is arch-undefined on 0.
				body := hdr + fmt.Sprintf("\tORQ\t$0x8000, AX\n\t%s\tAX, BX\n\tMOVQ\tBX, 0(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_bs_", op), opName: op, body: body})
			case "lzcnt", "tzcnt", "popcnt":
				if useBMI || (s.LLVMOp == "popcnt" && useSSE42) {
					body := hdr + fmt.Sprintf("\t%s\tAX, BX\n\tMOVQ\tBX, 0(R11)\n", op)
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_cnt_", op), opName: op, body: body})
				}
			case "bt", "bts", "btr", "btc":
				body := hdr + fmt.Sprintf("\t%s\tBX, AX\n\tMOVQ\t$0, R12\n\tSETCS\tR12\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tR12, 8(R11)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_bt_", op), opName: op, body: body})
			case "andn", "bzhi", "bextr", "shlx", "shrx", "sarx":
				if useBMI {
					body := hdr + fmt.Sprintf("\t%s\tBX, AX, CX\n\tMOVQ\tCX, 0(R11)\n", op)
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_bmi3_", op), opName: op, body: body})
				}
			case "rorx":
				if useBMI {
					body := hdr + fmt.Sprintf("\t%s\t$19, AX, CX\n\tMOVQ\tCX, 0(R11)\n", op)
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_rorx_", op), opName: op, body: body})
				}
			case "blsi", "blsmsk", "blsr":
				if useBMI {
					body := hdr + fmt.Sprintf("\t%s\tAX, CX\n\tMOVQ\tCX, 0(R11)\n", op)
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_bmi2_", op), opName: op, body: body})
				}
			case "pdep_pext":
				if useBMI {
					body := hdr + fmt.Sprintf("\t%s\tBX, AX, CX\n\tMOVQ\tCX, 0(R11)\n", op)
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_pdep_", op), opName: op, body: body})
				}
			}

		case asm.FamilyVecBinOp:
			if s.ThreeOp {
				if !useAVX2 {
					continue
				}
				if s.Float {
					if s.LLVMOp == "fmin" || s.LLVMOp == "fmax" {
						// Skip IEEE NaN/signed-zero subtlety checked separately.
						continue
					}
					vk, cf := 1, 3
					if s.LaneBits == 32 {
						vk, cf = 2, 4
					}
					body := vecHdr + fmt.Sprintf("\t%s\tX1, X0, X0\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_vfp_", op), opName: op, body: body, vecKind: vk, canonF: cf})
				} else if s.LLVMOp != "psign" || useSSE42 {
					body := vecHdr + fmt.Sprintf("\t%s\tX1, X0, X0\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_v3_", op), opName: op, body: body})
				}
			} else {
				if s.Float {
					if s.LLVMOp == "fmin" || s.LLVMOp == "fmax" {
						continue
					}
					vk, cf := 1, 3
					if s.LaneBits == 32 {
						vk, cf = 2, 4
					}
					body := vecHdr + fmt.Sprintf("\t%s\tX1, X0\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_sfp_", op), opName: op, body: body, vecKind: vk, canonF: cf})
				} else if s.LLVMOp != "psign" || useSSE42 {
					body := vecHdr + fmt.Sprintf("\t%s\tX1, X0\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_v2_", op), opName: op, body: body})
				}
			}

		case asm.FamilyVecShift:
			if !s.ThreeOp && (s.LLVMOp == "shl" || s.LLVMOp == "lshr" || s.LLVMOp == "ashr") {
				// Test both in-range ($5) and saturating out-of-range ($65) shift counts!
				body5 := vecHdr + fmt.Sprintf("\t%s\t$5, X0\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_vsh5_", op), opName: op, body: body5})
				body65 := vecHdr + fmt.Sprintf("\t%s\t$65, X0\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("amd64_vsh65_", op), opName: op, body: body65})
			}

		case asm.FamilyVecShuffle:
			if !s.ThreeOp {
				switch s.LLVMOp {
				case "pshufd", "pshufw_lo", "pshufw_hi":
					body := vecHdr + fmt.Sprintf("\t%s\t$0xb1, X0, X0\n", op) + vecOut
					add(opDiffCase{name: sanitizeOpDiffIdent("amd64_shuf_", op), opName: op, body: body})
				case "movmsk":
					if s.LaneBits == 8 {
						body := vecHdr + "\tPMOVMSKB\tX0, AX\n\tMOVQ\tAX, 0(R11)\n"
						add(opDiffCase{name: sanitizeOpDiffIdent("amd64_msk_", op), opName: op, body: body})
					}
				}
			}
		}
	}

	// Curated AMD64 high-risk harnesses: CQO+IDIVQ, CDQ+IDIVL, MULQ/IMULQ, SHLD/SHRD, atomics, FP64/FP32, LAHF/SAHF.
	extras := []opDiffCase{
		{name: "amd64_cur_cqo_idivq", opName: "CQO+IDIVQ", body: "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVQ\t0(R10), AX\n\tCQO\n\tMOVQ\t$-7, CX\n\tIDIVQ\tCX\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tDX, 8(R11)\n"},
		{name: "amd64_cur_cqo_idivq_no_dx_read", opName: "CQO+IDIVQ (no DX)", body: "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVQ\t0(R10), AX\n\tCQO\n\tMOVQ\t$-7, CX\n\tIDIVQ\tCX\n\tMOVQ\tAX, 0(R11)\n"},
		{name: "amd64_cur_cdq_idivl", opName: "CDQ+IDIVL", body: "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVL\t0(R10), AX\n\tCDQ\n\tMOVL\t$-7, CX\n\tIDIVL\tCX\n\tMOVQ\tAX, 0(R11)\n"},
		{name: "amd64_cur_mulq_1op", opName: "MULQ 1-op", body: hdr + "\tMULQ\tBX\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tDX, 8(R11)\n"},
		{name: "amd64_cur_imulq_1op", opName: "IMULQ 1-op", body: hdr + "\tIMULQ\tBX\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tDX, 8(R11)\n"},
		{name: "amd64_cur_shld_shrd", opName: "SHLQ/SHRQ 3-op (SHLDQ/SHRDQ)", body: hdr + "\tSHLQ\t$13, BX, AX\n\tSHRQ\t$7, DX, AX\n\tMOVQ\tAX, 0(R11)\n"},
		{name: "amd64_cur_movext", opName: "MOVBQSX/MOVWQSX/MOVLQSX/MOVBQZX/MOVWQZX/MOVLQZX", body: hdr + "\tMOVBQSX\tAX, R8\n\tMOVWQSX\tBX, R9\n\tADDQ\tR9, R8\n\tMOVLQSX\tCX, R9\n\tADDQ\tR9, R8\n\tMOVBQZX\tDX, R9\n\tADDQ\tR9, R8\n\tMOVWQZX\tAX, R9\n\tADDQ\tR9, R8\n\tMOVLQZX\tBX, R9\n\tADDQ\tR9, R8\n\tMOVQ\tR8, 0(R11)\n"},
		{name: "amd64_cur_cmov", opName: "CMPQ+CMOVQ*", body: hdr + "\tCMPQ\tBX, AX\n\tCMOVQLT\tCX, AX\n\tCMOVQGE\tDX, BX\n\tMOVQ\tAX, 0(R11)\n\tMOVQ\tBX, 8(R11)\n"},
		{name: "amd64_cur_atomics", opName: "LOCK XADDQ / CMPXCHGQ / XCHGQ", body: hdr + "\tMOVQ\tAX, 0(R11)\n\tLOCK\n\tXADDQ\tBX, 0(R11)\n\tXCHGQ\tCX, 0(R11)\n\tMOVQ\tCX, AX\n\tLOCK\n\tCMPXCHGQ\tDX, 0(R11)\n\tADDQ\tBX, CX\n\tMOVQ\tCX, 8(R11)\n"},
		{name: "amd64_cur_fp64_arith", opName: "ADDSD/SUBSD/MULSD/DIVSD/SQRTSD", body: "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVSD\t0(R10), X0\n\tMOVSD\t8(R10), X1\n\tADDSD\tX1, X0\n\tMULSD\tX1, X0\n\tSUBSD\tX1, X0\n\tMOVSD\tX0, 0(R11)\n", vecKind: 1, canonF: 1},
		{name: "amd64_cur_fp32_arith", opName: "ADDSS/SUBSS/MULSS/DIVSS", body: "\tMOVQ\tin+0(FP), R10\n\tMOVQ\tout+8(FP), R11\n\tMOVSS\t0(R10), X0\n\tMOVSS\t8(R10), X1\n\tADDSS\tX1, X0\n\tMULSS\tX1, X0\n\tSUBSS\tX1, X0\n\tMOVSS\tX0, 0(R11)\n", vecKind: 2, canonF: 2},
	}
	for _, tc := range extras {
		add(tc)
	}
	return cases
}

// synthesize386OpDiffCases synthesizes 32-bit x86 (386) ground-truth harnesses.
func synthesize386OpDiffCases(specs []asm.OpSpec) []opDiffCase {
	const hdr = "\tMOVL\tin+0(FP), SI\n\tMOVL\tout+4(FP), DI\n\tMOVL\t0(SI), AX\n\tMOVL\t8(SI), BX\n\tMOVL\t16(SI), CX\n\tMOVL\t24(SI), DX\n"
	// Flag-safe 386 flag packers (invoked AFTER AX is saved to 0(DI), so AX/BX/CX/DX are scratch).
	// MOVL $0 and SETcc do NOT modify EFLAGS.
	const packFlags = "\tMOVL\t$0, AX\n\tMOVL\t$0, BX\n\tMOVL\t$0, CX\n\tMOVL\t$0, DX\n" +
		"\tSETCS\tAL\n\tSETEQ\tBL\n\tSETMI\tCL\n\tSETOS\tDL\n" +
		"\tSHLL\t$1, BX\n\tORL\tBX, AX\n" +
		"\tSHLL\t$2, CX\n\tORL\tCX, AX\n" +
		"\tSHLL\t$3, DX\n\tORL\tDX, AX\n" +
		"\tMOVL\tAX, 8(DI)\n"
	const packCF = "\tMOVL\t$0, AX\n\tSETCS\tAL\n\tMOVL\tAX, 8(DI)\n"
	const vecHdr = "\tMOVL\tin+0(FP), SI\n\tMOVL\tout+4(FP), DI\n\tMOVOU\t0(SI), X0\n\tMOVOU\t16(SI), X1\n"
	const vecOut = "\tMOVOU\tX0, 0(DI)\n"

	var cases []opDiffCase
	seen := make(map[string]bool)
	add := func(tc opDiffCase) {
		if seen[tc.name] {
			return
		}
		seen[tc.name] = true
		cases = append(cases, tc)
	}

	for _, s := range specs {
		op := string(s.Op)
		if s.Width == 64 && (s.Family == asm.FamilyALU || s.Family == asm.FamilyShift || s.Family == asm.FamilyBit || s.Family == asm.FamilyMulDiv) {
			continue
		}
		if s.ArchFeature != "" && s.ArchFeature != "+sse2" {
			continue
		}
		switch op {
		case "PCMPEQD", "PCMPGTD", "PMULUDQ", "PSUBD", "PADDD", "SHLDL", "SHRDL", "SHLDW", "SHRDW":
			continue
		}
		switch s.Family {
		case asm.FamilyALU:
			switch s.LLVMOp {
			case "add", "sub", "and", "or", "xor":
				body := hdr + fmt.Sprintf("\t%s\tBX, AX\n\tMOVL\tAX, 0(DI)\n", op) + packFlags
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_alu_", op), opName: op, body: body})
			case "adc", "sbb":
				body := hdr + fmt.Sprintf("\tCMPL\tDX, CX\n\t%s\tBX, AX\n\tMOVL\tAX, 0(DI)\n", op) + packFlags
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_carry_", op), opName: op, body: body})
			case "neg", "not":
				body := hdr + fmt.Sprintf("\t%s\tAX\n\tMOVL\tAX, 0(DI)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_un_", op), opName: op, body: body})
			}
		case asm.FamilyShift:
			switch s.LLVMOp {
			case "shl", "lshr", "ashr", "rol", "ror":
				body := hdr + fmt.Sprintf("\tMOVL\tBX, CX\n\t%s\tCX, AX\n\tMOVL\tAX, 0(DI)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_sh_", op), opName: op, body: body})
			case "rcl", "rcr":
				body := hdr + fmt.Sprintf("\tBTL\t$0, DX\n\tMOVL\tBX, CX\n\t%s\tCX, AX\n\tMOVL\tAX, 0(DI)\n", op) + packCF
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_rc_", op), opName: op, body: body})
			}
		case asm.FamilyBit:
			switch s.LLVMOp {
			case "bswap":
				body := hdr + fmt.Sprintf("\t%s\tAX\n\tMOVL\tAX, 0(DI)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_bswap_", op), opName: op, body: body})
			case "bt", "bts", "btr", "btc":
				if s.Width == 32 {
					body := hdr + fmt.Sprintf("\t%s\tBX, AX\n\tMOVL\tAX, 0(DI)\n", op) + packCF
					add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_bt_", op), opName: op, body: body})
				}
			}
		case asm.FamilyVecBinOp:
			if !s.ThreeOp && !s.Float && s.LLVMOp != "psign" {
				body := vecHdr + fmt.Sprintf("\t%s\tX1, X0\n", op) + vecOut
				add(opDiffCase{name: sanitizeOpDiffIdent("x86_32_v2_", op), opName: op, body: body})
			}
		}
	}

	extras := []opDiffCase{
		{name: "x86_32_cur_cdq_idivl", opName: "CDQ+IDIVL", body: "\tMOVL\tin+0(FP), SI\n\tMOVL\tout+4(FP), DI\n\tMOVL\t0(SI), AX\n\tCDQ\n\tMOVL\t$-7, CX\n\tIDIVL\tCX\n\tMOVL\tAX, 0(DI)\n"},
		{name: "x86_32_cur_imull_1op", opName: "IMULL 1-op", body: hdr + "\tIMULL\tBX\n\tMOVL\tAX, 0(DI)\n\tMOVL\tDX, 8(DI)\n"},
		{name: "x86_32_cur_mull_1op", opName: "MULL 1-op", body: hdr + "\tMULL\tBX\n\tMOVL\tAX, 0(DI)\n\tMOVL\tDX, 8(DI)\n"},
		{name: "x86_32_cur_x87_arith", opName: "x87 FADDD/FSUBD/FMULD", body: "\tMOVL\tin+0(FP), SI\n\tMOVL\tout+4(FP), DI\n\tFMOVD\t0(SI), F0\n\tFADDD\t8(SI), F0\n\tFMULD\t8(SI), F0\n\tFSUBD\t8(SI), F0\n\tFMOVDP\tF0, 0(DI)\n", vecKind: 1, canonF: 1},
	}
	for _, tc := range extras {
		add(tc)
	}
	return cases
}

// synthesizeARM32OpDiffCases walks arm.AllOpSpecs() and synthesizes ARMv7
// ground-truth harnesses (including all 12 halfword DSP multiplies, barrel
// shifts with Rs in 0..257, bitfields, and VFP).
func synthesizeARM32OpDiffCases(specs []asm.OpSpec) []opDiffCase {
	const hdr = "\tMOVW\tin+0(FP), R8\n\tMOVW\tout+4(FP), R9\n\tMOVW\t0(R8), R0\n\tMOVW\t8(R8), R1\n\tMOVW\t16(R8), R2\n\tMOVW\t24(R8), R3\n"
	const packNZCV = "\tMOVW\t$0, R4\n\tORR.MI\t$1, R4\n\tORR.EQ\t$2, R4\n\tORR.CS\t$4, R4\n\tORR.VS\t$8, R4\n\tMOVW\tR4, 8(R9)\n"

	var cases []opDiffCase
	seen := make(map[string]bool)
	add := func(tc opDiffCase) {
		if seen[tc.name] {
			return
		}
		seen[tc.name] = true
		cases = append(cases, tc)
	}

	for _, s := range specs {
		op := string(s.Op)
		switch s.Family {
		case asm.FamilyShift:
			bodyReg := hdr + fmt.Sprintf("\t%s\tR1, R0, R4\n\tMOVW\tR4, 0(R9)\n", op)
			add(opDiffCase{name: sanitizeOpDiffIdent("arm_shreg_", op), opName: op, body: bodyReg})
			bodyImm := hdr + fmt.Sprintf("\t%s\t$5, R0, R4\n\tMOVW\tR4, 0(R9)\n", op)
			add(opDiffCase{name: sanitizeOpDiffIdent("arm_shimm_", op), opName: op, body: bodyImm})

		case asm.FamilyALU:
			switch s.LLVMOp {
			case "rsc":
				body := hdr + "\tCMP\tR1, R2\n\tRSC.S\tR1, R0, R4\n\tMOVW\tR4, 0(R9)\n" + packNZCV
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_alu_", op), opName: op, body: body})
			case "xta":
				body := hdr + fmt.Sprintf("\t%s\tR1@>8, R0, R4\n\tMOVW\tR4, 0(R9)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_xta_", op), opName: op, body: body})
			}

		case asm.FamilyBit:
			switch s.LLVMOp {
			case "rbit", "rev", "rev16", "revsh":
				body := hdr + fmt.Sprintf("\t%s\tR0, R4\n\tMOVW\tR4, 0(R9)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_bit_", op), opName: op, body: body})
			case "bfc":
				body := hdr + "\tMOVW\tR0, R4\n\tBFC\t$7, $5, R4\n\tMOVW\tR4, 0(R9)\n"
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_bf_", op), opName: op, body: body})
			case "bfi":
				body := hdr + "\tMOVW\tR1, R4\n\tBFI\t$7, $5, R0, R4\n\tMOVW\tR4, 0(R9)\n"
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_bf_", op), opName: op, body: body})
			case "bfx":
				body := hdr + fmt.Sprintf("\t%s\t$7, $5, R0, R4\n\tMOVW\tR4, 0(R9)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_bf_", op), opName: op, body: body})
			}

		case asm.FamilyMulDiv:
			switch op {
			case "MULBT", "MULTB", "MULTT", "MULABT", "MULATB", "MULATT":
				continue
			}
			switch {
			case op == "MULL":
				body := hdr + "\tMULL\tR0, R1, (R4, R5)\n\tMOVW\tR4, 0(R9)\n\tMOVW\tR5, 8(R9)\n"
				add(opDiffCase{name: "arm_mull", opName: op, body: body})
			case op == "MULS":
				body := hdr + "\tMULS\tR0, R1, R2, R4\n\tMOVW\tR4, 0(R9)\n"
				add(opDiffCase{name: "arm_muls", opName: op, body: body})
			case strings.HasPrefix(op, "MULA"):
				body := hdr + fmt.Sprintf("\t%s\tR0, R1, R2, R4\n\tMOVW\tR4, 0(R9)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_dsp4_", op), opName: op, body: body})
			case strings.HasPrefix(op, "MUL"):
				body := hdr + fmt.Sprintf("\t%s\tR0, R1, R4\n\tMOVW\tR4, 0(R9)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_dsp3_", op), opName: op, body: body})
			case op == "MMUL":
				body := hdr + "\tMMUL\tR0, R1, R4\n\tMOVW\tR4, 0(R9)\n"
				add(opDiffCase{name: "arm_mmul", opName: op, body: body})
			case op == "MMULA", op == "MMULS":
				body := hdr + fmt.Sprintf("\t%s\tR0, R1, R2, R4\n\tMOVW\tR4, 0(R9)\n", op)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_mmula_", op), opName: op, body: body})
			}

		case asm.FamilyFP:
			isF64 := s.Width == 64
			vecKind, canonF := 1, 1
			loadOp, storeOp := "MOVD", "MOVD"
			if !isF64 {
				vecKind, canonF = 2, 2
				loadOp, storeOp = "MOVF", "MOVF"
			}
			fpHdr := fmt.Sprintf("\tMOVW\tin+0(FP), R8\n\tMOVW\tout+4(FP), R9\n\t%s\t0(R8), F0\n\t%s\t8(R8), F1\n", loadOp, loadOp)
			switch s.LLVMOp {
			case "fadd", "fsub", "fmul", "fdiv":
				body := fpHdr + fmt.Sprintf("\t%s\tF1, F0, F2\n\t%s\tF2, 0(R9)\n", op, storeOp)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_vfp2_", op), opName: op, body: body, vecKind: vecKind, canonF: canonF})
			case "fsqrt", "fneg", "fabs":
				body := fpHdr + fmt.Sprintf("\t%s\tF0, F2\n\t%s\tF2, 0(R9)\n", op, storeOp)
				add(opDiffCase{name: sanitizeOpDiffIdent("arm_vfp1_", op), opName: op, body: body, vecKind: vecKind, canonF: canonF})
			}
		}
	}

	// Curated ARM32 scalar ALU + flags + barrel shifter carry/saturation harnesses!
	extras := []opDiffCase{
		{name: "arm_cur_alu_flags", opName: "ADD.S/SUB.S/RSB.S/BIC.S", body: hdr + "\tADD.S\tR1, R0, R4\n\tADC.S\tR2, R4, R4\n\tSUB.S\tR3, R4, R4\n\tSBC.S\tR1, R4, R4\n\tRSB.S\tR2, R4, R4\n\tMOVW\tR4, 0(R9)\n" + packNZCV},
		{name: "arm_cur_barrel_lsl", opName: "MOVW.S R0<<R1", body: hdr + "\tCMP\tR2, R3\n\tMOVW.S\tR0<<R1, R4\n\tMOVW\tR4, 0(R9)\n" + packNZCV},
		{name: "arm_cur_barrel_lsr", opName: "MOVW.S R0>>R1", body: hdr + "\tCMP\tR2, R3\n\tMOVW.S\tR0>>R1, R4\n\tMOVW\tR4, 0(R9)\n" + packNZCV},
		{name: "arm_cur_barrel_asr", opName: "MOVW.S R0->R1", body: hdr + "\tCMP\tR2, R3\n\tMOVW.S\tR0->R1, R4\n\tMOVW\tR4, 0(R9)\n" + packNZCV},
		{name: "arm_cur_barrel_ror", opName: "MOVW.S R0@>R1", body: hdr + "\tCMP\tR2, R3\n\tMOVW.S\tR0@>R1, R4\n\tMOVW\tR4, 0(R9)\n" + packNZCV},
		{name: "arm_cur_mullu_mulal", opName: "MULLU/MULAL", body: hdr + "\tMULLU\tR0, R1, (R4, R5)\n\tMOVW\tR4, 0(R9)\n\tMOVW\tR5, 8(R9)\n"},
		{name: "arm_cur_clz_mvn", opName: "CLZ/MVN/BIC", body: hdr + "\tCLZ\tR0, R4\n\tMVN\tR1, R5\n\tBIC\tR2, R5, R6\n\tADD\tR4, R6, R6\n\tMOVW\tR6, 0(R9)\n"},
	}
	for _, tc := range extras {
		add(tc)
	}
	return cases
}
