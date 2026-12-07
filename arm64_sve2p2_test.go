package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestARM64SVE2p2RoundExpandAndLookup(t *testing.T) {
	tests := newSVERuntimeCases()
	const all = "MOVD $256, R8\nPWHILELO R8, ZR, P7.B\n"
	const load = all + "ZLD1B (VL*0)(R0), P7.Z, [Z0.B]\nZLD1B (VL*1)(R0), P7.Z, [Z1.B]\n"
	const pred = "PLDR (VL*2)(R0), P4\n"
	const output = "\nZST1B [Z1.B], P7, (VL*0)(R1)"
	for _, op := range []string{"ZFRINT32X", "ZFRINT32Z", "ZFRINT64X", "ZFRINT64Z"} {
		for _, width := range "SD" {
			for _, mode := range "MZ" {
				for fpcr := 0; fpcr < 4; fpcr++ {
					name := fmt.Sprintf("%s%c%c%d", op, width, mode, fpcr)
					body := load + pred + fmt.Sprintf(
						"MOVD $%d, R9\nMSR R9, FPCR\nMSR ZR, FPSR\n%s Z0.%c, P4.%c, Z1.%c\n"+
							"MRS FPSR, R9\nMOVD R9, 256(R1)\nMSR ZR, FPCR",
						fpcr<<22, op, width, mode, width)
					tests.add(name, body+output)
				}
			}
		}
	}
	for _, width := range "BHSD" {
		for i, mask := range []string{pred, "PPFALSE P4.B\n", "PWHILELO R8, ZR, P4.B\n"} {
			tests.add(fmt.Sprintf("expand%c%d", width, i),
				load+mask+fmt.Sprintf("ZEXPAND Z0.%c, P4, Z1.%c", width, width)+output)
		}
	}
	for _, opcode := range []string{"PFIRSTP", "PLASTP"} {
		for _, width := range "BHSD" {
			for i, control := range []string{"PLDR (VL*1)(R0), P14", "PPFALSE P14.B", "PWHILELO R8, ZR, P14.B"} {
				tests.add(fmt.Sprintf("%s%c%d", opcode, width, i), all+control+"\nPLDR (VL*0)(R0), P2\n"+
					fmt.Sprintf("%s P2.%c, P14, R9\nMOVD R9, (R1)", opcode, width))
			}
		}
	}
	for _, opcode := range []string{"ZFAMAX", "ZFAMIN"} {
		for _, width := range "HSD" {
			tests.add(fmt.Sprintf("%s%c", opcode, width), load+pred+
				fmt.Sprintf("%s Z0.%c, Z1.%c, P4.M, Z1.%c", opcode, width, width, width)+output)
		}
	}
	for i, form := range []string{
		"ZBFCVT Z0.S, P4.Z, Z1.H",
		"ZBFCVTNT Z0.S, P4.Z, Z1.H",
		"ZFCVTNT Z0.S, P4.Z, Z1.H",
		"ZFCVTNT Z0.D, P4.Z, Z1.S",
		"ZFCVTXNT Z0.D, P4.Z, Z1.S",
	} {
		for j, mask := range []string{pred, "PPFALSE P4.B\n"} {
			tests.add(fmt.Sprintf("zeroNarrow%d%d", i, j), load+mask+form+output)
		}
	}
	const tables = "ZLD1B (VL*2)(R0), P7.Z, [Z2.B]\n"
	for i, test := range []struct {
		op    string
		vq    int
		lanes int
	}{
		{"ZLUTI2 Z0[%d], [Z1.B], Z1.B", 1, 4},
		{"ZLUTI2 Z0[%d], [Z1.H], Z1.H", 1, 8},
		{"ZLUTI4 Z0[%d], [Z1.B], Z1.B", 1, 2},
		{"ZLUTI4 Z0[%d], [Z1.H], Z1.H", 2, 4},
		{"ZLUTI4 Z0[%d], [Z1.H, Z2.H], Z1.H", 1, 4},
	} {
		for lane := 0; lane < test.lanes; lane++ {
			tests.addCase(sveRuntimeCase{name: fmt.Sprintf("lookup%dLane%d", i, lane), guardBytes: -1, minVQ: test.vq},
				load+tables+fmt.Sprintf(test.op, lane)+output)
		}
	}
	tests.add("guardedLookup", load+"RDVL $1, R8\nCMP $32, R8\nBLO done\n"+
		"ZLUTI4 Z0[0], [Z1.H], Z1.H\ndone:"+output)
	ir := tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P2_QEMU"))
	optIR := runOptO2(t, ir)
	guard := extractLLVMFuncBody(t, optIR, "guardedLookup")
	helpers := extractLLVMOutlinedHelperBodies(t, optIR, guard)
	if !strings.Contains(guard, "br i1 ") || !strings.Contains(guard+"\n"+helpers, `asm sideeffect "luti4 `) {
		t.Fatal("optimized lowering lost the vector-length guard")
	}
}
