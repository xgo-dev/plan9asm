package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestARM64SVEFP8AndCryptoTuples(t *testing.T) {
	tests := newSVERuntimeCases()
	const all = "MOVD $256, R8\nPWHILELO R8, ZR, P7.B\n"
	regs := []int{0, 1, 2, 3, 4, 5, 6, 7, 23, 31}
	var setup strings.Builder
	setup.WriteString(all)
	for _, reg := range regs {
		fmt.Fprintf(&setup, "ZLD1B (VL*0)(R0), P7.Z, [Z%d.B]\nADDVL $1, R0, R0\n", reg)
	}
	seed := setup.String()
	for _, op := range []string{"ZAESD", "ZAESDIMC", "ZAESE", "ZAESEMC"} {
		for _, count := range []int{2, 4} {
			tuple := fmt.Sprintf("[Z0.B-Z%d.B]", count-1)
			for i, key := range []int{0, 1, 7, 31} {
				body := seed + fmt.Sprintf("%s Z%d.Q[%d], %s, %s", op, key, i, tuple, tuple)
				for j := 0; j < count; j++ {
					body += fmt.Sprintf("\nZST1B [Z%d.B], P7, (VL*%d)(R1)", j, j)
				}
				tests.add(fmt.Sprintf("%sX%dKey%d", op, count, i), body)
			}
		}
	}
	for _, op := range []string{"ZPMULL", "ZPMLAL"} {
		for i, pair := range [][2]int{{0, 7}, {7, 1}, {23, 31}, {0, 1}} {
			tests.add(fmt.Sprintf("%s%d", op, i), seed+
				fmt.Sprintf("%s Z%d.D, Z%d.D, [Z0.Q-Z1.Q]", op, pair[0], pair[1])+
				"\nZST1B [Z0.B], P7, (VL*0)(R1)\nZST1B [Z1.B], P7, (VL*1)(R1)")
		}
	}
	addFP8 := func(name, op string, dst int) {
		for _, state := range []int{0, 1, 8, 9} {
			body := seed + fmt.Sprintf("MSR ZR, FPSR\nMOVD $%d, R9\n", state)
			end := op + fmt.Sprintf("\nMRS FPSR, R9\nMOVD R9, 256(R1)\nZST1B [Z%d.B], P7, (VL*0)(R1)", dst)
			restore := "\nMOVD $0, R9\n"
			// Go's assembler accepts the FP8 instructions, while the raw
			// system-register encoding lets the oracle set FPMR as well.
			tests.addCaseWithOracle(sveRuntimeCase{name: fmt.Sprintf("%sFP%d", name, state), guardBytes: -1},
				body+"MSR R9, S3_3_C4_C4_2\n"+end+restore+"MSR R9, S3_3_C4_C4_2",
				body+"WORD $0xd51b4449\n"+end+restore+"WORD $0xd51b4449")
		}
	}
	for _, op := range []string{"ZF1CVT", "ZF2CVT", "ZF1CVTLT", "ZF2CVTLT", "ZBF1CVT", "ZBF2CVT", "ZBF1CVTLT", "ZBF2CVTLT"} {
		for _, dst := range []int{0, 1} {
			addFP8(fmt.Sprintf("%sZ%d", op, dst), fmt.Sprintf("%s Z0.B, Z%d.H", op, dst), dst)
		}
	}
	for _, op := range []string{"ZFCVTN", "ZBFCVTN", "ZFCVTNB", "ZFCVTNT"} {
		width := 'H'
		if strings.HasSuffix(op, "NB") || strings.HasSuffix(op, "NT") {
			width = 'S'
		}
		for _, dst := range []int{0, 1, 7} {
			addFP8(fmt.Sprintf("%sZ%d", op, dst), fmt.Sprintf("%s [Z0.%c-Z1.%c], Z%d.B", op, width, width, dst), dst)
		}
	}
	for _, op := range []string{"ZFDOT", "ZFMLALB", "ZFMLALT", "ZFMLALLBB", "ZFMLALLBT", "ZFMLALLTB", "ZFMLALLTT", "ZFMMLA"} {
		for _, width := range "HS" {
			if (op == "ZFMLALB" || op == "ZFMLALT") && width != 'H' || strings.HasPrefix(op, "ZFMLALL") && width != 'S' {
				continue
			}
			operands := []string{"Z7.B, Z23.B", "Z7.B, Z0.B"}
			if op != "ZFMMLA" {
				maxLane := 15
				if op == "ZFDOT" {
					maxLane = 3
					if width == 'H' {
						maxLane = 7
					}
				}
				operands = append(operands, "Z7.B[0], Z23.B", "Z6.B[3], Z7.B",
					fmt.Sprintf("Z7.B[%d], Z0.B", maxLane))
			}
			for i, args := range operands {
				addFP8(fmt.Sprintf("%s%c%d", op, width, i), fmt.Sprintf("%s %s, Z0.%c", op, args, width), 0)
			}
		}
	}
	tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P2_QEMU"))
}
