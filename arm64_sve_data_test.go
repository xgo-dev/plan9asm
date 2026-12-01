package plan9asm

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestARM64SVEDataFamilies(t *testing.T) {
	fixture, err := os.ReadFile("testdata/conformance/arm64/sve-data.txt")
	if err != nil {
		t.Fatal(err)
	}
	tests := newSVERuntimeCases()
	namedRegister := regexp.MustCompile(`\b([PVRZ])([0-9]+)`)
	for i, line := range strings.Split(string(fixture), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line, oracle, alternate := strings.Cut(line, " | ")
		if alternate {
			oracle = strings.ReplaceAll(oracle, "; ", "\n")
		} else {
			oracle = line
		}
		regs := namedRegister.FindAllStringSubmatch(line, -1)
		if len(regs) == 0 {
			t.Fatalf("missing operands in %q", line)
		}
		dst := regs[len(regs)-1]
		op := strings.Fields(line)[0]
		var seed strings.Builder
		seed.WriteString("MOVD $256, R27\nPWHILELO R27, ZR, P7.B\n")
		seen := map[string]bool{}
		var pred string
		offset := 0
		for _, reg := range regs {
			switch reg[1] {
			case "P":
				pred = reg[0]
			case "Z", "V":
				if key := "Z" + reg[2]; !seen[key] {
					fmt.Fprintf(&seed, "ZLD1B (VL*%d)(R0), P7.Z, [%s.B]\n", offset, key)
					offset++
					seen[key] = true
				}
			case "R":
				if reg[0] == "R0" || reg[0] == "R1" || reg[0] == "R27" {
					t.Fatalf("%q uses a register reserved by the oracle", line)
				}
				fmt.Fprintf(&seed, "MOVD $-1037, %s\n", reg[0])
			}
		}
		var observe string
		if dst[1] == "R" {
			observe = fmt.Sprintf("\nMOVD %s, (R1)", dst[0])
		} else {
			observe = fmt.Sprintf("\nPWHILELO R27, ZR, P7.B\nZST1B [Z%s.B], P7, (VL*0)(R1)", dst[2])
		}
		name := fmt.Sprintf("data%d%s", i, op)
		minVQ := 1
		if op == "ZFMMLA" && strings.HasSuffix(line, ".D") {
			minVQ = 2
		}
		if pred == "" {
			tests.addCaseWithOracle(sveRuntimeCase{name: name, guardBytes: -1, minVQ: minVQ}, seed.String()+line+observe, seed.String()+oracle+observe)
		} else {
			mask := seed.String() + fmt.Sprintf("PLDR (VL*0)(R0), %s\n", pred)
			tests.addCaseWithOracle(sveRuntimeCase{name: name, guardBytes: -1}, mask+line+observe, mask+oracle+observe)
			empty := seed.String() + fmt.Sprintf("PPFALSE %s.B\n", pred)
			tests.addCaseWithOracle(sveRuntimeCase{name: name + "Empty", guardBytes: -1}, empty+line+observe, empty+oracle+observe)
		}
	}
	addSVEPredicateSequenceCases(tests)
	addSVEMovePrefixCases(tests)
	tests.add("guardedDeadDoubleMatrix", "RDVL $1, R8\nCMP $32, R8\nBLO done\n"+
		"ZFMMLA Z7.D, Z6.D, Z23.D\ndone:\nMOVD $1, R2\nMOVB R2, (R1)")
	ir := tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
	optIR := runOptO2(t, ir)
	body := extractLLVMFuncBody(t, optIR, "guardedDeadDoubleMatrix")
	helpers := extractLLVMOutlinedHelperBodies(t, optIR, body)
	if !strings.Contains(body+"\n"+helpers, `asm sideeffect "fmmla `) || !strings.Contains(body, "br i1 ") {
		t.Fatal("optimization removed the potentially trapping FMMLA .D or its guard")
	}
}

func addSVEPredicateSequenceCases(tests *sveRuntimeCases) {
	const flags = "CSET MI, R4\nCSET EQ, R5\nCSET HS, R6\nCSET VS, R7\n" +
		"MOVB R4, 128(R1)\nMOVB R5, 129(R1)\nMOVB R6, 130(R1)\nMOVB R7, 131(R1)\n"
	for i, mask := range []string{"PLDR (VL*2)(R0), P1", "PPFALSE P1.B"} {
		tests.add(fmt.Sprintf("selectPredicate%d", i),
			"PLDR (VL*0)(R0), P4\nPLDR (VL*1)(R0), P2\n"+mask+
				"\nCMP R0, R0\nPSEL P4.B, P2.B, P1, P14.B\n"+flags+"PSTR P14, (VL*0)(R1)")
	}
	for _, op := range []string{"PPFIRST", "PPNEXT"} {
		for _, width := range "BHSD" {
			if op == "PPFIRST" && width != 'B' {
				continue
			}
			for i, setup := range []string{
				"PLDR (VL*0)(R0), P9\nPLDR (VL*1)(R0), P5\n",
				"PPFALSE P9.B\nPLDR (VL*0)(R0), P5\n",
				"PLDR (VL*0)(R0), P9\nPPFALSE P5.B\n",
			} {
				name := fmt.Sprintf("iter%s%c%d", op, width, i)
				tests.add(name, setup+fmt.Sprintf("%s P5.%c, P9, P5.%c\n", op, width, width)+flags+"PSTR P5, (VL*0)(R1)")
			}
		}
	}
	for _, op := range []string{"ZMATCH", "ZNMATCH"} {
		for _, width := range "BH" {
			for i, mask := range []string{"PLDR (VL*0)(R0), P2", "PPFALSE P2.B"} {
				seed := "MOVD $256, R8\nPWHILELO R8, ZR, P7.B\n" +
					"ZLD1B (VL*0)(R0), P7.Z, [Z0.B]\nZLD1B (VL*1)(R0), P7.Z, [Z1.B]\n"
				tests.add(fmt.Sprintf("match%s%c%d", op, width, i), seed+mask+
					fmt.Sprintf("\n%s Z0.%c, Z1.%c, P2.Z, P14.%c\n", op, width, width, width)+flags+"PSTR P14, (VL*0)(R1)")
			}
		}
	}
}

func addSVEMovePrefixCases(tests *sveRuntimeCases) {
	const seed = "MOVD $256, R8\nPWHILELO R8, ZR, P7.B\n" +
		"ZLD1B (VL*0)(R0), P7.Z, [Z0.B]\nZLD1B (VL*1)(R0), P7.Z, [Z1.B]\n" +
		"PLDR (VL*3)(R0), P4\n"
	const add = "\nZADD Z1.D, Z2.D, P4.M, Z2.D\nZST1B [Z2.B], P7, (VL*0)(R1)"
	tests.add("prefixCopyAdd", seed+"ZMOVPRFX Z0, Z2"+add)
	tests.add("prefixZeroAdd", seed+"ZMOVPRFX Z0.D, P4.Z, Z2.D"+add)
}

func TestARM64SVEDataFPEnvironment(t *testing.T) {
	for _, body := range []string{
		"ZFABD Z2.S, Z1.S, P0.M, Z1.S\nMRS FPSR, R4",
		"MSR R4, FPCR\nZFADDVS Z1.S, P0, V2",
		"ZFCVTZS Z1.S, P0.M, Z2.S\nMRS S3_3_C4_C4_1, R4",
	} {
		f, err := Parse(ArchARM64, "TEXT ·check(SB),4,$0-0\n"+body+"\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		_, err = Translate(f, Options{Goarch: "arm64", TargetTriple: "aarch64-unknown-linux-gnu",
			Sigs:       map[string]FuncSig{"check": {Name: "check", Ret: Void}},
			ResolveSym: func(name string) string { return strings.TrimPrefix(name, "·") }})
		if !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("expected ordered FP environment to require context for %q, got %v", body, err)
		}
	}
}
