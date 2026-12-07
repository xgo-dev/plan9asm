package plan9asm

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestARM64SVEPredicateCounters(t *testing.T) {
	tests := newSVERuntimeCases()
	for shift, arr := range "BHSD" {
		mem := "BHWD"[shift]
		index := "(R6)"
		if shift != 0 {
			index = fmt.Sprintf("(R6<<%d)", shift)
		}
		full := fmt.Sprintf("MOVD $256, R2\nPWHILELO R2, ZR, P0.%c\n", arr)
		for _, n := range []int{2, 4} {
			regs := fmt.Sprintf("[Z24.%c-Z%d.%c]", arr, 24+n-1, arr)
			var seed, snapshot strings.Builder
			for i := 24; i < 24+n; i++ {
				fmt.Fprintf(&seed, "ZLD1%c (VL*0)(R0), P0.Z, [Z%d.%c]\nADDVL $1, R0, R0\n", mem, i, arr)
				fmt.Fprintf(&snapshot, "ZST1%c [Z%d.%c], P0, (VL*0)(R1)\nADDVL $1, R1, R1\n", mem, i, arr)
			}
			all := fmt.Sprintf("PPTRUE PN10.%c\n", arr)
			partial := fmt.Sprintf("RDVL $1, R2\nLSR $%d, R2, R2\nADD $1, R2, R2\nPWHILELO VLx%d, R2, ZR, PN10.%c\n", shift, n, arr)
			for _, hint := range []string{"", "NT"} {
				id := fmt.Sprintf("%c%d%s", arr, n, hint)
				tests.add("loadVL"+id, full+all+fmt.Sprintf("ZLD%s1%c (-VL*%d)(R0), PN10.Z, %s\n", hint, mem, n, regs)+snapshot.String())
				tests.add("loadIndex"+id, full+partial+fmt.Sprintf("MOVD $3, R6\nZLD%s1%c %s(R0), PN10.Z, %s\n", hint, mem, index, regs)+snapshot.String())
				tests.add("storeVL"+id, full+all+seed.String()+fmt.Sprintf("ZST%s1%c %s, PN10, (VL*%d)(R1)", hint, mem, regs, n))
				tests.add("storeIndex"+id, full+partial+seed.String()+fmt.Sprintf("MOVD $3, R6\nZST%s1%c %s, PN10, %s(R1)", hint, mem, regs, index))
			}
		}
	}
	tests.addCase(sveRuntimeCase{name: "noAccess", guardBytes: 0}, `PWHILELO VLx2, ZR, ZR, PN10.B
ZLD1B (VL*0)(R0), PN10.Z, [Z0.B-Z1.B]
ZSTNT1B [Z0.B-Z1.B], PN10, (VL*0)(R0)
MOVD $256, R2
PWHILELO R2, ZR, P0.B
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	tests.add("aliasPtoPN", `PPTRUE PN10.H
PCNTP VLx4, PN10.H, R6
MOVD R6, (R1)
PPFALSE P10.B
PCNTP VLx4, PN10.H, R6
MOVD R6, 8(R1)`)
	tests.add("aliasPNtoP", `PPTRUE PN10.B
PSTR P10, (VL*0)(R1)`)
	tests.add("extract", `RDVL $2, R2
LSR $2, R2, R2
ADD $1, R2, R2
PWHILELO VLx4, R2, ZR, PN11.S
PPEXT PN11[2], P2.S
PPEXT PN11[1], [P4.S, P5.S]
PPEXT PN11[3], P6.S
ZINDEX $0, $1, Z0.S
ZST1W [Z0.S], P2, (VL*0)(R1)
ZST1W [Z0.S], P4, (VL*1)(R1)
ZST1W [Z0.S], P5, (VL*2)(R1)
ZST1W [Z0.S], P6, (VL*3)(R1)`)
	for _, cond := range []string{"GE", "GT", "HI", "HS", "LE", "LO", "LS", "LT"} {
		for i, inputs := range [][2]int64{{-2, 1}, {1, 1}, {2, 1}, {0, 512}, {512, 0}, {-1, 0}, {math.MinInt64, math.MaxInt64}, {math.MaxInt64, math.MinInt64}} {
			tests.add(fmt.Sprintf("flags%s%d", cond, i), fmt.Sprintf(`MOVD $%d, R2
MOVD $%d, R3
PWHILE%s VLx4, R3, R2, PN12.B
CSET MI, R4
CSET EQ, R5
CSET HS, R6
CSET VS, R7
MOVB R4, (R1)
MOVB R5, 1(R1)
MOVB R6, 2(R1)
MOVB R7, 3(R1)
PCNTP VLx4, PN12.B, R8
MOVD R8, 8(R1)`, inputs[0], inputs[1], cond))
		}
	}
	ir := tests.run(t, []int{1, 2, 4}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
	checkSVECountNonTemporalCodegen(t, ir)
}

func checkSVECountNonTemporalCodegen(t *testing.T, ir string) {
	t.Helper()
	cmd := exec.Command(requireLLVM22Tool(t, "llc"), "-mtriple=aarch64-unknown-linux-gnu", "-filetype=asm", "-o", "-", "-")
	cmd.Stdin = strings.NewReader(runOptO2(t, ir))
	assembly, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("SVE2.1 assembly emission: %v\n%s", err, assembly)
	}
	emitted := map[string]bool{}
	for _, line := range strings.Split(string(assembly), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 0 && strings.Contains(line, ", pn") {
			emitted[fields[0]] = true
		}
	}
	for _, op := range []string{"ldnt1b", "ldnt1h", "ldnt1w", "ldnt1d", "stnt1b", "stnt1h", "stnt1w", "stnt1d"} {
		if !emitted[op] {
			t.Errorf("expected %s with a predicate counter after optimization", op)
		}
	}
}
