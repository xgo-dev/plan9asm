package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestARM64SVEQuadwords(t *testing.T) {
	tests := newSVERuntimeCases()
	full := "MOVD $256, R2\nPWHILELO R2, ZR, P0.B\n"
	one := full + "MOVD $16, R2\nPWHILELO R2, ZR, P1.B\n"
	for count := 2; count <= 4; count++ {
		var regs []string
		var seed, snapshot strings.Builder
		for i := 0; i < count; i++ {
			reg := (30 + i) % 32
			regs = append(regs, fmt.Sprintf("Z%d.Q", reg))
			fmt.Fprintf(&seed, "ZLD1B (VL*0)(R0), P0.Z, [Z%d.B]\nADDVL $1, R0, R0\n", reg)
			fmt.Fprintf(&snapshot, "ZST1B [Z%d.B], P0, (VL*0)(R1)\nADDVL $1, R1, R1\n", reg)
		}
		tuple := "[" + strings.Join(regs, ", ") + "]"
		// Observe loads and stores independently so a shared ordering error
		// cannot cancel out in a load/store round trip.
		tests.add(fmt.Sprintf("loadVL%d", count), full+
			fmt.Sprintf("ZLD%dQ (-VL*%d)(R0), P0.Z, %s\n", count, count, tuple)+snapshot.String())
		tests.add(fmt.Sprintf("loadIndex%d", count), one+"MOVD $-2, R6\n"+
			fmt.Sprintf("ZLD%dQ (R6<<4)(R0), P1.Z, %s\n", count, tuple)+snapshot.String())
		tests.add(fmt.Sprintf("storeVL%d", count), full+seed.String()+
			fmt.Sprintf("ZST%dQ %s, P0, (VL*%d)(R1)", count, tuple, count))
		tests.add(fmt.Sprintf("storeIndex%d", count), one+seed.String()+"MOVD $3, R6\n"+
			fmt.Sprintf("ZST%dQ %s, P1, (R6<<4)(R1)", count, tuple))
		// Only the first group of fields is readable. Each remaining
		// quadword must stay zero without touching the protected page.
		tests.addCase(sveRuntimeCase{name: fmt.Sprintf("loadGuard%d", count), guardBytes: 16 * count}, one+
			fmt.Sprintf("ZLD%dQ (VL*0)(R0), P1.Z, %s\n", count, tuple)+snapshot.String())
	}
	tests.addCase(sveRuntimeCase{name: "inactiveQuadwords", guardBytes: 0}, full+`PPFALSE P1.B
ZLD2Q (VL*0)(R0), P1.Z, [Z0.Q, Z1.Q]
ZST2Q [Z0.Q, Z1.Q], P1, (VL*0)(R0)
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	tests.addCase(sveRuntimeCase{name: "inactiveLeadingBit", guardBytes: 0}, full+`MOVD $2, R2
PWHILELO R2, ZR, P1.B
MOVD $1, R2
PWHILELO R2, ZR, P2.B
PEOR P2.B, P1.B, P0.Z, P1.B
ZLD2Q (VL*0)(R0), P1.Z, [Z0.Q, Z1.Q]
ZST2Q [Z0.Q, Z1.Q], P1, (VL*0)(R0)
ZST1B [Z0.B], P0, (VL*0)(R1)`)

	loadPair := full + `ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
ADDVL $1, R0, R0
ZLD1B (VL*0)(R0), P0.Z, [Z1.B]
`
	for _, op := range []string{"ZZIP1", "ZZIP2", "ZUZP1", "ZUZP2", "ZTRN1", "ZTRN2"} {
		tests.addCase(sveRuntimeCase{name: strings.ToLower(op), guardBytes: -1, minVQ: 2},
			loadPair+fmt.Sprintf("%s Z0.Q, Z1.Q, Z1.Q\nZST1B [Z1.B], P0, (VL*0)(R1)", op))
	}
	for _, op := range []string{"ZZIPQ1", "ZZIPQ2", "ZUZPQ1", "ZUZPQ2"} {
		for _, arr := range "BHSD" {
			tests.add(strings.ToLower(op)+string(arr), loadPair+
				fmt.Sprintf("%s Z0.%c, Z1.%c, Z2.%c\nZST1B [Z2.B], P0, (VL*0)(R1)", op, arr, arr, arr))
		}
	}

	// Below 256 bits the branch must guard the hardware trap, including
	// when the permutation's result is dead.
	tests.add("guardedDeadQuadPermute", loadPair+`RDVL $1, R2
CMP $32, R2
BLO done
ZZIP1 Z0.Q, Z1.Q, Z2.Q
done:
MOVD $1, R6
MOVB R6, (R1)`)
	ir := tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
	optIR := runOptO2(t, ir)
	guarded := extractLLVMFuncBody(t, optIR, "guardedDeadQuadPermute")
	helpers := extractLLVMOutlinedHelperBodies(t, optIR, guarded)
	if !strings.Contains(guarded+"\n"+helpers, "asm sideeffect \"zip1 ") || !strings.Contains(guarded, "br i1 ") {
		t.Fatalf("the dead .Q instruction must remain guarded after optimization:\n%s\n%s", guarded, helpers)
	}
}
