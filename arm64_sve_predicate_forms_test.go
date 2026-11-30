package plan9asm

import (
	"fmt"
	"math"
	"os"
	"testing"
)

func TestARM64SVEQuadGatherScatter(t *testing.T) {
	tests := newSVERuntimeCases()
	full := "MOVD $256, R2\nPWHILELO R2, ZR, P0.B\n"
	one := "MOVD $16, R2\nPWHILELO R2, ZR, P1.B\n"
	addresses := func(base string) string {
		// Each .Q lane has its address in the low doubleword. Zero
		// high doublewords cannot be used accidentally as addresses.
		return fmt.Sprintf(`MOVD $48, R6
ZINDEX R6, %s, Z1.D
ZINDEX $0, $0, Z2.D
ZZIP1 Z2.D, Z1.D, Z3.D
`, base)
	}
	for i, offset := range []int{-5, 0, 7} {
		reg, set := "ZR", ""
		if offset != 0 {
			reg, set = "R7", fmt.Sprintf("MOVD $%d, R7\n", offset)
		}
		addr := fmt.Sprintf("(%s)(Z3.D)", reg)
		tests.add(fmt.Sprintf("gather%d", i), full+addresses("R0")+set+
			fmt.Sprintf("ZLD1Q %s, P0.Z, [Z3.Q]\nZST1B [Z3.B], P0, (VL*0)(R1)", addr))
		// Use an independent seed and leave holes between destination
		// quadwords so an offset or predicate mistake is visible.
		tests.add(fmt.Sprintf("scatter%d", i), full+addresses("R1")+"ADD $16, R1, R1\n"+set+
			fmt.Sprintf("ZLD1B (VL*0)(R0), P0.Z, [Z0.B]\nZST1Q [Z0.Q], P0, %s", addr))
	}
	tests.add("scatterPartial", full+one+addresses("R1")+
		"ZLD1B (VL*0)(R0), P0.Z, [Z0.B]\nZST1Q [Z0.Q], P1, (ZR)(Z3.D)")
	tests.addCase(sveRuntimeCase{name: "gatherGuard", guardBytes: 0}, full+one+addresses("R0")+`MOVD $-16, R7
ZLD1Q (R7)(Z3.D), P1.Z, [Z0.Q]
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	tests.addCase(sveRuntimeCase{name: "scatterGuard", guardBytes: 0}, full+one+addresses("R0")+`ZINDEX $0, $7, Z0.B
MOVD $-16, R7
ZST1Q [Z0.Q], P1, (R7)(Z3.D)
ADD R7, R0, R0
ZLD1B (VL*0)(R0), P1.Z, [Z0.B]
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	tests.addCase(sveRuntimeCase{name: "noAccess", guardBytes: 0}, full+addresses("R0")+`MOVD $2, R2
PWHILELO R2, ZR, P1.B
MOVD $1, R2
PWHILELO R2, ZR, P2.B
PEOR P2.B, P1.B, P0.Z, P1.B
ZLD1Q (ZR)(Z3.D), P1.Z, [Z0.Q]
ZST1Q [Z0.Q], P1, (ZR)(Z3.D)
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
}

func TestARM64SVEWhileForms(t *testing.T) {
	tests := newSVERuntimeCases()
	const flags = `CSET MI, R4
CSET EQ, R5
CSET HS, R6
CSET VS, R7
MOVB R4, 512(R1)
MOVB R5, 513(R1)
MOVB R6, 514(R1)
MOVB R7, 515(R1)
`
	for shift, arr := range "BHSD" {
		lanes := fmt.Sprintf("RDVL $1, R2\nLSR $%d, R2, R2\n", shift)
		for _, cond := range []string{"GE", "GT", "HI", "HS", "LE", "LO", "LS", "LT"} {
			for i, setup := range []string{
				"MOVD $0, R2\nMOVD $0, R3\n",
				"MOVD $0, R2\nMOVD $1, R3\n",
				lanes + "ADD $1, R2, R3\nMOVD $0, R2\n",
				lanes + "ADD $1, R2, R2\nMOVD $0, R3\n",
				fmt.Sprintf("MOVD $%d, R2\nMOVD $%d, R3\n", int64(math.MinInt64), int64(math.MaxInt64)),
				fmt.Sprintf("MOVD $%d, R2\nMOVD $%d, R3\n", int64(math.MaxInt64), int64(math.MinInt64)),
			} {
				name := fmt.Sprintf("pair%s%c%d", cond, arr, i)
				tests.add(name, setup+fmt.Sprintf("PWHILE%s R3, R2, [P14.%c, P15.%c]\n", cond, arr, arr)+flags+
					"PSTR P14, (VL*0)(R1)\nPSTR P15, (VL*1)(R1)")
			}
		}
		for _, cond := range []string{"RW", "WR"} {
			// Addresses are compared without touching memory.
			step := int64(1 << shift)
			for i, input := range [][2]int64{{0, 0}, {0, 3*step + 1}, {3*step + 1, 0}, {0, 1}, {-3, 5}} {
				name := fmt.Sprintf("conflict%s%c%d", cond, arr, i)
				tests.add(name, fmt.Sprintf("MOVD $%d, R2\nMOVD $%d, R3\nPWHILE%s R3, R2, P10.%c\n", input[0], input[1], cond, arr)+flags+
					"PSTR P10, (VL*0)(R1)")
			}
		}
	}
	tests.run(t, []int{1, 2, 3, 4}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
}
