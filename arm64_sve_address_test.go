package plan9asm

import (
	"fmt"
	"os"
	"testing"
)

func TestARM64SVEAddressAndPredicateMove(t *testing.T) {
	tests := newSVERuntimeCases()
	full := "MOVD $256, R2\nPWHILELO R2, ZR, P0.B\n"
	addressSeed := full + `MOVD $-2, R6
MOVD $0x591fffffff0, R7
ZINDEX $7, R6, Z6.D
ZINDEX $3, R7, Z7.D
`
	for _, arr := range "SD" {
		for shift := 0; shift <= 3; shift++ {
			tests.add(fmt.Sprintf("address%c%d", arr, shift), addressSeed+
				fmt.Sprintf("ZADR (Z7.%c<<%d)(Z6.%c), Z6.%c\nZST1B [Z6.B], P0, (VL*0)(R1)", arr, shift, arr, arr))
		}
	}
	tests.add("addressUnscaled", addressSeed+"ZADR (Z7.S)(Z6.S), Z6.S\nZST1B [Z6.B], P0, (VL*0)(R1)")
	for _, extend := range []string{"SXTW", "UXTW"} {
		for shift := 0; shift <= 3; shift++ {
			suffix := ""
			if shift != 0 {
				suffix = fmt.Sprintf("<<%d", shift)
			}
			tests.add(fmt.Sprintf("address%s%d", extend, shift), addressSeed+
				fmt.Sprintf("ZADR (Z7.D.%s%s)(Z6.D), Z7.D\nZST1B [Z7.B], P0, (VL*0)(R1)", extend, suffix))
		}
	}

	seed := full + "ZLD1B (VL*0)(R0), P0.Z, [Z31.B]\n"
	for size, arr := range "BHSD" {
		for lane := 0; lane < 1<<size; lane++ {
			z := "Z31"
			if arr != 'B' {
				z = fmt.Sprintf("Z31[%d]", lane)
			}
			// Read every destination byte after each move so a round trip
			// cannot hide an ordering error or uncleared inactive bits.
			tests.add(fmt.Sprintf("fromVector%c%d", arr, lane), seed+
				fmt.Sprintf("PWHILELO R2, ZR, P14.B\nZPMOV %s, P14.%c\nPSTR P14, (VL*0)(R1)", z, arr))
			tests.add(fmt.Sprintf("toVector%c%d", arr, lane), seed+
				fmt.Sprintf("PLDR (VL*0)(R0), P14\nZPMOV P14.%c, %s\nZST1B [Z31.B], P0, (VL*0)(R1)", arr, z))
			tests.add(fmt.Sprintf("clearVector%c%d", arr, lane), seed+
				fmt.Sprintf("PPFALSE P14.B\nZPMOV P14.%c, %s\nZST1B [Z31.B], P0, (VL*0)(R1)", arr, z))
		}
	}
	tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
}
