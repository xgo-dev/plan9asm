package plan9asm

import (
	"fmt"
	"testing"
)

func TestCrossLinuxRuntimeMatrixSVEFirstFaultAndReplicate(t *testing.T) {
	tests := newSVERuntimeCases()
	full := "MOVD $256, R2\nPWHILELO R2, ZR, P0.%s\n"
	partial := "MOVD $3, R2\nPWHILELO R2, ZR, P0.%s\n"
	snapshotFFR := func(register, memSuffix, arrangement string) string {
		return fmt.Sprintf(`PRDFFR P1.B
ZST1%s [%s.%s], P1, (VL*0)(R1)
ADD $512, R1, R1
ZINDEX $0, $1, Z9.B
ZST1B [Z9.B], P1, (VL*0)(R1)`, memSuffix, register, arrangement)
	}
	for _, shape := range []struct {
		mem, store, arr string
		shift           int
	}{
		{"B", "B", "B", 0}, {"B", "H", "H", 0}, {"B", "W", "S", 0}, {"B", "D", "D", 0},
		{"H", "H", "H", 1}, {"H", "W", "S", 1}, {"H", "D", "D", 1},
		{"W", "W", "S", 2}, {"W", "D", "D", 2}, {"D", "D", "D", 3},
		{"SB", "H", "H", 0}, {"SB", "W", "S", 0}, {"SB", "D", "D", 0},
		{"SH", "W", "S", 1}, {"SH", "D", "D", 1}, {"SW", "D", "D", 2},
	} {
		name := shape.mem + shape.arr
		index := "(R6)"
		if shape.shift > 0 {
			index = fmt.Sprintf("(R6<<%d)", shape.shift)
		}
		test := sveRuntimeCase{name: "firstFault" + name, guardBytes: 3 << shape.shift}
		tests.addCase(test, fmt.Sprintf(full, shape.arr)+"SETFFR\nMOVD $1, R6\n"+
			fmt.Sprintf("ZLDFF1%s %s(R0), P0.Z, [Z0.%s]\n", shape.mem, index, shape.arr)+snapshotFFR("Z0", shape.store, shape.arr))
		test.name = "nonFault" + name
		tests.addCase(test, fmt.Sprintf(full, shape.arr)+"SETFFR\n"+
			fmt.Sprintf("ZLDNF1%s (VL*0)(R0), P0.Z, [Z0.%s]\n", shape.mem, shape.arr)+snapshotFFR("Z0", shape.store, shape.arr))
		vl := "+VL*2"
		if shape.mem[0] == 'S' {
			vl = "-VL*2"
		}
		tests.add("nonFaultVL"+name, fmt.Sprintf(partial, shape.arr)+"SETFFR\n"+
			fmt.Sprintf("ZLDNF1%s (%s)(R0), P0.Z, [Z0.%s]\n", shape.mem, vl, shape.arr)+snapshotFFR("Z0", shape.store, shape.arr))
	}
	tests.addCase(sveRuntimeCase{name: "nonFaultFirstLane", guardBytes: 0},
		fmt.Sprintf(full, "B")+"SETFFR\nZLDNF1B (VL*0)(R0), P0.Z, [Z0.B]\n"+snapshotFFR("Z0", "B", "B"))
	tests.addCase(sveRuntimeCase{name: "firstFaultInactive", guardBytes: 0},
		"PPFALSE P0.B\nSETFFR\nMOVD $0, R6\nZLDFF1B (R6)(R0), P0.Z, [Z0.B]\n"+snapshotFFR("Z0", "B", "B"))
	// The first load's Z result is dead, but its FFR update must survive
	// optimization and remain visible after the following all-valid load.
	tests.addCase(sveRuntimeCase{name: "firstFaultChain", guardBytes: 3},
		fmt.Sprintf(full, "B")+`SETFFR
MOVD $0, R6
ZLDFF1B (R6)(R0), P0.Z, [Z0.B]
SUB $128, R0, R0
ZLDFF1B (R6)(R0), P0.Z, [Z0.B]
`+snapshotFFR("Z0", "B", "B"))
	tests.addCase(sveRuntimeCase{name: "gatherSXTW", guardBytes: 0},
		fmt.Sprintf(full, "S")+"SETFFR\nZINDEX $1, $-2, Z3.S\nZLDFF1SH (Z3.S.SXTW<<1)(R0), P0.Z, [Z0.S]\n"+snapshotFFR("Z0", "W", "S"))
	tests.addCase(sveRuntimeCase{name: "gatherUXTW", guardBytes: 6},
		fmt.Sprintf(full, "D")+"SETFFR\nMOVD $0x1122334400000001, R7\nZINDEX $1, R7, Z3.D\nZLDFF1H (Z3.D.UXTW<<1)(R0), P0.Z, [Z0.D]\n"+snapshotFFR("Z0", "D", "D"))
	tests.addCase(sveRuntimeCase{name: "gatherUnscaled", guardBytes: 8},
		fmt.Sprintf(full, "D")+"SETFFR\nZINDEX $4, $0, Z3.D\nZLDFF1SW (Z3.D)(R0), P0.Z, [Z0.D]\n"+snapshotFFR("Z0", "D", "D"))
	tests.addCase(sveRuntimeCase{name: "gatherVectorBase", guardBytes: 12},
		fmt.Sprintf(full, "D")+"SETFFR\nZINDEX $4, R0, Z3.D\nZLDFF1SW 4(Z3.D), P0.Z, [Z0.D]\n"+snapshotFFR("Z0", "D", "D"))
	for shift, shape := range []struct{ mem, arr string }{{"B", "B"}, {"H", "H"}, {"W", "S"}, {"D", "D"}} {
		index := "(R6)"
		if shift > 0 {
			index = fmt.Sprintf("(R6<<%d)", shift)
		}
		store := fmt.Sprintf("MOVD $256, R2\nPWHILELO R2, ZR, P1.%s\nZST1%s [Z0.%s], P1, (VL*0)(R1)", shape.arr, shape.mem, shape.arr)
		for _, block := range []struct {
			op     string
			offset int
			minVQ  int
		}{{"RQ", 16, 0}, {"RO", 32, 2}} {
			name := block.op + shape.mem
			tests.addCase(sveRuntimeCase{name: "replicateIndex" + name, guardBytes: -1, minVQ: block.minVQ},
				fmt.Sprintf(full, shape.arr)+fmt.Sprintf("MOVD $5, R6\nZLD1%s%s %s(R0), P0.Z, [Z0.%s]\n", block.op, shape.mem, index, shape.arr)+store)
			tests.addCase(sveRuntimeCase{name: "replicateImmediate" + name, guardBytes: -1, minVQ: block.minVQ},
				fmt.Sprintf(partial, shape.arr)+fmt.Sprintf("ZLD1%s%s -%d(R0), P0.Z, [Z0.%s]\n", block.op, shape.mem, block.offset, shape.arr)+store)
			tests.addCase(sveRuntimeCase{name: "replicateInactive" + name, guardBytes: 0, minVQ: block.minVQ},
				fmt.Sprintf("PPFALSE P0.B\nZLD1%s%s (R0), P0.Z, [Z0.%s]\n", block.op, shape.mem, shape.arr)+store)
		}
	}
	tests.run(t, []int{1, 2, 3, 4}, sveCrossQEMU())
}
