package arm64

import (
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
	"github.com/xgo-dev/plan9asm/internal/exclusive"
)

func TestARM64FeatureAnalysisAndCFGEdgeCases(t *testing.T) {
	if got := arm64NormalizeOp("B.EQ"); got != "BEQ" {
		t.Fatalf("arm64NormalizeOp(B.EQ) = %q, want BEQ", got)
	}
	if got := arm64NormalizeOp("B.AL"); got != "B" {
		t.Fatalf("arm64NormalizeOp(B.AL) = %q, want B", got)
	}
	if got := arm64NormalizeOp("MOVD.P"); got != "MOVD" {
		t.Fatalf("arm64NormalizeOp(MOVD.P) = %q, want MOVD", got)
	}

	// Raw WORD CRC32X (0x9ac14c00 = crc32x w0, w0, x1) should infer +crc.
	if feats := RequiredInstrFeatures(asm.Instr{
		Op:   asm.OpWORD,
		Args: []asm.Operand{{Kind: asm.OpImm, Imm: 0x9ac14c00}},
	}); len(feats) != 1 || feats[0] != "+crc" {
		t.Fatalf("RequiredInstrFeatures(raw CRC32X) = %v, want [+crc]", feats)
	}

	// Explicit target-features parsing.
	if got := parseARM64ExplicitTargetFeatures(`#200 "target-features"="+sve, -crc, +bf16"`); !got["+sve"] || !got["+bf16"] || got["-crc"] {
		t.Fatalf("parseARM64ExplicitTargetFeatures = %v", got)
	}
	if got := parseARM64ExplicitTargetFeatures(`noinline`); len(got) != 0 {
		t.Fatalf("parseARM64ExplicitTargetFeatures(noinline) = %v", got)
	}

	// CFG target resolution: external (SB), known label, unknown label, PC-relative hit & miss.
	blocks := []arm64Block{
		{startPC: 0, name: "entry", instrs: []asm.Instr{{Op: "CBZ", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpMem, Mem: asm.MemRef{Base: asm.PC, Off: 2}}}}}},
		{startPC: 1, name: "empty"},
		{startPC: 2, name: "target", instrs: []asm.Instr{{Op: "B", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "ext(SB)"}}}}},
		{startPC: 3, name: "exexit", instrs: []asm.Instr{{Op: exclusive.ExitOpcode, Args: []asm.Operand{{Kind: asm.OpIdent, Ident: "target"}}}}},
		{startPC: 4, name: "exbad", instrs: []asm.Instr{{Op: exclusive.ExitOpcode}}},
		{startPC: 5, name: "bmalformed", instrs: []asm.Instr{{Op: "B"}}},
		{startPC: 6, name: "cbzmalformed", instrs: []asm.Instr{{Op: "CBZ"}}},
		{startPC: 7, name: "fallend", instrs: []asm.Instr{{Op: "MOVD"}}},
	}
	lbls := map[string]int{"entry": 0, "empty": 1, "target": 2, "exexit": 3, "exbad": 4, "bmalformed": 5, "cbzmalformed": 6, "fallend": 7}
	if _, ok := arm64ResolveCFGTarget(blocks, lbls, 0, asm.Operand{Kind: asm.OpSym, Sym: "ext(SB)"}); ok {
		t.Fatal("expected external (SB) target not to resolve locally")
	}
	if idx, ok := arm64ResolveCFGTarget(blocks, lbls, 0, asm.Operand{Kind: asm.OpMem, Mem: asm.MemRef{Base: asm.PC, Off: 2}}); !ok || idx != 2 {
		t.Fatalf("PC-relative target = (%d,%v), want (2,true)", idx, ok)
	}
	if _, ok := arm64ResolveCFGTarget(blocks, lbls, 0, asm.Operand{Kind: asm.OpMem, Mem: asm.MemRef{Base: asm.PC, Off: 99}}); ok {
		t.Fatal("expected out-of-range PC-relative target not to resolve")
	}
	if _, ok := arm64ResolveCFGTarget(blocks, lbls, 0, asm.Operand{Kind: asm.OpIdent, Ident: "missing"}); ok {
		t.Fatal("expected missing label not to resolve")
	}

	succs, exits := arm64BuildCFG(blocks)
	if len(succs[0]) != 2 || succs[0][0] != 2 || succs[0][1] != 1 {
		t.Fatalf("succs[0] = %v, want [2 1]", succs[0])
	}
	if !exits[2] || !exits[4] || !exits[5] || !exits[6] || !exits[7] {
		t.Fatalf("unexpected exits: %v", exits)
	}

	// AlwaysExecutedFeatures with cycle-free diamond hitting +crc.
	fnDiamond := asm.Func{
		Sym: "·DiamondCRC",
		Instrs: []asm.Instr{
			{Op: "CBZ", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R2"}, {Kind: asm.OpIdent, Ident: "right"}}},
			{Op: "CRC32X", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpReg, Reg: "R1"}}},
			{Op: asm.OpRET},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "right"}}},
			{Op: "CRC32W", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpReg, Reg: "R1"}}},
			{Op: asm.OpRET},
		},
	}
	if got := AlwaysExecutedFeatures(fnDiamond); got != "+crc" {
		t.Fatalf("AlwaysExecutedFeatures(DiamondCRC) = %q, want +crc", got)
	}

	// Direct TranslateFunc (featureAttrRef == nil) with repeated conditional CRC32X
	// exercises helperAttr fallback and getOrDefineCRC32Helper cache hit.
	fnCondCRC := asm.Func{
		Sym: "·TwoCRC",
		Instrs: []asm.Instr{
			{Op: "CBZ", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R2"}, {Kind: asm.OpIdent, Ident: "done"}}},
			{Op: "CRC32X", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpReg, Reg: "R1"}}},
			{Op: "CRC32X", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpReg, Reg: "R1"}}},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "done"}}},
			{Op: asm.OpRET},
		},
	}
	var out strings.Builder
	err := TranslateFunc(&out, fnCondCRC, asm.FuncSig{Name: "TwoCRC", Args: []asm.LLVMType{asm.I64, asm.I64, asm.I64}, Ret: asm.I64},
		func(s string) string { return s }, nil, false, "aarch64-unknown-linux-gnu")
	if err != nil {
		t.Fatalf("TranslateFunc(TwoCRC): %v", err)
	}
	ir := out.String()
	if !strings.Contains(ir, `noinline "target-features"="+crc"`) {
		t.Fatalf("expected inline fallback helper attr in IR:\n%s", ir)
	}
	if strings.Count(ir, "define private i32 @__plan9asm_arm64_") != 1 {
		t.Fatalf("expected CRC32X helper to be reused once:\n%s", ir)
	}
}
