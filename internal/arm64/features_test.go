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

	// Out-of-range start and empty feature blocks in alwaysExecutedFeaturesFrom.
	if got := alwaysExecutedFeaturesFrom(blocks, succs, exits, -1); got != nil {
		t.Fatalf("alwaysExecutedFeaturesFrom(-1) = %v, want nil", got)
	}
	if got := alwaysExecutedFeaturesFrom(blocks, succs, exits, len(blocks)); got != nil {
		t.Fatalf("alwaysExecutedFeaturesFrom(len) = %v, want nil", got)
	}

	// Synthetic block splitting must skip both raw user labels and LLVM-sanitized
	// collisions (__feat_split_1, __feat.split.2, anon_1, trailing empty anon_1).
	fnSplitCollision := asm.Func{
		Sym: "·SplitCollision",
		Instrs: []asm.Instr{
			{Op: "CBZ", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpIdent, Ident: "__feat_split_1"}}},
			{Op: "BL", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "hook(SB)"}}},
			{Op: "PPTRUE", Args: []asm.Operand{{Kind: asm.OpIdent, Ident: "P0.B"}}},
			{Op: "BL", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "hook(SB)"}}},
			{Op: "ZBCAX", Args: []asm.Operand{
				{Kind: asm.OpIdent, Ident: "Z0.D"},
				{Kind: asm.OpIdent, Ident: "Z0.D"},
				{Kind: asm.OpIdent, Ident: "Z1.D"},
				{Kind: asm.OpIdent, Ident: "Z1.D"},
			}},
			{Op: asm.OpRET},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "__feat_split_1"}}},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "__feat.split.2"}}},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "anon_1"}}},
			{Op: "MOVD", Args: []asm.Operand{{Kind: asm.OpImm, Imm: 37}, {Kind: asm.OpReg, Reg: "R0"}}},
			{Op: asm.OpRET},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "anon_2"}}},
		},
	}
	splitBlocks := arm64SplitBlocks(fnSplitCollision)
	seenBlockNames := map[string]bool{}
	seenLLVMNames := map[string]bool{}
	for _, blk := range splitBlocks {
		if seenBlockNames[blk.name] {
			t.Fatalf("duplicate block name %q in arm64SplitBlocks: %+v", blk.name, splitBlocks)
		}
		llvmName := asm.LLVMBlockName(blk.name)
		if seenLLVMNames[llvmName] {
			t.Fatalf("duplicate LLVM block name %q (from %q) in arm64SplitBlocks", llvmName, blk.name)
		}
		seenBlockNames[blk.name] = true
		seenLLVMNames[llvmName] = true
		for _, alias := range blk.aliases {
			if seenBlockNames[alias] {
				t.Fatalf("duplicate block alias %q in arm64SplitBlocks: %+v", alias, splitBlocks)
			}
			seenBlockNames[alias] = true
		}
	}
	if !seenBlockNames["anon_1"] || !seenBlockNames["anon_2"] {
		t.Fatalf("user anon_* labels lost in arm64SplitBlocks: %v", seenBlockNames)
	}

	var splitOut strings.Builder
	sigs := map[string]asm.FuncSig{
		"hook": {Name: "hook", Ret: asm.Void},
	}
	err = TranslateFunc(&splitOut, fnSplitCollision, asm.FuncSig{Name: "SplitCollision", Args: []asm.LLVMType{asm.I64}, Ret: asm.I64},
		func(s string) string { return s }, sigs, false, "aarch64-unknown-linux-gnu")
	if err != nil {
		t.Fatalf("TranslateFunc(SplitCollision): %v", err)
	}
	splitIR := splitOut.String()
	if !strings.Contains(splitIR, "__feat_split_3:") || !strings.Contains(splitIR, "__feat_split_4:") {
		t.Fatalf("expected split labels to skip __feat_split_1 and __feat.split.2:\n%s", splitIR)
	}
	if !strings.Contains(splitIR, `noinline "target-features"="+sve"`) || !strings.Contains(splitIR, `noinline "target-features"="+sve,+sve2"`) {
		t.Fatalf("expected nested +sve and +sve,+sve2 helpers from multi-segment post-BL split:\n%s", splitIR)
	}

	// nextHelperSymbol with nil helperSeq initializes cleanly.
	var emptyCtx arm64Ctx
	emptyCtx.sig.Name = "NilSeq"
	emptyCtx.usedSymbols = map[string]bool{}
	if sym := emptyCtx.nextHelperSymbol(); !strings.Contains(sym, "__plan9asm_arm64_") {
		t.Fatalf("nextHelperSymbol() = %q", sym)
	}
	if !arm64IsCallOrTrapInstr(asm.Instr{Op: asm.OpWORD, Args: []asm.Operand{{Kind: asm.OpImm, Imm: 0xd4200000}}}) {
		t.Fatal("expected WORD $0xd4200000 (BRK #0) to be recognized as call/trap boundary")
	}

	// Consecutive source labels at the same PC must merge onto one arm64Block
	// with aliases rather than creating an empty block that could split across
	// outer/helper regions, and CFG edges to either label must target the same block.
	fnConsec := asm.Func{
		Sym: "ConsecLabels",
		Instrs: []asm.Instr{
			{Op: "CBZ", Args: []asm.Operand{{Kind: asm.OpReg, Reg: "R0"}, {Kind: asm.OpIdent, Ident: "join"}}},
			{Op: "B", Args: []asm.Operand{{Kind: asm.OpIdent, Ident: "synonym"}}},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "synonym"}}},
			{Op: asm.OpLABEL, Args: []asm.Operand{{Kind: asm.OpLabel, Sym: "join"}}},
			{Op: asm.OpRET},
		},
	}
	consecBlocks := arm64SplitBlocks(fnConsec)
	if len(consecBlocks) != 3 {
		t.Fatalf("arm64SplitBlocks(consecutive labels) got %d blocks, want 3: %+v", len(consecBlocks), consecBlocks)
	}
	if consecBlocks[2].name != "synonym" || len(consecBlocks[2].aliases) != 1 || consecBlocks[2].aliases[0] != "join" {
		t.Fatalf("expected merged label block synonym+aliases=[join], got %+v", consecBlocks[2])
	}
	consecSuccs, _ := arm64BuildCFG(consecBlocks)
	if len(consecSuccs[0]) != 2 || consecSuccs[0][0] != 2 || len(consecSuccs[1]) != 1 || consecSuccs[1][0] != 2 {
		t.Fatalf("expected both join and synonym branches to target block 2, got succs=%v", consecSuccs)
	}

	// BRK / raw BRK must both mark exit (blocking AlwaysExecutedFeatures across
	// the trap) AND retain the fallthrough CFG edge to the following block so
	// signal-resumed execution reaches the outlined SVE helper.
	brkBlocks := []arm64Block{
		{startPC: 0, name: "entry", instrs: []asm.Instr{{Op: asm.OpWORD, Args: []asm.Operand{{Kind: asm.OpImm, Imm: 0xd4200000}}}}},
		{startPC: 1, name: "resume", instrs: []asm.Instr{{Op: asm.OpRET}}},
	}
	brkSuccs, brkExits := arm64BuildCFG(brkBlocks)
	if !brkExits[0] || len(brkSuccs[0]) != 1 || brkSuccs[0][0] != 1 {
		t.Fatalf("arm64BuildCFG(raw BRK): exits=%v succs=%v, want exits[0]=true and succs[0]=[1]", brkExits, brkSuccs)
	}

	// splitBeforeConditionalFeatures must never split between ZMOVPRFX and its
	// paired instruction when outerFeatures already carries +sve.
	zmovCtx := &arm64Ctx{
		outerFeatures: map[string]bool{"+sve": true},
		blocks: []arm64Block{{
			name: "entry",
			instrs: []asm.Instr{
				{Op: "BL", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "hook(SB)"}}},
				{Op: "ZMOVPRFX", Args: []asm.Operand{{Kind: asm.OpIdent, Ident: "Z0"}, {Kind: asm.OpIdent, Ident: "Z1"}}},
				{Op: "ZBCAX", Args: []asm.Operand{
					{Kind: asm.OpIdent, Ident: "Z0.D"},
					{Kind: asm.OpIdent, Ident: "Z0.D"},
					{Kind: asm.OpIdent, Ident: "Z1.D"},
					{Kind: asm.OpIdent, Ident: "Z1.D"},
				}},
			},
		}},
	}
	zmovCtx.splitBeforeConditionalFeatures()
	if len(zmovCtx.blocks) != 2 || len(zmovCtx.blocks[0].instrs) != 1 || len(zmovCtx.blocks[1].instrs) != 2 || zmovCtx.blocks[1].instrs[0].Op != "ZMOVPRFX" {
		t.Fatalf("ZMOVPRFX split broke prefix pairing: %+v", zmovCtx.blocks)
	}
}
