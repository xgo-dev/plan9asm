package asm

import (
	"errors"
	"strings"
	"testing"
)

func TestUniqueHelperSymbol(t *testing.T) {
	used := map[string]bool{}
	a := UniqueHelperSymbol("x86", "example.甲", 0, used)
	b := UniqueHelperSymbol("x86", "example.乙", 0, used)
	if a == b {
		t.Fatalf("Unicode symbols collided: %s == %s", a, b)
	}
	if !strings.HasPrefix(a, "@__plan9asm_x86_") || !strings.HasPrefix(b, "@__plan9asm_x86_") {
		t.Fatalf("unexpected helper names: %s, %s", a, b)
	}

	// Repeating the exact same (prefix, owner, idx) with the shared used map
	// must append collision-avoidance suffixes instead of redefining a symbol.
	a2 := UniqueHelperSymbol("x86", "example.甲", 0, used)
	a3 := UniqueHelperSymbol("x86", "example.甲", 0, used)
	if a2 == a || a3 == a || a3 == a2 {
		t.Fatalf("expected unique suffixed names, got %s, %s, %s", a, a2, a3)
	}
	if !strings.HasSuffix(a2, "_1") || !strings.HasSuffix(a3, "_2") {
		t.Fatalf("expected _1 and _2 collision suffixes, got %s and %s", a2, a3)
	}

	// Nil used map still disambiguates distinct owners deterministically.
	n1 := UniqueHelperSymbol("arm64", "pkg.a-b", 0, nil)
	n2 := UniqueHelperSymbol("arm64", "pkg.a_b", 0, nil)
	if n1 == n2 {
		t.Fatalf("punctuation owners collided with nil map: %s == %s", n1, n2)
	}
}

func TestBlockLabelTableAndUniqueEntryName(t *testing.T) {
	used := map[string]bool{"entry": true, "__p9_entry_0": true}
	if got := UniqueEntryBlockName(used); got != "__p9_entry_1" {
		t.Fatalf("UniqueEntryBlockName = %q, want __p9_entry_1", got)
	}
	empty := map[string]bool{}
	if got := UniqueEntryBlockName(empty); got != "entry" {
		t.Fatalf("UniqueEntryBlockName(empty) = %q, want entry", got)
	}

	tbl := NewBlockLabelTable([]string{"__p9_entry_0", "甲", "乙", "entry", "t1"})
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		lbl := tbl.Block(i)
		if seen[lbl] {
			t.Fatalf("duplicate block label %q at idx %d", lbl, i)
		}
		seen[lbl] = true
	}
	if tbl.Target("甲") == tbl.Target("乙") {
		t.Fatalf("Unicode targets collided: %q == %q", tbl.Target("甲"), tbl.Target("乙"))
	}
	if tbl.Target("entry") == tbl.Block(0) {
		t.Fatalf("user entry label collided with block 0: %q", tbl.Target("entry"))
	}
	if tbl.Target("t1") == "t1" {
		t.Fatalf("user t1 label was not isolated from SSA temps: %q", tbl.Target("t1"))
	}
	if got := tbl.Block(99); got != "p9bb_99" {
		t.Fatalf("out-of-range Block(99) = %q, want p9bb_99", got)
	}
	if got := tbl.Target("missing"); got != "p9bb_u_missing" {
		t.Fatalf("missing Target = %q, want p9bb_u_missing", got)
	}
	tbl.AddAlias("join", 1)
	if tbl.Target("join") != tbl.Block(1) {
		t.Fatalf("AddAlias(join, 1): got %q, want %q", tbl.Target("join"), tbl.Block(1))
	}
	// Duplicate or out-of-bounds aliases are ignored safely.
	tbl.AddAlias("join", 2)
	tbl.AddAlias("", 1)
	tbl.AddAlias("oob", 99)
	var nilTbl *BlockLabelTable
	nilTbl.AddAlias("x", 0)
	if tbl.Target("join") != tbl.Block(1) {
		t.Fatalf("duplicate AddAlias overwrote join: got %q, want %q", tbl.Target("join"), tbl.Block(1))
	}
}

func TestSplitSymPlusOffAndSBExprOffsets(t *testing.T) {
	for _, tc := range []struct {
		in   string
		base string
		off  int64
	}{
		{"", "", 0},
		{"·symtbl", "·symtbl", 0},
		{"·symtbl+8", "·symtbl", 8},
		{"·symtbl-8", "·symtbl", -8},
		{"$·symtbl+(4+4)", "$·symtbl", 8},
		{"$·symtbl+4*2", "$·symtbl", 8},
		{"$·symtbl+4+4", "$·symtbl", 8},
		{"$·symtbl-(2+6)", "$·symtbl", -8},
		{"$·symtbl+(1<<12)", "$·symtbl", 4096},
		{"$·symtbl+(4 + 4)", "$·symtbl", 8},
		{"$sym<>+(4+4)", "$sym<>", 8},
		{"$symtbl<>+(16/2)", "$symtbl<>", 8},
		{"$symtbl<>+16/2", "$symtbl<>", 8},
		{"$symtbl+(16/2)", "$symtbl", 8},
		{"$symtbl<>+'/'", "$symtbl<>", 47},
		{"$·symtbl+'·'", "$·symtbl", 46},
		{"$·symtbl+'~'", "$·symtbl", 126},
		{"$·symtbl+','", "$·symtbl", 44},
		{"$·symtbl+';'", "$·symtbl", 59},
		{"$·symtbl+'('", "$·symtbl", 40},
		{`$·symtbl+'\''`, "$·symtbl", 39},
		{"$·symtbl+(64>>1*2)", "$·symtbl", 16},
		{"$·symtbl+(64>>1>>2)", "$·symtbl", 64},
		{"$·symtbl+((64>>1)*2)", "$·symtbl", 64},
		{"github.com/foo-bar/pkg·symtbl+(4+4)", "github.com/foo-bar/pkg·symtbl", 8},
		{"github.com/foo-bar/pkg·symtbl", "github.com/foo-bar/pkg·symtbl", 0},
		{"runtime/foo+8", "runtime/foo", 8},
		{"runtime∕foo+8", "runtime∕foo", 8},
		{"·symtbl+UNKNOWN+8", "·symtbl+UNKNOWN+8", 0},
		{"$+8", "$+8", 0},
	} {
		gotBase, gotOff := SplitSymPlusOff(tc.in)
		if gotBase != tc.base || gotOff != tc.off {
			t.Fatalf("SplitSymPlusOff(%q) = (%q, %d), want (%q, %d)", tc.in, gotBase, gotOff, tc.base, tc.off)
		}
		if tc.in != "" && tc.in != "$+8" {
			sbBase, sbOff, ok := ParseSBRef(tc.in + "(SB)")
			if !ok || sbBase != tc.base || sbOff != tc.off {
				t.Fatalf("ParseSBRef(%q) = (%q, %d, %v), want (%q, %d, true)", tc.in+"(SB)", sbBase, sbOff, ok, tc.base, tc.off)
			}
		}
	}

	mem, ok := ParseMem("masks<>+(4+4)(SB)(BX*8)")
	if !ok || mem.Sym != "masks<>+(4+4)(SB)" || mem.Index != "BX" || mem.Scale != 8 {
		t.Fatalf("ParseMem(indexed SB expr) = (%+v, %v)", mem, ok)
	}
	for _, tc := range []struct {
		in      string
		wantSym string
		wantIdx Reg
		wantSc  int64
	}{
		{"·ſmask+8(SB)(BX*8)", "·ſmask+8(SB)", BX, 8},
		{"·ſmask+(4+4)(SB)(BX*8)", "·ſmask+(4+4)(SB)", BX, 8},
		{"mask<>+(16/2)(SB)(BX*8)", "mask<>+(16/2)(SB)", BX, 8},
		{"·mask+(64>>1*2)(SB)(BX*8)", "·mask+(64>>1*2)(SB)", BX, 8},
		{"·mask+'('(SB)(BX*8)", "·mask+'('(SB)", BX, 8},
		{`·mask+'\''(SB)(BX*8)`, `·mask+'\''(SB)`, BX, 8},
	} {
		got, ok := ParseMem(tc.in)
		if !ok || got.Sym != tc.wantSym || got.Index != tc.wantIdx || got.Scale != tc.wantSc {
			t.Fatalf("ParseMem(%q) = (%+v, %v), want Sym=%q Index=%q Scale=%d", tc.in, got, ok, tc.wantSym, tc.wantIdx, tc.wantSc)
		}
	}
	if _, ok := ParseMem("·ſmask+(4+4)(SB)"); ok {
		t.Fatal("ParseMem unexpectedly accepted non-indexed SB operand")
	}
	if _, ok := ParseMem("masks<>(SB)(BAD)"); ok {
		t.Fatal("ParseMem unexpectedly accepted invalid indexed SB suffix")
	}
	if _, ok := ParseMem("masks<>(SB)extra"); ok {
		t.Fatal("ParseMem unexpectedly accepted non-parenthesized SB suffix")
	}
	for _, tc := range []struct {
		in       string
		wantBase Reg
		wantOff  int64
	}{
		{"4+(4+4)(AX)", AX, 12},
		{"(4+4)+2(AX)", AX, 10},
		{"local+(4+4)(SP)", SP, 8},
		{"'('(AX)", AX, 40},
		{`'\''(AX)`, AX, 39},
		{`(4+'\'')(AX)`, AX, 43},
	} {
		got, ok := ParseMem(tc.in)
		if !ok || got.Base != tc.wantBase || got.Off != tc.wantOff {
			t.Fatalf("ParseMem(%q) = (%+v, %v), want Base=%q Off=%d", tc.in, got, ok, tc.wantBase, tc.wantOff)
		}
	}
	for _, tc := range []struct {
		in       string
		wantName string
		wantOff  int64
	}{
		{"a+(64>>1*2-8)(FP)", "a", 8},
		{`a+'\''(FP)`, "a", '\''},
		{"a+'+'(FP)", "a", '+'},
		{"b+8+0(FP)", "b", 8},
		{"b+(8+0)(FP)", "b", 8},
		{"b+8(FP)", "b", 8},
		{"b-0+8(FP)", "b", 8},
		{"b-8+16(FP)", "b", 8},
		{"b+16-8(FP)", "b", 8},
		{"b+4*2(FP)", "b", 8},
		{"ret+8+0(FP)", "ret", 8},
		{"b(FP)", "b", 0},
		{"a-0(FP)", "a", 0},
		{"甲(FP)", "甲", 0},
		{"甲+8(FP)", "甲", 8},
		{"retpc-8(FP)", "retpc", -8},
		{"a+0-8(FP)", "a", -8},
	} {
		if name, off, ok := ParseFP(tc.in); !ok || name != tc.wantName || off != tc.wantOff {
			t.Fatalf("ParseFP(%q) = (%q, %d, %v), want (%q, %d, true)", tc.in, name, off, ok, tc.wantName, tc.wantOff)
		}
		if name, off, ok := ParseFPAddr("$" + tc.in); !ok || name != tc.wantName || off != tc.wantOff {
			t.Fatalf("ParseFPAddr(%q) = (%q, %d, %v), want (%q, %d, true)", "$"+tc.in, name, off, ok, tc.wantName, tc.wantOff)
		}
	}
	for _, nonFP := range []string{"0(FP)", "+8(FP)", "(FP)", "b+UNKNOWN+8(FP)", "foo-bar+8(FP)", "a*2(FP)", "a.b+8(FP)"} {
		if name, off, ok := ParseFP(nonFP); ok {
			t.Fatalf("ParseFP(%q) = (%q, %d, true), want false", nonFP, name, off)
		}
		if _, err := ParseOperand(nonFP); err == nil {
			t.Fatalf("ParseOperand(%q) unexpectedly succeeded", nonFP)
		}
		if _, err := ParseOperand("$" + nonFP); err == nil {
			t.Fatalf("ParseOperand(%q) unexpectedly succeeded", "$"+nonFP)
		}
	}
	if mem, ok := ParseMem("*4(SP)"); !ok || mem.Base != SP || mem.Off != 4 {
		t.Fatalf("ParseMem(*4(SP)) = (%+v, %v), want Base=SP Off=4", mem, ok)
	}
}

func TestCmdAsmImmExprPrecedenceAndLiterals(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want uint64
	}{
		{"64>>1*2", 16},
		{"64>>1>>2", 64},
		{"((64>>1)*2)", 64},
		{"64>>1<<2", 4},
		{"64>>1+2", 34},
		{"1<<2+3", 7},
		{"(1<<2)*3", 12},
		{"-(8/2)", ^uint64(3)},
		{"~0", ^uint64(0)},
		{"~'~'", ^uint64('~')},
		{"'~'", 126},
		{"'/'", 47},
		{"'·'", 46},
		{"'∕'", 47},
		{`'\u00b7'`, 0x00b7},
		{"','", 44},
		{"';'", 59},
		{"'('", 40},
		{"7&^3", 4},
		{"1<<65", 0},
		{"8>>65", 0},
	} {
		got, ok := ParseImmExpr(tc.expr)
		if !ok || got != tc.want {
			t.Fatalf("ParseImmExpr(%q) = (%d, %v), want (%d, true)", tc.expr, got, ok, tc.want)
		}
	}

	for _, bad := range []string{
		"",
		"1<<2*3",
		"1<<4>>1",
		"-8/2",
		"(-8)/2",
		"(-8)%2",
		"(-8)>>1",
		"1<<(-1)",
		"8>>(-1)",
		"8/0",
		"8%0",
		"(1+2",
		"'ab'",
		"0xffffffffffffffff1",
		"1 + 'unterminated",
	} {
		if got, ok := ParseImmExpr(bad); ok {
			t.Fatalf("ParseImmExpr(%q) = (%d, true), want failure", bad, got)
		}
	}

	for _, tc := range []struct {
		raw  string
		want int64
	}{
		{"$'~'", 126},
		{"$'·'", 46},
		{"$'∕'", 47},
		{"$(64>>1*2)", 16},
		{"$(64>>1>>2)", 64},
	} {
		got, ok := ParseImm(tc.raw)
		if !ok || got != tc.want {
			t.Fatalf("ParseImm(%q) = (%d, %v), want (%d, true)", tc.raw, got, ok, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		base string
		off  int64
	}{
		{"symtbl<>+(16/2)", "symtbl<>", 8},
		{"symtbl<>+16/2", "symtbl<>", 8},
		{"symtbl+(16/2)", "symtbl", 8},
		{"symtbl<>+'/'", "symtbl<>", 47},
		{"·symtbl+'·'", "·symtbl", 46},
		{"·symtbl+'~'", "·symtbl", 126},
	} {
		base, off, err := ParseDataSymbol(tc.in)
		if err != nil || base != tc.base || off != tc.off {
			t.Fatalf("ParseDataSymbol(%q) = (%q, %d, %v), want (%q, %d, nil)", tc.in, base, off, err, tc.base, tc.off)
		}
	}
	for _, bad := range []string{
		"symtbl<>+UNKNOWN/2",
		"github.com/foo-bar/pkg·sym+UNKNOWN",
		`github.com/foo-bar/pkg·sym+(UNKNOWN+'\'')`,
	} {
		if _, _, err := ParseDataSymbol(bad); !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("ParseDataSymbol(%q) err = %v, want ErrProbeNeedsContext", bad, err)
		}
	}

	ds, err := ParseDATAStmt(ArchARM64, "·symtbl+','(SB)/8, $1")
	if err != nil || ds.Sym != "·symtbl" || ds.Off != 44 || ds.Width != 8 || ds.Value != 1 {
		t.Fatalf("ParseDATAStmt(comma char) = (%+v, %v)", ds, err)
	}
	if _, err := ParseDATAStmt(ArchARM64, `·symtbl+'\''(SB)/8, $1`); err != nil {
		t.Fatalf("ParseDATAStmt(escaped char) err = %v", err)
	}
	if _, err := ParseDATAStmt(ArchARM64, `·symtbl+0(SB)/8, $"a\"b,c"`); err != nil {
		t.Fatalf("ParseDATAStmt(escaped string comma) err = %v", err)
	}
	if _, err := ParseDATAStmt(ArchARM64, "·symtbl+0(SB)/8"); err == nil {
		t.Fatal("ParseDATAStmt(missing comma) unexpectedly succeeded")
	}
	stmts := SplitSemicolons(`MOVD $·symtbl+';'(SB), R5; MOVD $·symtbl+'\''(SB), R6; DATA ·s+0(SB)/8, $"a\"b;c"; RET`)
	if len(stmts) != 4 || stmts[0] != `MOVD $·symtbl+';'(SB), R5` || stmts[1] != `MOVD $·symtbl+'\''(SB), R6` || stmts[2] != `DATA ·s+0(SB)/8, $"a\"b;c"` || stmts[3] != "RET" {
		t.Fatalf("SplitSemicolons(quoted) = %#v", stmts)
	}

	// DATA double-quoted string normalization must match Go cmd/asm's lex.Make
	// (literal U+00B7 '·' -> '.', U+2215 '∕' -> '/') before strconv.Unquote,
	// while preserving escaped forms like "\u00b7" and "\u2215".
	for _, tc := range []struct {
		stmt string
		want []byte
	}{
		{`·tab+0(SB)/8, $"·∕"`, []byte{0x2e, 0x2f}},
		{`·tab+0(SB)/2, $"·∕"`, []byte{0x2e, 0x2f}},
		{`·tab+0(SB)/8, $"·"`, []byte{0x2e}},
		{`·tab+0(SB)/8, $"∕"`, []byte{0x2f}},
		{`·tab+0(SB)/8, $"\u00b7"`, []byte{0xc2, 0xb7}},
		{`·tab+0(SB)/8, $"\u2215"`, []byte{0xe2, 0x88, 0x95}},
		{`·tab+0(SB)/8, $"\u00b7\u2215"`, []byte{0xc2, 0xb7, 0xe2, 0x88, 0x95}},
		{`·tab+0(SB)/8, $"./"`, []byte{0x2e, 0x2f}},
		{`·tab+0(SB)/8, $"a//b"`, []byte("a//b")},
	} {
		got, err := ParseDATAStmt(ArchARM64, tc.stmt)
		if err != nil {
			t.Fatalf("ParseDATAStmt(%q) err = %v", tc.stmt, err)
		}
		if string(got.Payload) != string(tc.want) {
			t.Fatalf("ParseDATAStmt(%q) payload = %x, want %x", tc.stmt, got.Payload, tc.want)
		}
	}

	// Pure-integer cmd/asm evaluation failures must propagate ErrInvalidImmExpr
	// and never silently fall back to float bit patterns or zero offsets.
	for _, invalidExpr := range []string{
		"(-8/2)",
		"-8/2",
		"(1/0)",
		"(-8%2)",
		"(1%0)",
		"(-8>>1)",
		"(1<<(-1))",
		"(8>>(-1))",
		"(1<<2*3)",
		"(1<<4>>1)",
		"(0x8000000000000000/2)",
		"0xffffffffffffffff1",
		"08",
		"09",
		"(09+0)",
		"0x",
		"0b2",
		"0o8",
		"0_8",
		"'ab'",
		"1 + 'unterminated",
	} {
		if _, ok, err := EvalImmExpr(invalidExpr); ok || !errors.Is(err, ErrInvalidImmExpr) {
			t.Fatalf("EvalImmExpr(%q) = (ok=%v, err=%v), want ErrInvalidImmExpr", invalidExpr, ok, err)
		}
		if op, err := ParseOperand("$" + invalidExpr); !errors.Is(err, ErrInvalidImmExpr) {
			t.Fatalf("ParseOperand($%s) = (%+v, %v), want ErrInvalidImmExpr", invalidExpr, op, err)
		}
		if ds, err := ParseDATAStmt(ArchARM64, "·tab+0(SB)/8, $"+invalidExpr); !errors.Is(err, ErrInvalidImmExpr) {
			t.Fatalf("ParseDATAStmt($%s) = (%+v, %v), want ErrInvalidImmExpr", invalidExpr, ds, err)
		}
	}
	for _, badOp := range []string{
		"b+(-8/2)(FP)",
		"$b+(-8/2)(FP)",
		"a+08(FP)",
		"$·symtbl+(-8/2)(SB)",
		"·symtbl+(-8/2)(SB)",
		"·symtbl+08(SB)",
		"·mask+(-8/2)(SB)(BX*8)",
		"(-8/2)(AX)",
		"08(R3)",
		"(09+0)(R3)",
		"4+(-8/2)(AX)",
		"local+(-8/2)(SP)",
		"local+08(SP)",
		"$(-8/2)(R1)",
		"$08(R3)",
	} {
		if op, err := ParseOperand(badOp); !errors.Is(err, ErrInvalidImmExpr) {
			t.Fatalf("ParseOperand(%q) = (%+v, %v), want ErrInvalidImmExpr", badOp, op, err)
		}
	}
	if _, err := parseGLOBLStmt("·tab(SB), 24, $(-8/2)"); !errors.Is(err, ErrInvalidImmExpr) {
		t.Fatalf("parseGLOBLStmt((-8/2)) err = %v, want ErrInvalidImmExpr", err)
	}
	if _, err := ParseDATAStmt(ArchARM64, "·tab+(-8/2)(SB)/8, $1"); !errors.Is(err, ErrInvalidImmExpr) {
		t.Fatalf("ParseDATAStmt(bad addr) err = %v, want ErrInvalidImmExpr", err)
	}
	if _, err := ParseDATAStmt(ArchARM64, "·tab+0(SB)/8, $·other+08(SB)"); !errors.Is(err, ErrInvalidImmExpr) {
		t.Fatalf("ParseDATAStmt(bad SB addr rhs) err = %v, want ErrInvalidImmExpr", err)
	}
	if _, _, err := ParseWASMMem("08(SP)"); !errors.Is(err, ErrInvalidImmExpr) {
		t.Fatalf("ParseWASMMem(08(SP)) err = %v, want ErrInvalidImmExpr", err)
	}
	if _, err := parseOperandsCSV(ArchWASM, "F32CONST", "$(-8/2)"); !errors.Is(err, ErrInvalidImmExpr) {
		t.Fatalf("parseOperandsCSV(WASM F32CONST $(-8/2)) err = %v, want ErrInvalidImmExpr", err)
	}
	// Genuine octal-zero, floating-point constants, strings with apostrophes,
	// and symbolic placeholders still succeed.
	if op, err := ParseOperand("$00"); err != nil || op.Kind != OpImm || op.Imm != 0 {
		t.Fatalf("ParseOperand($00) = (%+v, %v), want OpImm 0", op, err)
	}
	for _, flt := range []string{"$(-4.0)", "$08.0", "$08e0", "$.5"} {
		if op, err := ParseOperand(flt); err != nil || op.Kind != OpImm || op.ImmRaw != "" {
			t.Fatalf("ParseOperand(%s) = (%+v, %v), want float immediate", flt, op, err)
		}
	}
	if ds, err := ParseDATAStmt(ArchARM64, `·tab+0(SB)/8, $"don't"`); err != nil || string(ds.Payload) != "don't" {
		t.Fatalf("ParseDATAStmt(don't) = (%+v, %v)", ds, err)
	}
	if _, ok, err := parseImmWithErr(`$"don't"`); ok || err != nil {
		t.Fatalf("parseImmWithErr($\"don't\") = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
	if ds, err := ParseDATAStmt(ArchARM64, "·tab+0(SB)/8, $(-4.0)"); err != nil || !ds.floatLiteral {
		t.Fatalf("ParseDATAStmt($(-4.0)) = (%+v, %v), want float DATA", ds, err)
	}
	if op, err := ParseOperand("$0x48|((0&8)>>1)"); err != nil || op.Kind != OpImm || op.Imm != 0x48 {
		t.Fatalf("ParseOperand($0x48|((0&8)>>1)) = (%+v, %v), want OpImm 0x48", op, err)
	}

	// Unresolved symbolic memory displacements preserve OffRaw instead of
	// silently degrading to 0 or dropping the unknown identifier prefix.
	for _, tc := range []struct {
		in      string
		wantReg Reg
		wantOff int64
		wantRaw string
		wantSeg Reg
	}{
		{"(2*NO_SUCH)(R3)", Reg("R3"), 0, "2*NO_SUCH", ""},
		{"NO_SUCH(R3)", Reg("R3"), 0, "NO_SUCH", ""},
		{"NO_SUCH+8(R3)", Reg("R3"), 0, "NO_SUCH+8", ""},
		{"local+UNKNOWN+8(SP)", SP, 0, "local+UNKNOWN+8", ""},
		{"local(SP)", SP, 0, "", ""},
		{"local-4(SP)", SP, -4, "", ""},
		{"(-VL*2)(R1)", Reg("R1"), 0, "-VL*2", ""},
		{"FS:8(BX)", BX, 8, "", FS},
		{"GS:0x30(BX)(SI*4)", BX, 0x30, "", GS},
		{"FS:8(AX*2)", "", 8, "", FS},
	} {
		mem, ok := ParseMem(tc.in)
		if !ok || mem.Base != tc.wantReg || mem.Off != tc.wantOff || mem.OffRaw != tc.wantRaw || mem.Segment != tc.wantSeg {
			t.Fatalf("ParseMem(%q) = (%+v, %v), want Base=%q Off=%d OffRaw=%q Seg=%q",
				tc.in, mem, ok, tc.wantReg, tc.wantOff, tc.wantRaw, tc.wantSeg)
		}
	}
	for _, badSeg := range []string{"FS:8(FS)", "FS:8(BX)(GS)"} {
		if mem, ok := ParseMem(badSeg); ok {
			t.Fatalf("ParseMem(%q) = (%+v, true), want false", badSeg, mem)
		}
	}
	if _, _, err := ParseDataSymbol("·sym+UNKNOWN+8"); !errors.Is(err, ErrProbeNeedsContext) {
		t.Fatalf("ParseDataSymbol(·sym+UNKNOWN+8) err = %v, want ErrProbeNeedsContext", err)
	}
	if got := (Operand{Kind: OpFP, FPName: "retpc", FPOffset: -8}).String(); got != "retpc-8(FP)" {
		t.Fatalf("OpFP(-8).String() = %q, want retpc-8(FP)", got)
	}
	if got := (Operand{Kind: OpFPAddr, FPName: "ret", FPOffset: -8}).String(); got != "$ret-8(FP)" {
		t.Fatalf("OpFPAddr(-8).String() = %q, want $ret-8(FP)", got)
	}
	for _, tc := range []struct {
		in   string
		want bool
		mult int64
	}{
		{"VL", true, 1},
		{"+VL", true, 1},
		{"-VL", true, -1},
		{"VL*2", true, 2},
		{"(-VL*3)", true, -3},
		{"2*NO_VL", false, 0},
		{"AVL", false, 0},
		{"VL*", false, 0},
		{"VL*abc", false, 0},
		{"", false, 0},
	} {
		gotMult, gotOK := ParseSVEVLMult(tc.in)
		if gotOK != tc.want || gotMult != tc.mult || IsSVEVLOffset(tc.in) != tc.want {
			t.Fatalf("ParseSVEVLMult(%q) = (%d, %v), want (%d, %v)", tc.in, gotMult, gotOK, tc.mult, tc.want)
		}
	}
	probeIns := Instr{
		Op:   "MOVD",
		Args: []Operand{{Kind: OpMem, Mem: MemRef{Base: Reg("R28"), OffRaw: "g_m"}}, {Kind: OpReg, Reg: Reg("R21")}},
		Raw:  "MOVD g_m(g), R21",
	}
	if err := ProbeInstructionWith(ArchARM64, "arm64", probeIns, func(*File, Options) (string, error) {
		t.Fatal("translateFn should not run for symbolic memory offset probe")
		return "", nil
	}); !errors.Is(err, ErrProbeNeedsContext) {
		t.Fatalf("ProbeInstructionWith(g_m(g)) err = %v, want ErrProbeNeedsContext", err)
	}
	if op, err := ParseOperand("$(16 + callbackArgs__size)"); err != nil || op.Kind != OpImm || op.ImmRaw != "$(16 + callbackArgs__size)" {
		t.Fatalf("ParseOperand(symbolic placeholder) = (%+v, %v)", op, err)
	}
}
