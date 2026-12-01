package asm

import (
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
		{"github.com/foo-bar/pkg·symtbl+(4+4)", "github.com/foo-bar/pkg·symtbl", 8},
		{"github.com/foo-bar/pkg·symtbl", "github.com/foo-bar/pkg·symtbl", 0},
		{"foo-bar+4*2", "foo-bar", 8},
		{"foo-bar", "foo-bar", 0},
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
	if _, ok := ParseMem("masks<>(SB)(BAD)"); ok {
		t.Fatal("ParseMem unexpectedly accepted invalid indexed SB suffix")
	}
	if _, ok := ParseMem("masks<>(SB)extra"); ok {
		t.Fatal("ParseMem unexpectedly accepted non-parenthesized SB suffix")
	}
}
