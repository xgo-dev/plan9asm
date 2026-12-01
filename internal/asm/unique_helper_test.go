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
