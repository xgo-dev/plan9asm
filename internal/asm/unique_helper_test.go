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
