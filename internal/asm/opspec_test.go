package asm

import "testing"

func TestCollectOpSpecs(t *testing.T) {
	t1 := NewOpTable([]OpSpec{
		{Op: "SUB", Family: FamilyALU, Width: 64},
		{Op: "ADD", Family: FamilyALU, Width: 64},
	})
	t2 := NewOpTable([]OpSpec{
		{Op: "ADD", Family: FamilyALU, Width: 32}, // duplicate should keep first table's spec
		{Op: "XOR", Family: FamilyALU, Width: 64},
	})
	got := CollectOpSpecs(nil, t1, t2, nil)
	if len(got) != 3 {
		t.Fatalf("CollectOpSpecs len = %d, want 3", len(got))
	}
	if got[0].Op != "ADD" || got[0].Width != 64 || got[1].Op != "SUB" || got[2].Op != "XOR" {
		t.Fatalf("CollectOpSpecs = %+v", got)
	}
}
