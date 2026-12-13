package asm

import (
	"fmt"
	"strings"
	"testing"
)

func TestFormatKeyAndOpSpecHelpers(t *testing.T) {
	ins := Instr{
		Op: "MOVD",
		Args: []Operand{
			{Kind: OpMem, Mem: MemRef{Base: "R0"}},
			{Kind: OpReg, Reg: "R1"},
		},
	}
	got := FormatKey(ArchARM64, "arm64", ins)
	if !strings.HasPrefix(got, "MOVD(") || !strings.HasSuffix(got, ")") {
		t.Fatalf("unexpected FormatKey: %q", got)
	}
	if got0 := FormatKey(ArchARM64, "arm64", Instr{Op: "RET"}); got0 != "RET()" {
		t.Fatalf("unexpected 0-arg FormatKey: %q", got0)
	}

	specs := MergeOpSpecs(
		ExpandWidths("ADD", OpSpec{Family: FamilyALU, LLVMOp: "add", ArchFeature: "+base"},
			WidthVariant{"B", 8}, WidthVariant{"W", 16}, WidthVariant{"L", 32}, WidthVariant{"Q", 64}),
		ExpandOps(OpSpec{Family: FamilyNOP}, "NOP", "YIELD"),
	)
	tbl := NewOpTable(specs)
	if tbl.Len() != 6 {
		t.Fatalf("expected 6 specs, got %d", tbl.Len())
	}
	if f := tbl.ArchFeature("addq"); f != "+base" {
		t.Fatalf("expected +base feature, got %q", f)
	}
	if s, ok := tbl.Lookup("ADDB"); !ok || s.Width != 8 {
		t.Fatalf("unexpected ADDB spec: %+v ok=%v", s, ok)
	}

	var b strings.Builder
	n := 0
	e := NewIREmitter(&b, func() string {
		n++
		return fmt.Sprintf("t%d", n)
	})
	v := e.Bin("add", "i64", "%a", "%b")
	c := e.ICmp("eq", "i64", v, "0")
	_ = e.Select(c, "i64", "1", "2")
	_ = e.Splat("<4 x i32>", "i32", "%x", 4)
	out := b.String()
	for _, want := range []string{
		"%t1 = add i64 %a, %b",
		"%t2 = icmp eq i64 %t1, 0",
		"%t3 = select i1 %t2, i64 1, i64 2",
		"shufflevector <4 x i32>",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in IR:\n%s", want, out)
		}
	}
}
