package arm64

import (
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func TestARM64OpDiffFixesUnit(t *testing.T) {
	if len(AllOpSpecs()) == 0 {
		t.Fatalf("AllOpSpecs() returned empty slice")
	}
	src := `TEXT ·neonFixes(SB),NOSPLIT,$0-16
	MOVD	in+0(FP), R0
	MOVD	out+8(FP), R1
	VLD1	(R0), [V0.B16, V1.B16]
	VMOV	V0.B16, V2.B16
	VBSL	V1.B16, V0.B16, V2.B16
	VBIT	V1.B16, V0.B16, V2.B16
	VBIF	V1.B16, V0.B16, V2.B16
	VADDP	V1.D2, V0.D2, V2.D2
	VSQXTN	V0.S4, V2.H4
	VSQXTUN	V0.S4, V2.H4
	VUQXTN	V0.S4, V2.H4
	VST1	[V2.B16], (R1)
	RET
`
	file, err := asm.Parse(asm.ArchARM64, src)
	if err != nil {
		t.Fatal(err)
	}
	sig := asm.FuncSig{
		Name: "example.neonFixes",
		Args: []asm.LLVMType{asm.Ptr, asm.Ptr},
		Ret:  asm.Void,
		Frame: asm.FrameLayout{
			Params: []asm.FrameSlot{
				{Offset: 0, Type: asm.Ptr, Index: 0, Field: -1},
				{Offset: 8, Type: asm.Ptr, Index: 1, Field: -1},
			},
		},
	}
	var b strings.Builder
	if err := TranslateFunc(&b, file.Funcs[0], sig, func(s string) string { return s }, nil, false, "aarch64-unknown-linux-gnu"); err != nil {
		t.Fatalf("TranslateFunc error = %v", err)
	}
	ir := b.String()
	for _, want := range []string{
		"icmp slt <4 x i32>",
		"icmp sgt <4 x i32>",
		"icmp ugt <4 x i32>",
		"select <4 x i1>",
		"trunc <4 x i32>",
	} {
		if !strings.Contains(ir, want) {
			t.Fatalf("missing %q in saturating narrow/NEON IR:\n%s", want, ir)
		}
	}
}
