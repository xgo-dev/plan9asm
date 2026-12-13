package arm

import (
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func TestARMMulWOperandOrder(t *testing.T) {
	// Go Plan 9 MULW{B,T} Rm, Rn, Rd and MULAW{B,T} Rm, Rn, Ra, Rd encode
	// ARMv7 SMULW{B,T} Rd, Rn, Rm and SMLAW{B,T} Rd, Rn, Rm, Ra:
	// ins.Args[0] (R0 = Rm) supplies the signed 16-bit halfword, while
	// ins.Args[1] (R1 = Rn) supplies the full signed 32-bit word.
	cases := []struct {
		name    string
		inst    string
		wantTop bool
	}{
		{name: "MULAWT", inst: "MULAWT R0, R1, R2, R0", wantTop: true},
		{name: "MULAWB", inst: "MULAWB R0, R1, R2, R0", wantTop: false},
		{name: "MULWT", inst: "MULWT R0, R1, R0", wantTop: true},
		{name: "MULWB", inst: "MULWB R0, R1, R0", wantTop: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := `TEXT ·mulw(SB),NOSPLIT,$0-16
	MOVW	rm+0(FP), R0
	MOVW	rn+4(FP), R1
	MOVW	ra+8(FP), R2
	` + tc.inst + `
	MOVW	R0, ret+12(FP)
	RET
`
			file, err := asm.Parse(asm.ArchARM, src)
			if err != nil {
				t.Fatal(err)
			}
			sig := asm.FuncSig{
				Name: "example.mulw",
				Args: []asm.LLVMType{asm.I32, asm.I32, asm.I32},
				Ret:  asm.I32,
				Frame: asm.FrameLayout{
					Params: []asm.FrameSlot{
						{Offset: 0, Type: asm.I32, Index: 0, Field: -1},
						{Offset: 4, Type: asm.I32, Index: 1, Field: -1},
						{Offset: 8, Type: asm.I32, Index: 2, Field: -1},
					},
					Results: []asm.FrameSlot{{Offset: 12, Type: asm.I32, Index: 0, Field: -1}},
				},
			}
			var b strings.Builder
			if err := TranslateFunc(&b, file.Funcs[0], sig, func(s string) string { return s }, nil, false); err != nil {
				t.Fatalf("TranslateFunc error = %v", err)
			}
			ir := b.String()
			var r0Tmp string
			for _, ln := range strings.Split(ir, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.Contains(ln, "= load i32, ptr %reg_R0") {
					r0Tmp = strings.TrimSpace(strings.Split(ln, "=")[0])
					break
				}
			}
			if r0Tmp == "" {
				t.Fatalf("expected load from %%reg_R0 in IR:\n%s", ir)
			}
			if tc.wantTop {
				if !strings.Contains(ir, "ashr i32 "+r0Tmp+", 16") {
					t.Fatalf("expected top-half extraction (ashr 16) on ins.Args[0] (%s), got:\n%s", r0Tmp, ir)
				}
			} else {
				if !strings.Contains(ir, "trunc i32 "+r0Tmp+" to i16") {
					t.Fatalf("expected bottom-half extraction (trunc to i16) on ins.Args[0] (%s), got:\n%s", r0Tmp, ir)
				}
			}
		})
	}
}

func TestARMMmulsUses64BitBorrow(t *testing.T) {
	// ARMv7 SMMLS: Rd = ((Ra << 32) - SInt(Rn)*SInt(Rm))<63:32>.
	// Must perform the subtraction in 64-bit so non-zero low32(prod) borrows from bit 32
	// (e.g. R0=1, R1=1, R2=1 => ((1<<32)-1)>>32 == 0, NOT 1 - 0 == 1).
	src := `TEXT ·mmuls(SB),NOSPLIT,$0-16
	MOVW	a+0(FP), R0
	MOVW	b+4(FP), R1
	MOVW	acc+8(FP), R2
	MMUL	R0, R1, R3
	MMULA	R0, R1, R3, R4
	MMULS	R0, R1, R4, R0
	MOVW	R0, ret+12(FP)
	RET
`
	file, err := asm.Parse(asm.ArchARM, src)
	if err != nil {
		t.Fatal(err)
	}
	sig := asm.FuncSig{
		Name: "example.mmuls",
		Args: []asm.LLVMType{asm.I32, asm.I32, asm.I32},
		Ret:  asm.I32,
		Frame: asm.FrameLayout{
			Params: []asm.FrameSlot{
				{Offset: 0, Type: asm.I32, Index: 0, Field: -1},
				{Offset: 4, Type: asm.I32, Index: 1, Field: -1},
				{Offset: 8, Type: asm.I32, Index: 2, Field: -1},
			},
			Results: []asm.FrameSlot{{Offset: 12, Type: asm.I32, Index: 0, Field: -1}},
		},
	}
	var b strings.Builder
	if err := TranslateFunc(&b, file.Funcs[0], sig, func(s string) string { return s }, nil, false); err != nil {
		t.Fatalf("TranslateFunc error = %v", err)
	}
	ir := b.String()
	for _, want := range []string{"ashr i64 ", "shl i64 ", ", 32", "add i64 ", "sub i64 ", "lshr i64 "} {
		if !strings.Contains(ir, want) {
			t.Fatalf("expected 64-bit SMMUL/SMMLA/SMMLS lowering (%q), got:\n%s", want, ir)
		}
	}
	if len(AllOpSpecs()) == 0 {
		t.Fatalf("AllOpSpecs() returned empty slice")
	}
}
