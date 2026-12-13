package x86

import (
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func TestImplicitDXAllocatedForCQOAndCDQWithIDIV(t *testing.T) {
	tests := []struct {
		name   string
		goarch string
		src    string
	}{
		{
			name:   "amd64 CQO+IDIVQ without explicit DX",
			goarch: "amd64",
			src: `TEXT ·divNeg7(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	CQO
	MOVQ	$-7, CX
	IDIVQ	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
		},
		{
			name:   "amd64 CDQ+IDIVL without explicit DX",
			goarch: "amd64",
			src: `TEXT ·div32Neg7(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	CDQ
	MOVL	$-7, CX
	IDIVL	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
		},
		{
			name:   "386 CDQ+IDIVL without explicit DX",
			goarch: "386",
			src: `TEXT ·div32Neg7(SB),NOSPLIT,$0-8
	MOVL	a+0(FP), AX
	CDQ
	MOVL	$-7, CX
	IDIVL	CX
	MOVL	AX, ret+4(FP)
	RET
`,
		},
		{
			name:   "amd64 1-op IMULQ allocates implicit DX",
			goarch: "amd64",
			src: `TEXT ·imul1(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	MOVQ	$3, CX
	IMULQ	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
		},
		{
			name:   "amd64 CWD allocates implicit DX",
			goarch: "amd64",
			src: `TEXT ·cwd(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	CWD
	MOVQ	AX, ret+8(FP)
	RET
`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			file, err := asm.Parse(asm.ArchAMD64, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			slotTy, off := asm.I64, int64(8)
			if tc.goarch == "386" {
				slotTy, off = asm.I32, 4
			}
			sig := asm.FuncSig{
				Name: "example.fn",
				Args: []asm.LLVMType{slotTy},
				Ret:  slotTy,
				Frame: asm.FrameLayout{
					Params:  []asm.FrameSlot{{Offset: 0, Type: slotTy, Index: 0, Field: -1}},
					Results: []asm.FrameSlot{{Offset: off, Type: slotTy, Index: 0, Field: -1}},
				},
			}
			var b strings.Builder
			if err := TranslateFunc(&b, file.Funcs[0], sig, testResolveSym("example"), nil, tc.goarch, "", asm.X87Auto, false); err != nil {
				t.Fatalf("TranslateFunc error = %v", err)
			}
			ir := b.String()
			if !strings.Contains(ir, "%reg_DX = alloca i64") {
				t.Fatalf("expected %%reg_DX alloca for implicit DX write/read, got:\n%s", ir)
			}
			if strings.Contains(ir, "zext i64 0 to i128") || strings.Contains(ir, "trunc i64 0 to i32") {
				t.Fatalf("IDIV loaded constant 0 instead of %%reg_DX:\n%s", ir)
			}
		})
	}
}
