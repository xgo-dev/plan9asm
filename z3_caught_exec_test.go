package plan9asm

import (
	"runtime"
	"testing"
)

func TestZ3CaughtImplicitDXIDIVAndARMMulWExec(t *testing.T) {
	llc, clang := requireLlcAndClang(t)
	hostTriple := testTargetTriple(runtime.GOOS, runtime.GOARCH)

	t.Run("amd64_cqo_idivq_and_cdq_idivl", func(t *testing.T) {
		src := `
TEXT divNeg7(SB),NOSPLIT,$0-16
	MOVQ a+0(FP), AX
	CQO
	MOVQ $-7, CX
	IDIVQ CX
	MOVQ AX, ret+8(FP)
	RET

TEXT div32Neg7(SB),NOSPLIT,$0-16
	MOVQ a+0(FP), AX
	CDQ
	MOVL $-7, CX
	IDIVL CX
	MOVQ AX, ret+8(FP)
	RET
`
		file, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(file, Options{
			TargetTriple: hostTriple,
			Goarch:       "amd64",
			Sigs: map[string]FuncSig{
				"divNeg7": {
					Name: "divNeg7",
					Args: []LLVMType{I64},
					Ret:  I64,
					Frame: FrameLayout{
						Params:  []FrameSlot{{Offset: 0, Type: I64, Index: 0, Field: -1}},
						Results: []FrameSlot{{Offset: 8, Type: I64, Index: 0, Field: -1}},
					},
				},
				"div32Neg7": {
					Name: "div32Neg7",
					Args: []LLVMType{I64},
					Ret:  I64,
					Frame: FrameLayout{
						Params:  []FrameSlot{{Offset: 0, Type: I64, Index: 0, Field: -1}},
						Results: []FrameSlot{{Offset: 8, Type: I64, Index: 0, Field: -1}},
					},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		mainC := `
#include <stdint.h>
extern int64_t divNeg7(int64_t a);
extern int64_t div32Neg7(int64_t a);
int main(void) {
	// Z3 counterexample: a = 0xe000000380000000 (-2305842994181308416).
	// Before fix, CQO dropped DX sign-extension so IDIVQ returned 0xdfffffff80000000.
	int64_t a = (int64_t)0xe000000380000000ULL;
	if (divNeg7(a) != (int64_t)0x0492492412492492ULL) return 11;
	if (divNeg7(-21) != 3) return 12;
	if ((int32_t)div32Neg7(-21) != 3) return 13;
	return 0;
}
`
		compileAndRunRuntimeTest(t, llc, clang, "z3_amd64_cqo_idivq", ll, mainC)
	})

	t.Run("arm_mulwt_mulwb_mulawt_mulawb", func(t *testing.T) {
		src := `
TEXT mulawt(SB),NOSPLIT,$0-16
	MOVW rm+0(FP), R0
	MOVW rn+4(FP), R1
	MOVW ra+8(FP), R2
	MULAWT R0, R1, R2, R0
	MOVW R0, ret+12(FP)
	RET

TEXT mulawb(SB),NOSPLIT,$0-16
	MOVW rm+0(FP), R0
	MOVW rn+4(FP), R1
	MOVW ra+8(FP), R2
	MULAWB R0, R1, R2, R0
	MOVW R0, ret+12(FP)
	RET

TEXT mulwt(SB),NOSPLIT,$0-12
	MOVW rm+0(FP), R0
	MOVW rn+4(FP), R1
	MULWT R0, R1, R0
	MOVW R0, ret+8(FP)
	RET

TEXT mulwb(SB),NOSPLIT,$0-12
	MOVW rm+0(FP), R0
	MOVW rn+4(FP), R1
	MULWB R0, R1, R0
	MOVW R0, ret+8(FP)
	RET
`
		file, err := Parse(ArchARM, src)
		if err != nil {
			t.Fatal(err)
		}
		sig3 := func(name string) FuncSig {
			return FuncSig{
				Name: name,
				Args: []LLVMType{I32, I32, I32},
				Ret:  I32,
				Frame: FrameLayout{
					Params: []FrameSlot{
						{Offset: 0, Type: I32, Index: 0, Field: -1},
						{Offset: 4, Type: I32, Index: 1, Field: -1},
						{Offset: 8, Type: I32, Index: 2, Field: -1},
					},
					Results: []FrameSlot{{Offset: 12, Type: I32, Index: 0, Field: -1}},
				},
			}
		}
		sig2 := func(name string) FuncSig {
			return FuncSig{
				Name: name,
				Args: []LLVMType{I32, I32},
				Ret:  I32,
				Frame: FrameLayout{
					Params: []FrameSlot{
						{Offset: 0, Type: I32, Index: 0, Field: -1},
						{Offset: 4, Type: I32, Index: 1, Field: -1},
					},
					Results: []FrameSlot{{Offset: 8, Type: I32, Index: 0, Field: -1}},
				},
			}
		}
		ll, err := Translate(file, Options{
			TargetTriple: hostTriple,
			Goarch:       "arm",
			Sigs: map[string]FuncSig{
				"mulawt": sig3("mulawt"),
				"mulawb": sig3("mulawb"),
				"mulwt":  sig2("mulwt"),
				"mulwb":  sig2("mulwb"),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		mainC := `
#include <stdint.h>
extern uint32_t mulawt(uint32_t rm, uint32_t rn, uint32_t ra);
extern uint32_t mulawb(uint32_t rm, uint32_t rn, uint32_t ra);
extern uint32_t mulwt(uint32_t rm, uint32_t rn);
extern uint32_t mulwb(uint32_t rm, uint32_t rn);
int main(void) {
	// Z3 counterexample verified against GOARCH=arm go tool asm + llvm-mc:
	// MULAWT R0, R1, R2, R0 => smlawt r0, r1, r0, r2 => ((int64_t)(int32_t)r1 * (int64_t)(int16_t)(r0>>16)) >> 16 + r2.
	// Before fix, operands were swapped and returned 0x03feffff instead of 0x03fefffc.
	if (mulawt(0x80000200U, 0x00020005U, 0x03ffffffU) != 0x03fefffcU) return 21;
	if (mulwt(0x80000200U, 0x00020005U) != 0xffff0000U - 3U) return 22;
	if (mulawb(0x00010004U, 0x00020000U, 10U) != 18U) return 23;
	if (mulwb(0x00010004U, 0x00020000U) != 8U) return 24;
	return 0;
}
`
		compileAndRunRuntimeTest(t, llc, clang, "z3_arm_mulw", ll, mainC)
	})
}
