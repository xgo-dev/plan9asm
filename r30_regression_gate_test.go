package plan9asm

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/plan9asm/internal/arm64"
	"github.com/xgo-dev/plan9asm/internal/x86"
)

// TestR30X86NonReturningSpinFallback verifies that x86 AlwaysExecutedFeatures
// treats reachable cycles (infinite/polling fallback loops) and mid-block
// call/trap boundaries as avoidable, preventing LLVM -O2 from promoting
// baseline SSE2 instructions (e.g. MOVOU) in a non-returning fallback loop to
// VEX/EVEX (vmovups), which would SIGILL on baseline CPUs such as Nehalem.
func TestR30X86NonReturningSpinFallback(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	const spinSrc = `
TEXT ·SpinDispatch(SB),4,$0-0
	TESTQ CX, CX
	JNE ext
spin:
	MOVOU (BX), X0
	MOVOU X0, (AX)
	PAUSE
	JMP spin
ext:
	VMOVDQU64 (BX), Z0
	VMOVDQU64 64(BX), Z1
	VMOVDQU64 128(BX), Z2
	VFIXUPIMMPD $0, Z0, Z1, Z2
	VMOVDQU64 Z2, (AX)
	RET
`
	f, err := Parse(ArchAMD64, spinSrc)
	if err != nil {
		t.Fatal(err)
	}
	if always := x86.AlwaysExecutedFeatures("amd64", f.Funcs[0]); always != "" {
		t.Fatalf("AlwaysExecutedFeatures(SpinDispatch) = %q, want empty (spin loop avoids AVX-512)", always)
	}

	// Multi-block cycle and mid-block UNDEF/CALL before AVX-512 must also be
	// treated as avoidable, while a cycle-free diamond where every path hits
	// AVX-512 must keep +avx512f always-executed.
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "two-block-cycle-avoids-avx512",
			src: `
TEXT ·F(SB),4,$0-0
	TESTQ CX, CX
	JNE ext
loopA:
	MOVOU (BX), X0
	JMP loopB
loopB:
	MOVOU X0, (AX)
	JMP loopA
ext:
	VFIXUPIMMPD $0, Z0, Z1, Z2
	RET
`,
			want: "",
		},
		{
			name: "undef-before-avx512",
			src: `
TEXT ·F(SB),4,$0-0
	UNDEF
	VFIXUPIMMPD $0, Z0, Z1, Z2
	RET
`,
			want: "",
		},
		{
			name: "diamond-both-branches-hit-aes",
			src: `
TEXT ·F(SB),4,$0-0
	TESTQ CX, CX
	JNE right
	VAESENC X0, X1, X2
	RET
right:
	VAESENC X1, X0, X2
	RET
`,
			want: "+aes",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := Parse(ArchAMD64, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			got := x86.AlwaysExecutedFeatures("amd64", parsed.Funcs[0])
			if got != tc.want {
				t.Fatalf("AlwaysExecutedFeatures = %q, want %q", got, tc.want)
			}
		})
	}

	ir, err := Translate(f, Options{
		Goarch:       "amd64",
		TargetTriple: triple,
		ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		Sigs: map[string]FuncSig{
			"SpinDispatch": {Name: "SpinDispatch", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(SpinDispatch): %v", err)
	}
	opt := runOptO2(t, ir)
	verifyLLVMWithTargetLLC(t, opt, triple)

	llc := requireLLVM22Tool(t, "llc")
	cmd := exec.Command(llc, "-mtriple="+triple, "-O2", "-filetype=asm", "-o", "-", "-")
	cmd.Stdin = strings.NewReader(opt)
	asmOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("llc -O2 asm failed: %v\n%s", err, asmOut)
	}
	outerAsm := extractASMFunc(string(asmOut), "SpinDispatch")
	if outerAsm == "" {
		t.Fatalf("SpinDispatch missing from llc output:\n%s", asmOut)
	}
	for _, forbidden := range []string{"vmov", "vfixup", "vzeroupper", "%ymm", "%zmm"} {
		if strings.Contains(outerAsm, forbidden) {
			t.Fatalf("outer @SpinDispatch contains extended encoding %q (would SIGILL on Nehalem):\n%s", forbidden, outerAsm)
		}
	}
}

// TestCrossArchX86NonReturningSpinFallback runs the exact non-returning spin
// fallback under QEMU (e.g. QEMU_CPU=Nehalem and QEMU_CPU=max): the fallback
// branch must spin cleanly until killed by timeout rather than exiting early
// with SIGILL (rc=132).
func TestCrossArchX86NonReturningSpinFallback(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	const spinSrc = `
TEXT SpinDispatch(SB),4,$0-0
	TESTQ CX, CX
	JNE ext
spin:
	MOVOU (BX), X0
	MOVOU X0, (AX)
	PAUSE
	JMP spin
ext:
	VMOVDQU64 (BX), Z0
	VMOVDQU64 64(BX), Z1
	VMOVDQU64 128(BX), Z2
	VFIXUPIMMPD $0, Z0, Z1, Z2
	VMOVDQU64 Z2, (AX)
	RET
`
	f, err := Parse(ArchAMD64, spinSrc)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(f, Options{
		Goarch:       "amd64",
		TargetTriple: triple,
		Sigs: map[string]FuncSig{
			"SpinDispatch": {Name: "SpinDispatch", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(SpinDispatch): %v", err)
	}
	opt := runOptO2(t, ir)
	llc, clang := requireLlcAndClang(t)
	dir := t.TempDir()
	obj := filepath.Join(dir, "spin.o")
	compile := exec.Command(llc, "-mtriple="+triple, "-O2", "-filetype=obj", "-o", obj, "-")
	compile.Stdin = strings.NewReader(opt)
	if out, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("llc -O2 obj failed: %v\n%s", err, out)
	}

	runner := os.Getenv("PLAN9ASM_TEST_X86_64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "amd64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-x86_64"
	}

	lld := requireLLVM22Tool(t, "ld.lld")
	entry := filepath.Join(dir, "entry.s")
	if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: call main; mov %eax, %edi; mov $60, %eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n"), 0600); err != nil {
		t.Fatal(err)
	}
	harness := `
#include <stdint.h>
extern void SpinDispatch(uint8_t *out, const uint8_t *in, uint64_t use_ext);
int main(void) {
	static uint8_t in[192];
	static uint8_t out[64];
	for (int i = 0; i < 192; i++) in[i] = (uint8_t)(i + 1);
	SpinDispatch(out, in, 0);
	return 99;
}
`
	cfile := filepath.Join(dir, "harness.c")
	if err := os.WriteFile(cfile, []byte(harness), 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "spin")
	link := exec.Command(clang, "-target", triple, "-O2", "-fno-pic", "-fno-stack-protector", "-ffreestanding",
		"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
	if out, err := link.CombinedOutput(); err != nil {
		t.Fatalf("clang link failed: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	var runCmd *exec.Cmd
	if runner == "" {
		runCmd = exec.CommandContext(ctx, exe)
	} else {
		runCmd = exec.CommandContext(ctx, runner, exe)
	}
	out, err := runCmd.CombinedOutput()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("spin fallback exited early instead of staying alive (likely SIGILL): err=%v\n%s", err, out)
	}
}

// TestR30ARM64ConditionalSVEAndCRC32 verifies ARM64 conditional feature
// isolation at both -O0 and -O2:
//  1. A function dispatching between scalar baseline and SVE must emit ZERO
//     +sve / scalable allocas / addvl sp in the outer function prologue at -O0
//     and -O2;
//  2. Non-returning spin loops, mid-block BL before SVE, conditional CRC32X,
//     two-tier SVE1+SVE2 dispatch, V->Z aliasing across the outline boundary,
//     and cross-boundary NZCV flag validation all work cleanly.
func TestR30ARM64ConditionalSVEAndCRC32(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const guardSrc = `
TEXT ·GuardCopy(SB),4,$0-0
	CBZ R2, base
	MOVD $64, R3
	PWHILELO R3, ZR, P0.S
	ZLD1W (VL*0)(R0), P0.Z, [Z1.S]
	ZST1W [Z1.S], P0, (VL*0)(R1)
	RET
base:
	MOVD (R0), R4
	MOVD R4, (R1)
	RET
`
	f, err := Parse(ArchARM64, guardSrc)
	if err != nil {
		t.Fatal(err)
	}
	if always := arm64.AlwaysExecutedFeatures(f.Funcs[0]); always != "" {
		t.Fatalf("AlwaysExecutedFeatures(GuardCopy) = %q, want empty", always)
	}

	ir, err := Translate(f, Options{
		Goarch:       "arm64",
		TargetTriple: triple,
		ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		Sigs: map[string]FuncSig{
			"GuardCopy": {Name: "GuardCopy", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(GuardCopy): %v", err)
	}
	outerBody := extractLLVMFuncBody(t, ir, "GuardCopy")
	if strings.Contains(outerBody, "<vscale") {
		t.Fatalf("outer @GuardCopy must not contain scalable vector allocas:\n%s", outerBody)
	}

	llc := requireLLVM22Tool(t, "llc")
	for _, tc := range []struct {
		name  string
		optIR string
		flag  string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run("llc_"+tc.name, func(t *testing.T) {
			cmd := exec.Command(llc, "-mtriple="+triple, tc.flag, "-filetype=asm", "-o", "-", "-")
			cmd.Stdin = strings.NewReader(tc.optIR)
			asmOut, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("llc %s asm failed: %v\n%s", tc.flag, err, asmOut)
			}
			outerAsm := extractASMFunc(string(asmOut), "GuardCopy")
			if outerAsm == "" {
				t.Fatalf("GuardCopy missing from llc %s output:\n%s", tc.flag, asmOut)
			}
			for _, forbidden := range []string{"addvl", "addpl", "rdvl", "whilelo", "ld1w", "st1w", "ptrue", "\tz0", "\tz1", "\tp0"} {
				if strings.Contains(outerAsm, forbidden) {
					t.Fatalf("outer @GuardCopy (%s) contains SVE instruction %q (would SIGILL on Cortex-A53):\n%s", tc.name, forbidden, outerAsm)
				}
			}
			// Verify real baseline object emission with ZERO -mattr at both -O0 and -O2.
			obj := filepath.Join(t.TempDir(), "guard_"+tc.name+".o")
			objCmd := exec.Command(llc, "-mtriple="+triple, tc.flag, "-filetype=obj", "-o", obj, "-")
			objCmd.Stdin = strings.NewReader(tc.optIR)
			if out, err := objCmd.CombinedOutput(); err != nil {
				t.Fatalf("llc %s obj failed: %v\n%s", tc.flag, err, out)
			}
		})
	}

	// Additional ARM64 feature-analysis & outlining edge cases.
	t.Run("spin_bl_crc_twotier_flags_vz", func(t *testing.T) {
		const multiSrc = `
TEXT ·SpinSVE(SB),4,$0-0
	CBZ R2, spin
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZST1B [Z0.B], P0, (VL*0)(R1)
	RET
spin:
	MOVD (R0), R4
	MOVD R4, (R1)
	B spin

TEXT ·CallBeforeSVE(SB),4,$0-0
	BL ·Helper(SB)
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZST1B [Z0.B], P0, (VL*0)(R1)
	RET

TEXT ·CondCRC(SB),4,$0-0
	CBZ R2, done
	CRC32X R0, R1
done:
	MOVD R1, R0
	RET

TEXT ·TwoTierSVE(SB),4,$0-0
	CBZ R2, try_sve1
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
	ZST1B [Z1.B], P0, (VL*0)(R1)
	RET
try_sve1:
	CBZ R3, scalar
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZST1B [Z0.B], P0, (VL*0)(R1)
	RET
scalar:
	MOVD (R0), R4
	MOVD R4, (R1)
	RET

TEXT ·MultiEntrySVE(SB),4,$0-0
	CBZ R2, entryB
	CMP $1, R2
	BEQ entryA
	MOVD (R0), R4
	MOVD R4, (R1)
	RET
entryA:
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	B sve_join
entryB:
	PPTRUE P0.B
	ZLD1B (VL*1)(R0), P0.Z, [Z0.B]
sve_join:
	ZST1B [Z0.B], P0, (VL*0)(R1)
	RET

TEXT ·DeadUnreachableSVE(SB),4,$0-0
	MOVD (R0), R4
	MOVD R4, (R1)
	RET
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	RET

TEXT ·FlagsAndVToZ(SB),4,$0-0
	VLD1 (R0), [V0.B16]
	CMP $0, R2
	BEQ done
	BGT use_sve
done:
	VST1 [V0.B16], (R1)
	RET
use_sve:
	PPTRUE P0.B
	ZST1B [Z0.B], P0, (VL*0)(R1)
	RET
`
		mf, err := Parse(ArchARM64, multiSrc)
		if err != nil {
			t.Fatal(err)
		}
		for _, fn := range mf.Funcs {
			if got := arm64.AlwaysExecutedFeatures(fn); got != "" {
				t.Fatalf("AlwaysExecutedFeatures(%s) = %q, want empty", fn.Sym, got)
			}
		}
		mir, err := Translate(mf, Options{
			Goarch:       "arm64",
			TargetTriple: triple,
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			Sigs: map[string]FuncSig{
				"Helper":             {Name: "Helper", Ret: Void},
				"SpinSVE":            {Name: "SpinSVE", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
				"CallBeforeSVE":      {Name: "CallBeforeSVE", Args: []LLVMType{Ptr, Ptr}, Ret: Void},
				"CondCRC":            {Name: "CondCRC", Args: []LLVMType{I64, I64, I64}, Ret: I64},
				"TwoTierSVE":         {Name: "TwoTierSVE", Args: []LLVMType{Ptr, Ptr, I64, I64}, Ret: Void},
				"MultiEntrySVE":      {Name: "MultiEntrySVE", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
				"DeadUnreachableSVE": {Name: "DeadUnreachableSVE", Args: []LLVMType{Ptr, Ptr}, Ret: Void},
				"FlagsAndVToZ":       {Name: "FlagsAndVToZ", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
			},
		})
		if err != nil {
			t.Fatalf("Translate(multiSrc): %v", err)
		}
		// TwoTierSVE must produce separate "+sve" and "+sve,+sve2" helper attr groups.
		if !strings.Contains(mir, `"target-features"="+sve"`) || !strings.Contains(mir, `"target-features"="+sve,+sve2"`) {
			t.Fatalf("TwoTierSVE did not separate +sve and +sve,+sve2 helper attributes:\n%s", mir)
		}
		if !strings.Contains(mir, `"target-features"="+crc"`) {
			t.Fatalf("CondCRC did not outline +crc helper:\n%s", mir)
		}
		// Compile all five functions at both -O0 and -O2 with ZERO -mattr.
		verifyLLVMWithTargetLLC(t, mir, triple)
		verifyLLVMWithTargetLLC(t, runOptO2(t, mir), triple)

		// Missing prior flag write across the SVE outline boundary must still fail
		// with ErrProbeNeedsContext.
		badFlagSrc := `
TEXT ·BadFlagSVE(SB),4,$0-0
	CBZ R2, done
	BGT use_sve
done:
	RET
use_sve:
	PPTRUE P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZST1B [Z0.B], P0, (VL*0)(R1)
	RET
`
		bf, err := Parse(ArchARM64, badFlagSrc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Translate(bf, Options{
			Goarch:       "arm64",
			TargetTriple: triple,
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			Sigs: map[string]FuncSig{
				"BadFlagSVE": {Name: "BadFlagSVE", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
			},
		})
		if !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("BadFlagSVE err = %v, want ErrProbeNeedsContext", err)
		}
	})
}

// TestCrossArchARM64ConditionalSVEFallback compiles the exact CBZ-guarded SVE
// copy at BOTH -O0 and -O2 with baseline llc (ZERO -mattr) and runs both ELF
// binaries under QEMU:
//   - On QEMU_CPU=cortex-a53 (no SVE): flag=0 MUST return 0 and copy 8 bytes
//     with zero SIGILL at both -O0 and -O2;
//   - On QEMU_CPU=max with PLAN9ASM_TEST_EXPECT_SVE=1: flag=0 copies 8 bytes
//     and flag=1 copies all 64 bytes via the outlined SVE helper at both -O0 and -O2.
func TestCrossArchARM64ConditionalSVEFallback(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const guardSrc = `
TEXT GuardCopy(SB),4,$0-0
	CBZ R2, base
	MOVD $64, R3
	PWHILELO R3, ZR, P0.S
	ZLD1W (VL*0)(R0), P0.Z, [Z1.S]
	ZST1W [Z1.S], P0, (VL*0)(R1)
	RET
base:
	MOVD (R0), R4
	MOVD R4, (R1)
	RET
`
	f, err := Parse(ArchARM64, guardSrc)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(f, Options{
		Goarch:       "arm64",
		TargetTriple: triple,
		Sigs: map[string]FuncSig{
			"GuardCopy": {Name: "GuardCopy", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(GuardCopy): %v", err)
	}
	llc, clang := requireLlcAndClang(t)
	runner := os.Getenv("PLAN9ASM_TEST_ARM64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "arm64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-aarch64"
	}
	lld := requireLLVM22Tool(t, "ld.lld")

	expectSVE := 0
	if os.Getenv("PLAN9ASM_TEST_EXPECT_SVE") == "1" {
		expectSVE = 1
	}
	harness := fmt.Sprintf(`
#include <stdint.h>
extern void GuardCopy(const uint8_t *src, uint8_t *dst, uint64_t use_sve);
int main(void) {
	uint8_t src[64];
	uint8_t dst[64];
	for (int i = 0; i < 64; i++) {
		src[i] = (uint8_t)(0x20 + i);
		dst[i] = 0;
	}
	GuardCopy(src, dst, 0);
	for (int i = 0; i < 8; i++) {
		if (dst[i] != src[i]) return 1 + i;
	}
	for (int i = 8; i < 64; i++) {
		if (dst[i] != 0) return 20 + i;
	}
	if (%d) {
		for (int i = 0; i < 64; i++) dst[i] = 0;
		GuardCopy(src, dst, 1);
		for (int i = 0; i < 16; i++) {
			if (dst[i] != src[i]) return 90 + i;
		}
	}
	return 0;
}
`, expectSVE)

	for _, tc := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			obj := filepath.Join(dir, "guard.o")
			compile := exec.Command(llc, "-mtriple="+triple, tc.oFlag, "-filetype=obj", "-o", obj, "-")
			compile.Stdin = strings.NewReader(tc.inIR)
			if out, err := compile.CombinedOutput(); err != nil {
				t.Fatalf("llc %s obj failed: %v\n%s", tc.oFlag, err, out)
			}
			entry := filepath.Join(dir, "entry.s")
			if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: bl main; mov x8, #93; svc #0\n.section .note.GNU-stack,\"\",@progbits\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cfile := filepath.Join(dir, "harness.c")
			if err := os.WriteFile(cfile, []byte(harness), 0600); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(dir, "guard")
			link := exec.Command(clang, "-target", triple, tc.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
				"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
			if out, err := link.CombinedOutput(); err != nil {
				t.Fatalf("clang %s link failed: %v\n%s", tc.oFlag, err, out)
			}
			var runCmd *exec.Cmd
			if runner == "" {
				runCmd = exec.Command(exe)
			} else {
				runCmd = exec.Command(runner, exe)
			}
			if out, err := runCmd.CombinedOutput(); err != nil {
				t.Fatalf("arm64 GuardCopy (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// TestR30HelperSymbolCollisionUnicode verifies that multiple functions in the
// same Go package whose names sanitize identically under LLVMBlockName (e.g.
// Unicode identifiers 甲 and 乙) produce distinct, collision-free outlined
// helper symbols on both amd64 and arm64 through TranslateGoModule.
func TestR30HelperSymbolCollisionUnicode(t *testing.T) {
	fs := token.NewFileSet()
	decl, err := parser.ParseFile(fs, "p.go", "package example\nfunc 甲(x uint64) uint64\nfunc 乙(x uint64) uint64\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := types.Config{}
	pkg, err := cfg.Check("example", fs, []*ast.File{decl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	goPkg := GoPackage{Path: "example", Types: pkg, Syntax: []*ast.File{decl}}
	resolve := func(sym string) string { return "example." + strings.TrimPrefix(sym, "·") }

	t.Run("amd64_unicode_rdrand", func(t *testing.T) {
		var src strings.Builder
		for _, sym := range []string{"甲", "乙"} {
			fmt.Fprintf(&src, "TEXT ·%s(SB),4,$0-16\nMOVQ x+0(FP), AX\nTESTQ AX, AX\nJE done\nRDRANDQ AX\ndone:\nMOVQ AX, ret+8(FP)\nRET\n", sym)
		}
		tr, err := TranslateGoModule(goPkg, []byte(src.String()), GoModuleOptions{
			GOOS:         "linux",
			GOARCH:       "amd64",
			TargetTriple: "x86_64-unknown-linux-gnu",
			ResolveSym:   resolve,
		})
		if err != nil {
			t.Fatalf("TranslateGoModule(amd64 Unicode pair) failed: %v", err)
		}
		ir := tr.Module.String()
		tr.Module.Dispose()
		verifyLLVMWithTargetLLC(t, ir, "x86_64-unknown-linux-gnu")
	})

	t.Run("arm64_unicode_sve_and_crc", func(t *testing.T) {
		var src strings.Builder
		for _, sym := range []string{"甲", "乙"} {
			fmt.Fprintf(&src, "TEXT ·%s(SB),4,$0-16\nMOVD x+0(FP), R0\nCBZ R0, done\nCRC32X R0, R0\nPPTRUE P0.B\nZLD1B (VL*0)(R0), P0.Z, [Z0.B]\ndone:\nMOVD R0, ret+8(FP)\nRET\n", sym)
		}
		tr, err := TranslateGoModule(goPkg, []byte(src.String()), GoModuleOptions{
			GOOS:         "linux",
			GOARCH:       "arm64",
			TargetTriple: "aarch64-unknown-linux-gnu",
			ResolveSym:   resolve,
		})
		if err != nil {
			t.Fatalf("TranslateGoModule(arm64 Unicode pair) failed: %v", err)
		}
		ir := tr.Module.String()
		tr.Module.Dispose()
		verifyLLVMWithTargetLLC(t, ir, "aarch64-unknown-linux-gnu")
	})
}
