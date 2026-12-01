package plan9asm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/arm64"
)

// TestR33ARM64ADRCanonicalEquality verifies that every ADR / ADRP referencing
// the same source label emits the exact same canonical blockaddress constant
// regardless of whether ADR executes in the outer function, the +sve carrier,
// or an outlined feature helper.
func TestR33ARM64ADRCanonicalEquality(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33adr

func AddrCheck(a uint64) uint64
func AddrJoin(a uint64) uint64
func AddrMultiTier(a uint64) uint64
`
	const asmSrc = `TEXT ·AddrCheck(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR join, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AddrJoin(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADR join, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AddrMultiTier(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR join, R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r33adr", goSrc, asmSrc, "arm64", triple)

	baRe := regexp.MustCompile(`blockaddress\([^)]+\)`)
	for _, fn := range []string{"AddrCheck", "AddrJoin", "AddrMultiTier"} {
		outerBody := extractLLVMFuncBody(t, ir, fn)
		helpersBody := extractLLVMOutlinedHelperBodies(t, ir, outerBody)
		matches := baRe.FindAllString(outerBody+"\n"+helpersBody, -1)
		if len(matches) < 2 {
			t.Fatalf("@%s expected >=2 blockaddress references across outer+helpers, got %v", fn, matches)
		}
		first := matches[0]
		for _, m := range matches[1:] {
			if m != first {
				t.Fatalf("@%s emitted inconsistent blockaddress constants for the same source label: %q vs %q", fn, first, m)
			}
		}
	}
	verifyLLVMWithTargetLLC(t, ir, triple)
	verifyLLVMWithTargetLLC(t, runOptO2(t, ir), triple)
}

// TestCrossArchARM64ADRCanonicalEquality verifies under QEMU at -O0 and -O2
// across cortex-a53, a64fx, and max that:
//   - AddrCheck returns 1 on BOTH scalar (a=0) and SVE (a=1) paths;
//   - AddrJoin(0) == AddrJoin(1) (identical non-zero address across paths);
//   - AddrMultiTier(0) == AddrMultiTier(1) == AddrMultiTier(3) across outer,
//     +sve carrier, and +sve2 helper.
func TestCrossArchARM64ADRCanonicalEquality(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33adr

func AddrCheck(a uint64) uint64
func AddrJoin(a uint64) uint64
func AddrMultiTier(a uint64) uint64
func EarlyReturn(a uint64) uint64
`
	const asmSrc = `TEXT ·AddrCheck(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR join, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AddrJoin(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADR join, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AddrMultiTier(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR join, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·EarlyReturn(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, base
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, one
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
	MOVD $38, R1
	MOVD R1, ret+8(FP)
	RET
one:
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
base:
	MOVD $36, R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r33adr", goSrc, asmSrc, "arm64", triple)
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
	expectSVE2 := 0
	if os.Getenv("PLAN9ASM_TEST_EXPECT_SVE2") == "1" {
		expectSVE2 = 1
	}

	harness := fmt.Sprintf(`
#include <stdint.h>
extern uint64_t AddrCheck(uint64_t);
extern uint64_t AddrJoin(uint64_t);
extern uint64_t AddrMultiTier(uint64_t);
extern uint64_t EarlyReturn(uint64_t);

int main(void) {
	if (AddrCheck(0) != 1) return 1;
	uint64_t j0 = AddrJoin(0);
	if (j0 == 0) return 2;
	uint64_t m0 = AddrMultiTier(0);
	if (m0 == 0) return 3;
	if (EarlyReturn(0) != 36) return 4;

	if (%d) {
		if (AddrCheck(1) != 1) return 10;
		if (AddrJoin(1) != j0) return 11;
		if (AddrMultiTier(1) != m0) return 12;
		if (EarlyReturn(1) != 37) return 13;
	}
	if (%d) {
		if (AddrMultiTier(3) != m0) return 20;
		if (EarlyReturn(3) != 38) return 21;
	}
	return 0;
}
`, expectSVE, expectSVE2)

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
			obj := filepath.Join(dir, "adreq.o")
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
			exe := filepath.Join(dir, "adreq")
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
				t.Fatalf("arm64 ADRCanonicalEquality (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// TestR33ARM64BRKImmediateSVEAndResume verifies that WORD $0xd4200000 (raw BRK #0)
// or named BRK $0 immediately followed by SVE instructions (either directly or
// across a resume: label) translates cleanly through TranslateGoModule, retains
// the fallthrough CFG edge to the outlined SVE helper, and keeps +sve/addvl out
// of the outer function prologue before brk #0.
func TestR33ARM64BRKImmediateSVEAndResume(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33brk

func RawNext(a uint64) uint64
func NameNext(a uint64) uint64
func RawLabel(a uint64) uint64
`
	const asmSrc = `TEXT ·RawNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·NameNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	BRK $0
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·RawLabel(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
resume:
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
`
	f, err := Parse(ArchARM64, asmSrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range f.Funcs {
		if got := arm64.AlwaysExecutedFeatures(fn); got != "" {
			t.Fatalf("AlwaysExecutedFeatures(%s) = %q, want empty", fn.Sym, got)
		}
	}

	ir := translateR31GoModule(t, "r33brk", goSrc, asmSrc, "arm64", triple)
	llc := requireLLVM22Tool(t, "llc")
	for _, tc := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run("llc_"+tc.name, func(t *testing.T) {
			cmd := exec.Command(llc, "-mtriple="+triple, tc.oFlag, "-filetype=asm", "-o", "-", "-")
			cmd.Stdin = strings.NewReader(tc.inIR)
			asmOut, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("llc %s asm failed: %v\n%s", tc.oFlag, err, asmOut)
			}
			for _, fn := range []string{"RawNext", "NameNext", "RawLabel"} {
				outerAsm := extractASMFunc(string(asmOut), fn)
				if !strings.Contains(outerAsm, "brk\t#0") && !strings.Contains(outerAsm, "brk #0") {
					t.Fatalf("outer %s (%s) missing brk #0:\n%s", fn, tc.name, outerAsm)
				}
				for _, forbidden := range []string{"addvl", "addpl", "whilelo", "cntp"} {
					if strings.Contains(outerAsm, forbidden) {
						t.Fatalf("outer %s (%s) leaked SVE instruction %q before brk #0:\n%s", fn, tc.name, forbidden, outerAsm)
					}
				}
			}
		})
	}
}

// TestCrossArchARM64BRKResumeExecution verifies BRK immediately before SVE
// under QEMU at -O0 and -O2 across all three ARM64 CPU tiers:
//   - On cortex-a53 (baseline): SIGTRAP is delivered BEFORE any SVE instruction
//     (never SIGILL);
//   - On a64fx and max (PLAN9ASM_TEST_EXPECT_SVE=1): a SA_SIGINFO SIGTRAP
//     handler advances uc_mcontext.pc past the 4-byte brk #0 instruction,
//     resumes into the outlined SVE helper, and verifies SIGTRAP count == 1
//     and return value == 37 for RawNext, NameNext, and RawLabel.
func TestCrossArchARM64BRKResumeExecution(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33brk

func RawNext(a uint64) uint64
func NameNext(a uint64) uint64
func RawLabel(a uint64) uint64
`
	const asmSrc = `TEXT ·RawNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·NameNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	BRK $0
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·RawLabel(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
resume:
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r33brk", goSrc, asmSrc, "arm64", triple)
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
extern uint64_t RawNext(uint64_t);
extern uint64_t NameNext(uint64_t);
extern uint64_t RawLabel(uint64_t);

struct k_sigaction {
	void (*sa_sigaction)(int, void *, void *);
	uint64_t sa_flags;
	void (*sa_restorer)(void);
	uint64_t sa_mask;
};

static volatile uint64_t trap_count = 0;

static void sys_exit(int code) {
	register int64_t x0 __asm__("x0") = code;
	register int64_t x8 __asm__("x8") = 93;
	__asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
	for (;;) {}
}

static void on_sigill(int sig, void *info, void *uctx) {
	(void)sig; (void)info; (void)uctx;
	sys_exit(44);
}

static void on_sigtrap_exit(int sig, void *info, void *uctx) {
	(void)sig; (void)info; (void)uctx;
	sys_exit(0);
}

static void on_sigtrap_resume(int sig, void *info, void *uctx) {
	(void)sig; (void)info;
	trap_count++;
	// On Linux AArch64, offsetof(ucontext_t, uc_mcontext.pc) == 440.
	uint64_t *pc = (uint64_t *)((uint8_t *)uctx + 440);
	*pc += 4;
}

static int install_handler(int sig, void (*fn)(int, void *, void *)) {
	struct k_sigaction act;
	act.sa_sigaction = fn;
	act.sa_flags = 4; // SA_SIGINFO
	act.sa_restorer = 0;
	act.sa_mask = 0;
	register int64_t x0 __asm__("x0") = sig;
	register int64_t x1 __asm__("x1") = (int64_t)(uintptr_t)&act;
	register int64_t x2 __asm__("x2") = 0;
	register int64_t x3 __asm__("x3") = 8;
	register int64_t x8 __asm__("x8") = 134; // SYS_rt_sigaction
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
	return (int)x0;
}

int main(void) {
	if (install_handler(4, on_sigill) != 0) return 91;
	if (!%d) {
		// On baseline CPU (no SVE): verify SIGTRAP arrives before any SVE instruction.
		if (install_handler(5, on_sigtrap_exit) != 0) return 92;
		(void)RawNext(1);
		return 99;
	}
	if (install_handler(5, on_sigtrap_resume) != 0) return 93;

	trap_count = 0;
	if (RawNext(1) != 37 || trap_count != 1) return 10;

	trap_count = 0;
	if (NameNext(1) != 37 || trap_count != 1) return 11;

	trap_count = 0;
	if (RawLabel(1) != 37 || trap_count != 1) return 12;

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
			obj := filepath.Join(dir, "brkresume.o")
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
			exe := filepath.Join(dir, "brkresume")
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
				t.Fatalf("arm64 BRKResumeExecution (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}
