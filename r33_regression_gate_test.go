package plan9asm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/arm64"
)

// TestR33ARM64ADRCanonicalEquality verifies that:
//   - Every local-label / PC-relative ARM64 ADR or ADRP form (consecutive label
//     aliases, distinct label equality, unreachable literal-pool labels with or
//     without SVE, page checks, and cross-helper label addresses) is explicitly
//     rejected with ErrProbeNeedsContext instead of silently miscomputing via
//     LLVM blockaddress;
//   - Consecutive source labels (synonym: followed by join:) merge onto one
//     LLVM basic block in both pure-scalar and conditional-SVE functions;
//   - Global (SB) symbol ADR / ADRP across outer, +sve carrier, and +sve2
//     helpers emit zero blockaddress constants and pass opt -O2 + llc.
func TestR33ARM64ADRCanonicalEquality(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33adr

func F(a uint64) uint64
`
	rejected := []struct {
		name string
		asm  string
	}{
		{
			name: "aliases_with_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR synonym, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
synonym:
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "aliases_plain_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR synonym, R5
	CBZ R0, join
	ADD $1, R2, R2
synonym:
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "different_labels_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR left, R5
	ADR right, R6
	CMP R5, R6
	CSET EQ, R1
	CBZ R0, left
right:
	ADD $1, R0, R0
	B done
left:
	SUB $1, R0, R0
done:
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "dead_aligned_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR datum, R5
	AND $3, R5, R1
	MOVD R1, ret+8(FP)
	RET
datum:
	WORD $0xd503201f
	RET
`,
		},
		{
			name: "dead_page_adrp_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADRP datum, R5
	CMP $0, R5
	CSET NE, R1
	MOVD R1, ret+8(FP)
	RET
datum:
	WORD $0xd503201f
	RET
`,
		},
		{
			name: "dead_aligned_with_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR datum, R5
	CBZ R0, join
	PWHILELO R0, ZR, P0.B
join:
	AND $3, R5, R1
	MOVD R1, ret+8(FP)
	RET
datum:
	WORD $0xd503201f
	RET
`,
		},
		{
			name: "addrcheck_across_sve",
			asm: `TEXT ·F(SB),4,$0-16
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
`,
		},
		{
			name: "page_adrp_across_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADRP join, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADRP join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, err := translateR31GoModuleErr(t, "r33adr", goSrc, tc.asm, "arm64", triple)
			if !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("%s: TranslateGoModule err = %v, want ErrProbeNeedsContext", tc.name, err)
			}
		})
	}

	const okGoSrc = `package r33ok

func AliasPlain(a uint64) uint64
func AliasSVE(a uint64) uint64
func SymMultiTier(a uint64) uint64
`
	const okAsmSrc = `DATA ·symtbl+0(SB)/8, $0x0123456789abcdef
GLOBL ·symtbl(SB), 24, $8

TEXT ·AliasPlain(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $10, R1
	CBZ R0, join
	MOVD $20, R1
	B synonym
synonym:
join:
	ADD $5, R1, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AliasSVE(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	MOVD $10, R1
	CBZ R0, join
	TBZ $1, R0, alt
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADD $20, R2, R1
	B synonym
alt:
	MOVD $20, R1
synonym:
join:
	ADD $5, R1, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·SymMultiTier(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR ·symtbl(SB), R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR ·symtbl(SB), R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r33ok", okGoSrc, okAsmSrc, "arm64", triple)
	if strings.Contains(ir, "blockaddress(") {
		t.Fatalf("unexpected blockaddress in ARM64 IR:\n%s", ir)
	}
	for _, fn := range []string{"AliasPlain", "AliasSVE"} {
		body := extractLLVMFuncBody(t, ir, fn)
		if strings.Contains(body, "_join:") {
			t.Fatalf("@%s did not merge consecutive labels synonym:/join: into a single LLVM block:\n%s", fn, body)
		}
		if !strings.Contains(body, "_synonym:") {
			t.Fatalf("@%s missing merged synonym block label:\n%s", fn, body)
		}
	}
	verifyLLVMWithTargetLLC(t, ir, triple)
	verifyLLVMWithTargetLLC(t, runOptO2(t, ir), triple)
}

// TestCrossArchARM64ADRCanonicalEquality verifies under QEMU at -O0 and -O2
// across cortex-a53, a64fx, and max that:
//   - Global (SB) symbol ADR / ADRP produces identical, aligned, non-zero
//     addresses and matching 4KB pages across outer, +sve carrier, and +sve2
//     helpers;
//   - Consecutive source labels (synonym: / join:) merged onto a single block
//     execute identically across scalar and SVE paths;
//   - EarlyReturn (early.s) returns 36 (scalar), 37 (SVE1), and 38 (SVE2).
func TestCrossArchARM64ADRCanonicalEquality(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33ok

func SymAddrCheck(a uint64) uint64
func SymAddrVal(a uint64) uint64
func SymPageVal(a uint64) uint64
func AliasSVE(a uint64) uint64
func EarlyReturn(a uint64) uint64
`
	const asmSrc = `DATA ·symtbl+0(SB)/8, $0x0123456789abcdef
GLOBL ·symtbl(SB), 24, $8

TEXT ·SymAddrCheck(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR ·symtbl(SB), R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR ·symtbl(SB), R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·SymAddrVal(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR ·symtbl(SB), R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·SymPageVal(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADRP ·symtbl(SB), R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AliasSVE(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	MOVD $10, R1
	CBZ R0, join
	TBZ $1, R0, alt
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADD $20, R2, R1
	B synonym
alt:
	MOVD $20, R1
synonym:
join:
	ADD $5, R1, R1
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
	ir := translateR31GoModule(t, "r33ok", goSrc, asmSrc, "arm64", triple)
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
extern uint64_t SymAddrCheck(uint64_t);
extern uint64_t SymAddrVal(uint64_t);
extern uint64_t SymPageVal(uint64_t);
extern uint64_t AliasSVE(uint64_t);
extern uint64_t EarlyReturn(uint64_t);

int main(void) {
	if (SymAddrCheck(0) != 1) return 1;
	uint64_t a0 = SymAddrVal(0);
	uint64_t p0 = SymPageVal(0);
	if (a0 == 0 || p0 == 0) return 2;
	if ((a0 & ~4095ULL) != p0) return 3;
	if (*(const uint64_t *)a0 != 0x0123456789abcdefULL) return 4;
	if (AliasSVE(0) != 15) return 5;
	if (AliasSVE(1) != 25) return 6;
	if (EarlyReturn(0) != 36) return 7;

	if (%d) {
		if (SymAddrCheck(1) != 1) return 10;
		if (SymAddrVal(1) != a0) return 11;
		if (SymPageVal(1) != p0) return 12;
		if (AliasSVE(3) != 33) return 13;
		if (EarlyReturn(1) != 37) return 14;
	}
	if (%d) {
		if (SymAddrCheck(3) != 1) return 20;
		if (SymAddrVal(3) != a0) return 21;
		if (SymPageVal(3) != p0) return 22;
		if (EarlyReturn(3) != 38) return 23;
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
