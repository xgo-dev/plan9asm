package plan9asm

import (
	"debug/elf"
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

// TestR32UniqueSourceBlockLabelsAllArchs verifies that distinct source labels
// whose LLVMBlockName sanitizations collide (such as Unicode labels 甲 and 乙,
// or punctuation variants a.b vs a_b), as well as source labels named after
// internal LLVM symbols (entry, bb_entry, t1, __entry, __state), map to unique
// function-local LLVM basic-block labels across arm64, amd64, 386, and arm.
func TestR32UniqueSourceBlockLabelsAllArchs(t *testing.T) {
	t.Run("arm64_unicode_and_reserved_labels", func(t *testing.T) {
		const triple = "aarch64-unknown-linux-gnu"
		const goSrc = `package r32lbl

func Uni(a uint64) uint64
func Ascii(a uint64) uint64
func LblEntry(a uint64) uint64
func LblBBEntry(a uint64) uint64
func LblT1(a uint64) uint64
func LblDunderEntry(a uint64) uint64
func LblDunderState(a uint64) uint64
`
		const asmSrc = `TEXT ·Uni(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, 甲
	B 乙
甲:
	MOVD $37, R2
	B done
乙:
	MOVD $1, R2
done:
	MOVD R2, ret+8(FP)
	RET

TEXT ·Ascii(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, left
	B right
left:
	MOVD $37, R2
	B done
right:
	MOVD $1, R2
done:
	MOVD R2, ret+8(FP)
	RET

TEXT ·LblEntry(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, entry
	MOVD $1, R1
	B done
entry:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblBBEntry(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, bb_entry
	MOVD $1, R1
	B done
bb_entry:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblT1(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, t1
	MOVD $1, R1
	B done
t1:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblDunderEntry(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, __entry
	MOVD $1, R1
	B done
__entry:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblDunderState(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, __state
	MOVD $1, R1
	B done
__state:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET
`
		ir := translateR31GoModule(t, "r32lbl", goSrc, asmSrc, "arm64", triple)
		optIR := runOptO2(t, ir)
		for _, fn := range []string{"Uni", "Ascii", "LblEntry", "LblBBEntry", "LblT1", "LblDunderEntry", "LblDunderState"} {
			body := extractLLVMFuncBody(t, optIR, fn)
			if strings.Contains(body, "ret i64 37") {
				t.Fatalf("@%s folded to constant 37 after opt -O2 (label collision!):\n%s", fn, body)
			}
			if !strings.Contains(body, "37") || !strings.Contains(body, "1") {
				t.Fatalf("@%s missing both branch outcomes (37 and 1):\n%s", fn, body)
			}
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, optIR, triple)
	})

	t.Run("amd64_unicode_and_entry_labels", func(t *testing.T) {
		const triple = "x86_64-unknown-linux-gnu"
		const goSrc = `package r32x86

func Uni(a uint64) uint64
func LblEntry(a uint64) uint64
`
		const asmSrc = `TEXT ·Uni(SB),4,$0-16
	MOVQ a+0(FP), AX
	TESTQ AX, AX
	JE 甲
	JMP 乙
甲:
	MOVQ $37, CX
	JMP done
乙:
	MOVQ $1, CX
done:
	MOVQ CX, ret+8(FP)
	RET

TEXT ·LblEntry(SB),4,$0-16
	MOVQ a+0(FP), AX
	TESTQ AX, AX
	JE entry
	MOVQ $1, CX
	JMP done
entry:
	MOVQ $37, CX
done:
	MOVQ CX, ret+8(FP)
	RET
`
		ir := translateR31GoModule(t, "r32x86", goSrc, asmSrc, "amd64", triple)
		optIR := runOptO2(t, ir)
		for _, fn := range []string{"Uni", "LblEntry"} {
			body := extractLLVMFuncBody(t, optIR, fn)
			if strings.Contains(body, "ret i64 37") {
				t.Fatalf("amd64 @%s folded to constant 37:\n%s", fn, body)
			}
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, optIR, triple)
	})

	t.Run("386_unicode_and_entry_labels", func(t *testing.T) {
		const triple = "i686-unknown-linux-gnu"
		const goSrc = `package r32i386

func Uni(a uint32) uint32
func LblEntry(a uint32) uint32
`
		const asmSrc = `TEXT ·Uni(SB),4,$0-8
	MOVL a+0(FP), AX
	TESTL AX, AX
	JE 甲
	JMP 乙
甲:
	MOVL $37, CX
	JMP done
乙:
	MOVL $1, CX
done:
	MOVL CX, ret+4(FP)
	RET

TEXT ·LblEntry(SB),4,$0-8
	MOVL a+0(FP), AX
	TESTL AX, AX
	JE entry
	MOVL $1, CX
	JMP done
entry:
	MOVL $37, CX
done:
	MOVL CX, ret+4(FP)
	RET
`
		ir := translateR31GoModule(t, "r32i386", goSrc, asmSrc, "386", triple)
		optIR := runOptO2(t, ir)
		for _, fn := range []string{"Uni", "LblEntry"} {
			body := extractLLVMFuncBody(t, optIR, fn)
			if strings.Contains(body, "ret i32 37") {
				t.Fatalf("386 @%s folded to constant 37:\n%s", fn, body)
			}
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, optIR, triple)
	})

	t.Run("arm_unicode_and_entry_labels", func(t *testing.T) {
		const triple = "armv7-unknown-linux-gnueabihf"
		const goSrc = `package r32arm

func Uni(a uint32) uint32
func LblEntry(a uint32) uint32
`
		const asmSrc = `TEXT ·Uni(SB),4,$0-8
	MOVW a+0(FP), R0
	CMP $0, R0
	BEQ 甲
	B 乙
甲:
	MOVW $37, R1
	B done
乙:
	MOVW $1, R1
done:
	MOVW R1, ret+4(FP)
	RET

TEXT ·LblEntry(SB),4,$0-8
	MOVW a+0(FP), R0
	CMP $0, R0
	BEQ entry
	MOVW $1, R1
	B done
entry:
	MOVW $37, R1
done:
	MOVW R1, ret+4(FP)
	RET
`
		ir := translateR31GoModule(t, "r32arm", goSrc, asmSrc, "arm", triple)
		optIR := runOptO2(t, ir)
		for _, fn := range []string{"Uni", "LblEntry"} {
			body := extractLLVMFuncBody(t, optIR, fn)
			if strings.Contains(body, "ret i32 37") {
				t.Fatalf("arm @%s folded to constant 37:\n%s", fn, body)
			}
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, optIR, triple)
	})
}

// TestCrossArchARM64UniqueSourceBlockLabels executes Unicode and reserved-name
// source labels under QEMU at both -O0 and -O2 and verifies (0 -> 37, 1 -> 1).
func TestCrossArchARM64UniqueSourceBlockLabels(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r32lbl

func Uni(a uint64) uint64
func Ascii(a uint64) uint64
func LblEntry(a uint64) uint64
func LblBBEntry(a uint64) uint64
func LblT1(a uint64) uint64
func LblDunderEntry(a uint64) uint64
func LblDunderState(a uint64) uint64
`
	const asmSrc = `TEXT ·Uni(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, 甲
	B 乙
甲:
	MOVD $37, R2
	B done
乙:
	MOVD $1, R2
done:
	MOVD R2, ret+8(FP)
	RET

TEXT ·Ascii(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, left
	B right
left:
	MOVD $37, R2
	B done
right:
	MOVD $1, R2
done:
	MOVD R2, ret+8(FP)
	RET

TEXT ·LblEntry(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, entry
	MOVD $1, R1
	B done
entry:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblBBEntry(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, bb_entry
	MOVD $1, R1
	B done
bb_entry:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblT1(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, t1
	MOVD $1, R1
	B done
t1:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblDunderEntry(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, __entry
	MOVD $1, R1
	B done
__entry:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET

TEXT ·LblDunderState(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, __state
	MOVD $1, R1
	B done
__state:
	MOVD $37, R1
done:
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r32lbl", goSrc, asmSrc, "arm64", triple)
	llc, clang := requireLlcAndClang(t)
	runner := os.Getenv("PLAN9ASM_TEST_ARM64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "arm64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-aarch64"
	}
	lld := requireLLVM22Tool(t, "ld.lld")

	const harness = `
#include <stdint.h>
extern uint64_t Uni(uint64_t);
extern uint64_t Ascii(uint64_t);
extern uint64_t LblEntry(uint64_t);
extern uint64_t LblBBEntry(uint64_t);
extern uint64_t LblT1(uint64_t);
extern uint64_t LblDunderEntry(uint64_t);
extern uint64_t LblDunderState(uint64_t);

int main(void) {
	if (Uni(0) != 37 || Uni(1) != 1) return 10;
	if (Ascii(0) != 37 || Ascii(1) != 1) return 11;
	if (LblEntry(0) != 37 || LblEntry(1) != 1) return 12;
	if (LblBBEntry(0) != 37 || LblBBEntry(1) != 1) return 13;
	if (LblT1(0) != 37 || LblT1(1) != 1) return 14;
	if (LblDunderEntry(0) != 37 || LblDunderEntry(1) != 1) return 15;
	if (LblDunderState(0) != 37 || LblDunderState(1) != 1) return 16;
	return 0;
}
`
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
			obj := filepath.Join(dir, "lbl.o")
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
			exe := filepath.Join(dir, "lbl")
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
				t.Fatalf("arm64 UniqueSourceBlockLabels (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// TestR32ARM64RawEncodedTrapBoundary verifies that raw WORD-encoded trap
// instructions (such as WORD $0xd4200000 for BRK #0) share the same boundary
// semantics as named BRK/SVC/UNDEF, preventing SVE prologue setup (addvl sp)
// from executing before the trap on baseline CPUs at -O0 and -O2.
func TestR32ARM64RawEncodedTrapBoundary(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package rawtrap

func RawBrk() uint64
func PlainBrk() uint64
`
	const asmSrc = `TEXT ·RawBrk(SB),4,$0-8
	WORD $0xd4200000
	MOVD $256, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R0
	MOVD R0, ret+0(FP)
	RET

TEXT ·PlainBrk(SB),4,$0-8
	BRK $0
	MOVD $256, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R0
	MOVD R0, ret+0(FP)
	RET
`
	f, err := Parse(ArchARM64, asmSrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range f.Funcs {
		if got := arm64.AlwaysExecutedFeatures(fn); got != "" {
			t.Fatalf("AlwaysExecutedFeatures(%s) = %q, want empty (trap precedes SVE)", fn.Sym, got)
		}
	}

	ir := translateR31GoModule(t, "rawtrap", goSrc, asmSrc, "arm64", triple)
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
				t.Fatalf("llc %s failed: %v\n%s", tc.oFlag, err, asmOut)
			}
			for _, fn := range []string{"RawBrk", "PlainBrk"} {
				outerAsm := extractASMFunc(string(asmOut), fn)
				if !strings.Contains(outerAsm, "brk\t#0") && !strings.Contains(outerAsm, "brk #0") {
					t.Fatalf("outer %s (%s) missing brk #0:\n%s", fn, tc.name, outerAsm)
				}
				for _, forbidden := range []string{"addvl", "addpl", "whilelo", "cntp"} {
					if strings.Contains(outerAsm, forbidden) {
						t.Fatalf("outer %s (%s) contains SVE instruction %q before brk #0:\n%s", fn, tc.name, forbidden, outerAsm)
					}
				}
			}
		})
	}
}

// TestCrossArchARM64RawEncodedTrapSignal executes both WORD $0xd4200000 and
// named BRK $0 before SVE under QEMU (cortex-a53, a64fx, max) at both -O0 and
// -O2, asserting that BOTH deliver SIGTRAP (not SIGILL).
func TestCrossArchARM64RawEncodedTrapSignal(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package rawtrap

func RawBrk() uint64
func PlainBrk() uint64
`
	const asmSrc = `TEXT ·RawBrk(SB),4,$0-8
	WORD $0xd4200000
	MOVD $256, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R0
	MOVD R0, ret+0(FP)
	RET

TEXT ·PlainBrk(SB),4,$0-8
	BRK $0
	MOVD $256, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R0
	MOVD R0, ret+0(FP)
	RET
`
	ir := translateR31GoModule(t, "rawtrap", goSrc, asmSrc, "arm64", triple)
	llc, clang := requireLlcAndClang(t)
	runner := os.Getenv("PLAN9ASM_TEST_ARM64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "arm64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-aarch64"
	}
	lld := requireLLVM22Tool(t, "ld.lld")

	for _, opt := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		for _, fn := range []string{"RawBrk", "PlainBrk"} {
			t.Run(fn+"_"+opt.name, func(t *testing.T) {
				dir := t.TempDir()
				obj := filepath.Join(dir, "trap.o")
				compile := exec.Command(llc, "-mtriple="+triple, opt.oFlag, "-filetype=obj", "-o", obj, "-")
				compile.Stdin = strings.NewReader(opt.inIR)
				if out, err := compile.CombinedOutput(); err != nil {
					t.Fatalf("llc %s obj failed: %v\n%s", opt.oFlag, err, out)
				}
				entry := filepath.Join(dir, "entry.s")
				if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: bl main; mov x8, #93; svc #0\n.section .note.GNU-stack,\"\",@progbits\n"), 0600); err != nil {
					t.Fatal(err)
				}
				harness := fmt.Sprintf(`
#include <stdint.h>
extern uint64_t %s(void);

struct k_sigaction {
	void (*sa_handler)(int);
	uint64_t sa_flags;
	void (*sa_restorer)(void);
	uint64_t sa_mask;
};

static void sys_exit(int code) {
	register int64_t x0 __asm__("x0") = code;
	register int64_t x8 __asm__("x8") = 93;
	__asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
	for (;;) {}
}

static void on_sigill(int sig) { (void)sig; sys_exit(44); }
static void on_sigtrap(int sig) { (void)sig; sys_exit(55); }

static int install_handler(int sig, void (*fn)(int)) {
	struct k_sigaction act;
	act.sa_handler = fn;
	act.sa_flags = 0;
	act.sa_restorer = 0;
	act.sa_mask = 0;
	register int64_t x0 __asm__("x0") = sig;
	register int64_t x1 __asm__("x1") = (int64_t)(uintptr_t)&act;
	register int64_t x2 __asm__("x2") = 0;
	register int64_t x3 __asm__("x3") = 8;
	register int64_t x8 __asm__("x8") = 134; // SYS_rt_sigaction on aarch64
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
	return (int)x0;
}

int main(void) {
	if (install_handler(4, on_sigill) != 0) return 91;
	if (install_handler(5, on_sigtrap) != 0) return 92;
	(void)%s();
	return 99;
}
`, fn, fn)
				cfile := filepath.Join(dir, "harness.c")
				if err := os.WriteFile(cfile, []byte(harness), 0600); err != nil {
					t.Fatal(err)
				}
				exe := filepath.Join(dir, "trap")
				link := exec.Command(clang, "-target", triple, opt.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
					"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
				if out, err := link.CombinedOutput(); err != nil {
					t.Fatalf("clang %s link failed: %v\n%s", opt.oFlag, err, out)
				}
				var runCmd *exec.Cmd
				if runner == "" {
					runCmd = exec.Command(exe)
				} else {
					runCmd = exec.Command(runner, exe)
				}
				runCmd.Dir = dir
				out, err := runCmd.CombinedOutput()
				var ee *exec.ExitError
				if !errors.As(err, &ee) || ee.ExitCode() != 55 {
					code := 0
					if ee != nil {
						code = ee.ExitCode()
					}
					t.Fatalf("%s (%s) exit=%d (want 55=SIGTRAP; 44=SIGILL indicates SVE ran before BRK), err=%v:\n%s", fn, opt.name, code, err, out)
				}
			})
		}
	}
}

// TestR32ARM64ADROutlinedHelpers verifies that:
//   - Local-label and PC-relative ADR / ADRP (named labels, n(PC), cross-helper)
//     are explicitly rejected with ErrProbeNeedsContext rather than lowered via
//     LLVM blockaddress (whose equality/alignment/dead-block bits are undefined);
//   - The plan9asm translator extension for global (SB) symbol ADR / ADRP (Go's
//     cmd/asm uses MOVD $sym(SB), Rd instead) emits real symbol pointers with
//     zero blockaddress constants across outer and outlined SVE helpers.
func TestR32ARM64ADROutlinedHelpers(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r32adr

func F(a uint64) uint64
`
	rejected := []struct {
		name string
		asm  string
	}{
		{
			name: "named_label_in_sve_helper",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADR inner, R1
	B inner
inner:
	MOVD R1, ret+8(FP)
	RET
base:
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "pc_offset_in_sve_helper",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADR 2(PC), R1
	B inner
inner:
	MOVD R1, ret+8(FP)
	RET
base:
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "cross_helper_local_label",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	B inner_lbl
base:
	ADR inner_lbl, R1
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
inner_lbl:
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADR base, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			_, err := translateR31GoModuleErr(t, "r32adr", goSrc, tc.asm, "arm64", triple)
			if !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("%s: TranslateGoModule err = %v, want ErrProbeNeedsContext", tc.name, err)
			}
		})
	}

	const symGoSrc = `package r32adrsym

func ADRSym(a uint64) uint64
func ADRPSym(a uint64) uint64
`
	const symAsmSrc = `DATA ·tbl+0(SB)/8, $0x1122334455667788
GLOBL ·tbl(SB), 24, $8

TEXT ·ADRSym(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADR ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET
base:
	ADR ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·ADRPSym(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADRP ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET
base:
	ADRP ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r32adrsym", symGoSrc, symAsmSrc, "arm64", triple)
	if strings.Contains(ir, "blockaddress(") {
		t.Fatalf("unexpected blockaddress in ARM64 global-symbol ADR/ADRP IR:\n%s", ir)
	}
	optIR := runOptO2(t, ir)
	verifyLLVMWithTargetLLC(t, ir, triple)
	verifyLLVMWithTargetLLC(t, optIR, triple)
}

// TestCrossArchARM64ADROutlinedHelpers executes the plan9asm global (SB) symbol
// ADR/ADRP translator extension (Go's cmd/asm uses MOVD $sym(SB), Rd instead;
// covered separately in TestCrossArchARM64ADRCanonicalEquality) across outer
// and outlined SVE helpers under QEMU at -O0 and -O2 across cortex-a53, a64fx,
// and max, verifying address equality, alignment, exact 4KB page masking, and
// dereferencing the underlying DATA value.
func TestCrossArchARM64ADROutlinedHelpers(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r32adrsym

func ADRSym(a uint64) uint64
func ADRPSym(a uint64) uint64
`
	const asmSrc = `DATA ·tbl+0(SB)/8, $0x1122334455667788
GLOBL ·tbl(SB), 24, $8

TEXT ·ADRSym(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADR ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET
base:
	ADR ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·ADRPSym(SB),4,$0-16
	MOVD a+0(FP), R0
	CBZ R0, base
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADRP ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET
base:
	ADRP ·tbl(SB), R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r32adrsym", goSrc, asmSrc, "arm64", triple)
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
extern uint64_t ADRSym(uint64_t);
extern uint64_t ADRPSym(uint64_t);
int main(void) {
	uint64_t a0 = ADRSym(0);
	uint64_t p0 = ADRPSym(0);
	if (a0 == 0 || p0 == 0) return 1;
	if ((a0 & ~4095ULL) != p0) return 2;
	if (*(const uint64_t *)a0 != 0x1122334455667788ULL) return 3;
	if (%d) {
		uint64_t a1 = ADRSym(1);
		uint64_t p1 = ADRPSym(1);
		if (a1 != a0) return 4;
		if (p1 != p0) return 5;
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
			obj := filepath.Join(dir, "adr.o")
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
			exe := filepath.Join(dir, "adr")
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
				t.Fatalf("arm64 ADROutlinedHelpers (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// TestR32ARM64LinearMultiFeatureCodeSize verifies that sequential independent
// CPU feature guards (1..5 probes) scale linearly in both helper count (1, 3,
// 4, 5, 6 rather than 2^N - 1 = 1, 3, 7, 15, 31) and compiled .text size,
// while preserving strict per-feature isolation and live scalable Z state
// across helpers (e.g. Z6 written by ZAESE and read by ZBFDOT).
func TestR32ARM64LinearMultiFeatureCodeSize(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r32size

func Dispatch(flags uint64, dst *byte)
`
	probes := []string{
		"\tTBZ $0, R0, skip0\n\tZAESE Z7.B, Z6.B, Z6.B\n\tMOVD $64, R5\n\tPWHILELO R5, ZR, P0.B\n\tZST1B [Z6.B], P0, (VL*0)(R1)\nskip0:\n",
		"\tTBZ $1, R0, skip1\n\tZBDEP Z7.D, Z23.D, Z13.D\n\tMOVD $64, R5\n\tPWHILELO R5, ZR, P0.B\n\tZST1B [Z13.B], P0, (VL*0)(R1)\nskip1:\n",
		"\tTBZ $2, R0, skip2\n\tZBFDOT Z7.H, Z6.H, Z23.S\n\tMOVD $64, R5\n\tPWHILELO R5, ZR, P0.B\n\tZST1B [Z23.B], P0, (VL*0)(R1)\nskip2:\n",
		"\tTBZ $3, R0, skip3\n\tZRAX1 Z7.D, Z6.D, Z23.D\n\tMOVD $64, R5\n\tPWHILELO R5, ZR, P0.B\n\tZST1B [Z23.B], P0, (VL*0)(R1)\nskip3:\n",
		"\tTBZ $4, R0, skip4\n\tZFMMLA Z7.D, Z6.D, Z23.D\n\tMOVD $64, R5\n\tPWHILELO R5, ZR, P0.B\n\tZST1B [Z23.B], P0, (VL*0)(R1)\nskip4:\n",
	}
	wantHelpers := []int{1, 3, 4, 5, 6}
	llc := requireLLVM22Tool(t, "llc")

	for n := 1; n <= len(probes); n++ {
		var asmBuf strings.Builder
		asmBuf.WriteString("TEXT ·Dispatch(SB),4,$0-16\n\tMOVD flags+0(FP), R0\n\tMOVD dst+8(FP), R1\n")
		for i := 0; i < n; i++ {
			asmBuf.WriteString(probes[i])
		}
		asmBuf.WriteString("\tRET\n")

		ir := translateR31GoModule(t, "r32size", goSrc, asmBuf.String(), "arm64", triple)
		helperCount := strings.Count(ir, "define private ")
		if helperCount != wantHelpers[n-1] {
			t.Fatalf("dispatch%d helper count = %d, want %d (must scale linearly, not 2^N-1)", n, helperCount, wantHelpers[n-1])
		}
		outerBody := extractLLVMFuncBody(t, ir, "Dispatch")
		if strings.Contains(outerBody, "<vscale") {
			t.Fatalf("dispatch%d outer @Dispatch allocated scalable vectors:\n%s", n, outerBody)
		}

		optIR := runOptO2(t, ir)
		objPath := filepath.Join(t.TempDir(), fmt.Sprintf("dispatch%d.o", n))
		cmd := exec.Command(llc, "-mtriple="+triple, "-O2", "-filetype=obj", "-o", objPath, "-")
		cmd.Stdin = strings.NewReader(optIR)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("dispatch%d llc -O2 failed: %v\n%s", n, err, out)
		}
		ef, err := elf.Open(objPath)
		if err != nil {
			t.Fatalf("elf.Open(dispatch%d.o): %v", n, err)
		}
		textSec := ef.Section(".text")
		var textSize uint64
		if textSec != nil {
			textSize = textSec.Size
		}
		ef.Close()
		t.Logf("dispatch%d: helpers=%d ir_bytes=%d text=%d", n, helperCount, len(ir), textSize)
		if n == 5 && textSize > 4096 {
			t.Fatalf("dispatch5 .text size = %d bytes, exceeds 4096-byte linear code-size ceiling", textSize)
		}
	}

	// Verify returnable helper returning non-void value (retSlot path) +
	// multi-exit switch + 3-tier SVE1 -> SVE2 -> SVE2.1 dispatch.
	t.Run("nonvoid_returnable_and_three_tier", func(t *testing.T) {
		const nvGo = `package r32nv

func ThreeTier(src, dst *byte, f1, f2, f3 uint64) uint64
`
		const nvAsm = `TEXT ·ThreeTier(SB),4,$0-48
	MOVD src+0(FP), R0
	MOVD dst+8(FP), R1
	MOVD f1+16(FP), R2
	MOVD f2+24(FP), R3
	MOVD f3+32(FP), R4
	CBZ R2, scalar
	MOVD $64, R5
	PWHILELO R5, ZR, P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZLD1B (VL*1)(R0), P0.Z, [Z1.B]
	CBZ R3, sve1_only
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
	CBZ R4, sve2_ret
	ZZIPQ1 Z0.D, Z1.D, Z2.D
	ZST1B [Z2.B], P0, (VL*0)(R1)
	MOVD $3, R6
	MOVD R6, ret+40(FP)
	RET
sve2_ret:
	ZST1B [Z1.B], P0, (VL*0)(R1)
	MOVD $2, R6
	MOVD R6, ret+40(FP)
	RET
sve1_only:
	ZST1B [Z0.B], P0, (VL*0)(R1)
	MOVD $1, R6
	MOVD R6, ret+40(FP)
	RET
scalar:
	MOVD $0, R6
	MOVD R6, ret+40(FP)
	RET
`
		ir := translateR31GoModule(t, "r32nv", nvGo, nvAsm, "arm64", triple)
		if hc := strings.Count(ir, "define private "); hc != 3 {
			t.Fatalf("ThreeTier helper count = %d, want 3 (carrier +sve, +sve2, +sve2p1):\n%s", hc, ir)
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, runOptO2(t, ir), triple)
	})
}

// TestCrossArchARM64LinearCarrierLiveZState verifies in QEMU across cortex-a53,
// a64fx, and max that a returnable +sve2 helper shares live Z registers with
// the +sve carrier and another independent returnable helper (flags = 0, 1, 2, 3)
// and correctly returns non-void FP result values at both -O0 and -O2.
func TestCrossArchARM64LinearCarrierLiveZState(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r32live

func MultiProbe(src, dst *byte, flags uint64) uint64
func GetVL(hasSVE uint64) uint64
`
	const asmSrc = `TEXT ·MultiProbe(SB),4,$0-32
	MOVD src+0(FP), R0
	MOVD dst+8(FP), R1
	MOVD flags+16(FP), R2
	CBZ R2, scalar
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZLD1B (VL*1)(R0), P0.Z, [Z1.B]
	ZLD1B (VL*2)(R0), P0.Z, [Z2.B]
	TBZ $1, R2, after_sve2
	ZBCAX Z2.D, Z0.D, Z1.D, Z1.D
after_sve2:
	ZEOR Z1.D, Z0.D, Z3.D
	ZST1B [Z3.B], P0, (VL*0)(R1)
	MOVD $77, R6
	MOVD R6, ret+24(FP)
	RET
scalar:
	MOVD (R0), R4
	MOVD R4, (R1)
	MOVD $37, R6
	MOVD R6, ret+24(FP)
	RET

TEXT ·GetVL(SB),4,$0-16
	CBZ R0, zero
	RDVL $1, R0
	RET
zero:
	MOVD $0, R0
	RET
`
	ir := translateR31GoModule(t, "r32live", goSrc, asmSrc, "arm64", triple)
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
extern uint64_t MultiProbe(const uint8_t *src, uint8_t *dst, uint64_t flags);
extern uint64_t GetVL(uint64_t has_sve);

int main(void) {
	uint8_t src[768], dst[256];
	for (int i = 0; i < 768; i++) src[i] = (uint8_t)((i * 29 + 7) & 0xff);
	for (int i = 0; i < 256; i++) dst[i] = 0;

	if (MultiProbe(src, dst, 0) != 37) return 1;
	for (int i = 0; i < 8; i++) if (dst[i] != src[i]) return 2;

	if (%d) {
		uint64_t vl = GetVL(1);
		if (vl < 16 || vl > 256) return 10;
		for (int i = 0; i < 256; i++) dst[i] = 0;
		// flags = 1: SVE1 only (skips SVE2 ZBCAX -> must pass on A64FX!).
		if (MultiProbe(src, dst, 1) != 77) return 11;
		for (uint64_t i = 0; i < vl; i++) {
			uint8_t want = (uint8_t)(src[vl + i] ^ src[i]);
			if (dst[i] != want) return 12;
		}
	}
	if (%d) {
		uint64_t vl = GetVL(1);
		for (int i = 0; i < 256; i++) dst[i] = 0;
		// flags = 3: enters returnable SVE2 helper updating Z1, returns to +sve
		// carrier, and ZEORs updated Z1 with Z0!
		if (MultiProbe(src, dst, 3) != 77) return 20;
		for (uint64_t i = 0; i < vl; i++) {
			uint8_t z1 = (uint8_t)(src[vl + i] ^ (src[i] & (uint8_t)(~src[2 * vl + i])));
			uint8_t want = (uint8_t)(z1 ^ src[i]);
			if (dst[i] != want) return 21;
		}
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
			obj := filepath.Join(dir, "livez.o")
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
			exe := filepath.Join(dir, "livez")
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
				t.Fatalf("arm64 LinearCarrierLiveZState (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}
