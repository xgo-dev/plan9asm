package plan9asm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/arm64"
)

// TestP9VerifyLayer1ImplicitRegsAndKShift verifies the Layer 1 fail-closed
// implicit-register allocation guarantees and KSHIFT imm8 >= width saturation.
func TestP9VerifyLayer1ImplicitRegsAndKShift(t *testing.T) {
	t.Run("v4fmaddps_allocates_4reg_group_and_preserves_y1", func(t *testing.T) {
		src := `
TEXT ·v4fma(SB),NOSPLIT,$0-16
	MOVQ ptr+0(FP), SI
	VMOVDQU (SI), Y1
	V4FMADDPS 0(SI), Z0, Z4
	VMOVDQU64 Z4, (SI)
	RET
`
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "x86_64-unknown-linux-gnu",
			Goarch:       "amd64",
			Sigs: map[string]FuncSig{
				"v4fma": {
					Name:  "v4fma",
					Args:  []LLVMType{Ptr},
					Ret:   Void,
					Frame: FrameLayout{Params: []FrameSlot{{Offset: 0, Type: Ptr, Index: 0, Field: -1}}},
				},
			},
			ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(V4FMADDPS) error = %v", err)
		}
		for _, want := range []string{"%z0 = alloca <64 x i8>", "%z1 = alloca <64 x i8>", "%z2 = alloca <64 x i8>", "%z3 = alloca <64 x i8>"} {
			if !strings.Contains(ll, want) {
				t.Fatalf("missing %q in V4FMADDPS IR (4-reg group not allocated):\n%s", want, ll)
			}
		}
	})

	t.Run("maskmovou_and_vmaskmovdqu_allocate_implicit_di", func(t *testing.T) {
		for _, op := range []string{"MASKMOVOU X0, X1", "VMASKMOVDQU X0, X1"} {
			src := "TEXT ·mmov(SB),NOSPLIT,$0-8\n\t" + op + "\n\tRET\n"
			f, err := Parse(ArchAMD64, src)
			if err != nil {
				t.Fatal(err)
			}
			ll, err := Translate(f, Options{
				TargetTriple: "x86_64-unknown-linux-gnu",
				Goarch:       "amd64",
				Sigs:         map[string]FuncSig{"mmov": {Name: "mmov", Ret: Void}},
				ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if err != nil {
				t.Fatalf("Translate(%s) error = %v", op, err)
			}
			if !strings.Contains(ll, "%reg_DI = alloca i64") {
				t.Fatalf("missing %%reg_DI alloca for %s:\n%s", op, ll)
			}
		}
	})

	t.Run("386_pushal_popal_allocates_all_8_gprs", func(t *testing.T) {
		src := `
TEXT ·saveall(SB),NOSPLIT,$0-0
	PUSHAL
	POPAL
	RET
`
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "i386-unknown-linux-gnu",
			Goarch:       "386",
			Sigs:         map[string]FuncSig{"saveall": {Name: "saveall", Ret: Void}},
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(PUSHAL/POPAL) error = %v", err)
		}
		for _, reg := range []string{"AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"} {
			want := "%reg_" + reg + " = alloca i64"
			if !strings.Contains(ll, want) {
				t.Fatalf("missing %q for PUSHAL/POPAL:\n%s", want, ll)
			}
		}
	})

	t.Run("kshiftlq_imm64_saturates_to_zero", func(t *testing.T) {
		src := `
TEXT ·ksh64(SB),NOSPLIT,$0-16
	MOVQ a+0(FP), AX
	KMOVQ AX, K1
	KSHIFTLQ $64, K1, K2
	KMOVQ K2, AX
	MOVQ AX, ret+8(FP)
	RET
`
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "x86_64-unknown-linux-gnu",
			Goarch:       "amd64",
			Sigs: map[string]FuncSig{
				"ksh64": {
					Name: "ksh64",
					Args: []LLVMType{I64},
					Ret:  I64,
					Frame: FrameLayout{
						Params:  []FrameSlot{{Offset: 0, Type: I64, Index: 0, Field: -1}},
						Results: []FrameSlot{{Offset: 8, Type: I64, Index: 0, Field: -1}},
					},
				},
			},
			ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(KSHIFTLQ $64) error = %v", err)
		}
		if !strings.Contains(ll, "store i64 0, ptr %k2") {
			t.Fatalf("expected KSHIFTLQ $64 to saturate K2 to 0, got:\n%s", ll)
		}
	})

	t.Run("indirect_star_call_declares_extern_global", func(t *testing.T) {
		src := "TEXT ·icall(SB),NOSPLIT,$0-0\n\tPUSHL $7\n\tCALL *foo(SB)\n\tPOPL CX\n\tRET\n"
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "i386-unknown-linux-gnu",
			Goarch:       "386",
			Sigs:         map[string]FuncSig{"icall": {Name: "icall", Ret: I32}},
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(CALL *foo(SB)) error = %v", err)
		}
		if !strings.Contains(ll, "@foo = external global i8") || !strings.Contains(ll, "load ptr, ptr @foo") || !strings.Contains(ll, "call i32 ") {
			t.Fatalf("expected @foo external global, indirect load, and i32 stack-arg call, got:\n%s", ll)
		}
		if opt := findLLVM22Tool("opt"); opt != "" {
			cmd := exec.Command(opt, "-S", "-passes=default<O2>")
			cmd.Stdin = strings.NewReader(ll)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("opt failed on 386 PUSHL $7; CALL *foo(SB): %v\n%s", err, out)
			}
			optIR := string(out)
			if !strings.Contains(optIR, "(i32 7)") {
				t.Fatalf("expected pushed arg 7 to be forwarded as first i32 call arg after optimization, got:\n%s", optIR)
			}
		}
	})
}

func TestX86IndirectCallArgumentValues(t *testing.T) {
	opt := findLLVM22Tool("opt")
	if opt == "" {
		t.Skip("opt not found")
	}
	for _, tc := range []struct {
		name, goarch, triple, args, target, want string
		ret                                      LLVMType
	}{
		{"i386_seventh", "386", "i386-unknown-linux-gnu",
			"PUSHL $77\nPUSHL $6\nPUSHL $5\nPUSHL $4\nPUSHL $3\nPUSHL $2\nPUSHL $1\n",
			"define internal i32 @callee(i32 %a, i32 %b, i32 %c, i32 %d, i32 %e, i32 %f, i32 %g) { ret i32 %g }",
			"", I32},
		{"windows_amd64_first", "amd64", "x86_64-pc-windows-msvc", "MOVQ $7, CX\nMOVQ $99, DI\n",
			"define internal i64 @callee(i64 %a, i64 %b, i64 %c, i64 %d) { ret i64 %a }",
			"ret i64 7", I64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "TEXT ·icall(SB),NOSPLIT,$0-0\n" + tc.args + "CALL *foo(SB)\nRET\n"
			f, err := Parse(ArchAMD64, src)
			if err != nil {
				t.Fatal(err)
			}
			ll, err := Translate(f, Options{
				TargetTriple: tc.triple, Goarch: tc.goarch,
				Sigs:       map[string]FuncSig{"icall": {Name: "icall", Ret: tc.ret}},
				ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(ll, "@foo = external global i8") {
				t.Fatalf("missing function pointer declaration:\n%s", ll)
			}
			ir := strings.Replace(ll, "@foo = external global i8", "@foo = private constant ptr @callee", 1) + "\n" + tc.target + "\n"
			if tc.goarch == "386" {
				call := regexp.MustCompile(`call i32 %[^ (]+\((i32 [^,()]+, ){6}i32 [^,()]+\)`)
				if !call.MatchString(ll) {
					t.Fatalf("expected seven i386 stack arguments:\n%s", ll)
				}
				t.Run("execute", func(t *testing.T) { runI386SeventhArgument(t, ir) })
				return
			}
			cmd := exec.Command(opt, "-S", "-passes=default<O2>")
			cmd.Stdin = strings.NewReader(ir)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("expected %q in optimized indirect call: %v\n%s", tc.want, err, out)
			}
		})
	}
}

func TestWindows386StdCallAdapter(t *testing.T) {
	const body = `
	MOVL fn+0(FP), BX
	MOVL SP, BP
	MOVL $0, 0x34(FS)
	MOVL 4(BX), CX
	MOVL CX, AX
	SALL $2, AX
	SUBL AX, SP
	MOVL SP, DI
	MOVL 8(BX), SI
	CLD
	REP; MOVSL
	CALL 0(BX)
	MOVL BP, SP
	MOVL fn+0(FP), BX
	MOVL AX, 12(BX)
	MOVL DX, 16(BX)
	MOVL 0x34(FS), AX
`
	const triple = "i686-pc-windows-msvc"
	for _, tc := range []struct {
		name, sym, symbol, lastError string
	}{
		{"legacy", "runtime·asmstdcall", "runtime.asmstdcall", "\tMOVL AX, 20(BX)\n"},
		{"go126", "·asmstdcall", "internal/runtime/syscall/windows.asmstdcall", "\tMOVL AX, 20(BX)\n"},
		{"go127", "·asmstdcall", "internal/runtime/syscall/windows.asmstdcall", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "TEXT " + tc.sym + "(SB),NOSPLIT,$0-4\n" + body + tc.lastError + "\tRET\n"
			sig := FuncSig{Name: tc.symbol, Args: []LLVMType{Ptr}, Ret: Void}
			opts := Options{
				Goarch: "386", TargetTriple: triple,
				Sigs:       map[string]FuncSig{tc.symbol: sig},
				ResolveSym: func(string) string { return tc.symbol },
			}
			f, err := Parse(ArchAMD64, src)
			if err != nil {
				t.Fatal(err)
			}
			ir, err := Translate(f, opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"naked noinline", "movl 4(%ebx), %ecx", "rep movsl; calll *0(%ebx)",
				"movl %edx, 16(%ebx)", "movl %fs:0x34, %eax", "leal -12(%ebp), %esp",
			} {
				if !strings.Contains(ir, want) {
					t.Fatalf("missing %q in native stdcall adapter:\n%s", want, ir)
				}
			}
			if got := strings.Contains(ir, "movl %eax, 20(%ebx)"); got != (tc.lastError != "") {
				t.Fatalf("last-error store mismatch:\n%s", ir)
			}
			bad, err := Parse(ArchAMD64, strings.Replace(src, "CALL 0(BX)", "CALL 4(BX)", 1))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Translate(bad, opts); !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("incorrect function slot: got %v", err)
			}
			verifyLLVMWithTargetLLC(t, ir, triple)
		})
	}
}

func TestI386IndirectTransferRejectsDifferentIncomingStackExtents(t *testing.T) {
	for _, transfer := range []string{"CALL *foo(SB)", "JMP BX", "RET foo+8(SB)"} {
		t.Run(transfer, func(t *testing.T) {
			src := "TEXT ·icall(SB),NOSPLIT,$0-0\nCMPL AX, $0\nJE invoke\nPUSHL $7\ninvoke:\n" + transfer + "\nRET\n"
			f, err := Parse(ArchAMD64, src)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Translate(f, Options{
				Goarch: "386", TargetTriple: "i386-unknown-linux-gnu",
				Sigs:       map[string]FuncSig{"icall": {Name: "icall", Ret: Void}},
				ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if !errors.Is(err, ErrProbeNeedsContext) || !strings.Contains(err.Error(), "outgoing stack size") {
				t.Fatalf("ambiguous i386 argument extent: got %v", err)
			}
		})
	}
}

func TestCrossArch386IndirectCallReturnWords(t *testing.T) {
	const src = `TEXT wideCall(SB),NOSPLIT,$0-0
	CALL *callback(SB)
	RET

TEXT replaceHigh(SB),NOSPLIT,$0-0
	CALL *callback(SB)
	MOVL $7, DX
	RET

TEXT incrementLow(SB),NOSPLIT,$0-0
	CALL *callback(SB)
	ADDL $1, AX
	RET

TEXT highWord(SB),NOSPLIT,$0-0
	PUSHL $3
	CALL *argCallback(SB)
	MOVL DX, AX
	RET

TEXT movedStackArg(SB),NOSPLIT,$0-0
	PUSHL $77
	SUBL $4, SP
	MOVL $1, 0(SP)
	CALL *stackCallback(SB)
	ADDL $4, SP
	POPL CX
	RET

TEXT splitStackArg(SB),NOSPLIT,$4-0
	MOVW $77, 0(SP)
	MOVW $0, 2(SP)
	CALL *arg32Callback(SB)
	RET
`
	f, err := Parse(ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	const triple = "i386-unknown-linux-gnu"
	ir, err := Translate(f, Options{
		Goarch: "386", TargetTriple: triple,
		Sigs: map[string]FuncSig{
			"wideCall": {Name: "wideCall", Ret: I64}, "highWord": {Name: "highWord", Ret: I32},
			"replaceHigh": {Name: "replaceHigh", Ret: I64}, "incrementLow": {Name: "incrementLow", Ret: I64},
			"movedStackArg": {Name: "movedStackArg", Ret: I32}, "splitStackArg": {Name: "splitStackArg", Ret: I32},
		},
		ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
	})
	if err != nil {
		t.Fatal(err)
	}
	const harness = `
extern unsigned long long wideCall(void);
extern unsigned highWord(void);
extern unsigned long long replaceHigh(void);
extern unsigned long long incrementLow(void);
extern unsigned movedStackArg(void);
extern unsigned splitStackArg(void);
void *memset(void *dst, int value, __SIZE_TYPE__ count) {
    volatile unsigned char *bytes = dst;
    for (__SIZE_TYPE__ i = 0; i < count; ++i) bytes[i] = (unsigned char)value;
    return dst;
}
static unsigned long long target(void) { return 0x1234567887654321ULL; }
static unsigned long long with_arg(unsigned arg) { return arg == 3 ? target() : 0; }
unsigned long long (*callback)(void) = target;
unsigned long long (*argCallback)(unsigned) = with_arg;
static unsigned second_if_first_one(unsigned a, unsigned b) { return a == 1 ? b : 0; }
static unsigned identity(unsigned a) { return a; }
unsigned (*stackCallback)(unsigned, unsigned) = second_if_first_one;
unsigned (*arg32Callback)(unsigned) = identity;
int main(void) {
    if (wideCall() != 0x1234567887654321ULL) return 1;
    if (highWord() != 0x12345678) return 2;
    if (replaceHigh() != 0x0000000787654321ULL) return 3;
    if (incrementLow() != 0x1234567887654322ULL) return 4;
    if (movedStackArg() != 77) return 5;
    if (splitStackArg() != 77) return 6;
    return 0;
}
`
	runFreestandingDifferential(t, triple, ir, harness, "PLAN9ASM_TEST_I386_QEMU")
}

func TestCrossArchX86Win64IndirectStackArgs(t *testing.T) {
	const src = `TEXT five(SB),NOSPLIT,$48-0
	MOVQ $1, CX
	MOVQ $2, DX
	MOVQ $3, R8
	MOVQ $4, R9
	MOVQ $77, 32(SP)
	CALL *fiveArgs(SB)
	RET

TEXT seven(SB),NOSPLIT,$64-0
	MOVQ $1, CX
	MOVQ $2, DX
	MOVQ $3, R8
	MOVQ $4, R9
	MOVQ $33, 48(SP)
	MOVQ $44, 40(SP)
	MOVQ $55, 32(SP)
	CALL *sevenArgs(SB)
	RET
`
	f, err := Parse(ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	const windows = "x86_64-pc-windows-msvc"
	ir, err := Translate(f, Options{
		Goarch: "amd64", TargetTriple: windows,
		Sigs:       map[string]FuncSig{"five": {Name: "five", Ret: I64}, "seven": {Name: "seven", Ret: I64}},
		ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyLLVMWithTargetLLC(t, ir, windows)

	// Preserve the Windows calling convention on the indirect calls when
	// compiling the surrounding IR for the Linux execution harness.
	const linux = "x86_64-unknown-linux-gnu"
	ir = strings.Replace(ir, windows, linux, 1)
	ir = strings.ReplaceAll(ir, "call i64 %", "call win64cc i64 %")
	const harness = `
typedef unsigned long long word;
extern word five(void);
extern word seven(void);
void *memset(void *dst, int value, __SIZE_TYPE__ count) {
    volatile unsigned char *bytes = dst;
    for (__SIZE_TYPE__ i = 0; i < count; ++i) bytes[i] = (unsigned char)value;
    return dst;
}
static __attribute__((ms_abi)) word read5(word a, word b, word c, word d, word e) {
    return a == 1 && b == 2 && c == 3 && d == 4 ? e : 0;
}
static __attribute__((ms_abi)) word read7(word a, word b, word c, word d, word e, word f, word g) {
    return a == 1 && b == 2 && c == 3 && d == 4 ? e * 10000 + f * 100 + g : 0;
}
word (__attribute__((ms_abi)) *fiveArgs)(word, word, word, word, word) = read5;
word (__attribute__((ms_abi)) *sevenArgs)(word, word, word, word, word, word, word) = read7;
int main(void) {
    if (five() != 77) return 1;
    if (seven() != 554433) return 2;
    return 0;
}
`
	runFreestandingDifferential(t, linux, ir, harness, "PLAN9ASM_TEST_X86_64_QEMU")
}

func TestCrossArchX86Win64StdCallAdapter(t *testing.T) {
	const src = `TEXT runtime·asmstdcall(SB),NOSPLIT,$0-0
	MOVQ 0(CX), AX
	MOVQ 8(CX), CX
	MOVQ 16(CX), SI
	MOVQ 0x30(GS), DI
	MOVL $0, 0x68(DI)
	SUBQ $128, SP
	CMPL CX, $16
	CLD
	REP; MOVSQ
	CALL AX
	MOVQ AX, 24(CX)
	MOVQ X0, 32(CX)
	MOVL 0x68(DI), AX
	MOVQ AX, 40(CX)
	RET
`
	f, err := Parse(ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	const windows = "x86_64-pc-windows-msvc"
	const name = "runtime.asmstdcall"
	opts := Options{
		Goarch: "amd64", TargetTriple: windows,
		Sigs:       map[string]FuncSig{name: {Name: name, Args: []LLVMType{Ptr}, Ret: Void}},
		ResolveSym: func(string) string { return name },
	}
	ir, err := Translate(f, opts)
	if err != nil {
		t.Fatal(err)
	}
	verifyLLVMWithTargetLLC(t, ir, windows)

	const linux = "x86_64-unknown-linux-gnu"
	ir = strings.Replace(ir, windows, linux, 1)
	ir = strings.Replace(ir, "define void ", "define win64cc void ", 1)
	const harness = `
typedef unsigned long long word;
struct call { void *fn; word n; const word *args; word r1, r2, error; };
static word teb[14];
extern __attribute__((ms_abi)) void invoke(struct call *) __asm__("runtime.asmstdcall");
static __attribute__((ms_abi)) double callback(word a, double b, word c, word d, word e, word f, word g) {
    if (a != 1 || b != 2.5 || c != 3 || d != 4 || e != 55 || f != 44 || g != 33 || teb[13] != 0)
        return -1;
    teb[13] = 77;
    return 12.5;
}
static __attribute__((ms_abi)) word noargs(void) { return 123; }
int main(void) {
    teb[6] = (word)teb;
    long status = 158; /* arch_prctl(ARCH_SET_GS, teb) */
    __asm__ volatile("syscall" : "+a"(status) : "D"(0x1001), "S"(teb) : "rcx", "r11", "memory");
    if (status != 0) return 1;
    const word args[] = {1, 0x4004000000000000ULL, 3, 4, 55, 44, 33};
    struct call mixed = {(void *)callback, 7, args, 0, 0, 0};
    teb[13] = 42;
    invoke(&mixed);
    if (mixed.r2 != 0x4029000000000000ULL || mixed.error != 77) return 2;
    struct call empty = {(void *)noargs, 0, 0, 0, 0, 99};
    invoke(&empty);
    if (empty.r1 != 123 || empty.error != 0) return 3;
    return 0;
}
`
	runFreestandingDifferential(t, linux, ir, harness, "PLAN9ASM_TEST_X86_64_QEMU")
}

func TestX86IndirectCallsRejectIncompleteStackArguments(t *testing.T) {
	for _, tc := range []struct{ name, arch, triple, body string }{
		{"i386-partial", "386", "i386-unknown-linux-gnu", "MOVW $77, 0(SP)\n"},
		{"win64-gap", "amd64", "x86_64-pc-windows-msvc", "MOVQ $77, 40(SP)\n"},
		{"win64-join", "amd64", "x86_64-pc-windows-msvc", "CMPQ AX, $0\nJE invoke\nMOVQ $77, 32(SP)\ninvoke:\n"},
		{"win64-dynamic", "amd64", "x86_64-pc-windows-msvc", "SUBQ R8, SP\nMOVQ $77, 32(SP)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(ArchAMD64, "TEXT testCall(SB),NOSPLIT,$0-0\n"+tc.body+"CALL *callback(SB)\nRET\n")
			if err != nil {
				t.Fatal(err)
			}
			_, err = Translate(f, Options{Goarch: tc.arch, TargetTriple: tc.triple, Sigs: map[string]FuncSig{
				"testCall": {Name: "testCall", Ret: Void},
			}})
			if !errors.Is(err, ErrProbeNeedsContext) || !strings.Contains(err.Error(), "outgoing stack size") {
				t.Fatalf("expected an outgoing stack size error, got %v", err)
			}
		})
	}
}

func TestX86CallArgumentByteAliases(t *testing.T) {
	if findLLVM22Tool("opt") == "" {
		t.Skip("opt not found")
	}
	const src = `TEXT byteCall(SB),NOSPLIT,$0-0
	MOVQ $0x1325, CX
	CALL callee(SB)
	RET

TEXT byteTailCall(SB),NOSPLIT,$0-0
	MOVQ $0x2513, CX
	RET tailCallee(SB)
`
	f, err := Parse(ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(f, Options{
		Goarch: "amd64", TargetTriple: "x86_64-unknown-linux-gnu",
		Sigs: map[string]FuncSig{
			"byteCall":     {Name: "byteCall", Ret: I64},
			"byteTailCall": {Name: "byteTailCall", Ret: I64},
			"callee":       {Name: "callee", Args: []LLVMType{I64}, ArgRegs: []Reg{"CL"}, Ret: I64},
			"tailCallee":   {Name: "tailCallee", Args: []LLVMType{I64}, ArgRegs: []Reg{"CH"}, Ret: I64},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	optimized := runOptO2(t, ir)
	for wrapper, callee := range map[string]string{"byteCall": "callee", "byteTailCall": "tailCallee"} {
		if body := extractLLVMFuncBody(t, optimized, wrapper); !strings.Contains(body, "@"+callee+"(i64 37)") {
			t.Errorf("expected byte argument 37 from %s:\n%s", wrapper, body)
		}
	}
}

func runI386SeventhArgument(t *testing.T, ir string) {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		t.Skip("requires a host that can execute i386 Linux binaries")
	}
	llc, lld := findLLVM22Tool("llc"), findLLVM22Tool("ld.lld")
	if llc == "" || lld == "" {
		t.Skip("llc and ld.lld are required")
	}
	ir += `
define void @_start() noreturn {
  %v = call i32 @icall()
  %bad = icmp ne i32 %v, 77
  %status = zext i1 %bad to i32
  call void asm sideeffect "int $$0x80", "{ax},{bx},~{memory}"(i32 1, i32 %status)
  unreachable
}
`
	dir := t.TempDir()
	obj, bin := filepath.Join(dir, "call.o"), filepath.Join(dir, "call")
	cmd := exec.Command(llc, "-filetype=obj", "-O2", "-o", obj)
	cmd.Stdin = strings.NewReader(ir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile i386 test: %v\n%s", err, out)
	}
	if out, err := exec.Command(lld, "-m", "elf_i386", "-o", bin, obj).CombinedOutput(); err != nil {
		t.Fatalf("link i386 test: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Fatalf("i386 callee did not receive 77 as its seventh argument: %v\n%s", err, out)
	}
}

type p9VerifyCorpusCase struct {
	name   string
	arch   Arch
	goarch string
	triple string
	src    string
	sigs   map[string]FuncSig
}

func p9VerifyMultiArchCorpus() []p9VerifyCorpusCase {
	sig1 := func(name string, ty LLVMType, sz int64) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{ty},
			Ret:  ty,
			Frame: FrameLayout{
				Params:  []FrameSlot{{Offset: 0, Type: ty, Index: 0, Field: -1}},
				Results: []FrameSlot{{Offset: sz, Type: ty, Index: 0, Field: -1}},
			},
		}
	}
	sig2 := func(name string, ty LLVMType, sz int64) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{ty, ty},
			Ret:  ty,
			Frame: FrameLayout{
				Params: []FrameSlot{
					{Offset: 0, Type: ty, Index: 0, Field: -1},
					{Offset: sz, Type: ty, Index: 1, Field: -1},
				},
				Results: []FrameSlot{{Offset: sz * 2, Type: ty, Index: 0, Field: -1}},
			},
		}
	}
	sig3 := func(name string, ty LLVMType, sz int64) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{ty, ty, ty},
			Ret:  ty,
			Frame: FrameLayout{
				Params: []FrameSlot{
					{Offset: 0, Type: ty, Index: 0, Field: -1},
					{Offset: sz, Type: ty, Index: 1, Field: -1},
					{Offset: sz * 2, Type: ty, Index: 2, Field: -1},
				},
				Results: []FrameSlot{{Offset: sz * 3, Type: ty, Index: 0, Field: -1}},
			},
		}
	}
	return []p9VerifyCorpusCase{
		{
			name:   "amd64_rich",
			arch:   ArchAMD64,
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			src: `
DATA ·tbl<>+0(SB)/8, $0x0123456789abcdef
GLOBL ·tbl<>(SB), RODATA, $8

TEXT ·alu64(SB),NOSPLIT,$0-24
	MOVQ a+0(FP), AX
	MOVQ b+8(FP), BX
	ADDQ BX, AX
	ADCQ $1, AX
	SUBQ BX, AX
	SBBQ $0, AX
	ANDNQ BX, AX, CX
	RORXQ $7, CX, DX
	LZCNTQ DX, SI
	TZCNTQ DX, DI
	POPCNTQ DX, R8
	ADDQ SI, R8
	ADDQ DI, R8
	MOVQ R8, ret+16(FP)
	RET

TEXT ·div64(SB),NOSPLIT,$0-16
	MOVQ a+0(FP), AX
	CQO
	MOVQ $-7, CX
	IDIVQ CX
	MOVQ AX, ret+8(FP)
	RET

TEXT ·simd64(SB),NOSPLIT,$0-24
	MOVQ a+0(FP), X0
	MOVQ b+8(FP), X1
	PADDQ X1, X0
	PSLLQ $5, X0
	PSHUFHW $0x1b, X0, X0
	MOVQ X0, AX
	KMOVQ AX, K1
	KNOTW K1, K2
	KSHIFTLQ $64, K2, K3
	KMOVW K2, BX
	XORQ BX, AX
	MOVQ AX, ret+16(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"alu64":  sig2("alu64", I64, 8),
				"div64":  sig1("div64", I64, 8),
				"simd64": sig2("simd64", I64, 8),
			},
		},
		{
			name:   "386_rich",
			arch:   ArchAMD64,
			goarch: "386",
			triple: "i386-unknown-linux-gnu",
			src: `
TEXT ·alu32(SB),NOSPLIT,$0-12
	MOVL a+0(FP), AX
	MOVL b+4(FP), BX
	ADDL BX, AX
	ADCL $1, AX
	ROLL $3, AX
	RCRB $2, AL
	BSWAPL AX
	MOVL AX, ret+8(FP)
	RET

TEXT ·div32(SB),NOSPLIT,$0-8
	MOVL a+0(FP), AX
	CDQ
	MOVL $-7, CX
	IDIVL CX
	MOVL AX, ret+4(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"alu32": sig2("alu32", I32, 4),
				"div32": sig1("div32", I32, 4),
			},
		},
		{
			name:   "arm64_rich",
			arch:   ArchARM64,
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			src: `
TEXT ·arm64ops(SB),NOSPLIT,$0-32
	MOVD a+0(FP), R0
	MOVD b+8(FP), R1
	MOVD c+16(FP), R2
	MADD R0, R1, R2, R3
	CMP R1, R0
	CCMP EQ, R0, R2, $4
	CSEL EQ, R3, R2, R4
	CLZ R4, R5
	RBIT R4, R6
	REV R6, R7
	ADD R5, R7, R8
	VMOV R8, V0.D[0]
	VMOV R4, V0.D[1]
	VADD V0.B16, V0.B16, V1.B16
	VREV64 V1.H8, V2.H8
	VZIP1 V1.B16, V2.B16, V3.B16
	VMOV V3.D[0], R9
	MOVD R9, ret+24(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"arm64ops": sig3("arm64ops", I64, 8),
			},
		},
		{
			name:   "arm_rich",
			arch:   ArchARM,
			goarch: "arm",
			triple: "armv7-unknown-linux-gnueabihf",
			src: `
TEXT ·armops(SB),NOSPLIT,$0-16
	MOVW a+0(FP), R0
	MOVW b+4(FP), R1
	MOVW c+8(FP), R2
	MULAWT R0, R1, R2, R3
	ADD R0<<R1, R3, R4
	EOR R4->R2, R3, R5
	BFI $8, $4, R1, R5
	REV R5, R6
	CLZ R6, R7
	ADD R7, R6, R0
	MOVW R0, ret+12(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"armops": sig3("armops", I32, 4),
			},
		},
		{
			name:   "wasm_rich",
			arch:   ArchWASM,
			goarch: "wasm",
			triple: "wasm32-unknown-unknown",
			src: `
TEXT ·wasmops(SB),NOSPLIT,$0-24
	Get SP
	I64Load a+0(FP)
	I64Load b+8(FP)
	I64Add
	I64Clz
	I64Load a+0(FP)
	I64Rotl
	I64Store ret+16(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"wasmops": sig2("wasmops", I64, 8),
			},
		},
	}
}

var (
	reUndefPoisonWord = regexp.MustCompile(`\b(?:undef|poison)\b`)
	reSSAToken        = regexp.MustCompile(`%[A-Za-z0-9_$.-]+`)
	reInsertElemLine  = regexp.MustCompile(`^(%[A-Za-z0-9_$.-]+)\s*=\s*insertelement\s+<(\d+)\s+x\s+[^>]+>\s+([^,]+),\s*(.+),\s*i(?:32|64)\s+(\d+)$`)
	reShuffleVecLine  = regexp.MustCompile(`^(%[A-Za-z0-9_$.-]+)\s*=\s*shufflevector\s+<(\d+)\s+x\s+[^>]+>\s+([^,]+),\s*(?:<[^>]+>\s+)?([^,]+),\s*<(\d+)\s+x\s+i32>\s*(zeroinitializer|<[^>]+>)$`)
)

type partialInitState struct {
	total  int
	init   map[int]bool
	vector bool
}

func cloneInitMap(m map[int]bool) map[int]bool {
	out := make(map[int]bool, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func stripLLVMComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuote = !inQuote
		case '\\':
			if inQuote && i+1 < len(line) {
				i++
			}
		case ';':
			if !inQuote {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

func usesPartialSSA(expr string, partial map[string]partialInitState) bool {
	for _, tok := range reSSAToken.FindAllString(expr, -1) {
		if _, ok := partial[tok]; ok {
			return true
		}
	}
	return false
}

func countAggregateFields(aggTy string) (int, bool) {
	aggTy = strings.TrimSpace(aggTy)
	if len(aggTy) < 2 {
		return 0, false
	}
	switch aggTy[0] {
	case '{':
		if aggTy[len(aggTy)-1] != '}' {
			return 0, false
		}
		inner := strings.TrimSpace(aggTy[1 : len(aggTy)-1])
		if inner == "" {
			return 0, false
		}
		depth := 0
		fields := 1
		for i := 0; i < len(inner); i++ {
			switch inner[i] {
			case '{', '[', '<', '(':
				depth++
			case '}', ']', '>', ')':
				depth--
			case ',':
				if depth == 0 {
					fields++
				}
			}
		}
		if depth != 0 {
			return 0, false
		}
		return fields, true
	case '[':
		if aggTy[len(aggTy)-1] != ']' {
			return 0, false
		}
		inner := strings.TrimSpace(aggTy[1 : len(aggTy)-1])
		xPos := strings.Index(inner, " x ")
		if xPos <= 0 {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(inner[:xPos]))
		if err != nil || n <= 0 {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func parseInsertValueLine(line string) (dst, aggTy, base, valPart string, idx int, ok bool) {
	eq := strings.Index(line, " = insertvalue ")
	if eq <= 0 {
		return "", "", "", "", 0, false
	}
	dst = strings.TrimSpace(line[:eq])
	if !strings.HasPrefix(dst, "%") {
		return "", "", "", "", 0, false
	}
	rest := strings.TrimSpace(line[eq+len(" = insertvalue "):])
	if len(rest) == 0 || (rest[0] != '{' && rest[0] != '[') {
		return "", "", "", "", 0, false
	}
	depth := 0
	endTy := -1
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '{', '[', '<', '(':
			depth++
		case '}', ']', '>', ')':
			depth--
			if depth == 0 {
				endTy = i
			}
		}
		if endTy >= 0 {
			break
		}
	}
	if endTy < 0 {
		return "", "", "", "", 0, false
	}
	aggTy = strings.TrimSpace(rest[:endTy+1])
	afterTy := strings.TrimSpace(rest[endTy+1:])
	firstComma := strings.IndexByte(afterTy, ',')
	if firstComma <= 0 {
		return "", "", "", "", 0, false
	}
	base = strings.TrimSpace(afterTy[:firstComma])
	afterBase := strings.TrimSpace(afterTy[firstComma+1:])
	lastComma := strings.LastIndexByte(afterBase, ',')
	if lastComma <= 0 {
		return "", "", "", "", 0, false
	}
	valPart = strings.TrimSpace(afterBase[:lastComma])
	idxStr := strings.TrimSpace(afterBase[lastComma+1:])
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 {
		return "", "", "", "", 0, false
	}
	return dst, aggTy, base, valPart, idx, true
}

type ssaInsert struct {
	base, value  string
	total, index int
	vector       bool
}

func parseSSAInsert(line string) (string, ssaInsert) {
	if m := reInsertElemLine.FindStringSubmatch(line); m != nil {
		total, _ := strconv.Atoi(m[2])
		index, err := strconv.Atoi(m[5])
		if err != nil {
			index = -1
		}
		return m[1], ssaInsert{strings.TrimSpace(m[3]), strings.TrimSpace(m[4]), total, index, true}
	}
	if dst, ty, base, value, index, ok := parseInsertValueLine(line); ok {
		total, _ := countAggregateFields(ty)
		return dst, ssaInsert{base, value, total, index, false}
	}
	return "", ssaInsert{}
}

// collectPartialSSA evaluates insertion chains by SSA dependency, independent
// of where LLVM prints the defining blocks. Existing SSA cycles through phi
// nodes are checked as uses during the later audit.
func collectPartialSSA(definitions map[string]ssaInsert) (map[string]partialInitState, map[string]bool) {
	partial := make(map[string]partialInitState)
	invalid := make(map[string]bool)
	seen := make(map[string]bool)
	var visit func(string)
	visit = func(name string) {
		ins, exists := definitions[name]
		if !exists || seen[name] {
			return
		}
		seen[name] = true
		for _, op := range []string{ins.base, ins.value} {
			for _, ref := range reSSAToken.FindAllString(op, -1) {
				visit(ref)
			}
		}
		if ins.index < 0 || ins.index >= ins.total || reUndefPoisonWord.MatchString(ins.value) || usesPartialSSA(ins.value, partial) {
			invalid[name] = true
			return
		}
		var initialized map[int]bool
		if ins.base == "poison" || ins.base == "undef" {
			initialized = map[int]bool{ins.index: true}
		} else if state, ok := partial[ins.base]; ok && state.total == ins.total && state.vector == ins.vector {
			initialized = cloneInitMap(state.init)
			initialized[ins.index] = true
		} else if reUndefPoisonWord.MatchString(ins.base) || usesPartialSSA(ins.base, partial) {
			invalid[name] = true
		}
		if initialized != nil && len(initialized) < ins.total {
			partial[name] = partialInitState{ins.total, initialized, ins.vector}
		}
	}
	for name := range definitions {
		visit(name)
	}
	return partial, invalid
}

// auditMem2RegUndefPoison scans post-mem2reg IR for uses of undef/poison or
// incompletely initialized SSA values. Each function has its own definitions.
func auditMem2RegUndefPoison(ir string) []string {
	var leaks []string
	lines := strings.Split(ir, "\n")
	start := 0
	for i, line := range lines {
		line = stripLLVMComment(line)
		if strings.HasPrefix(line, "define ") || line == "}" {
			leaks = append(leaks, auditSSALines(lines[start:i], start)...)
			start = i + 1
		}
	}
	return append(leaks, auditSSALines(lines[start:], start)...)
}

func auditSSALines(lines []string, firstLine int) []string {
	var leaks []string
	definitions := make(map[string]ssaInsert)
	inserts := make(map[int]string)
	for index, raw := range lines {
		if name, ins := parseSSAInsert(stripLLVMComment(raw)); name != "" {
			definitions[name] = ins
			inserts[index] = name
		}
	}
	partial, invalid := collectPartialSSA(definitions)
	laneInitialized := func(operand string, lane int) bool {
		if reUndefPoisonWord.MatchString(operand) {
			return false
		}
		if state, ok := partial[operand]; ok {
			return state.vector && state.init[lane]
		}
		return true
	}

	for index, raw := range lines {
		line := stripLLVMComment(raw)
		if line == "" || strings.HasPrefix(line, "declare ") || strings.HasPrefix(line, "attributes #") ||
			strings.HasPrefix(line, "target ") || strings.HasPrefix(line, "source_filename ") || strings.HasPrefix(line, "!") {
			continue
		}
		if name, ok := inserts[index]; ok {
			if invalid[name] {
				leaks = append(leaks, fmt.Sprintf("line %d: %s", firstLine+index+1, line))
			}
			continue
		}

		// Validate shufflevector reads only provably initialized lanes.
		if m := reShuffleVecLine.FindStringSubmatch(line); m != nil {
			nLanes, err := strconv.Atoi(m[2])
			op1 := strings.TrimSpace(m[3])
			op2 := strings.TrimSpace(m[4])
			maskStr := strings.TrimSpace(m[6])
			safe := err == nil && nLanes > 0
			if safe {
				if maskStr == "zeroinitializer" {
					safe = laneInitialized(op1, 0)
				} else {
					inner := strings.TrimSuffix(strings.TrimPrefix(maskStr, "<"), ">")
					parts := strings.Split(inner, ",")
					for _, part := range parts {
						tok := strings.TrimSpace(part)
						if reUndefPoisonWord.MatchString(tok) {
							safe = false
							break
						}
						var idx int
						if _, err := fmt.Sscanf(tok, "i32 %d", &idx); err != nil || idx < 0 || idx >= 2*nLanes {
							safe = false
							break
						}
						if idx < nLanes {
							if !laneInitialized(op1, idx) {
								safe = false
								break
							}
						} else if !laneInitialized(op2, idx-nLanes) {
							safe = false
							break
						}
					}
				}
			}
			if safe {
				continue
			}
			leaks = append(leaks, fmt.Sprintf("line %d: %s", firstLine+index+1, line))
			continue
		}

		rhs := line
		if eq := strings.Index(line, " = "); eq >= 0 {
			rhs = line[eq+3:]
		}
		if reUndefPoisonWord.MatchString(rhs) || usesPartialSSA(rhs, partial) {
			leaks = append(leaks, fmt.Sprintf("line %d: %s", firstLine+index+1, line))
		}
	}
	return leaks
}

// TestP9VerifyPostMem2RegNoUndefPoison translates a multi-arch corpus across
// all 5 architectures, runs `opt -S -passes=verify,mem2reg`, and fails if any
// uninitialized alloca or missing-register undef/poison value leaks into SSA.
func TestP9VerifyPostMem2RegNoUndefPoison(t *testing.T) {
	opt := findLLVM22Tool("opt")
	if opt == "" {
		t.Skip("opt not found in PATH")
	}
	for _, tc := range p9VerifyMultiArchCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(tc.arch, tc.src)
			if err != nil {
				t.Fatalf("Parse(%s) error = %v", tc.name, err)
			}
			ll, err := Translate(f, Options{
				TargetTriple: tc.triple,
				Goarch:       tc.goarch,
				Sigs:         tc.sigs,
				ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if err != nil {
				t.Fatalf("Translate(%s) error = %v", tc.name, err)
			}
			cmd := exec.Command(opt, "-S", "-passes=verify,mem2reg")
			cmd.Stdin = strings.NewReader(ll)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("opt -passes=verify,mem2reg failed: %v\n%s", err, out)
			}
			if leaks := auditMem2RegUndefPoison(string(out)); len(leaks) > 0 {
				t.Fatalf("post-mem2reg undef/poison leaks detected in %s:\n%s", tc.name, strings.Join(leaks, "\n"))
			}
		})
	}
}

// stripModuleTempHeader removes only the `; ModuleID = ...` and
// `source_filename = ...` lines populated from parseIRModule's temp filename.
func stripModuleTempHeader(ll string) string {
	lines := strings.Split(ll, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.HasPrefix(ln, "; ModuleID = ") || strings.HasPrefix(ln, "source_filename = ") {
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// TestP9VerifyTranslationDeterminism20x translates the full 5-architecture
// corpus 20 consecutive times and verifies 100% byte-for-byte identical IR
// (catching any nondeterministic Go map iteration leaking into emitted LLVM IR).
func TestP9VerifyTranslationDeterminism20x(t *testing.T) {
	for _, tc := range p9VerifyMultiArchCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			var baselineRaw, baselineMod string
			for iter := 0; iter < 20; iter++ {
				f, err := Parse(tc.arch, tc.src)
				if err != nil {
					t.Fatalf("iter %d Parse error = %v", iter, err)
				}
				opts := Options{
					TargetTriple: tc.triple,
					Goarch:       tc.goarch,
					Sigs:         tc.sigs,
					ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
				}
				raw, err := translateIRText(f, opts)
				if err != nil {
					t.Fatalf("iter %d translateIRText error = %v", iter, err)
				}
				ll, err := Translate(f, opts)
				if err != nil {
					t.Fatalf("iter %d Translate error = %v", iter, err)
				}
				norm := stripModuleTempHeader(ll)
				if iter == 0 {
					baselineRaw = raw
					baselineMod = norm
				} else {
					if raw != baselineRaw {
						t.Fatalf("nondeterministic raw IR on iter %d for %s (len %d vs baseline %d)", iter, tc.name, len(raw), len(baselineRaw))
					}
					if norm != baselineMod {
						t.Fatalf("nondeterministic module IR on iter %d for %s (len %d vs baseline %d)", iter, tc.name, len(norm), len(baselineMod))
					}
				}
			}
		})
	}
}

func TestAuditMem2RegUndefPoisonCatchesPartialInit(t *testing.T) {
	badCases := []struct {
		name string
		ir   string
	}{
		{
			name: "partial_vector_returned",
			ir: `define <4 x i32> @f(i32 %x) {
entry:
  %v0 = insertelement <4 x i32> poison, i32 %x, i32 0
  ret <4 x i32> %v0
}
`,
		},
		{
			name: "partial_struct_returned",
			ir: `define { i64, i64 } @f(i64 %a) {
entry:
  %s0 = insertvalue { i64, i64 } undef, i64 %a, 0
  ret { i64, i64 } %s0
}
`,
		},
		{
			name: "partial_vector_shuffled_uninitialized_lane",
			ir: `define <4 x i32> @f(i32 %x) {
entry:
  %v0 = insertelement <4 x i32> poison, i32 %x, i32 0
  %s = shufflevector <4 x i32> %v0, <4 x i32> poison, <4 x i32> <i32 0, i32 1, i32 0, i32 1>
  ret <4 x i32> %s
}
`,
		},
		{
			name: "partial_vector_used_in_arithmetic",
			ir: `define <2 x i64> @f(i64 %x) {
entry:
  %v0 = insertelement <2 x i64> undef, i64 %x, i32 0
  %z = add <2 x i64> %v0, %v0
  ret <2 x i64> %z
}
`,
		},
	}
	for _, tc := range badCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if leaks := auditMem2RegUndefPoison(tc.ir); len(leaks) == 0 {
				t.Fatalf("expected auditMem2RegUndefPoison to report leak for %s, got 0 leaks", tc.name)
			}
		})
	}

	goodCases := []struct {
		name string
		ir   string
	}{
		{
			name: "splat_via_zeroinitializer",
			ir: `define <4 x i32> @f(i32 %x) {
entry:
  %v0 = insertelement <4 x i32> poison, i32 %x, i32 0
  %s = shufflevector <4 x i32> %v0, <4 x i32> poison, <4 x i32> zeroinitializer
  ret <4 x i32> %s
}
`,
		},
		{
			name: "complete_vector_init",
			ir: `define <2 x i64> @f(i64 %a, i64 %b) {
entry:
  %v0 = insertelement <2 x i64> poison, i64 %a, i32 0
  %v1 = insertelement <2 x i64> %v0, i64 %b, i32 1
  ret <2 x i64> %v1
}
`,
		},
		{
			name: "complete_struct_init",
			ir: `define { ptr, i64 } @f(ptr %p, i64 %n) {
entry:
  %s0 = insertvalue { ptr, i64 } undef, ptr %p, 0
  %s1 = insertvalue { ptr, i64 } %s0, i64 %n, 1
  ret { ptr, i64 } %s1
}
`,
		},
	}
	for _, tc := range goodCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			if leaks := auditMem2RegUndefPoison(tc.ir); len(leaks) > 0 {
				t.Fatalf("unexpected leaks for valid IR %s: %v", tc.name, leaks)
			}
		})
	}
}

func TestAuditMem2RegUndefPoisonBlockOrder(t *testing.T) {
	opt := requireLLVM22Tool(t, "opt")
	for _, tc := range []struct {
		name, ty, instructions, result string
		wantLeaks                      int
	}{
		{"vector_partial", "<2 x i32>", "%v = insertelement <2 x i32> poison, i32 %x, i32 0", "%v", 1},
		{"aggregate_partial", "{ i32, i32 }", "%v = insertvalue { i32, i32 } undef, i32 %x, 0", "%v", 1},
		{"vector_complete", "<2 x i32>", "%v = insertelement <2 x i32> poison, i32 %x, i32 0\n  %full = insertelement <2 x i32> %v, i32 5, i32 1", "%full", 0},
	} {
		for _, consumerFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/consumer_first=%t", tc.name, consumerFirst), func(t *testing.T) {
				init := "init:\n  " + tc.instructions + "\n  br label %consume\n"
				consume := "consume:\n  ret " + tc.ty + " " + tc.result + "\n"
				blocks := init + consume
				if consumerFirst {
					blocks = consume + init
				}
				ir := "define " + tc.ty + " @test(i32 %x) {\nentry:\n  br label %init\n" + blocks + "}\n"
				cmd := exec.Command(opt, "-S", "-passes=verify,mem2reg")
				cmd.Stdin = strings.NewReader(ir)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("verify,mem2reg: %v\n%s", err, out)
				}
				if leaks := auditMem2RegUndefPoison(string(out)); len(leaks) != tc.wantLeaks {
					t.Fatalf("leaks: %v, want %d\n%s", leaks, tc.wantLeaks, out)
				}
			})
		}
	}
}

func TestSynthesizeARM64OpDiffCoverageAndIndependentDest(t *testing.T) {
	cases := synthesizeARM64OpDiffCases(arm64.AllOpSpecs())
	counts := make(map[string]int)
	byBase := make(map[string][]opDiffCase)
	for _, tc := range cases {
		base := tc.opName
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		counts[base]++
		byBase[base] = append(byBase[base], tc)
	}
	required := []string{
		"VZIP1", "VZIP2", "VTRN1", "VTRN2", "VUZP1", "VUZP2",
		"VBIT", "VBIF", "VBSL",
		"VSQXTN", "VSQXTN2", "VSQXTUN", "VSQXTUN2", "VUQXTN", "VUQXTN2",
		"VSXTL", "VSXTL2", "VUXTL", "VUXTL2",
		"VSMULL", "VSMULL2", "VUMULL", "VUMULL2",
		"VSMLAL", "VSMLAL2", "VUMLAL", "VUMLAL2",
		"VSHRN", "VSHRN2", "VFCVTL", "VFCVTL2", "VFCVTN", "VFCVTN2",
	}
	for _, op := range required {
		if counts[op] == 0 {
			t.Errorf("synthesizeARM64OpDiffCases generated 0 cases for %s", op)
		}
	}
	for _, op := range []string{"VBIT", "VBIF", "VBSL"} {
		for _, tc := range byBase[op] {
			if strings.Contains(tc.body, "VMOV\tV0.B16, V2.B16") {
				t.Errorf("%s diff case %s initializes V2 as a copy of V0; old dest must be independent", op, tc.name)
			}
			if !strings.Contains(tc.body, "VNOT\tV2.B16, V2.B16") {
				t.Errorf("%s diff case %s missing independent V2 initialization:\n%s", op, tc.name, tc.body)
			}
		}
	}
}

func TestARM64SaturatingNarrowingFPSRQC(t *testing.T) {
	src := `TEXT ·vsqxtn_qc(SB),NOSPLIT,$0-16
	MOVD in+0(FP), R0
	VLD1 (R0), [V0.B16]
	MSR ZR, FPSR
	VSQXTN V0.S4, V1.H4
	MRS FPSR, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·vsqxtun_qc(SB),NOSPLIT,$0-16
	MOVD in+0(FP), R0
	VLD1 (R0), [V0.B16]
	MSR ZR, FPSR
	VSQXTUN V0.S4, V1.H4
	MRS FPSR, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·vuqxtn_qc(SB),NOSPLIT,$0-16
	MOVD in+0(FP), R0
	VLD1 (R0), [V0.B16]
	MSR ZR, FPSR
	VUQXTN V0.S4, V1.H4
	MRS FPSR, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·vsqxtn2_qc(SB),NOSPLIT,$0-16
	MOVD in+0(FP), R0
	VLD1 (R0), [V0.B16]
	MSR ZR, FPSR
	VSQXTN2 V0.S4, V1.H8
	MRS FPSR, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·ordered_qc(SB),NOSPLIT,$0-16
	MOVD in+0(FP), R0
	MOVD out+8(FP), R1
	VLD1 (R0), [V0.B16]
	MSR ZR, FPSR
	MRS FPSR, R2
	VSQXTN V0.S4, V1.H4
	MRS FPSR, R3
	VST1 [V1.B16], (R1)
	MOVD R2, 16(R1)
	MOVD R3, 24(R1)
	RET

TEXT ·callee_qc(SB),NOSPLIT,$0-8
	MOVD in+0(FP), R0
	VLD1 (R0), [V0.B16]
	VSQXTN V0.S4, V1.H4
	RET

TEXT ·caller_qc(SB),NOSPLIT,$0-16
	MOVD in+0(FP), R0
	MSR ZR, FPSR
	BL ·callee_qc(SB)
	MRS FPSR, R1
	MOVD R1, ret+8(FP)
	RET
`
	f, err := Parse(ArchARM64, src)
	if err != nil {
		t.Fatal(err)
	}
	mkSig := func(name string) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{Ptr},
			Ret:  I64,
			Frame: FrameLayout{
				Params:  []FrameSlot{{Offset: 0, Type: Ptr, Index: 0, Field: -1}},
				Results: []FrameSlot{{Offset: 8, Type: I64, Index: 0, Field: -1}},
			},
		}
	}
	sigs := map[string]FuncSig{
		"vsqxtn_qc":  mkSig("vsqxtn_qc"),
		"vsqxtun_qc": mkSig("vsqxtun_qc"),
		"vuqxtn_qc":  mkSig("vuqxtn_qc"),
		"vsqxtn2_qc": mkSig("vsqxtn2_qc"),
		"caller_qc":  mkSig("caller_qc"),
		"callee_qc": {Name: "callee_qc", Args: []LLVMType{Ptr}, Ret: Void, Frame: FrameLayout{
			Params: []FrameSlot{{Type: Ptr, Field: -1}},
		}},
		"ordered_qc": {Name: "ordered_qc", Args: []LLVMType{Ptr, Ptr}, Ret: Void, Frame: FrameLayout{
			Params: []FrameSlot{{Type: Ptr, Field: -1}, {Offset: 8, Type: Ptr, Index: 1, Field: -1}},
		}},
	}

	t.Run("non_aarch64_fails_closed", func(t *testing.T) {
		_, err := Translate(f, Options{
			TargetTriple: "x86_64-unknown-linux-gnu",
			Goarch:       "arm64",
			Sigs:         sigs,
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err == nil || !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("non-AArch64 VSQXTN+FPSR error = %v, want ErrProbeNeedsContext", err)
		}
	})

	crossExec := os.Getenv("PLAN9ASM_CROSS_EXEC") == "1" || os.Getenv("PLAN9ASM_TEST_ARM64_QEMU") != ""
	nativeTriple := "aarch64-unknown-linux-gnu"
	if runtime.GOOS == "darwin" && !crossExec {
		nativeTriple = "arm64-apple-darwin"
	}
	ll, err := Translate(f, Options{
		TargetTriple: nativeTriple,
		Goarch:       "arm64",
		Sigs:         sigs,
		ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
	})
	if err != nil {
		t.Fatalf("Translate(VSQXTN+FPSR on %s) error = %v", nativeTriple, err)
	}
	if !strings.Contains(ll, `asm sideeffect "sqxtn `) || !strings.Contains(ll, `asm sideeffect "sqxtn2 `) {
		t.Fatalf("expected native narrowing instructions with FPSR.QC side effects:\n%s", ll)
	}

	const cDriver = `#include <stdint.h>
extern uint64_t vsqxtn_qc(const int32_t *in);
extern uint64_t vsqxtun_qc(const int32_t *in);
extern uint64_t vuqxtn_qc(const uint32_t *in);
extern uint64_t vsqxtn2_qc(const int32_t *in);
extern uint64_t caller_qc(const int32_t *in);
extern void ordered_qc(const int32_t *in, uint64_t *out);
int main(void) {
    const uint64_t QC = 0x08000000ULL;
    int32_t sat_s[4] = {10, 40000, -5, 0};
    int32_t ok_s[4]  = {10, 32767, -32768, 0};
    int32_t neg_s[4] = {10, -1, 5, 0};
    int32_t ok_su[4] = {0, 65535, 100, 1};
    uint32_t sat_u[4] = {0, 65536, 1, 2};
    uint32_t ok_u[4]  = {0, 65535, 1, 2};
    if ((vsqxtn_qc(sat_s) & QC) != QC) return 1;
    if ((vsqxtn_qc(ok_s) & QC) != 0) return 2;
    if ((vsqxtun_qc(neg_s) & QC) != QC) return 3;
    if ((vsqxtun_qc(ok_su) & QC) != 0) return 4;
    if ((vuqxtn_qc(sat_u) & QC) != QC) return 5;
    if ((vuqxtn_qc(ok_u) & QC) != 0) return 6;
    if ((vsqxtn2_qc(sat_s) & QC) != QC) return 7;
    if ((vsqxtn2_qc(ok_s) & QC) != 0) return 8;
    uint64_t out[4] = {0};
    ordered_qc(sat_s, out);
    if ((out[2] & QC) != 0 || (out[3] & QC) != QC ||
        (out[0] & 0xffffffffULL) != 0x7fff000aULL) {
        return 9;
    }
    if ((caller_qc(sat_s) & QC) != QC || (caller_qc(ok_s) & QC) != 0) {
        return 10;
    }
    return 0;
}
`
	if crossExec || runtime.GOOS == "linux" && runtime.GOARCH == "arm64" {
		runFreestandingDifferential(t, nativeTriple, ll, cDriver, "PLAN9ASM_TEST_ARM64_QEMU")
		return
	}
	if runtime.GOARCH != "arm64" || runtime.GOOS != "darwin" {
		return
	}
	llc := findLLVM22Tool("llc")
	cc, err := exec.LookPath("cc")
	if llc == "" || err != nil {
		t.Skip("llc or cc not available for native arm64 FPSR.QC execution test")
	}
	dir := t.TempDir()
	objPath := filepath.Join(dir, "qc.o")
	cPath := filepath.Join(dir, "main.c")
	binPath := filepath.Join(dir, "qc_test")
	compile := exec.Command(llc, "-mtriple="+nativeTriple, "-O2", "-filetype=obj", "-o", objPath, "-")
	compile.Stdin = strings.NewReader(runOptO2(t, ll))
	if out, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("llc failed: %v\n%s", err, out)
	}
	if err := os.WriteFile(cPath, []byte(cDriver), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O2", cPath, objPath, "-o", binPath).CombinedOutput(); err != nil {
		t.Fatalf("cc failed: %v\n%s", err, out)
	}
	if out, err := exec.Command(binPath).CombinedOutput(); err != nil {
		t.Fatalf("native arm64 FPSR.QC test failed: %v\n%s", err, out)
	}
}
