package plan9asm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCrossArchX87ImplicitOperations(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	const setup = "FINIT\nMOVQ in+0(FP), AX\nMOVQ out+8(FP), DX\n"
	const status = "\nFSTSW CX\nMOVW CX, 20(DX)\n"
	var src strings.Builder
	sigs := map[string]FuncSig{}
	for _, tc := range []struct{ name, body string }{
		{"Examine", "FMOVX (AX), F0\nFXAM" + status},
		{"Empty", "FMOVX (AX), F0\nFFREE F0\nFXAM" + status},
		{"Extract", "FMOVX (AX), F0\nFXTRACT" + status + "FMOVXP F0, 0(DX)\nFMOVXP F0, 10(DX)\n"},
		{"Scale", "FLDCW 20(AX)\nFMOVX 10(AX), F0\nFMOVX 0(AX), F0\nFSCALE" + status + "FMOVXP F0, (DX)\n"},
		{"Remainder", "FMOVX 10(AX), F0\nFMOVX 0(AX), F0\nFPREM" + status + "FMOVXP F0, (DX)\n"},
		{"RemainderNearest", "FMOVX 10(AX), F0\nFMOVX 0(AX), F0\nFPREM1" + status + "FMOVXP F0, (DX)\n"},
		{"RemainderLoop", "FMOVX 10(AX), F0\nFMOVX 0(AX), F0\nMOVQ $1024, R8\nagain:\nFPREM\nFSTSW CX\nTESTW $1024, CX\nJE done\nDECQ R8\nJNE again\ndone:" + status + "FMOVXP F0, (DX)\n"},
		{"NearestLoop", "FMOVX 10(AX), F0\nFMOVX 0(AX), F0\nMOVQ $1024, R8\nagain:\nFPREM1\nFSTSW CX\nTESTW $1024, CX\nJE done\nDECQ R8\nJNE again\ndone:" + status + "FMOVXP F0, (DX)\n"},
	} {
		fmt.Fprintf(&src, "TEXT %s(SB),4,$0-16\n%s%sRET\n", tc.name, setup, tc.body)
		sigs[tc.name] = FuncSig{Name: tc.name, Args: []LLVMType{Ptr, Ptr}, Ret: Void, Frame: FrameLayout{
			Params: []FrameSlot{{Type: Ptr, Field: -1}, {Type: Ptr, Index: 1, Offset: 8, Field: -1}},
		}}
	}
	harness, err := os.ReadFile("testdata/conformance/x86/implicit_x87.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mode X87Mode
	}{{"Hardware", X87Hardware}, {"Software", X87Software}} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(ArchAMD64, src.String())
			if err != nil {
				t.Fatal(err)
			}
			ir, err := Translate(f, Options{TargetTriple: triple, Goarch: "amd64", Sigs: sigs, X87Mode: tc.mode})
			if err != nil {
				t.Fatal(err)
			}
			c := string(harness)
			if tc.mode == X87Software {
				c = "#define PLAN9ASM_X87_SOFTWARE 1\n" + c
				if os.Getenv("PLAN9ASM_TEST_X86_64_QEMU") != "" {
					c = "#define PLAN9ASM_QEMU_X87_SOFTWARE 1\n" + c
				}
			}
			runFreestandingDifferential(t, triple, ir, c, "PLAN9ASM_TEST_X86_64_QEMU")
			if tc.mode == X87Software {
				verifyLLVMWithTargetLLC(t, ir, "i386-unknown-linux-gnu", "-mattr=+soft-float,-x87,-sse,-sse2")
			}
		})
	}
}

func runFreestandingDifferential(t *testing.T, triple, ir, harness, emuEnv string) {
	t.Helper()
	llc, clang := requireLlcAndClang(t)
	opt := runOptO2(t, ir)
	dir := t.TempDir()
	run := func(c *exec.Cmd) {
		t.Helper()
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", filepath.Base(c.Path), err, out)
		}
	}
	obj := filepath.Join(dir, "lowered.o")
	compile := exec.Command(llc, "-mtriple="+triple, "-filetype=obj", "-o", obj, "-")
	compile.Stdin = strings.NewReader(opt)
	run(compile)
	runner := os.Getenv(emuEnv)
	nativeArch, emulator := "amd64", "qemu-x86_64"
	wrapper := "call main; mov %eax, %edi; mov $60, %eax; syscall"
	sectionType := "@progbits"
	switch emuEnv {
	case "PLAN9ASM_TEST_I386_QEMU":
		nativeArch, emulator = "386", "qemu-i386"
		wrapper = "call main; mov %eax, %ebx; mov $1, %eax; int $0x80"
	case "PLAN9ASM_TEST_ARM64_QEMU":
		nativeArch, emulator = "arm64", "qemu-aarch64"
		wrapper = "bl main; mov x8, #93; svc #0"
		sectionType = "%progbits"
	case "PLAN9ASM_TEST_ARM_QEMU":
		nativeArch, emulator = "arm", "qemu-arm"
		wrapper = "bl main; mov r7, #1; svc #0"
		sectionType = "%progbits"
	}
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != nativeArch) {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = emulator
	}
	lld := requireLLVM22Tool(t, "ld.lld")
	entry := filepath.Join(dir, "entry.s")
	if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: "+wrapper+"\n.section .note.GNU-stack,\"\","+sectionType+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfile := filepath.Join(dir, "harness.c")
	if err := os.WriteFile(cfile, []byte(harness), 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "compare")
	run(exec.Command(clang, "-target", triple, "-O2", "-fno-pic", "-fno-stack-protector", "-ffreestanding",
		"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe))
	if runner == "" {
		run(exec.Command(exe))
	} else {
		run(exec.Command(runner, exe))
	}
	t.Log("translated code matches native instruction output")
}

func TestCrossArch386RegisterSaveWords(t *testing.T) {
	const triple = "i386-unknown-linux-gnu"
	const body = `MOVL $0x1234face, AX
	MOVL $0x2345beef, CX
	PUSHAW
	MOVW $0x9999, 6(SP)
	MOVL $0xaaaa0000, AX
	MOVL $0xbbbb0000, CX
	POPAW
	XORL CX, AX`
	f, err := Parse(ArchAMD64, "TEXT saveWords(SB),4,$0-4\n"+body+"\nMOVL AX, ret+0(FP)\nRET\n")
	if err != nil {
		t.Fatal(err)
	}
	sigs := map[string]FuncSig{"saveWords": {
		Name: "saveWords", Ret: I32, Frame: FrameLayout{Results: []FrameSlot{{Type: I32, Field: -1}}},
	}}
	ir, err := Translate(f, Options{TargetTriple: triple, Goarch: "386", Sigs: sigs})
	if err != nil {
		t.Fatal(err)
	}
	const harness = `
void *memset(void *dst, int value, unsigned count) {
    unsigned char *p = dst;
    while (count--)
        *p++ = value;
    return dst;
}
extern unsigned saveWords(void), nativeSaveWords(void);
__asm__(".text\n.globl nativeSaveWords\nnativeSaveWords:\n"
        "movl $0x1234face, %eax; movl $0x2345beef, %ecx; "
        "pushaw; movw $0x9999, 6(%esp); "
        "movl $0xaaaa0000, %eax; movl $0xbbbb0000, %ecx; "
        "popaw; xorl %ecx, %eax; ret");
int main(void) {
    unsigned expect = nativeSaveWords();
    return saveWords() != expect || expect != 0x11114421;
}
`
	runFreestandingDifferential(t, triple, ir, harness, "PLAN9ASM_TEST_I386_QEMU")

	pkg := mustGoPackage(t, "p", "package p\nfunc F() uint32\n")
	for _, tc := range []struct {
		name, body string
		accept     bool
	}{
		{"roundTrip", body, true},
		{"partialLowWord", "MOVB $1, AL\nPUSHAW\nMOVL $0, AX\nPOPAW", false},
		{"savedStackPointer", "PUSHAW\nMOVWLZX 6(SP), AX\nADDL $16, SP", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "TEXT ·F(SB),4,$0-4\n" + tc.body + "\nMOVL AX, ret+0(FP)\nRET\n"
			got, err := TranslateGoModule(pkg, []byte(src), GoModuleOptions{
				GOOS: "linux", GOARCH: "386", TargetTriple: triple, ResolveSym: testResolveSym("p"),
			})
			if got != nil {
				got.Module.Dispose()
			}
			if (err == nil) != tc.accept {
				t.Fatalf("accepted=%t, want %t, err=%v", err == nil, tc.accept, err)
			}
		})
	}
}

func TestCrossArchX87NativeTranscendentals(t *testing.T) {
	const setup = "FINIT\nMOVQ in+0(FP), AX\nMOVQ out+8(FP), DX\nFLDCW 20(AX)\n"
	const head = "FMOVX (AX), F0\n"
	const status = "\nFSTSW CX\nMOVW CX, 20(DX)\n"
	const store = "FMOVXP F0, (DX)\nRET\n"
	const storeConditional = "ANDW $14336, CX\nCMPW CX, $12288\nJNE one\n" +
		"FMOVXP F0, (DX)\nFMOVXP F0, 10(DX)\nRET\none:\n" + store
	var src strings.Builder
	sigs := make(map[string]FuncSig)
	for _, tc := range []struct {
		name, op string
		binary   bool
		maybeTwo bool
	}{
		{"Exp2Minus1", "F2XM1", false, false},
		{"Sine", "FSIN", false, false},
		{"Cosine", "FCOS", false, false},
		{"Tangent", "FPTAN", false, true},
		{"SineCosine", "FSINCOS", false, true},
		{"Arctangent", "FPATAN", true, false},
		{"YLog2X", "FYL2X", true, false},
		{"YLog2XPlus1", "FYL2XP1", true, false},
	} {
		fmt.Fprintf(&src, "TEXT %s(SB),4,$0-16\n%s", tc.name, setup)
		if tc.binary {
			src.WriteString("FMOVX 10(AX), F0\n")
		}
		src.WriteString(head + tc.op + status)
		if tc.maybeTwo {
			src.WriteString(storeConditional)
		} else {
			src.WriteString(store)
		}
		sigs[tc.name] = FuncSig{Name: tc.name, Args: []LLVMType{Ptr, Ptr}, Ret: Void,
			Frame: FrameLayout{Params: []FrameSlot{{Type: Ptr, Field: -1}, {Type: Ptr, Index: 1, Offset: 8, Field: -1}}}}
	}
	f, err := Parse(ArchAMD64, src.String())
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{TargetTriple: "x86_64-unknown-linux-gnu", Goarch: "amd64", X87Mode: X87Hardware, Sigs: sigs}
	ir, err := Translate(f, opts)
	if err != nil {
		t.Fatal(err)
	}
	harness, err := os.ReadFile("testdata/conformance/x86/native_transcendental.c")
	if err != nil {
		t.Fatal(err)
	}
	runFreestandingDifferential(t, opts.TargetTriple, ir, string(harness), "PLAN9ASM_TEST_X86_64_QEMU")
	opts.X87Mode = X87Software
	if _, err := Translate(f, opts); err == nil || !strings.Contains(err.Error(), "without native x87 hardware lowering") {
		t.Fatalf("X87Software accepted an unmodeled transcendental: %v", err)
	}
	opts.X87Mode = X87Hardware
	opts.TargetTriple = "aarch64-unknown-linux-gnu"
	if _, err := Translate(f, opts); err == nil || !strings.Contains(err.Error(), "without native x87 hardware lowering") {
		t.Fatalf("non-x86 target accepted native x87: %v", err)
	}

	pkg := mustGoPackage(t, "p", "package p\nfunc F(a float64) float64\n")
	for _, tc := range []struct {
		name, code string
		want       bool
	}{
		{"firstResult", "FINIT\nFLD1\nFPTAN\nFMOVDP F0, ret+8(FP)\n", true},
		{"knownSecondResult", "FINIT\nFLD1\nFPTAN\nFMOVD F1, F0\nFMOVDP F0, ret+8(FP)\n", true},
		{"conditionalSecondResult", "FINIT\nFMOVD a+0(FP), F0\nFPTAN\nFMOVD F1, F0\nFMOVDP F0, ret+8(FP)\n", false},
		{"rangeMustHoldAtJoin", "FINIT\nMOVQ a+0(FP), AX\nTESTQ AX, AX\nJE literal\nFMOVD a+0(FP), F0\nJMP join\nliteral:\nFLD1\njoin:\nFSINCOS\nFMOVD F1, F0\nFMOVDP F0, ret+8(FP)\n", false},
		{"missingBinaryOperand", "FINIT\nFLD1\nFPATAN\nFMOVDP F0, ret+8(FP)\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TranslateGoModule(pkg, []byte("TEXT ·F(SB),4,$0-16\n"+tc.code+"RET\n"), GoModuleOptions{
				GOOS: "linux", GOARCH: "amd64", TargetTriple: "x86_64-unknown-linux-gnu", ResolveSym: testResolveSym("p"),
			})
			if got != nil {
				got.Module.Dispose()
			}
			if (err == nil) != tc.want {
				t.Fatalf("accepted=%t, want %t, err=%v", err == nil, tc.want, err)
			}
		})
	}
}
