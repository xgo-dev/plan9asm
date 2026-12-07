package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestCrossArchX86NativeSelectors(t *testing.T) {
	for _, arch := range []string{"386", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			triple, gp, size, ptrSize := "i386-unknown-linux-gnu", "L", I32, 4
			if arch == "amd64" {
				triple, gp, size, ptrSize = "x86_64-unknown-linux-gnu", "Q", I64, 8
			}
			var src, comparisons strings.Builder
			sigs := map[string]FuncSig{}
			for _, op := range []string{"LARW", "LARL", "LARQ", "LSLW", "LSLL", "LSLQ", "VERR", "VERW"} {
				if arch == "386" && strings.HasSuffix(op, "Q") {
					continue
				}
				for _, form := range []string{"reg", "mem"} {
					name := op + "_" + form
					sel := "(AX)"
					fmt.Fprintf(&src, "TEXT %s(SB),4,$0-%d\nMOV%s selector+0(FP), AX\nMOV%s dst+%d(FP), DX\nMOV%s (DX), BX\nSTC\n", name, ptrSize*2, gp, gp, ptrSize, gp)
					if form == "reg" {
						src.WriteString("MOVW (AX), AX\n")
						sel = "AX"
					}
					fmt.Fprintf(&src, "%s %s", op, sel)
					if strings.HasPrefix(op, "LAR") || strings.HasPrefix(op, "LSL") {
						src.WriteString(", BX")
					}
					fmt.Fprintf(&src, "\nSETZ CL\nSETCS AL\nMOV%s BX, (DX)\nMOVB CL, %d(DX)\nMOVB AL, %d(DX)\nRET\n", gp, ptrSize, ptrSize+1)
					sigs[name] = FuncSig{Name: name, Args: []LLVMType{Ptr, Ptr}, Ret: Void, Frame: FrameLayout{
						Params: []FrameSlot{{Type: Ptr, Field: -1}, {Type: Ptr, Index: 1, Offset: int64(ptrSize), Field: -1}},
					}}
					operand := "%w[selector]"
					if form == "mem" {
						operand = "%[selector]"
					}
					mnemonic := strings.ToLower(op)
					if len(op) == 4 && (strings.HasPrefix(op, "LAR") || strings.HasPrefix(op, "LSL")) {
						modifier := map[byte]string{'W': "w", 'L': "k", 'Q': "q"}[op[3]]
						mnemonic += " " + operand + ", %" + modifier + "[dst]"
					} else {
						mnemonic += " " + operand
					}
					constraints := "r"
					if form == "mem" {
						constraints = "m"
					}
					fmt.Fprintf(&comparisons, "CHECK(%s, %q, %q);\n", name, mnemonic, constraints)
				}
			}
			file, err := Parse(ArchAMD64, src.String())
			if err != nil {
				t.Fatal(err)
			}
			ir, err := Translate(file, Options{TargetTriple: triple, Goarch: arch, Sigs: sigs})
			if err != nil {
				t.Fatal(err)
			}
			const harness = `
typedef __UINTPTR_TYPE__ word;
struct result { word dst; unsigned char zf, cf; };
#define CHECK(fn, instruction, constraint) do { \
    extern void fn(const unsigned short *, struct result *); \
    struct result lowered = { (word)0x123456789abcdef0ULL, 2, 2 }; \
    struct result native = lowered; \
    asm volatile ("stc; " instruction "; setz %[zf]; setc %[cf]" \
        : [dst] "+r"(native.dst), [zf] "=m"(native.zf), [cf] "=m"(native.cf) \
        : [selector] constraint(selector) : "cc"); \
    fn(&selector, &lowered); \
    if (lowered.dst != native.dst || lowered.zf != native.zf || lowered.cf != native.cf) return __LINE__; \
} while (0)
int main(void) {
    unsigned short cs, ds;
    asm volatile ("movw %%cs, %0; movw %%ds, %1" : "=r"(cs), "=r"(ds));
    /* Stay in the GDT for the out-of-range probe. QEMU 8.2 can try to
       read through base zero for an LDT selector before an LDT is installed. */
    unsigned short selectors[] = {cs, ds, 0, 0xfffb, (unsigned short)(cs & ~3)};
    for (unsigned i = 0; i < sizeof(selectors) / sizeof(selectors[0]); ++i) {
        unsigned short selector = selectors[i];
`
			end := "} return 0; }"
			runner := "PLAN9ASM_TEST_I386_QEMU"
			if size == I64 {
				runner = "PLAN9ASM_TEST_X86_64_QEMU"
			}
			runFreestandingDifferential(t, triple, ir, harness+comparisons.String()+end, runner)
		})
	}
}

func TestCrossArch386LegacyTrapsAndARPL(t *testing.T) {
	const triple = "i386-unknown-linux-gnu"
	const src = `
TEXT Adjust(SB),4,$0-8
	MOVL mem+0(FP), DX
	MOVL src+4(FP), AX
	MOVL 0(DX), BX
	STC
	ARPL AX, BX
	SETZ CL
	ARPL AX, 4(DX)
	SETZ CH
	SETCS AL
	MOVL BX, 0(DX)
	MOVB CL, 8(DX)
	MOVB CH, 9(DX)
	MOVB AL, 10(DX)
	RET
TEXT BoundWord(SB),4,$0-8
	MOVL bounds+0(FP), DX
	MOVL index+4(FP), AX
	BOUNDW AX, (DX)
	RET
TEXT BoundLong(SB),4,$0-8
	MOVL bounds+0(FP), DX
	MOVL index+4(FP), AX
	BOUNDL AX, (DX)
	RET
TEXT Overflow(SB),4,$0-8
	MOVL mode+4(FP), AX
	ADDB $1, AL
	INTO
	RET
`
	f, err := Parse(ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	sigs := map[string]FuncSig{}
	for _, name := range []string{"Adjust", "BoundWord", "BoundLong", "Overflow"} {
		sigs[name] = FuncSig{Name: name, Args: []LLVMType{Ptr, I32}, Ret: Void, Frame: FrameLayout{
			Params: []FrameSlot{{Type: Ptr, Field: -1}, {Type: I32, Index: 1, Offset: 4, Field: -1}},
		}}
	}
	ir, err := Translate(f, Options{TargetTriple: triple, Goarch: "386", Sigs: sigs})
	if err != nil {
		t.Fatal(err)
	}
	harness, err := os.ReadFile("testdata/conformance/x86/legacy_selector.c")
	if err != nil {
		t.Fatal(err)
	}
	runFreestandingDifferential(t, triple, ir, string(harness), "PLAN9ASM_TEST_I386_QEMU")
}

func TestCrossArchX86NativeSelectorDefinedness(t *testing.T) {
	for _, tc := range []struct{ name, arch, triple, body, want string }{
		{"undefined OF", "386", "i386-linux-gnu", "INTO", "undefined OF"},
		{"defined OF", "386", "i386-linux-gnu", "XORL AX, AX\nINTO", ""},
		{"failed query keeps FP alias", "386", "i386-linux-gnu", "LEAL local+0(FP), DX\nXORL AX, AX\nLARL AX, DX", "untracked frame pointer escape"},
		{"invalid lock prefix", "386", "i386-linux-gnu", "XORL AX, AX\nLOCK\nARPL AX, AX", "unsupported LOCK prefix"},
		{"incomplete bounds", "386", "i386-linux-gnu", "MOVL $0, AX\nMOVL $0, 0(SP)\nBOUNDL AX, 0(SP)", "uninitialized stack byte 4(SP)"},
		{"undefined selector", "amd64", "x86_64-linux-gnu", "VERR AX", "undefined bytes"},
		{"no target", "amd64", "", "XORL AX, AX\nVERR AX", "explicit native amd64 target"},
		{"different target", "amd64", "aarch64-linux-gnu", "XORL AX, AX\nVERR AX", "explicit native amd64 target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := mustGoPackage(t, "p", "package p\nfunc F()\n")
			src := "TEXT ·F(SB),4,$8-0\n" + tc.body + "\nRET"
			got, err := TranslateGoModule(pkg, []byte(src), GoModuleOptions{
				GOOS: "linux", GOARCH: tc.arch, TargetTriple: tc.triple, ResolveSym: testResolveSym("p"),
			})
			if got != nil {
				got.Module.Dispose()
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
