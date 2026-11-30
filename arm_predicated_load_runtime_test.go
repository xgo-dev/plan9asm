package plan9asm

import (
	"fmt"
	"strings"
	"testing"
)

func TestCrossArchARMv7PredicatedLoads(t *testing.T) {
	const triple = "armv7-unknown-linux-gnueabihf"
	var source, checks strings.Builder
	sigs := map[string]FuncSig{}
	for _, tc := range []struct {
		name, move, operand, native, initial, store string
	}{
		{"Word", "MOVW.NE.P", "4(R0)", "ldrne %[value], [%[base]], #4", "MOVW $17, R2", "MOVW R2, 0(R3)"},
		{"Byte", "MOVB.NE.P", "1(R0)", "ldrsbne %[value], [%[base]], #1", "MOVW $17, R2", "MOVW R2, 0(R3)"},
		{"ByteUnsigned", "MOVBU.NE.P", "1(R0)", "ldrbne %[value], [%[base]], #1", "MOVW $17, R2", "MOVW R2, 0(R3)"},
		{"Half", "MOVH.NE.P", "2(R0)", "ldrshne %[value], [%[base]], #2", "MOVW $17, R2", "MOVW R2, 0(R3)"},
		{"HalfUnsigned", "MOVHU.NE.P", "2(R0)", "ldrhne %[value], [%[base]], #2", "MOVW $17, R2", "MOVW R2, 0(R3)"},
		{"WordPre", "MOVW.NE.W", "4(R0)", "ldrne %[value], [%[base], #4]!", "MOVW $17, R2", "MOVW R2, 0(R3)"},
		{"Float", "MOVF.NE", "(R0)", "vmov.f32 s0, #1.5; vldrne s0, [%[base]]; vstr s0, [%[out]]", "MOVF $1.5, F0", "MOVF F0, 0(R3)"},
		{"Double", "MOVD.NE", "(R0)", "vmov.f64 d0, #1.5; vldrne d0, [%[base]]; vstr d0, [%[out]]", "MOVD $1.5, F0", "MOVD F0, 0(R3)"},
	} {
		dst := "R2"
		macro := "CHECK_INT"
		if strings.HasPrefix(tc.move, "MOVF") || strings.HasPrefix(tc.move, "MOVD") {
			dst = "F0"
			macro = "CHECK_FP"
		}
		fmt.Fprintf(&source, `TEXT load%s(SB),4,$0-12
MOVW p+0(FP), R0
MOVW cond+4(FP), R1
MOVW out+8(FP), R3
%s
CMP $0, R1
%s %s, %s
%s
MOVW R0, 8(R3)
RET
`, tc.name, tc.initial, tc.move, tc.operand, dst, tc.store)
		name := "load" + tc.name
		sigs[name] = FuncSig{Name: name, Args: []LLVMType{Ptr, I32, Ptr}, Ret: Void, Frame: FrameLayout{
			Params: []FrameSlot{{Type: Ptr, Field: -1}, {Type: I32, Index: 1, Offset: 4, Field: -1}, {Type: Ptr, Index: 2, Offset: 8, Field: -1}},
		}}
		fmt.Fprintf(&checks, "%s(%s, %q);\n", macro, name, tc.native)
	}

	file, err := Parse(ArchARM, source.String())
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(file, Options{TargetTriple: triple, Goarch: "arm", Sigs: sigs})
	if err != nil {
		t.Fatal(err)
	}
	const harness = `
struct result { unsigned lo, hi; const void *base; };
#define CHECK_INT(fn, instruction) do { \
    extern void fn(const void *, int, struct result *); \
    struct result lowered = {0, 0, 0}; \
    unsigned value = 17; \
    const void *base = ptr; \
    asm volatile ("cmp %[cond], #0; " instruction \
        : [value] "+&r"(value), [base] "+&r"(base) \
        : [cond] "r"(cond) : "cc", "memory"); \
    fn(ptr, cond, &lowered); \
    if (lowered.lo != value || lowered.base != base) return __LINE__; \
} while (0)
#define CHECK_FP(fn, instruction) do { \
    extern void fn(const void *, int, struct result *); \
    struct result lowered = {0, 0, 0}, native = {0, 0, 0}; \
    asm volatile ("cmp %[cond], #0; " instruction :: [cond] "r"(cond), \
        [base] "r"(ptr), [out] "r"(&native) : "d0", "cc", "memory"); \
    fn(ptr, cond, &lowered); \
    if (lowered.lo != native.lo || lowered.hi != native.hi || lowered.base != ptr) return __LINE__; \
} while (0)
int main(void) {
    const unsigned input[] __attribute__((aligned(8))) = {0xbfffc081, 0x40100000};
    for (int cond = 0; cond <= 1; ++cond) {
        const void *ptr = cond ? input : 0;
`
	runFreestandingDifferential(t, triple, ir, harness+checks.String()+"} return 0; }", "PLAN9ASM_TEST_ARM_QEMU")
}
