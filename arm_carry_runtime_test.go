package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Exercise the ARM instructions that need a carry producer in the same
// function. Compare both their result and the NZCV flags with hardware.
func TestCrossLinuxRuntimeMatrixARMCarryArithmetic(t *testing.T) {
	const triple = "armv7-unknown-linux-gnueabihf"
	const sourceTemplate = `TEXT %s(SB),NOSPLIT,$0-16
MOVW x+0(FP), R0
MOVW y+4(FP), R1
MOVW carry+8(FP), R2
MOVW out+12(FP), R3
CMP $1, R2
%s.S R1, R0, R0
MOVW CPSR, R2
SRL $28, R2
MOVW R0, 0(R3)
MOVW R2, 4(R3)
RET
`
	var source, oracle strings.Builder
	sigs := map[string]FuncSig{}
	for _, op := range []string{"ADC", "SBC", "RSC"} {
		name := "test" + op
		fmt.Fprintf(&source, sourceTemplate, name, op)
		sigs[name] = FuncSig{Name: name, Args: []LLVMType{I32, I32, I32, Ptr}, Ret: Void,
			Frame: FrameLayout{Params: []FrameSlot{
				{Type: I32, Field: -1},
				{Type: I32, Index: 1, Offset: 4, Field: -1},
				{Type: I32, Index: 2, Offset: 8, Field: -1},
				{Type: Ptr, Index: 3, Offset: 12, Field: -1},
			}}}
		fmt.Fprintf(&oracle, `
extern void %s(unsigned, unsigned, unsigned, unsigned *);
static void oracle%s(unsigned x, unsigned y, unsigned c, unsigned *out) {
    unsigned value, flags;
    __asm__ volatile("cmp %%4,#1\n\t%ss %%0,%%2,%%3\n\tmrs %%1,cpsr"
        : "=&r"(value), "=&r"(flags) : "r"(x), "r"(y), "r"(c) : "cc");
    out[0] = value;
    out[1] = flags >> 28;
}
`, name, op, strings.ToLower(op))
	}
	f, err := Parse(ArchARM, source.String())
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(f, Options{Goarch: "arm", TargetTriple: triple, Sigs: sigs})
	if err != nil {
		t.Fatal(err)
	}
	ir = runOptO2(t, ir)
	verifyLLVMWithTargetLLC(t, ir, triple)
	if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
		return
	}
	main := oracle.String() + `
#include <stdio.h>
typedef void (*operation)(unsigned, unsigned, unsigned, unsigned *);
int main(void) {
    const unsigned inputs[] = {0, 1, 7, 0x7fffffff, 0x80000000, 0xffffffff};
    const operation tests[] = {testADC, testSBC, testRSC};
    const operation oracles[] = {oracleADC, oracleSBC, oracleRSC};
    for (unsigned op = 0; op < 3; ++op)
        for (unsigned i = 0; i < sizeof(inputs)/sizeof(inputs[0]); ++i)
            for (unsigned j = 0; j < sizeof(inputs)/sizeof(inputs[0]); ++j)
                for (unsigned c = 0; c < 2; ++c) {
                    unsigned got[2], want[2];
                    tests[op](inputs[i], inputs[j], c, got);
                    oracles[op](inputs[i], inputs[j], c, want);
                    if (got[0] != want[0] || got[1] != want[1]) {
                        fprintf(stderr, "op=%u x=%x y=%x carry=%u got=(%x,%x) want=(%x,%x)\n",
                            op, inputs[i], inputs[j], c, got[0], got[1], want[0], want[1]);
                        return 1;
                    }
                }
    return 0;
}
`
	compileAndRunRuntimeTestWithCompiler(t, findLLVM22Tool("llc"),
		[]string{"arm-linux-gnueabihf-gcc", "-marm"}, "cross_arm_carry", triple, ir, main,
		[]string{"qemu-arm", "-L", "/usr/arm-linux-gnueabihf"})
}
