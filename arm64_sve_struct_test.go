package plan9asm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type sveRuntimeCase struct {
	name       string
	guardBytes int
	minVQ      int
}

type sveRuntimeCases struct {
	source strings.Builder
	oracle strings.Builder
	sigs   map[string]FuncSig
	cases  []sveRuntimeCase
}

func newSVERuntimeCases() *sveRuntimeCases {
	tests := &sveRuntimeCases{sigs: map[string]FuncSig{}}
	tests.add("vectorLength", "RDVL $1, R6\nMOVB R6, (R1)")
	return tests
}

func (tests *sveRuntimeCases) add(name, body string) {
	tests.addCase(sveRuntimeCase{name: name, guardBytes: -1}, body)
}

func (tests *sveRuntimeCases) addCase(test sveRuntimeCase, body string) {
	tests.addCaseWithOracle(test, body, body)
}

func (tests *sveRuntimeCases) addCaseWithOracle(test sveRuntimeCase, body, oracle string) {
	tests.cases = append(tests.cases, test)
	name := test.name
	const wrapper = "TEXT ·%s(SB),4,$0-16\nMOVD in+0(FP), R0\nMOVD out+8(FP), R1\n%s\nRET\n"
	fmt.Fprintf(&tests.source, wrapper, name, body)
	fmt.Fprintf(&tests.oracle, wrapper, name, oracle)
	tests.sigs[name] = FuncSig{Name: name, Args: []LLVMType{Ptr, Ptr}, Ret: Void, Frame: FrameLayout{
		Params: []FrameSlot{{Type: Ptr, Field: -1}, {Type: Ptr, Index: 1, Offset: 8, Field: -1}},
	}}
}

func TestCrossLinuxRuntimeMatrixSVEStructuresAndPermutations(t *testing.T) {
	tests := newSVERuntimeCases()
	add := tests.add
	for _, shape := range []struct {
		mem, arr string
		shift    int
	}{{"B", "B", 0}, {"H", "H", 1}, {"W", "S", 2}, {"D", "D", 3}} {
		for count := 2; count <= 4; count++ {
			var tuple []string
			var loadRegs, storeRegs strings.Builder
			for i := 0; i < count; i++ {
				reg := fmt.Sprintf("Z%d.%s", (30+i)%32, shape.arr)
				tuple = append(tuple, reg)
				fmt.Fprintf(&loadRegs, "ZLD1%s (VL*0)(R0), P0.Z, [%s]\nADDVL $1, R0, R0\n", shape.mem, reg)
				fmt.Fprintf(&storeRegs, "ZST1%s [%s], P0, (VL*0)(R1)\nADDVL $1, R1, R1\n", shape.mem, reg)
			}
			regs := "[" + strings.Join(tuple, ", ") + "]"
			// The load and store tests observe separate, non-inverse operations.
			// Use one active structure for half of the cases, and all lanes for
			// the other half. The tuple deliberately wraps through Z31.
			full := fmt.Sprintf("MOVD $256, R2\nPWHILELO R2, ZR, P0.%s\n", shape.arr)
			pred := full + fmt.Sprintf("MOVD $1, R2\nPWHILELO R2, ZR, P1.%s\n", shape.arr)
			index := "(R6)"
			if shape.shift != 0 {
				index = fmt.Sprintf("(R6<<%d)", shape.shift)
			}
			base := fmt.Sprintf("%d%s", count, shape.mem)
			add("loadVL"+base, pred+fmt.Sprintf("ZLD%d%s (-VL*%d)(R0), P1.Z, %s\n%s", count, shape.mem, count, regs, storeRegs.String()))
			add("loadIndex"+base, full+fmt.Sprintf("MOVD $3, R6\nZLD%d%s %s(R0), P0.Z, %s\n%s", count, shape.mem, index, regs, storeRegs.String()))
			add("storeVL"+base, pred+loadRegs.String()+fmt.Sprintf("ZST%d%s %s, P1, (VL*%d)(R1)", count, shape.mem, regs, count))
			add("storeIndex"+base, full+loadRegs.String()+fmt.Sprintf("MOVD $3, R6\nZST%d%s %s, P0, %s(R1)", count, shape.mem, regs, index))
		}
	}
	add("noAccess", `MOVD $0, R6
PPFALSE P1.B
ZLD4B (VL*0)(R6), P1.Z, [Z0.B, Z1.B, Z2.B, Z3.B]
ZST4B [Z0.B, Z1.B, Z2.B, Z3.B], P1, (VL*0)(R6)
MOVD $256, R2
PWHILELO R2, ZR, P0.B
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	add("indexFixedWidth", `MOVD $-3, R6
MOVD $258, R7
ZINDEX R6, R7, Z0.B
MOVD $256, R2
PWHILELO R2, ZR, P0.B
ZST1B [Z0.B], P0, (VL*0)(R1)`)
	for _, arr := range []string{"B", "H", "S", "D"} {
		wordOp := "ZINDEXW"
		if arr == "D" {
			wordOp = "ZINDEX"
		}
		for i, args := range []string{"$-7, $13", "R6, $-8", "$5, R7", "R6, R7"} {
			op := wordOp
			if i == 0 {
				op = "ZINDEX"
			}
			add(fmt.Sprintf("index%s%d", arr, i), fmt.Sprintf(
				"MOVD $-3, R6\nMOVD $258, R7\n%s %s, Z0.%s\nMOVD $256, R2\nPWHILELO R2, ZR, P0.B\nZST1B [Z0.B], P0, (VL*0)(R1)", op, args, arr))
		}
		for _, op := range []string{"ZZIP1", "ZZIP2", "ZUZP1", "ZUZP2", "ZTRN1", "ZTRN2"} {
			add(strings.ToLower(op)+arr, fmt.Sprintf(`MOVD $256, R2
PWHILELO R2, ZR, P0.B
ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
ADDVL $1, R0, R0
ZLD1B (VL*0)(R0), P0.Z, [Z1.B]
%s Z0.%s, Z1.%s, Z0.%s
ZST1B [Z0.B], P0, (VL*0)(R1)`, op, arr, arr, arr))
		}
	}
	tests.run(t, []int{1, 2, 4}, sveCrossQEMU())
}

func sveCrossQEMU() string {
	if os.Getenv("PLAN9ASM_CROSS_EXEC") == "1" {
		return "qemu-aarch64"
	}
	return ""
}

func (tests *sveRuntimeCases) run(t *testing.T, vectorQuanta []int, qemu string) string {
	t.Helper()
	const triple = "aarch64-unknown-linux-gnu"
	file, err := Parse(ArchARM64, tests.source.String())
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(file, Options{Goarch: "arm64", TargetTriple: triple,
		Sigs: tests.sigs, ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") }})
	if err != nil {
		t.Fatal(err)
	}
	verifyLLVMWithTargetLLC(t, ir, triple)
	if qemu != "" {
		tests.compareGoAndLLVM(t, triple, ir, vectorQuanta, qemu)
	}
	return ir
}

func (tests *sveRuntimeCases) compareGoAndLLVM(t *testing.T, triple, ir string, vectorQuanta []int, qemu string) {
	t.Helper()
	dir := t.TempDir()
	var goSrc, cSrc strings.Builder
	goSrc.WriteString(`package main
import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)
`)
	cSrc.WriteString(`#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
`)
	for _, test := range tests.cases {
		fmt.Fprintf(&goSrc, "func %s(in, out *byte)\n", test.name)
		fmt.Fprintf(&cSrc, "extern void %s(unsigned char *, unsigned char *);\n", test.name)
	}
	goSrc.WriteString(`func main() {
	vq, err := strconv.Atoi(os.Getenv("PLAN9ASM_TEST_SVE_VQ"))
	if err != nil { panic(err) }
	page := syscall.Getpagesize()
	in, err := syscall.Mmap(-1, 0, 2*page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil { panic(err) }
	for i := 0; i < page; i++ { in[i] = byte((i*73+i/253)%255+1) }
	if err := syscall.Mprotect(in[page:], syscall.PROT_NONE); err != nil { panic(err) }
`)
	cSrc.WriteString(`int main(void) {
	int vq=atoi(getenv("PLAN9ASM_TEST_SVE_VQ"));
	size_t page=sysconf(_SC_PAGESIZE);
	unsigned char *in=mmap(0,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
	if (in==MAP_FAILED) return 2;
	for (size_t i=0;i<page;i++) in[i]=(i*73+i/253)%255+1;
	if (mprotect(in+page,page,PROT_NONE)) return 3;
`)
	for _, test := range tests.cases {
		offset := "512"
		if test.guardBytes >= 0 {
			offset = fmt.Sprintf("page-%d", test.guardBytes)
		}
		fmt.Fprintf(&goSrc, " if vq >= %d { var out [2048]byte; %s(&in[%s], &out[512]); fmt.Printf(\"%%x\\n\", out[:]) }\n", test.minVQ, test.name, offset)
		fmt.Fprintf(&cSrc, " if (vq >= %d) { unsigned char out[2048]={0}; %s(in+%s,out+512); for (unsigned i=0;i<sizeof(out);i++) printf(\"%%02x\",out[i]); puts(\"\"); }\n", test.minVQ, test.name, offset)
	}
	goSrc.WriteString("}\n")
	cSrc.WriteString("return 0; }\n")
	for name, data := range map[string]string{"main.go": goSrc.String(), "oracle_arm64.s": tests.oracle.String(),
		"go.mod": "module example.com/sveoracle\n\ngo 1.20\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	oracle := filepath.Join(dir, "oracle")
	build := exec.Command("go", "build", "-o", oracle, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOARCH=arm64", "GOOS=linux", "CGO_ENABLED=0", "GOWORK=off", "GOEXPERIMENT=simd")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("Go assembler oracle: %v\n%s", err, out)
	}
	ir = runOptO2(t, ir)
	executable := compileRuntimeTestExecutable(t, findLLVM22Tool("llc"),
		[]string{"aarch64-linux-gnu-gcc"}, "sve", triple, ir, cSrc.String())
	for _, vq := range vectorQuanta {
		t.Run(fmt.Sprintf("vl%d", vq*128), func(t *testing.T) {
			t.Setenv("PLAN9ASM_TEST_SVE_VQ", fmt.Sprint(vq))
			var names []string
			for _, test := range tests.cases {
				if vq >= test.minVQ {
					names = append(names, test.name)
				}
			}
			cpu := fmt.Sprintf("max,sve-max-vq=%d,sve-default-vector-length=%d", vq, vq*16)
			runner := []string{qemu, "-cpu", cpu, "-L", "/usr/aarch64-linux-gnu"}
			want, err := exec.Command(runner[0], append(runner[1:], oracle)...).CombinedOutput()
			if err != nil {
				if len(want) > 2048 {
					want = want[len(want)-2048:]
				}
				t.Fatalf("run oracle at VL=%d: %v\n%s", vq*128, err, want)
			}
			got := runRuntimeTestExecutable(t, executable, runner)
			gotLines, wantLines := strings.Fields(got), strings.Fields(string(want))
			if len(gotLines) != len(names) || len(wantLines) != len(names) {
				t.Fatalf("results: LLVM=%d native=%d want=%d", len(gotLines), len(wantLines), len(names))
			}
			if want := fmt.Sprintf("%02x", vq*16); len(wantLines[0]) < 1026 || wantLines[0][1024:1026] != want {
				t.Fatalf("Go oracle did not run at VL=%d", vq*128)
			}
			for i, name := range names {
				if gotLines[i] != wantLines[i] {
					offset := 0
					for offset+2 <= len(gotLines[i]) && offset+2 <= len(wantLines[i]) &&
						gotLines[i][offset:offset+2] == wantLines[i][offset:offset+2] {
						offset += 2
					}
					if offset+2 <= len(gotLines[i]) && offset+2 <= len(wantLines[i]) {
						t.Errorf("%s byte %d: LLVM=%s Go=%s", name, offset/2, gotLines[i][offset:offset+2], wantLines[i][offset:offset+2])
					} else {
						t.Errorf("%s length: LLVM=%d Go=%d", name, len(gotLines[i]), len(wantLines[i]))
					}
				}
			}
			t.Logf("compared %d byte buffers with Go assembler output at VL=%d", len(names), vq*128)
		})
	}
}
