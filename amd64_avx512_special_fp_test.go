//go:build !llgo

package plan9asm

import (
	"debug/elf"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestAMD64AVX512SpecialFPMachineCode(t *testing.T) {
	runner := os.Getenv("PLAN9ASM_AVX512_RUNNER")
	if os.Getenv("PLAN9ASM_REQUIRE_AMD64_DIFF") != "1" && runner == "" {
		t.Skip("enabled in the amd64 differential job or with an AVX-512 emulator")
	}
	testAMD64AVX512SpecialFP(t, runner, false)
}

func TestAMD64AVX512ERMachineCode(t *testing.T) {
	runner := os.Getenv("PLAN9ASM_AVX512ER_RUNNER")
	if os.Getenv("PLAN9ASM_REQUIRE_AMD64_DIFF") != "1" && runner == "" {
		t.Skip("enabled in the amd64 differential job or with an AVX-512ER emulator")
	}
	testAMD64AVX512SpecialFP(t, runner, true)
}

func testAMD64AVX512SpecialFP(t *testing.T, runner string, er bool) {
	t.Helper()
	const triple = "x86_64-unknown-linux-gnu"
	llc, clang := requireLlcAndClang(t)
	dir := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(tool string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(tool, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", tool, err, out)
		}
		return out
	}
	var source, oracle strings.Builder
	sigs := make(map[string]FuncSig)
	var instructions []string
	add := func(ins string) {
		n := len(instructions)
		instructions = append(instructions, ins)
		fmt.Fprintf(&oracle, "TEXT ·oracle_%d(SB),4,$0-0\n  %s\n  RET\n", n, ins)
		name := fmt.Sprintf("lowered_%d", n)
		fmt.Fprintf(&source, "TEXT %s(SB),4,$0-18\n  MOVQ BX, DI\n  MOVQ AX, SI\n  KMOVW CX, K1\n  VMOVDQU64 (SI), Z0\n  VMOVDQU64 64(SI), Z1\n  VMOVDQU64 128(SI), Z2\n  %s\n  VMOVDQU64 Z2, (DI)\n  RET\n", name, ins)
		sigs[name] = FuncSig{Name: name, Args: []LLVMType{Ptr, Ptr, I16}, Ret: Void}
	}
	type instructionFamily struct {
		op        string
		immediate bool
		binary    bool
		embedded  []string
	}
	families := []instructionFamily{
		{"VRNDSCALE", true, false, []string{"SAE"}},
		{"VREDUCE", true, false, []string{"SAE"}},
		{"VRANGE", true, true, []string{"SAE"}},
		{"VGETEXP", false, false, []string{"SAE"}},
		{"VGETMANT", true, false, []string{"SAE"}},
		{"VSCALEF", false, true, []string{"RN_SAE", "RD_SAE", "RU_SAE", "RZ_SAE"}},
		{"VFIXUPIMM", true, true, []string{"SAE"}},
		{"VRCP14", false, false, nil},
		{"VRSQRT14", false, false, nil},
	}
	if er {
		families = []instructionFamily{
			{"VEXP2", false, false, []string{"SAE"}},
			{"VRCP28", false, false, []string{"SAE"}},
			{"VRSQRT28", false, false, []string{"SAE"}},
		}
	}
	for _, family := range families {
		for _, shape := range []string{"PS", "PD", "SS", "SD"} {
			packed := shape[0] == 'P'
			if family.op == "VEXP2" && !packed {
				continue
			}
			for _, reg := range []string{"X", "Y", "Z"} {
				if !packed && reg != "X" || er && packed && reg != "Z" {
					continue
				}
				op := family.op + shape
				src, dst := reg+"0", reg+"2"
				upper := ""
				if !packed || family.binary {
					upper = ", " + reg + "1"
				}
				immediates := []string{""}
				if family.immediate {
					immediates = []string{"$11, ", "$52, "}
				}
				for _, variant := range []struct{ suffix, source, mask string }{
					{"", src, ""}, {"", src, ", K1"}, {".Z", src, ", K1"},
					{"", "192(SI)", ""}, {"", "192(SI)", ", K1"}, {".Z", "192(SI)", ", K1"},
				} {
					for _, imm := range immediates {
						add(fmt.Sprintf("%s%s %s%s%s%s, %s", op, variant.suffix, imm, variant.source, upper, variant.mask, dst))
					}
				}
				if packed {
					add(fmt.Sprintf("%s.BCST.Z %s192(SI)%s, K1, %s", op, immediates[0], upper, dst))
				}
				if !packed || reg == "Z" {
					for _, round := range family.embedded {
						add(fmt.Sprintf("%s.%s %s%s%s, K1, %s", op, round, immediates[0], src, upper, dst))
					}
				}
			}
		}
	}
	if !er {
		for _, op := range []string{
			"VRNDSCALEPS.Z $11, 2097152(SI), K1, Z2",
			"VREDUCEPS.BCST.Z $11, 2097152(SI), K1, Z2",
			"VRANGESS.Z $11, 2097152(SI), X1, K1, X2",
		} {
			add(op)
		}
	}
	oraclePath := write("oracle_amd64.s", oracle.String())
	cmd := exec.Command("go", "tool", "asm", "-S", "-p", "oracle", "-o", filepath.Join(dir, "go.o"), oraclePath)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64")
	listing, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Go AVX-512 assembler: %v\n%s", err, listing)
	}
	encodings := make([][]byte, len(instructions))
	current := -1
	for _, line := range strings.Split(string(listing), "\n") {
		if strings.HasPrefix(line, "oracle.oracle_") {
			name := strings.Fields(line)[0]
			current, err = strconv.Atoi(strings.TrimPrefix(name, "oracle.oracle_"))
			if err != nil {
				t.Fatal(err)
			}
		}
		fields := strings.Fields(line)
		if current < 0 || len(fields) < 2 || !strings.HasPrefix(fields[0], "0x") || len(fields[1]) != 2 {
			continue
		}
		for i := 1; i < len(fields) && i <= 16 && len(fields[i]) == 2; i++ {
			v, err := strconv.ParseUint(fields[i], 16, 8)
			if err != nil {
				break
			}
			encodings[current] = append(encodings[current], byte(v))
		}
	}
	var native, declarations, probes strings.Builder
	native.WriteString(".text\n.section .note.GNU-stack,\"\",@progbits\n.text\n")
	for i, ins := range instructions {
		code := encodings[i]
		if len(code) < 7 || code[0] != 0x62 || code[len(code)-1] != 0xc3 {
			t.Fatalf("%s: unexpected Go encoding %x", ins, code)
		}
		fmt.Fprintf(&native, ".globl native_%d\nnative_%d:\n  mov %%rsi, %%r9\n  mov %%rdi, %%rsi\n  kmovw %%edx, %%k1\n  vmovdqu64 (%%rsi), %%zmm0\n  vmovdqu64 64(%%rsi), %%zmm1\n  vmovdqu64 128(%%rsi), %%zmm2\n  .byte ", i, i)
		for j, b := range code[:len(code)-1] {
			if j != 0 {
				native.WriteByte(',')
			}
			fmt.Fprintf(&native, "0x%02x", b)
		}
		native.WriteString("\n  vmovdqu64 %zmm2, (%r9)\n  ret\n")
		fmt.Fprintf(&declarations, "extern void lowered_%d(const u64*,u64*,unsigned short), native_%d(const u64*,u64*,unsigned short);\n", i, i)
		unmapped := 0
		if strings.Contains(ins, "2097152(SI)") {
			unmapped = 1
		}
		fmt.Fprintf(&probes, "{{lowered_%d,native_%d},%d},\n", i, i, unmapped)
	}

	file, err := Parse(ArchAMD64, source.String())
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(file, Options{Goarch: "amd64", TargetTriple: triple, Sigs: sigs})
	if err != nil {
		t.Fatal(err)
	}
	ir = runOptO2(t, ir)
	obj := filepath.Join(dir, "translated.o")
	run(llc, "-filetype=obj", write("translated.ll", ir), "-o", obj)
	if er {
		checkAVX512ERObject(t, obj, instructions, encodings)
	}
	nativeObj := filepath.Join(dir, "native.o")
	run(clang, "-target", triple, "-c", write("native.s", native.String()), "-o", nativeObj)
	cPath := write("check.c", "typedef unsigned long long u64;\n"+declarations.String()+`
typedef void (*probe)(const u64*,u64*,unsigned short);
static const struct { probe f[2]; int unmapped; } pairs[] = {
`+probes.String()+`};
static const u64 bits[] = {
  0, 0x8000000000000000ULL, 0x3ff800003fc00000ULL, 0xc00c0000c0600000ULL,
  0x7ff000007f800000ULL, 0xfff00000ff800000ULL, 0x7ff800007fc00042ULL,
  0x7ff000007f800042ULL, 0x0010000000800000ULL, 0x0000000000000001ULL,
  0x3fef00003fd00000ULL, 0x4085400044790000ULL
};
static const unsigned short masks[] = {0,1,0xaaaa,0x5555,0xffff};
unsigned round_check(void) {
  u64 in[32], got[8], want[8];
  unsigned saved;
  __asm__ volatile("stmxcsr %0" : "=m"(saved));
  for (unsigned r=0; r<sizeof(pairs)/sizeof(pairs[0]); ++r)
    for (unsigned i=0; i<12; ++i) {
      for (unsigned j=0;j<32;++j) in[j]=bits[(j+i)%12];
      unsigned mxcsr=0x1f80 | ((i%4)<<13) | ((i/4==2)?0x8040:0);
      unsigned after_got, after_want;
      unsigned short mask=pairs[r].unmapped?0:masks[i%5];
      __asm__ volatile("ldmxcsr %0" :: "m"(mxcsr) : "memory");
      pairs[r].f[0](in,got,mask);
      __asm__ volatile("stmxcsr %0" : "=m"(after_got) :: "memory");
      __asm__ volatile("ldmxcsr %0" :: "m"(mxcsr) : "memory");
      pairs[r].f[1](in,want,mask);
      __asm__ volatile("stmxcsr %0" : "=m"(after_want) :: "memory");
      unsigned diff=after_got!=after_want;
      for (unsigned j=0;j<8;++j) diff|=got[j]!=want[j];
      if(diff) { __asm__ volatile("ldmxcsr %0" :: "m"(saved) : "memory"); return 1+12*r+i; }
    }
  __asm__ volatile("ldmxcsr %0" :: "m"(saved) : "memory");
  return 0;
}
#ifndef BARE
#include <stdio.h>
int main(void) {
#ifdef REQUIRE_ER
  unsigned a = 7, b, c = 0, d;
  __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
  if (!(b & (1u << 27)) || !__builtin_cpu_supports("avx512f")) return 77;
#else
  if (!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512dq") ||
      !__builtin_cpu_supports("avx512vl")) return 77;
#endif
  printf("%u\n", round_check());
  return 0;
}
#endif
`)
	var result []byte
	if runner != "" {
		check := filepath.Join(dir, "check.o")
		run(clang, "-target", triple, "-O2", "-DBARE", "-ffreestanding", "-fno-stack-protector", "-mno-red-zone", "-c", cPath, "-o", check)
		result = run(runner, check, obj, nativeObj)
	} else {
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
			t.Log("cross-assembled all EVEX forms with LLVM and Go")
			return
		}
		bin := filepath.Join(dir, "check")
		args := []string{"-O2", "-no-pie", cPath, obj, nativeObj, "-o", bin}
		if er {
			args = append(args, "-DREQUIRE_ER")
		}
		run(clang, args...)
		result, err = exec.Command(bin).CombinedOutput()
		if err != nil {
			if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 77 {
				t.Log("cross-assembled all EVEX forms with LLVM and Go; execution requires the selected AVX-512 extensions or an emulator")
				return
			}
			t.Fatalf("AVX-512 runtime: %v\n%s", err, result)
		}
	}
	row, err := strconv.Atoi(strings.TrimSpace(string(result)))
	if err != nil || row < 0 || row > 12*len(instructions) {
		t.Fatalf("invalid AVX-512 result %q", result)
	}
	if row != 0 {
		row--
		t.Fatalf("%s: vector or MXCSR mismatch on input %d", instructions[row/12], row%12)
	}
	t.Logf("AVX-512 differential: %d forms × 12 inputs, full ZMM and MXCSR", len(instructions))
}

// Compare the encoded operation and controls even on a host without AVX-512ER.
// LLVM allocates its own vector registers and memory addressing, so compare
// the ISA fields independently of those choices.
func checkAVX512ERObject(t *testing.T, path string, instructions []string, goEncoding [][]byte) {
	t.Helper()
	obj, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Close()
	symbols, err := obj.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	section := obj.Section(".text")
	if section == nil {
		t.Fatal("AVX-512ER object has no .text section")
	}
	code, err := section.Data()
	if err != nil {
		t.Fatal(err)
	}
	lowered := make(map[string][]byte, len(instructions))
	for _, symbol := range symbols {
		if !strings.HasPrefix(symbol.Name, "lowered_") {
			continue
		}
		if symbol.Value > uint64(len(code)) || symbol.Size > uint64(len(code))-symbol.Value {
			t.Fatalf("invalid ELF range for %s", symbol.Name)
		}
		lowered[symbol.Name] = code[symbol.Value : symbol.Value+symbol.Size]
	}
	for i, ins := range instructions {
		function := lowered[fmt.Sprintf("lowered_%d", i)]
		want := goEncoding[i]
		controls := byte(0xf7)
		if want[3]&0x10 != 0 && want[5]&0xc0 == 0xc0 {
			// For register-source SAE, EVEX.b fixes the vector length and
			// EVEX.L'L does not encode an operand width.
			controls &^= 0x60
		}
		matches := 0
		for j := 0; j+6 <= len(function); j++ {
			got := function[j : j+6]
			if got[0] == 0x62 && got[1]&0x0f == want[1]&0x0f &&
				got[2]&0x87 == want[2]&0x87 && got[3]&controls == want[3]&controls &&
				got[4] == want[4] && (got[5]&0xc0 == 0xc0) == (want[5]&0xc0 == 0xc0) {
				matches++
			}
		}
		if matches != 1 {
			t.Fatalf("%s: expected one matching AVX-512ER operation, got %d. Go=%x LLVM=%x", ins, matches, want, function)
		}
	}
	t.Logf("AVX-512ER object encoding: %d Go/LLVM EVEX forms matched", len(instructions))
}

func TestAVX512SpecialFPObjectTargets(t *testing.T) {
	file, err := Parse(ArchAMD64, `TEXT round(SB),4,$0
	VRNDSCALEPS.BCST.Z $11, 8(BX), K1, Z2
	VREDUCEPS.SAE $4, Z2, K1, Z2
	VRANGESS $7, X0, X2, K1, X3
	VEXP2PS.SAE Z2, K1, Z2
	VRCP28SD 16(BX), X2, K1, X3
	VRSQRT28PD.BCST.Z 8(BX), K1, Z3
	RET
`)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{Sigs: map[string]FuncSig{"round": {Name: "round", Ret: Void}}}
	for _, tc := range []struct{ goarch, triple string }{
		{"386", "i686-unknown-linux-gnu"},
		{"amd64", "x86_64-apple-darwin"},
		{"amd64", "x86_64-pc-windows-msvc"},
	} {
		t.Run(tc.triple, func(t *testing.T) {
			opt.Goarch, opt.TargetTriple = tc.goarch, tc.triple
			ir, err := Translate(file, opt)
			if err != nil {
				t.Fatal(err)
			}
			verifyLLVMWithTargetLLC(t, ir, opt.TargetTriple)
		})
	}
	for _, triple := range []string{"", "aarch64-unknown-linux-gnu"} {
		opt.Goarch, opt.TargetTriple = "amd64", triple
		if _, err := Translate(file, opt); err == nil || !strings.Contains(err.Error(), "explicit x86 target triple") {
			t.Errorf("%q: got %v, want x86-target context error", triple, err)
		}
	}
}

func TestTranslateGoModuleAMD64AVX512ER(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	pkg := mustGoPackage(t, "ercases", "package ercases; func Probe(src *byte) uint64")
	const body = `TEXT ·Probe(SB),NOSPLIT,$0-16
	MOVQ src+0(FP), SI
	VMOVDQU64 (SI), Z0
	MOVL $0xffff, AX
	KMOVW AX, K1
	%s
	MOVQ X2, AX
	MOVQ AX, ret+8(FP)
	RET
`
	opt := GoModuleOptions{
		GOOS: "linux", GOARCH: "amd64", TargetTriple: triple,
		ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
	}
	for _, op := range []string{
		"VEXP2PS.Z Z0, K1, Z2",
		"VRCP28SD.SAE X0, X0, X2",
		"VRSQRT28PD.BCST 8(SI), Z2",
	} {
		t.Run(op, func(t *testing.T) {
			source := fmt.Sprintf(body, op)
			translated, err := TranslateGoModule(pkg, []byte(source), opt)
			if err != nil {
				t.Fatal(err)
			}
			defer translated.Module.Dispose()
			verifyLLVMWithTargetLLC(t, translated.Module.String(), triple)
		})
	}

	bad := strings.Replace(fmt.Sprintf(body, "VEXP2PS.Z Z0, K1, Z2"), "\tKMOVW AX, K1\n", "", 1)
	if translated, err := TranslateGoModule(pkg, []byte(bad), opt); err == nil {
		translated.Module.Dispose()
		t.Fatal("TranslateGoModule accepted an uninitialized AVX-512ER writemask")
	} else if !strings.Contains(err.Error(), "uninitialized") {
		t.Fatalf("expected an uninitialized writemask diagnostic, got %v", err)
	}
}
