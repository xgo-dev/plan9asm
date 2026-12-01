package plan9asm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

type r36ARM64Case struct {
	fn   string
	sym  string
	expr string
}

var r36ARM64SBExprCases = []r36ARM64Case{
	{"F_paren", "·symtbl", "+(4+4)"},
	{"F_mul", "·symtbl", "+4*2"},
	{"F_neg", "·symtbl", "-(2+6)"},
	{"F_shift", "·symtbl", "+(1<<12)"},
	{"F_div_named", "·symtbl", "+(16/2)"},
	{"F_div_static", "symstat<>", "+(16/2)"},
	{"F_div_static_nonnested", "symstat<>", "+16/2"},
	{"F_rshift_mul", "·symtbl", "+(64>>1*2)"},
	{"F_rshift_rshift", "·symtbl", "+(64>>1>>2)"},
	{"F_rshift_group", "·symtbl", "+((64>>1)*2)"},
	{"F_tilde_char", "·symtbl", "+'~'"},
	{"F_mid_char", "·symtbl", "+'·'"},
	{"F_divchar_static", "symstat<>", "+'/'"},
	{"F_barediv", "symbare", "+(16/2)"},
	{"F_comma_char", "·symtbl", "+','"},
	{"F_semi_char", "·symtbl", "+';'"},
	{"F_lparen_char", "·symtbl", "+'('"},
}

func buildR36ARM64Sources() (goDecls string, asmSrc string) {
	var goBuf strings.Builder
	goBuf.WriteString("package r36arm64\n\n")
	for _, tc := range r36ARM64SBExprCases {
		fmt.Fprintf(&goBuf, "func %s(a uint64) uint64\n", tc.fn)
	}

	var asmBuf strings.Builder
	asmBuf.WriteString("DATA ·symtbl+0(SB)/8, $0x0123456789abcdef\n")
	asmBuf.WriteString("GLOBL ·symtbl(SB), 24, $8200\n")
	asmBuf.WriteString("DATA symstat<>+0(SB)/8, $0x1122334455667788\n")
	asmBuf.WriteString("GLOBL symstat<>(SB), 24, $8200\n")
	asmBuf.WriteString("DATA symbare+0(SB)/8, $0x8877665544332211\n")
	asmBuf.WriteString("GLOBL symbare(SB), 24, $8200\n\n")
	for _, tc := range r36ARM64SBExprCases {
		fmt.Fprintf(&asmBuf, "TEXT ·%s(SB),4,$0-16\n", tc.fn)
		fmt.Fprintf(&asmBuf, "\tMOVD $%s%s(SB), R5\n", tc.sym, tc.expr)
		fmt.Fprintf(&asmBuf, "\tMOVD $%s(SB), R4\n", tc.sym)
		asmBuf.WriteString("\tSUB R4, R5, R1\n")
		asmBuf.WriteString("\tMOVD R1, ret+8(FP)\n")
		asmBuf.WriteString("\tRET\n\n")
	}
	return goBuf.String(), asmBuf.String()
}

type r36X86Case struct {
	fn   string
	sym  string
	expr string
}

var r36X86IndexedSBCases = []r36X86Case{
	{"F_index", "·mask", "+(4+4)"},
	{"F_index_div", "mask<>", "+(16/2)"},
	{"F_index_rsh", "·mask", "+(64>>1*2)"},
	{"F_index_unicode", "·ſmask", "+(4+4)"},
	{"F_index_unicode_simple", "·ſmask", "+8"},
}

func buildR36X86Sources(goarch string, indexedSB bool) (goDecls string, asmSrc string) {
	wordType := "uint64"
	movOp := "MOVQ"
	frameSpec := "$0-16"
	retOff := "8"
	if goarch == "386" {
		wordType = "uint32"
		movOp = "MOVL"
		frameSpec = "$0-8"
		retOff = "4"
	}

	var goBuf strings.Builder
	fmt.Fprintf(&goBuf, "package r36x86%s\n\n", goarch)
	for _, tc := range r36X86IndexedSBCases {
		fmt.Fprintf(&goBuf, "func %s(a %s) %s\n", tc.fn, wordType, wordType)
	}

	var asmBuf strings.Builder
	asmBuf.WriteString("DATA ·mask+8(SB)/8, $55\n")
	asmBuf.WriteString("DATA ·mask+16(SB)/8, $72\n")
	asmBuf.WriteString("DATA ·mask+24(SB)/8, $80\n")
	asmBuf.WriteString("DATA ·mask+32(SB)/8, $88\n")
	asmBuf.WriteString("DATA ·mask+64(SB)/8, $64\n")
	asmBuf.WriteString("DATA ·mask+72(SB)/8, $72\n")
	asmBuf.WriteString("DATA ·mask+80(SB)/8, $80\n")
	asmBuf.WriteString("GLOBL ·mask(SB), 24, $128\n")

	asmBuf.WriteString("DATA mask<>+8(SB)/8, $155\n")
	asmBuf.WriteString("DATA mask<>+16(SB)/8, $172\n")
	asmBuf.WriteString("DATA mask<>+24(SB)/8, $180\n")
	asmBuf.WriteString("GLOBL mask<>(SB), 24, $128\n")

	asmBuf.WriteString("DATA ·ſmask+8(SB)/8, $255\n")
	asmBuf.WriteString("DATA ·ſmask+16(SB)/8, $272\n")
	asmBuf.WriteString("DATA ·ſmask+24(SB)/8, $280\n")
	asmBuf.WriteString("GLOBL ·ſmask(SB), 24, $128\n\n")

	for _, tc := range r36X86IndexedSBCases {
		fmt.Fprintf(&asmBuf, "TEXT ·%s(SB),4,%s\n", tc.fn, frameSpec)
		fmt.Fprintf(&asmBuf, "\t%s a+0(FP), BX\n", movOp)
		if indexedSB {
			fmt.Fprintf(&asmBuf, "\t%s %s%s(SB)(BX*8), AX\n", movOp, tc.sym, tc.expr)
		} else {
			fmt.Fprintf(&asmBuf, "\tLEAQ %s%s(SB), CX\n", tc.sym, tc.expr)
			fmt.Fprintf(&asmBuf, "\t%s (CX)(BX*8), AX\n", movOp)
		}
		fmt.Fprintf(&asmBuf, "\t%s AX, ret+%s(FP)\n", movOp, retOff)
		asmBuf.WriteString("\tRET\n\n")
	}
	return goBuf.String(), asmBuf.String()
}

// TestR36SBExprTranslateAndLink verifies that all cmd/asm (SB) expression
// forms (precedence, character literals, static/bare '/' offsets, and Unicode
// indexed (SB) references on amd64 and 386) translate with zero bogus externs,
// pass llc -O0 / opt -O2 / llc -O2, and pass final ELF linking via ld.lld.
func TestR36SBExprTranslateAndLink(t *testing.T) {
	t.Run("arm64_sb_exprs", func(t *testing.T) {
		const triple = "aarch64-unknown-linux-gnu"
		goDecls, asmSrc := buildR36ARM64Sources()
		ir := translateR31GoModule(t, "r36arm64", goDecls, asmSrc, "arm64", triple)
		for _, bogus := range []string{
			`symtbl+(4+4)`, `symtbl+4*2`, `symtbl-(2+6)`, `symtbl+(1<<12)`,
			`symtbl+(16/2)`, `symstat<>+(16/2)`, `symstat<>+16/2`, `symbare+(16/2)`,
			`symtbl+(64>>1*2)`, `symtbl+(64>>1>>2)`, `symtbl+((64>>1)*2)`,
			`symtbl+'~'`, `symtbl+'·'`, `symstat<>+'/'`,
			`symtbl+','`, `symtbl+';'`, `symtbl+'('`,
		} {
			if strings.Contains(ir, bogus) {
				t.Fatalf("ARM64 IR leaked unparsed SB offset symbol %q:\n%s", bogus, ir)
			}
		}
		optIR := runOptO2(t, ir)
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, optIR, triple)
		if llc, clang, lld := findLLVM22Tool("llc"), findLLVM22Tool("clang"), findLLVM22Tool("ld.lld"); llc != "" && clang != "" && lld != "" {
			dir := t.TempDir()
			obj := filepath.Join(dir, "arm64_sb.o")
			compile := exec.Command(llc, "-mtriple="+triple, "-O2", "-filetype=obj", "-o", obj, "-")
			compile.Stdin = strings.NewReader(optIR)
			if out, err := compile.CombinedOutput(); err != nil {
				t.Fatalf("llc arm64 obj failed: %v\n%s", err, out)
			}
			exe := filepath.Join(dir, "arm64_sb.elf")
			link := exec.Command(clang, "-target", triple, "-nostdlib", "-static", "--ld-path="+lld, "-Wl,-e,F_paren", "-o", exe, obj)
			if out, err := link.CombinedOutput(); err != nil {
				t.Fatalf("ld.lld arm64 final link failed: %v\n%s", err, out)
			}
		}
	})

	for _, archTC := range []struct {
		goarch string
		triple string
	}{
		{"amd64", "x86_64-unknown-linux-gnu"},
		{"386", "i386-unknown-linux-gnu"},
	} {
		t.Run("x86_indexed_sb_"+archTC.goarch, func(t *testing.T) {
			goDecls, asmSrc := buildR36X86Sources(archTC.goarch, true)
			ir := translateR31GoModule(t, "r36x86"+archTC.goarch, goDecls, asmSrc, archTC.goarch, archTC.triple)
			for _, bogus := range []string{
				`mask+(4+4)`, `mask<>+(16/2)`, `mask+(64>>1*2)`, `ſmask+(4+4)`, `ſmask+8`,
			} {
				if strings.Contains(ir, bogus) {
					t.Fatalf("%s IR leaked unparsed indexed SB symbol %q:\n%s", archTC.goarch, bogus, ir)
				}
			}
			optIR := runOptO2(t, ir)
			verifyLLVMWithTargetLLC(t, ir, archTC.triple)
			verifyLLVMWithTargetLLC(t, optIR, archTC.triple)
			if llc, clang, lld := findLLVM22Tool("llc"), findLLVM22Tool("clang"), findLLVM22Tool("ld.lld"); llc != "" && clang != "" && lld != "" {
				dir := t.TempDir()
				obj := filepath.Join(dir, "x86_sb.o")
				compile := exec.Command(llc, "-mtriple="+archTC.triple, "-O2", "-filetype=obj", "-o", obj, "-")
				compile.Stdin = strings.NewReader(optIR)
				if out, err := compile.CombinedOutput(); err != nil {
					t.Fatalf("llc %s obj failed: %v\n%s", archTC.goarch, err, out)
				}
				exe := filepath.Join(dir, "x86_sb.elf")
				link := exec.Command(clang, "-target", archTC.triple, "-nostdlib", "-static", "--ld-path="+lld, "-Wl,-e,F_index", "-o", exe, obj)
				if out, err := link.CombinedOutput(); err != nil {
					t.Fatalf("ld.lld %s final link failed: %v\n%s", archTC.goarch, err, out)
				}
			}
		})
	}

	t.Run("imported_global_indexed_opmem_validation", func(t *testing.T) {
		fset := token.NewFileSet()
		depFile, err := parser.ParseFile(fset, "dep.go", "package dep\nvar Table [16]uint64\n", 0)
		if err != nil {
			t.Fatal(err)
		}
		depPkg, err := (&types.Config{}).Check("example.com/dep", fset, []*ast.File{depFile}, nil)
		if err != nil {
			t.Fatal(err)
		}
		mainFile, err := parser.ParseFile(fset, "main.go", "package p\nimport _ \"example.com/dep\"\nfunc Read(i uint64) uint64\n", 0)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &types.Config{
			Importer: importerFunc(func(path string) (*types.Package, error) {
				if path == "example.com/dep" {
					return depPkg, nil
				}
				return importer.Default().Import(path)
			}),
		}
		mainPkg, err := cfg.Check("example.com/p", fset, []*ast.File{mainFile}, nil)
		if err != nil {
			t.Fatal(err)
		}
		asmSrc := `TEXT ·Read(SB),4,$0-16
	MOVQ i+0(FP), BX
	MOVQ example.com∕dep·Table+8(SB)(BX*8), AX
	MOVQ AX, ret+8(FP)
	RET
`
		f, err := Parse(ArchAMD64, asmSrc)
		if err != nil {
			t.Fatal(err)
		}
		resolve := func(sym string) string {
			sym = strings.ReplaceAll(sym, "∕", "/")
			if strings.HasPrefix(sym, "·") {
				return "example.com/p." + strings.TrimPrefix(sym, "·")
			}
			return strings.ReplaceAll(sym, "·", ".")
		}
		// Missing pkg.Imports["example.com/dep"] must fail closed with ErrProbeNeedsContext.
		_, err = collectValidatedImportedGlobals(GoPackage{
			Path:  "example.com/p",
			Types: mainPkg,
		}, f, resolve)
		if !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("collectValidatedImportedGlobals(missing dep) err = %v, want ErrProbeNeedsContext", err)
		}
		// Supplying the matching dependency package succeeds and marks Table volatile.
		vol, err := collectValidatedImportedGlobals(GoPackage{
			Path:    "example.com/p",
			Types:   mainPkg,
			Imports: map[string]*types.Package{"example.com/dep": depPkg},
		}, f, resolve)
		if err != nil {
			t.Fatalf("collectValidatedImportedGlobals(matching dep) err = %v", err)
		}
		if !vol["example.com/dep.Table"] {
			t.Fatalf("expected example.com/dep.Table in volatile globals map, got %v", vol)
		}
	})
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

func runR36Exec(t *testing.T, runner, exe string) []byte {
	t.Helper()
	var cmd *exec.Cmd
	if runner == "" {
		cmd = exec.Command(exe)
	} else {
		cmd = exec.Command(runner, exe)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("exec %s (runner=%q) failed: %v\nstdout=%q\nstderr=%s", exe, runner, err, stdout.Bytes(), stderr.String())
	}
	return stdout.Bytes()
}

func buildAndRunGoNativeOracle(t *testing.T, goarch, runner, mainGo, asmSrc string) map[string]uint64 {
	t.Helper()
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go toolchain required for Go-native differential oracle: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module r36oracle\n\ngo 1.20\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainGo), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cases_"+goarch+".s"), []byte(asmSrc), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "oracle")
	build := exec.Command(goExe, "build", "-o", bin, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build (%s) native oracle failed: %v\n%s", goarch, err, out)
	}
	raw := runR36Exec(t, runner, bin)
	res := make(map[string]uint64)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("unexpected Go-native oracle output line %q", line)
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse Go-native oracle line %q: %v", line, err)
		}
		res[fields[0]] = v
	}
	return res
}

// TestCrossArchARM64SBExprGoNativeDiff compiles and executes the exact same
// ARM64 Plan 9 assembly source through both Go's native assembler/linker and
// TranslateGoModule + LLVM 22 (-O0 and -O2), asserting exact equality on every
// (SB) constant-expression and character-literal offset case.
func TestCrossArchARM64SBExprGoNativeDiff(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	goDecls, asmSrc := buildR36ARM64Sources()
	ir := translateR31GoModule(t, "r36arm64", goDecls, asmSrc, "arm64", triple)
	llc, clang := requireLlcAndClang(t)

	runner := os.Getenv("PLAN9ASM_TEST_ARM64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "arm64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-aarch64"
	}
	lld := requireLLVM22Tool(t, "ld.lld")

	var mainGo strings.Builder
	mainGo.WriteString("package main\n\nimport \"fmt\"\n\n")
	for _, tc := range r36ARM64SBExprCases {
		fmt.Fprintf(&mainGo, "func %s(a uint64) uint64\n", tc.fn)
	}
	mainGo.WriteString("\nfunc main() {\n")
	for _, tc := range r36ARM64SBExprCases {
		fmt.Fprintf(&mainGo, "\tfmt.Printf(\"%s %%d\\n\", %s(0))\n", tc.fn, tc.fn)
	}
	mainGo.WriteString("}\n")

	want := buildAndRunGoNativeOracle(t, "arm64", runner, mainGo.String(), asmSrc)
	if len(want) != len(r36ARM64SBExprCases) {
		t.Fatalf("Go-native ARM64 oracle returned %d cases, want %d", len(want), len(r36ARM64SBExprCases))
	}

	var harness strings.Builder
	harness.WriteString("#include <stdint.h>\n")
	for _, tc := range r36ARM64SBExprCases {
		fmt.Fprintf(&harness, "extern uint64_t %s(uint64_t);\n", tc.fn)
	}
	harness.WriteString(`
static void write_all(const void *buf, uint64_t n) {
	register uint64_t x0 __asm__("x0") = 1;
	register uint64_t x1 __asm__("x1") = (uint64_t)buf;
	register uint64_t x2 __asm__("x2") = n;
	register uint64_t x8 __asm__("x8") = 64;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
}

int main(void) {
	uint64_t out[` + strconv.Itoa(len(r36ARM64SBExprCases)) + `];
`)
	for i, tc := range r36ARM64SBExprCases {
		fmt.Fprintf(&harness, "\tout[%d] = %s(0);\n", i, tc.fn)
	}
	harness.WriteString("\twrite_all(out, sizeof(out));\n\treturn 0;\n}\n")

	for _, opt := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run(opt.name, func(t *testing.T) {
			dir := t.TempDir()
			obj := filepath.Join(dir, "cases.o")
			compile := exec.Command(llc, "-mtriple="+triple, opt.oFlag, "-filetype=obj", "-o", obj, "-")
			compile.Stdin = strings.NewReader(opt.inIR)
			if out, err := compile.CombinedOutput(); err != nil {
				t.Fatalf("llc %s obj failed: %v\n%s", opt.oFlag, err, out)
			}
			entry := filepath.Join(dir, "entry.s")
			if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: bl main; mov x8, #93; svc #0\n.section .note.GNU-stack,\"\",@progbits\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cfile := filepath.Join(dir, "harness.c")
			if err := os.WriteFile(cfile, []byte(harness.String()), 0600); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(dir, "arm64_diff")
			link := exec.Command(clang, "-target", triple, opt.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
				"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
			if out, err := link.CombinedOutput(); err != nil {
				t.Fatalf("clang %s link failed: %v\n%s", opt.oFlag, err, out)
			}
			raw := runR36Exec(t, runner, exe)
			if len(raw) != len(r36ARM64SBExprCases)*8 {
				t.Fatalf("arm64 (%s) stdout len = %d, want %d", opt.name, len(raw), len(r36ARM64SBExprCases)*8)
			}
			for i, tc := range r36ARM64SBExprCases {
				got := binary.LittleEndian.Uint64(raw[i*8 : (i+1)*8])
				if got != want[tc.fn] {
					t.Fatalf("arm64 %s (%s): llvm=%d, go_native=%d", tc.fn, opt.name, got, want[tc.fn])
				}
			}
		})
	}
}

// TestCrossArchX86IndexedSBExprGoNativeDiff compiles and executes the exact
// same indexed (SB) assembly source (including Unicode 'ſ' symbols, static '/'
// offsets, and '>>'/'*' precedence) through both Go's native assembler/linker
// and TranslateGoModule + LLVM 22 (-O0 and -O2) on both linux/amd64 and
// linux/386, asserting exact equality against Go-native execution.
func TestCrossArchX86IndexedSBExprGoNativeDiff(t *testing.T) {
	llc, clang := requireLlcAndClang(t)
	lld := findLLVM22Tool("ld.lld")

	for _, archTC := range []struct {
		goarch   string
		triple   string
		emuEnv   string
		emulator string
		wordType string
		wordSize int
		entryAsm string
		writeFn  string
	}{
		{
			goarch:   "amd64",
			triple:   "x86_64-unknown-linux-gnu",
			emuEnv:   "PLAN9ASM_TEST_X86_64_QEMU",
			emulator: "qemu-x86_64",
			wordType: "uint64",
			wordSize: 8,
			entryAsm: ".text\n.globl _start\n_start: call main; mov %eax, %edi; mov $60, %eax; syscall\n.section .note.GNU-stack,\"\",@progbits\n",
			writeFn: `static void write_all(const void *buf, uint64_t n) {
	uint64_t ret;
	__asm__ volatile("syscall"
		: "=a"(ret)
		: "a"((uint64_t)1), "D"((uint64_t)1), "S"(buf), "d"(n)
		: "rcx", "r11", "memory");
}`,
		},
		{
			goarch:   "386",
			triple:   "i386-unknown-linux-gnu",
			emuEnv:   "PLAN9ASM_TEST_I386_QEMU",
			emulator: "qemu-i386",
			wordType: "uint32",
			wordSize: 4,
			entryAsm: ".text\n.globl _start\n_start: call main; mov %eax, %ebx; mov $1, %eax; int $0x80\n.section .note.GNU-stack,\"\",@progbits\n",
			writeFn: `static void write_all(const void *buf, uint32_t n) {
	uint32_t ret;
	__asm__ volatile("int $0x80"
		: "=a"(ret)
		: "a"((uint32_t)4), "b"((uint32_t)1), "c"(buf), "d"(n)
		: "memory");
}`,
		},
	} {
		t.Run(archTC.goarch, func(t *testing.T) {
			// On 386, Go cmd/asm natively accepts MOVL sym(SB)(BX*8), AX.
			// On amd64, Go cmd/asm uses LEAQ sym(SB), CX + MOVQ (CX)(BX*8), AX
			// (RIP-relative indexed SB is rejected by Go's amd64 assembler); we
			// compare BOTH the exact Go-native amd64 source and plan9asm's
			// indexed-SB extension against the live Go-native oracle.
			nativeIndexed := archTC.goarch == "386"
			goDecls, nativeAsm := buildR36X86Sources(archTC.goarch, nativeIndexed)
			variants := []struct {
				label string
				ir    string
			}{
				{"native_src", translateR31GoModule(t, "r36x86"+archTC.goarch, goDecls, nativeAsm, archTC.goarch, archTC.triple)},
			}
			if !nativeIndexed {
				_, extAsm := buildR36X86Sources(archTC.goarch, true)
				variants = append(variants, struct {
					label string
					ir    string
				}{"indexed_ext", translateR31GoModule(t, "r36x86"+archTC.goarch, goDecls, extAsm, archTC.goarch, archTC.triple)})
			}

			runner := os.Getenv(archTC.emuEnv)
			if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != archTC.goarch) {
				if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
					return
				}
				runner = archTC.emulator
			}
			if lld == "" {
				t.Fatalf("ld.lld not found for %s execution test", archTC.goarch)
			}

			var mainGo strings.Builder
			mainGo.WriteString("package main\n\nimport \"fmt\"\n\n")
			for _, tc := range r36X86IndexedSBCases {
				fmt.Fprintf(&mainGo, "func %s(a %s) %s\n", tc.fn, archTC.wordType, archTC.wordType)
			}
			mainGo.WriteString("\nfunc main() {\n")
			for _, tc := range r36X86IndexedSBCases {
				for idx := 0; idx < 3; idx++ {
					fmt.Fprintf(&mainGo, "\tfmt.Printf(\"%s_%d %%d\\n\", %s(%d))\n", tc.fn, idx, tc.fn, idx)
				}
			}
			mainGo.WriteString("}\n")

			want := buildAndRunGoNativeOracle(t, archTC.goarch, runner, mainGo.String(), nativeAsm)
			total := len(r36X86IndexedSBCases) * 3
			if len(want) != total {
				t.Fatalf("Go-native %s oracle returned %d entries, want %d", archTC.goarch, len(want), total)
			}

			cType := archTC.wordType + "_t"
			var harness strings.Builder
			harness.WriteString("#include <stdint.h>\n")
			for _, tc := range r36X86IndexedSBCases {
				fmt.Fprintf(&harness, "extern %s %s(%s);\n", cType, tc.fn, cType)
			}
			harness.WriteString("\n" + archTC.writeFn + "\n\nint main(void) {\n")
			fmt.Fprintf(&harness, "\t%s out[%d];\n", cType, total)
			pos := 0
			for _, tc := range r36X86IndexedSBCases {
				for idx := 0; idx < 3; idx++ {
					fmt.Fprintf(&harness, "\tout[%d] = %s(%d);\n", pos, tc.fn, idx)
					pos++
				}
			}
			harness.WriteString("\twrite_all(out, sizeof(out));\n\treturn 0;\n}\n")

			for _, v := range variants {
				for _, opt := range []struct {
					name  string
					inIR  string
					oFlag string
				}{
					{"O0", v.ir, "-O0"},
					{"O2", runOptO2(t, v.ir), "-O2"},
				} {
					t.Run(v.label+"_"+opt.name, func(t *testing.T) {
						dir := t.TempDir()
						obj := filepath.Join(dir, "cases.o")
						compile := exec.Command(llc, "-mtriple="+archTC.triple, opt.oFlag, "-filetype=obj", "-o", obj, "-")
						compile.Stdin = strings.NewReader(opt.inIR)
						if out, err := compile.CombinedOutput(); err != nil {
							t.Fatalf("llc %s %s %s obj failed: %v\n%s", archTC.goarch, v.label, opt.oFlag, err, out)
						}
						entry := filepath.Join(dir, "entry.s")
						if err := os.WriteFile(entry, []byte(archTC.entryAsm), 0600); err != nil {
							t.Fatal(err)
						}
						cfile := filepath.Join(dir, "harness.c")
						if err := os.WriteFile(cfile, []byte(harness.String()), 0600); err != nil {
							t.Fatal(err)
						}
						exe := filepath.Join(dir, "x86_diff")
						link := exec.Command(clang, "-target", archTC.triple, opt.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
							"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
						if out, err := link.CombinedOutput(); err != nil {
							t.Fatalf("clang %s %s %s link failed: %v\n%s", archTC.goarch, v.label, opt.oFlag, err, out)
						}
						raw := runR36Exec(t, runner, exe)
						if len(raw) != total*archTC.wordSize {
							t.Fatalf("%s %s (%s) stdout len = %d, want %d", archTC.goarch, v.label, opt.name, len(raw), total*archTC.wordSize)
						}
						pos := 0
						for _, tc := range r36X86IndexedSBCases {
							for idx := 0; idx < 3; idx++ {
								var got uint64
								if archTC.wordSize == 8 {
									got = binary.LittleEndian.Uint64(raw[pos*8 : (pos+1)*8])
								} else {
									got = uint64(binary.LittleEndian.Uint32(raw[pos*4 : (pos+1)*4]))
								}
								key := fmt.Sprintf("%s_%d", tc.fn, idx)
								if got != want[key] {
									t.Fatalf("%s %s %s (%s): llvm=%d, go_native=%d", archTC.goarch, v.label, key, opt.name, got, want[key])
								}
								pos++
							}
						}
					})
				}
			}
		})
	}
}
