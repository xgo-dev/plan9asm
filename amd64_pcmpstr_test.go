//go:build !llgo

package plan9asm

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAMD64PackedStringNativeDifferential(t *testing.T) {
	if os.Getenv("PLAN9ASM_REQUIRE_AMD64_DIFF") != "1" {
		t.Skip("enabled in the mandatory amd64 differential job")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("requires a Linux/amd64 SSE4.2 and AVX execution host")
	}
	llc, clang := requireLlcAndClang(t)
	ops := []string{"PCMPESTRI", "PCMPESTRM", "PCMPISTRI", "PCMPISTRM", "VPCMPESTRI", "VPCMPESTRM", "VPCMPISTRI", "VPCMPISTRM"}

	var decls, source, goMain, cMain, goFns, cFns strings.Builder
	decls.WriteString("package main\n")
	goMain.WriteString("package main\nimport \"os\"\nvar cases = []struct{ a,b [16]byte; la,lb int32 }{\n")
	cMain.WriteString("#include <stdint.h>\n#include <stdio.h>\n")
	for _, op := range ops {
		for imm := 0; imm <= 255; imm++ {
			name := fmt.Sprintf("%s_%02x", strings.ToLower(op), imm)
			fmt.Fprintf(&decls, "func %s(a,b,out *byte, la,lb int32)\n", name)
			fmt.Fprintf(&source, "TEXT ·%s(SB),4,$0-32\n  MOVQ a+0(FP), SI\n  MOVQ b+8(FP), BX\n  MOVQ out+16(FP), DI\n", name)
			if strings.Contains(op, "ESTR") {
				source.WriteString("  MOVL la+24(FP), AX\n  MOVL lb+28(FP), DX\n")
			}
			source.WriteString("  VMOVDQU (SI), Y0\n  MOVOU (SI), X1\n")
			b := "1(BX)"
			if imm < 128 {
				source.WriteString("  MOVOU 1(BX), X2\n")
				b = "X2"
			}
			fmt.Fprintf(&source, "  %s $%d, %s, X1\n", op, imm, b)
			if strings.HasSuffix(op, "M") {
				source.WriteString("  MOVOU X0, (DI)\n")
			} else {
				source.WriteString("  MOVQ CX, (DI)\n  MOVQ $0, 8(DI)\n")
			}
			source.WriteString("  PUSHFQ\n  POPQ AX\n  ANDQ $0x8d5, AX\n  MOVQ AX, 16(DI)\n  VMOVDQU Y0, 24(DI)\n  RET\n")
			fmt.Fprintf(&cMain, "extern void %s(uint8_t *, uint8_t *, uint8_t *, int32_t, int32_t);\n", name)
			fmt.Fprintf(&goFns, "%s,\n", name)
			fmt.Fprintf(&cFns, "%s,\n", name)
		}
	}
	cMain.WriteString("static const struct { uint8_t a[16], b[16]; int32_t la, lb; } cases[] = {\n")
	writeCase := func(a, b [16]byte, la, lb int32) {
		values := func(v [16]byte) string {
			var r strings.Builder
			for i, x := range v {
				if i != 0 {
					r.WriteByte(',')
				}
				fmt.Fprintf(&r, "%d", x)
			}
			return r.String()
		}
		fmt.Fprintf(&goMain, "{[16]byte{%s},[16]byte{%s},%d,%d},\n", values(a), values(b), la, lb)
		fmt.Fprintf(&cMain, "{{%s},{%s},%d,%d},\n", values(a), values(b), la, lb)
	}
	writeCase([16]byte{}, [16]byte{}, 0, 0)
	writeCase([16]byte{1, 2, 3}, [16]byte{1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1}, 3, 16)
	writeCase([16]byte{1, 2, 3}, [16]byte{1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1}, 3, 15)
	writeCase([16]byte{0x80, 0xff, 0, 0x30, 0x40, 0x50, 0x55}, [16]byte{1, 0x80, 0x30, 0xff, 0x31, 0, 0, 0x45, 0x60, 0x55, 0x15}, -7, -9)
	writeCase([16]byte{0x80, 0x80, 0xff, 0xff, 0x80, 0x00, 0xff, 0x00}, [16]byte{0x80, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0xc1}, -2147483648, 2147483647)
	rng := rand.New(rand.NewSource(9827))
	for i := 0; i < 12; i++ {
		var a, b [16]byte
		for j := range a {
			a[j], b[j] = byte(rng.Intn(8)), byte(rng.Intn(8))
		}
		writeCase(a, b, int32(i-2), int32(14-i))
	}
	fmt.Fprintf(&goMain, `}
var funcs = []func(*byte,*byte,*byte,int32,int32){%s}
func main() {
	var out [56]byte
	for _, fn := range funcs {
		for _, data := range cases {
			var a [32]byte
			var b [17]byte
			copy(a[:],data.a[:])
			for i := 16; i < len(a); i++ { a[i] = 0xa5 }
			copy(b[1:],data.b[:])
			fn(&a[0],&b[0],&out[0],data.la,data.lb)
			if _,err:=os.Stdout.Write(out[:]); err!=nil { panic(err) }
		}
	}
}
`, goFns.String())
	fmt.Fprintf(&cMain, `};
typedef void (*probe)(uint8_t*,uint8_t*,uint8_t*,int32_t,int32_t);
static probe funcs[] = {%s};
int main(void) {
	if (!__builtin_cpu_supports("sse4.2") || !__builtin_cpu_supports("avx")) return 77;
	uint8_t out[56];
	for (unsigned f = 0; f < sizeof(funcs)/sizeof(funcs[0]); ++f)
		for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
			uint8_t a[32], b[17];
			__builtin_memcpy(a, cases[i].a, 16);
			__builtin_memset(a+16, 0xa5, 16);
			__builtin_memcpy(b+1, cases[i].b, 16);
			funcs[f](a,b,out,cases[i].la,cases[i].lb);
			if (fwrite(out, 1, sizeof(out), stdout) != sizeof(out)) return 1;
		}
	return 0;
}
`, cFns.String())

	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "probes.go", decls.String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := types.Config{Sizes: types.SizesFor("gc", "amd64")}
	pkg, err := cfg.Check("main", fset, []*ast.File{f}, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := TranslateGoModule(GoPackage{Path: "main", Types: pkg, Syntax: []*ast.File{f}}, []byte(source.String()), GoModuleOptions{
		GOOS: "linux", GOARCH: "amd64", TargetTriple: "x86_64-unknown-linux-gnu",
		ResolveSym: func(sym string) string { return strings.TrimPrefix(sym, "·") },
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := res.Module.String()
	res.Module.Dispose()
	opt := exec.Command(requireLLVM22Tool(t, "opt"), "-passes=default<O2>", "-S", write("lowered.ll", raw), "-o", filepath.Join(dir, "optimized.ll"))
	if out, err := opt.CombinedOutput(); err != nil {
		t.Fatalf("opt: %v\n%s", err, out)
	}
	run := func(program string, args ...string) []byte {
		t.Helper()
		if runner := os.Getenv("PLAN9ASM_AMD64_RUNNER"); runner != "" && filepath.Dir(program) == dir {
			program, args = runner, append([]string{program}, args...)
		}
		cmd := exec.Command(program, args...)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			if e, ok := err.(*exec.ExitError); ok {
				t.Fatalf("%s: %v\n%s", program, err, e.Stderr)
			}
			t.Fatal(err)
		}
		return out
	}
	run(llc, "-filetype=obj", "optimized.ll", "-o", "lowered.o")
	run(clang, "-no-pie", write("harness.c", cMain.String()), "lowered.o", "-o", "llvm-probe")
	got := run(filepath.Join(dir, "llvm-probe"))
	if err := os.Mkdir(filepath.Join(dir, "native"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("native/go.mod", "module pcmpstrtest\ngo 1.20\n")
	write("native/probes.go", decls.String())
	write("native/probes_amd64.s", source.String())
	write("native/main.go", goMain.String())
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "native-probe"), ".")
	build.Dir = filepath.Join(dir, "native")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("Go assembler: %v\n%s", err, out)
	}
	want := run(filepath.Join(dir, "native-probe"))
	const inputs, record = 17, 56
	if len(got) != len(want) || len(got) != len(ops)*256*inputs*record {
		t.Fatalf("unexpected transcript sizes: LLVM=%d, Go=%d", len(got), len(want))
	}
	for offset := 0; offset < len(got); offset += record {
		if !bytes.Equal(got[offset:offset+record], want[offset:offset+record]) {
			entry := offset / record
			t.Fatalf("%s imm=%#02x input=%d: LLVM=%x, Go=%x", ops[entry/inputs/256], entry/inputs%256, entry%inputs, got[offset:offset+record], want[offset:offset+record])
		}
	}
	t.Logf("SSE4.2 native differential: %d opcodes × 256 controls × %d inputs, result, YMM0 and RFLAGS", len(ops), inputs)
}
