package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestCrossArchX86NativeStateReads(t *testing.T) {
	harness, err := os.ReadFile("testdata/conformance/x86/native_state.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"386", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			triple, gp, word, runner := "i386-unknown-linux-gnu", "L", 4, "PLAN9ASM_TEST_I386_QEMU"
			if arch == "amd64" {
				triple, gp, word, runner = "x86_64-unknown-linux-gnu", "Q", 8, "PLAN9ASM_TEST_X86_64_QEMU"
			}
			var source, declarations, checks strings.Builder
			sigs := map[string]FuncSig{}
			add := func(name, body, native, mask string) {
				fmt.Fprintf(&source, "TEXT %s(SB),4,$0-%d\nMOV%s out+0(FP), DX\nMOV%s (DX), BX\nSTC\n%s\nSETCS AL\nMOV%s BX, (DX)\nMOVB AL, %d(DX)\nRET\n",
					name, word, gp, gp, body, gp, word+12)
				sigs[name] = FuncSig{Name: name, Args: []LLVMType{Ptr}, Ret: Void, Frame: FrameLayout{Params: []FrameSlot{{Type: Ptr, Field: -1}}}}
				fmt.Fprintf(&declarations, "ORACLE(%s, %q)\n", name, native)
				fmt.Fprintf(&checks, "if (check(%s, native%s, %s)) return %d;\n", name, name, mask, len(sigs))
			}
			mem := fmt.Sprintf("%d(DX)", word+1)
			const fullMask = "~(word)0"
			for _, stem := range []string{"SLDT", "STR", "SMSW"} {
				for i, suffix := range []string{"W", "L", "Q"} {
					if suffix == "Q" && arch == "386" {
						continue
					}
					modifier := []string{"w", "k", "q"}[i]
					op := stem + suffix
					mask := fullMask
					if arch == "386" && (op == "SMSWL" || op == "SLDTL" || op == "STRL") {
						mask = "0xffff"
					}
					add(op+"Reg", op+" BX", strings.ToLower(op)+" %"+modifier+"[reg]", mask)
					add(op+"Mem", op+" "+mem, strings.ToLower(stem)+"w (%[mem])", fullMask)
				}
			}
			for _, op := range []string{"SGDT", "SIDT"} {
				add(op+"Mem", op+" "+mem, strings.ToLower(op)+" (%[mem])", fullMask)
			}
			for _, seg := range []string{"CS", "DS", "ES", "SS", "FS", "GS"} {
				operand := "%%" + strings.ToLower(seg)
				mask := fullMask
				if arch == "386" {
					mask = "0xffff"
				}
				add("Move"+seg+"Reg", "MOVW "+seg+", BX", "movl "+operand+", %k[reg]", mask)
				add("Move"+seg+"Mem", "MOVW "+seg+", "+mem, "movw "+operand+", (%[mem])", fullMask)
				if arch == "386" || seg == "FS" || seg == "GS" {
					add("Push"+seg+"Word", "PUSHW "+seg+"\nPOPW BX", "pushw "+operand+"; popw %w[reg]", fullMask)
				}
				if arch == "386" {
					add("Push"+seg+"Long", "MOVL $0x1357abcd, -4(SP)\nPUSHL "+seg+"\nPOPL BX",
						"pushl $0x1357abcd; leal 4(%%esp), %%esp; pushl "+operand+"; popl %k[reg]", fullMask)
				}
				if arch == "amd64" && (seg == "FS" || seg == "GS") {
					add("Push"+seg+"Quad", "PUSHQ "+seg+"\nPOPQ BX", "pushq "+operand+"; popq %[reg]", fullMask)
				}
			}
			file, err := Parse(ArchAMD64, source.String())
			if err != nil {
				t.Fatal(err)
			}
			ir, err := Translate(file, Options{Goarch: arch, TargetTriple: triple, Sigs: sigs})
			if err != nil {
				t.Fatal(err)
			}
			runFreestandingDifferential(t, triple, ir,
				string(harness)+declarations.String()+"\nint main(void) {\n"+checks.String()+"return 0; }", runner)
		})
	}
}

func TestCrossArchX86NativeStateWriteWidths(t *testing.T) {
	for _, tc := range []struct {
		name, arch, triple, body, want string
	}{
		{"legacy SMSW upper word", "386", "i686-linux-gnu", "SMSWL AX\nSHRL $16, AX", "undefined"},
		{"legacy SLDT upper word", "386", "i686-linux-gnu", "SLDTL AX\nSHRL $16, AX", "undefined"},
		{"legacy STR upper word", "386", "i686-linux-gnu", "STRL AX\nSHRL $16, AX", "undefined"},
		{"UMIP preserves unknown high bits", "amd64", "x86_64-linux-gnu", "SLDTL AX\nSHRQ $32, AX", "uninitialized"},
		{"UMIP preserves known high bits", "amd64", "x86_64-linux-gnu", "MOVQ $0x1234567800000000, AX\nSLDTL AX\nSHRQ $32, AX", ""},
		{"legacy descriptor bytes", "386", "i686-linux-gnu", "SGDT 0(SP)\nMOVB 5(SP), AL", ""},
		{"legacy descriptor boundary", "386", "i686-linux-gnu", "SGDT 0(SP)\nMOVB 6(SP), AL", "reads uninitialized stack byte 6(SP)"},
		{"long descriptor bytes", "amd64", "x86_64-linux-gnu", "SIDT 0(SP)\nMOVB 9(SP), AL", ""},
		{"long descriptor boundary", "amd64", "x86_64-linux-gnu", "SIDT 0(SP)\nMOVB 10(SP), AL", "reads uninitialized stack byte 10(SP)"},
		{"narrow memory store", "amd64", "x86_64-linux-gnu", "SMSWQ 0(SP)\nMOVB 2(SP), AL", "reads uninitialized stack byte 2(SP)"},
		{"needs native target", "amd64", "aarch64-linux-gnu", "SLDTQ AX", "requires an explicit native"},
		{"segment memory write", "amd64", "x86_64-linux-gnu", "MOVW CS, 0(SP)\nMOVB 1(SP), AL", ""},
		{"segment memory boundary", "amd64", "x86_64-linux-gnu", "MOVW CS, 0(SP)\nMOVB 2(SP), AL", "reads uninitialized stack byte 2(SP)"},
		{"segment wider register write", "amd64", "x86_64-linux-gnu", "MOVW CS, AX\nSHRQ $16, AX", ""},
		{"legacy segment upper word", "386", "i686-linux-gnu", "MOVW CS, AX\nSHRL $16, AX", "undefined"},
		{"invalid long-mode push", "amd64", "x86_64-linux-gnu", "PUSHW CS", "unsupported PUSHW"},
		{"legacy push high word unknown", "386", "i686-linux-gnu", "PUSHL DS\nPOPL AX\nSHRL $16, AX", "uninitialized"},
		{"legacy push high word known", "386", "i686-linux-gnu", "MOVL $0x1357abcd, -4(SP)\nPUSHL DS\nPOPL AX\nSHRL $16, AX", ""},
		{"wrong mode", "386", "i686-linux-gnu", "STRQ AX", "unsupported instruction"},
		{"invalid register destination", "amd64", "x86_64-linux-gnu", "SGDT AX", "unsupported operand form"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := mustGoPackage(t, "p", "package p\nfunc F() byte\n")
			source := "TEXT ·F(SB),4,$16-1\n" + tc.body + "\nMOVB AL, ret+0(FP)\nRET"
			got, err := TranslateGoModule(pkg, []byte(source), GoModuleOptions{
				GOOS: "linux", GOARCH: tc.arch, TargetTriple: tc.triple, ResolveSym: testResolveSym("p"),
			})
			if got != nil {
				got.Module.Dispose()
			}
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
