package plan9asm

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestCrossArchX86PrivateFXSpill(t *testing.T) {
	harness, err := os.ReadFile("testdata/conformance/x86/fx_spill.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, build := range []struct {
		arch, triple, suffix, mode, runner string
		ptrOffset                          int
	}{
		{"386", "i386-unknown-linux-gnu", "L", "", "PLAN9ASM_TEST_I386_QEMU", 4},
		{"amd64", "x86_64-unknown-linux-gnu", "Q", "", "PLAN9ASM_TEST_X86_64_QEMU", 8},
		{"amd64", "x86_64-unknown-linux-gnu", "Q", "64", "PLAN9ASM_TEST_X86_64_QEMU", 8},
	} {
		for _, x87 := range []struct {
			name string
			mode X87Mode
		}{{"hardware", X87Hardware}, {"software", X87Software}} {
			for _, tc := range []struct {
				name          string
				save, restore int // -1 is FXSAVE/FXRSTOR
				init, avx     bool
			}{
				{"fx", -1, -1, false, false},
				{"no-components", 0, 0, false, false},
				{"x87-only", 1, 1, false, false},
				{"x87-init", 1, 1, true, false},
				{"sse-only", 2, 2, false, false},
				{"sse-init", 2, 2, true, false},
				{"x87-sse", 3, 3, false, false},
				{"avx-only-base", 4, 4, false, false},
				{"avx-only", 4, 4, false, true},
				{"x87-avx", 5, 5, false, true},
				{"sse-avx", 6, 6, false, true},
				{"x87-sse-avx", 7, 7, false, true},
				{"partial-restore", 7, 2, false, true},
			} {
				target := build.arch
				if build.mode != "" {
					target += "-rex"
				}
				t.Run(target+"/"+x87.name+"/"+tc.name, func(t *testing.T) {
					src, c := fxSpillProgram(build.ptrOffset, build.suffix, build.mode, tc.save, tc.restore, tc.init, tc.avx)
					if os.Getenv("PLAN9ASM_TEST_EXPECT_AVX_DISABLED") == "1" {
						c += "#define EXPECT_AVX_DISABLED 1\n"
					}
					file, err := Parse(ArchAMD64, src)
					if err != nil {
						t.Fatal(err)
					}
					ir, err := Translate(file, Options{Goarch: build.arch, TargetTriple: build.triple,
						X87Mode: x87.mode, Sigs: map[string]FuncSig{"fxspill": {
							Name: "fxspill", Args: []LLVMType{Ptr}, Ret: Void,
							Frame: FrameLayout{Params: []FrameSlot{{Type: Ptr, Field: -1}}},
						}}})
					if err != nil {
						t.Fatal(err)
					}
					runFreestandingDifferential(t, build.triple, ir, c+string(harness), build.runner)
				})
			}
		}
	}
}

func fxSpillProgram(ptrBytes int, word, rex string, saveMask, restoreMask int, init, avx bool) (source, cDefines string) {
	var header strings.Builder
	frame, pad, alignMask := 528, 15, -16
	save, restore, saveSetup, restoreSetup := "FXSAVE", "FXRSTOR", "", ""
	if saveMask >= 0 {
		frame, pad, alignMask = 640, 63, -64
		if saveMask&4 != 0 {
			frame = 896
		}
		save, restore = "XSAVE", "XRSTOR"
		saveSetup = fmt.Sprintf("MOVL $%d, AX\nMOVL $0, DX\n", saveMask)
		restoreSetup = fmt.Sprintf("MOVL $%d, AX\nMOVL $0, DX\n", restoreMask)
		for offset := 512; offset < 576; offset += ptrBytes {
			fmt.Fprintf(&header, "MOV%s $0, %d(BX)\n", word, offset)
		}
		cDefines = fmt.Sprintf("#define SAVE_COMPONENTS %d\n#define RESTORE_COMPONENTS %d\n", saveMask, restoreMask)
	}
	fpSeed, fpRead := "FLD1\nFLDPI", "FMOVXP F0, 0(DI)\nFMOVXP F0, 10(DI)"
	vecSeed, vecChange, vecRead := "MOVL $0x12ab34cd, AX\nMOVL AX, X0", "PXOR X0, X0", "MOVL X0, AX\nMOVL AX, 24(DI)"
	if init && saveMask&1 != 0 {
		fpSeed, fpRead = "", ""
		cDefines += "#define INITIAL_X87 1\n"
	}
	if init && saveMask&2 != 0 {
		vecSeed, vecChange = "PXOR X0, X0\nLDMXCSR 36(DI)", "MOVL $0x7f1b4a32, AX\nMOVL AX, X0"
		cDefines += "#define INITIAL_SSE 1\n"
	}
	if avx {
		vecSeed, vecChange, vecRead = "VMOVDQU 72(DI), Y0", "VMOVDQU 104(DI), Y0", "VMOVDQU Y0, 40(DI)"
		cDefines += "#define CHECK_AVX 1\n"
	}
	cDefines += fmt.Sprintf("#define SAVE_OP %q\n#define RESTORE_OP %q\n",
		strings.ToLower(save)+rex, strings.ToLower(restore)+rex)
	source = fmt.Sprintf(`TEXT fxspill(SB),4,$%[4]d-%[1]d
MOV%[2]s out+0(FP), DI
FINIT
%[11]s
%[12]s
LEA%[2]s 0(SP), BX
ADD%[2]s $%[5]d, BX
AND%[2]s $%[6]d, BX
%[7]s%[8]s%[9]s%[3]s (BX)
FINIT
FLDZ
FLD1
%[13]s
LDMXCSR 32(DI)
%[16]s%[10]s%[3]s (BX)
FSTSW CX
ANDW $0x383f, CX
MOVW CX, 20(DI)
%[14]s
%[15]s
STMXCSR 28(DI)
RET
`, ptrBytes, word, rex, frame, pad, alignMask, header.String(), saveSetup, save, restore,
		fpSeed, vecSeed, vecChange, fpRead, vecRead, restoreSetup)
	return source, cDefines
}

func TestCrossArchX86PrivateFXSpillProof(t *testing.T) {
	const align = "LEAQ 0(SP), BX\nADDQ $15, BX\nANDQ $-16, BX\n"
	const save = "FINIT\n" + align + "FXSAVE64 (BX)\n"
	const restore = "FXRSTOR64 (BX)\n"
	for _, tc := range []struct{ name, frame, body, want string }{
		{"valid", "528", save + "FINIT\n" + restore, ""},
		{"different layout", "528", save + "FXRSTOR (BX)\n", "matching FXSAVE"},
		{"image too large", "512", save + restore, "exceeds the private TEXT frame"},
		{"missing alignment", "528", "FINIT\nLEAQ 0(SP), BX\nNOP\nNOP\nFXSAVE64 (BX)\n" + restore, "followed by ADD"},
		{"unknown control", "528", align + "FXSAVE64 (BX)\n" + restore, "masked x87 exceptions"},
		{"opaque call", "528", save + "CALL BX\n" + restore, "cannot cross a call"},
		{"image field read", "528", save + "MOVQ 8(BX), AX\n" + restore, "cannot access the FXSAVE frame"},
		{"image base escape", "528", save + "MOVQ BX, AX\n" + restore, "cannot access the FXSAVE frame"},
		{"read after restore", "528", save + restore + "MOVQ 16(SP), AX\n", "cannot access the FXSAVE frame"},
		{"tail call with stale image pointer", "528", save + restore + "JMP other(SB)\n", "cannot prove isolation"},
		{"external return tail", "528", save + restore + "RET other(SB)\n", "cannot prove isolation"},
		{"edge into restore", "528", save + "label:\n" + restore, "matching FXRSTOR"},
		{"returns empty x87 stack", "528", save + "FLD1\n" + restore + "FSCALE\n", "unproven x87 stack"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := Parse(ArchAMD64, "TEXT proof(SB),4,$"+tc.frame+"-0\n"+tc.body+"RET\n")
			if err != nil {
				t.Fatal(err)
			}
			_, err = Translate(file, Options{Goarch: "amd64", TargetTriple: "x86_64-linux-gnu",
				Sigs: map[string]FuncSig{"proof": {Name: "proof", Ret: Void}}})
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCrossArchX86PrivateXSAVEProof(t *testing.T) {
	source, _ := fxSpillProgram(8, "Q", "64", 1, 1, false, false)
	for _, tc := range []struct{ name, from, to, want string }{
		{"disallowed mask", "MOVL $1, AX", "MOVL $8, AX", "literal EDX:EAX mask 0 through 7"},
		{"header not cleared", "MOVQ $0, 560(BX)", "MOVQ $1, 560(BX)", "zeroed 64-byte header"},
		{"bad frame bounds", "$640-8", "$632-8", "exceeds the private TEXT frame"},
		{"mismatched masks", "MOVL $1, AX\nMOVL $0, DX\nXRSTOR", "MOVL $3, AX\nMOVL $0, DX\nXRSTOR", "components absent from the private XSAVE"},
		{"cannot reserve AVX image", "MOVL $1, AX", "MOVL $5, AX", "exceeds the private TEXT frame"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := Parse(ArchAMD64, strings.Replace(source, tc.from, tc.to, 1))
			if err != nil {
				t.Fatal(err)
			}
			_, err = Translate(file, Options{Goarch: "amd64", TargetTriple: "x86_64-linux-gnu",
				Sigs: map[string]FuncSig{"fxspill": {Name: "fxspill", Args: []LLVMType{Ptr}, Ret: Void,
					Frame: FrameLayout{Params: []FrameSlot{{Type: Ptr, Field: -1}}}}}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
