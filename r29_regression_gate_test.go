package plan9asm

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func mustGoPackageForArch(t *testing.T, pkgPath, arch, src string) GoPackage {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "pkg.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{Sizes: types.SizesFor("gc", arch)}
	pkg, err := conf.Check(pkgPath, fset, []*ast.File{f}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return GoPackage{Path: pkgPath, Types: pkg, Syntax: []*ast.File{f}}
}

// TestR29X87FXAMTagTracking verifies P1-1: x87 tag bits stay live across
// FMOVDP/FMOVD writes, FXCHD swaps, and FCMOV* conditional moves so FXAM
// never misclassifies a live slot as empty (0x4100).
func TestR29X87FXAMTagTracking(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	for _, tc := range []struct {
		name      string
		decl      string
		src       string
		wantRetIR string
	}{
		{
			name: "FMOVDP_then_FXAM",
			decl: "package r29fxam\nfunc F() uint16\n",
			src: `TEXT ·F(SB),NOSPLIT,$0-2
	FINIT
	FLD1
	FMOVDP F0, F1
	FXAM
	FSTSW AX
	ANDW $0x4700, AX
	MOVW AX, ret+0(FP)
	RET
`,
			wantRetIR: "ret i16 1024",
		},
		{
			name: "FXCHD_swaps_tag_bits",
			decl: "package r29fxam\nfunc F() uint16\n",
			src: `TEXT ·F(SB),NOSPLIT,$0-2
	FINIT
	FLD1
	FMOVDP F0, F1
	FLDZ
	FXCHD F0, F1
	FXAM
	FSTSW AX
	ANDW $0x4700, AX
	MOVW AX, ret+0(FP)
	RET
`,
			wantRetIR: "ret i16 1024",
		},
		{
			name: "FCMOVNE_preserves_live_tag",
			decl: "package r29fxam\nfunc F(cond uint64) uint16\n",
			src: `TEXT ·F(SB),NOSPLIT,$0-10
	FINIT
	FLD1
	FMOVDP F0, F1
	FLD1
	MOVQ cond+0(FP), AX
	CMPQ AX, $0
	FCMOVNE F1, F0
	FXAM
	FSTSW AX
	ANDW $0x4700, AX
	MOVW AX, ret+8(FP)
	RET
`,
			wantRetIR: "ret i16 1024",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := mustGoPackageForArch(t, "r29fxam", "amd64", tc.decl)
			tr, err := TranslateGoModule(pkg, []byte(tc.src), GoModuleOptions{
				GOOS:         "linux",
				GOARCH:       "amd64",
				TargetTriple: triple,
				ResolveSym:   testResolveSym("r29fxam"),
			})
			if err != nil {
				t.Fatalf("TranslateGoModule failed: %v", err)
			}
			defer tr.Module.Dispose()
			ir := tr.Module.String()
			verifyLLVMWithTargetLLC(t, ir, triple)
			opt := runOptO2(t, ir)
			fBody := extractLLVMFuncBody(t, opt, "r29fxam.F")
			if !strings.Contains(fBody, tc.wantRetIR) {
				t.Fatalf("expected %q in optimized IR, got:\n%s", tc.wantRetIR, fBody)
			}
			if strings.Contains(fBody, "ret i16 16640") {
				t.Fatalf("misclassified live slot as empty (16640 = 0x4100):\n%s", fBody)
			}
		})
	}
}

// TestR29EVEXVFIXUPIMMABI0 verifies P1-2: VFIXUPIMM* with EVEX suffixes (.Z/.SAE/.BCST)
// treats destination as an architectural input in ABI0 dataflow checking, rejecting
// uninitialized or stack-address-tainted destinations even under zero masking.
func TestR29EVEXVFIXUPIMMABI0(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	pkg := mustGoPackageForArch(t, "r29evex", "amd64", "package r29evex\nfunc F() uint64\n")

	for _, tc := range []struct {
		name    string
		frame   string
		body    string
		wantErr bool
	}{
		{
			name:    "uninitialized Z2 with .Z",
			frame:   "$0-8",
			body:    "VPXORD Z0, Z0, Z0\nVPXORD Z1, Z1, Z1\nMOVL $255, AX\nKMOVW AX, K1\nVFIXUPIMMPD.Z $0, Z0, Z1, K1, Z2\nMOVQ X2, AX\nMOVQ AX, ret+0(FP)\nRET",
			wantErr: true,
		},
		{
			name:    "stack pointer tainted Z2 with .SAE",
			frame:   "$8-8",
			body:    "VPXORD Z0, Z0, Z0\nVPXORD Z1, Z1, Z1\nVPXORD Z2, Z2, Z2\nLEAQ 0(SP), DX\nMOVQ DX, X2\nVFIXUPIMMPD.SAE $0, Z0, Z1, Z2\nMOVQ X2, AX\nMOVQ AX, ret+0(FP)\nRET",
			wantErr: true,
		},
		{
			name:    "lowercase vfixupimmpd.z uninitialized Z2",
			frame:   "$0-8",
			body:    "VPXORD Z0, Z0, Z0\nVPXORD Z1, Z1, Z1\nMOVL $255, AX\nKMOVW AX, K1\nvfixupimmpd.z $0, Z0, Z1, K1, Z2\nMOVQ X2, AX\nMOVQ AX, ret+0(FP)\nRET",
			wantErr: true,
		},
		{
			name:    "initialized clean Z2 with .Z passes",
			frame:   "$0-8",
			body:    "VPXORD Z0, Z0, Z0\nVPXORD Z1, Z1, Z1\nVPXORD Z2, Z2, Z2\nMOVL $255, AX\nKMOVW AX, K1\nVFIXUPIMMPD.Z $0, Z0, Z1, K1, Z2\nMOVQ X2, AX\nMOVQ AX, ret+0(FP)\nRET",
			wantErr: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "TEXT ·F(SB),NOSPLIT," + tc.frame + "\n" + tc.body + "\n"
			tr, err := TranslateGoModule(pkg, []byte(src), GoModuleOptions{
				GOOS:         "linux",
				GOARCH:       "amd64",
				TargetTriple: triple,
				ResolveSym:   testResolveSym("r29evex"),
			})
			if tr != nil {
				defer tr.Module.Dispose()
			}
			if tc.wantErr && err == nil {
				t.Fatalf("expected TranslateGoModule error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected TranslateGoModule error for %s: %v", tc.name, err)
			}
		})
	}
}

// TestR29NativeState386MultiSlotAndAMD64FP verifies P1-3 and P2-5/P2-6:
//   - 386 SGDT/SIDT writing 6 bytes into (uint32, uint16) marks both result slots live;
//   - amd64 MOVW CS, ret+0(FP) into uint16 lowers cleanly via the result slot alloca;
//   - amd64 SGDT into (uint64, uint16) safely returns ErrProbeNeedsContext (no overflow);
//   - 386 STRL upper 16 bits are marked undefined.
func TestR29NativeState386MultiSlotAndAMD64FP(t *testing.T) {
	pkg386 := mustGoPackageForArch(t, "r29ns386", "386", "package r29ns386\nfunc F() (lo uint32, hi uint16)\n")
	for _, op := range []string{"SGDT", "SIDT"} {
		t.Run("386_"+op, func(t *testing.T) {
			src := fmt.Sprintf("TEXT ·F(SB),NOSPLIT,$0-6\n\t%s lo+0(FP)\n\tRET\n", op)
			tr, err := TranslateGoModule(pkg386, []byte(src), GoModuleOptions{
				GOOS:         "linux",
				GOARCH:       "386",
				TargetTriple: "i686-unknown-linux-gnu",
				ResolveSym:   testResolveSym("r29ns386"),
			})
			if err != nil {
				t.Fatalf("386 %s failed: %v", op, err)
			}
			defer tr.Module.Dispose()
			ir := tr.Module.String()
			verifyLLVMWithTargetLLC(t, ir, "i686-unknown-linux-gnu")
			opt := runOptO2(t, ir)
			body := extractLLVMFuncBody(t, opt, "r29ns386.F")
			if !strings.Contains(body, "load i32") || !strings.Contains(body, "load i16") {
				t.Fatalf("386 %s dropped second return slot in optimized IR:\n%s", op, body)
			}
			if strings.Contains(body, "insertvalue { i32, i16 }") && strings.Contains(body, ", i16 0, 1") {
				t.Fatalf("386 %s hardcoded second return slot to 0:\n%s", op, body)
			}
		})
	}

	t.Run("amd64_MOVW_CS_FP", func(t *testing.T) {
		pkg := mustGoPackageForArch(t, "r29seg", "amd64", "package r29seg\nfunc F() uint16\n")
		src := "TEXT ·F(SB),NOSPLIT,$0-2\n\tMOVW CS, ret+0(FP)\n\tRET\n"
		tr, err := TranslateGoModule(pkg, []byte(src), GoModuleOptions{
			GOOS:         "linux",
			GOARCH:       "amd64",
			TargetTriple: "x86_64-unknown-linux-gnu",
			ResolveSym:   testResolveSym("r29seg"),
		})
		if err != nil {
			t.Fatalf("amd64 MOVW CS, ret+0(FP) failed: %v", err)
		}
		defer tr.Module.Dispose()
		ir := tr.Module.String()
		verifyLLVMWithTargetLLC(t, ir, "x86_64-unknown-linux-gnu")
		opt := runOptO2(t, ir)
		body := extractLLVMFuncBody(t, opt, "r29seg.F")
		if !strings.Contains(body, `asm sideeffect "movw %cs, ($0)"`) || !strings.Contains(body, "load i16") {
			t.Fatalf("unexpected amd64 MOVW CS, ret+0(FP) IR:\n%s", body)
		}
	})

	t.Run("amd64_SGDT_multi_slot_rejected_safely", func(t *testing.T) {
		pkg := mustGoPackageForArch(t, "r29sgdt64", "amd64", "package r29sgdt64\nfunc F() (lo uint64, hi uint16)\n")
		src := "TEXT ·F(SB),NOSPLIT,$0-10\n\tSGDT lo+0(FP)\n\tRET\n"
		tr, err := TranslateGoModule(pkg, []byte(src), GoModuleOptions{
			GOOS:         "linux",
			GOARCH:       "amd64",
			TargetTriple: "x86_64-unknown-linux-gnu",
			ResolveSym:   testResolveSym("r29sgdt64"),
		})
		if tr != nil {
			tr.Module.Dispose()
		}
		if !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("expected ErrProbeNeedsContext for amd64 SGDT spanning separate allocas, got %v", err)
		}
	})
}

// TestR29FXSaveIsolationAndImplicitRegs verifies P1-4: MASKMOVOU/MASKMOVQ/VMASKMOVDQU
// and LOOP/J*CXZ cannot read or mutate the private FXSAVE image pointer via implicit DI/CX.
func TestR29FXSaveIsolationAndImplicitRegs(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	pkg := mustGoPackageForArch(t, "r29fx", "amd64", "package r29fx\nfunc F()\n")
	const save = "FINIT\nPXOR X0, X0\nPCMPEQB X1, X1\nLEAQ 0(SP), DI\nADDQ $15, DI\nANDQ $-16, DI\nFXSAVE (DI)\n"

	for _, tc := range []struct {
		name string
		body string
	}{
		{"MASKMOVOU_mutates_FXSAVE_via_implicit_DI", save + "MASKMOVOU X1, X0\nFXRSTOR (DI)\nRET"},
		{"VMASKMOVDQU_mutates_FXSAVE_via_implicit_DI", save + "VMASKMOVDQU X1, X0\nFXRSTOR (DI)\nRET"},
		{"LOOP_inside_FXSAVE_window", save + "LOOP done\nFXRSTOR (DI)\ndone:\nRET"},
		{"LOOP_reads_reserved_CX_pointer_after_FXRSTOR", "FINIT\nLEAQ 0(SP), CX\nADDQ $15, CX\nANDQ $-16, CX\nFXSAVE (CX)\nFXRSTOR (CX)\nLOOP done\ndone:\nRET"},
		{"JRCXZ_reads_reserved_CX_pointer_after_FXRSTOR", "FINIT\nLEAQ 0(SP), CX\nADDQ $15, CX\nANDQ $-16, CX\nFXSAVE (CX)\nFXRSTOR (CX)\nJRCXZ done\ndone:\nRET"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "TEXT ·F(SB),NOSPLIT,$528-0\n" + tc.body + "\n"
			tr, err := TranslateGoModule(pkg, []byte(src), GoModuleOptions{
				GOOS:         "linux",
				GOARCH:       "amd64",
				TargetTriple: triple,
				ResolveSym:   testResolveSym("r29fx"),
			})
			if tr != nil {
				tr.Module.Dispose()
			}
			if err == nil {
				t.Fatalf("expected TranslateGoModule to reject %s, but it succeeded", tc.name)
			}
		})
	}
}

// TestR29BaselineLLCAndTargetFeatures verifies P1-5 and P2-1:
//   - All x86 instructions that emit feature-gated intrinsics compile on baseline llc with ZERO -mattr;
//   - ARM label B fail and ARM64 symbol BL p256Mul(SB) / B p0 do not get false +vfp2/+sve;
//   - ARM64 SVE1 ZSDOT .B->.S does not elevate to +sve2p1, and ZPMULLB .B->.H does not elevate to +sve2-aes;
//   - featureAttrRegistry avoids colliding with existing #200 in sig.Attrs.
func TestR29BaselineLLCAndTargetFeatures(t *testing.T) {
	t.Run("baseline_llc_without_mattr_amd64", func(t *testing.T) {
		const triple = "x86_64-unknown-linux-gnu"
		for _, tc := range []struct {
			name string
			body string
			ret  LLVMType
			args []LLVMType
		}{
			{"vaes128", "MOVOU (AX), X0\nMOVOU (BX), X1\nVAESENC X0, X1, X2\nMOVOU X2, (CX)\nRET", Void, []LLVMType{Ptr, Ptr, Ptr}},
			{"vaes256", "VMOVDQU (AX), Y0\nVMOVDQU (BX), Y1\nVAESENC Y0, Y1, Y2\nVMOVDQU Y2, (CX)\nRET", Void, []LLVMType{Ptr, Ptr, Ptr}},
			{"vaes512", "VMOVDQU64 (AX), Z0\nVMOVDQU64 (BX), Z1\nVAESENC Z0, Z1, Z2\nVMOVDQU64 Z2, (CX)\nRET", Void, []LLVMType{Ptr, Ptr, Ptr}},
			{"vaesimc", "MOVOU (AX), X0\nVAESIMC X0, X1\nMOVOU X1, (BX)\nRET", Void, []LLVMType{Ptr, Ptr}},
			{"vaeskeygenassist", "MOVOU (AX), X0\nVAESKEYGENASSIST $1, X0, X1\nMOVOU X1, (BX)\nRET", Void, []LLVMType{Ptr, Ptr}},
			{"vpclmulqdq", "MOVOU (AX), X0\nMOVOU (BX), X1\nVPCLMULQDQ $0, X0, X1, X2\nMOVOU X2, (CX)\nRET", Void, []LLVMType{Ptr, Ptr, Ptr}},
			{"rdrandq", "RDRANDQ AX\nRET", I64, nil},
			{"rdseedq", "RDSEEDQ AX\nRET", I64, nil},
			{"vpshufb_z", "VPXORD Z0, Z0, Z0\nVPXORD Z1, Z1, Z1\nMOVL $1, AX\nKMOVW AX, K1\nVPSHUFB.Z Z0, Z1, K1, Z2\nMOVQ X2, AX\nRET", I64, nil},
			{"cond_outlined_all", "TESTQ AX, AX\nJE skip\nCRC32Q BX, CX\nRDRANDQ AX\nRDSEEDQ DX\nMOVL $1, AX\nKMOVW AX, K1\nVRNDSCALEPS.BCST.Z $11, 0(BX), K1, Z2\nJMP done\nskip:\nXORQ AX, AX\ndone:\nRET", I64, []LLVMType{I64, Ptr, I64}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				file, err := Parse(ArchAMD64, "TEXT F(SB),4,$0-0\n"+tc.body+"\n")
				if err != nil {
					t.Fatal(err)
				}
				ir, err := Translate(file, Options{
					Goarch:       "amd64",
					TargetTriple: triple,
					Sigs:         map[string]FuncSig{"F": {Name: "F", Args: tc.args, Ret: tc.ret}},
				})
				if err != nil {
					t.Fatalf("Translate(%s): %v", tc.name, err)
				}
				// Explicitly ZERO extra -mattr flags!
				verifyLLVMWithTargetLLC(t, ir, triple)
			})
		}
		// Explicit +aes on outer function should satisfy VAESENC without outlining.
		file, err := Parse(ArchAMD64, "TEXT F(SB),4,$0-0\nTESTQ AX, AX\nJE skip\nVAESENC X0, X1, X2\nskip:\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		ir, err := Translate(file, Options{
			Goarch:       "amd64",
			TargetTriple: triple,
			Sigs:         map[string]FuncSig{"F": {Name: "F", Args: []LLVMType{I64}, Ret: Void, Attrs: `"target-features"="+aes"`}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ir, "__plan9asm_x86_") {
			t.Fatalf("unexpected helper when outer attrs already enable +aes:\n%s", ir)
		}
	})

	t.Run("baseline_llc_without_mattr_386", func(t *testing.T) {
		const triple = "i386-unknown-linux-gnu"
		for _, tc := range []struct {
			name string
			body string
		}{
			{"stmxcsr", "STMXCSR 0(SP)\nRET"},
			{"ldmxcsr", "LDMXCSR 0(SP)\nRET"},
			{"vpmovmskb", "VPMOVMSKB Y0, AX\nRET"},
			{"rdrandl", "RDRANDL AX\nRET"},
			{"rdseedl", "RDSEEDL AX\nRET"},
			{"cond_386_outlined", "TESTL AX, AX\nJE skip\nSTMXCSR 0(SP)\nLDMXCSR 0(SP)\nPMOVMSKB X0, AX\nskip:\nRET"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				file, err := Parse(ArchAMD64, "TEXT F(SB),4,$16-0\n"+tc.body+"\n")
				if err != nil {
					t.Fatal(err)
				}
				ir, err := Translate(file, Options{
					Goarch:       "386",
					TargetTriple: triple,
					Sigs:         map[string]FuncSig{"F": {Name: "F", Ret: Void}},
				})
				if err != nil {
					t.Fatalf("Translate(386 %s): %v", tc.name, err)
				}
				verifyLLVMWithTargetLLC(t, ir, triple)
			})
		}
	})

	t.Run("no_false_positive_target_features", func(t *testing.T) {
		armFile, err := Parse(ArchARM, "TEXT F(SB),4,$0-0\nB fail\nfail:\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := inferFuncTargetFeaturesForGOARCH(ArchARM, "arm", armFile.Funcs[0]); got != "" {
			t.Fatalf("ARM B fail got false target-features %q, want empty", got)
		}

		arm64SymFile, err := Parse(ArchARM64, "TEXT F(SB),4,$0-0\nBL p256Mul(SB)\nB p0\np0:\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := inferFuncTargetFeaturesForGOARCH(ArchARM64, "arm64", arm64SymFile.Funcs[0]); got != "" {
			t.Fatalf("ARM64 BL p256Mul(SB) / B p0 got false target-features %q, want empty", got)
		}

		arm64SDOT, err := Parse(ArchARM64, "TEXT F(SB),4,$0-0\nZSDOT Z0.B, Z1.B, Z2.S\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := inferFuncTargetFeaturesForGOARCH(ArchARM64, "arm64", arm64SDOT.Funcs[0]); got != "+sve" {
			t.Fatalf("ARM64 SVE1 ZSDOT .B->.S got %q, want +sve", got)
		}

		arm64PMULL, err := Parse(ArchARM64, "TEXT F(SB),4,$0-0\nZPMULLB Z0.B, Z1.B, Z2.H\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := inferFuncTargetFeaturesForGOARCH(ArchARM64, "arm64", arm64PMULL.Funcs[0]); got != "+sve,+sve2" {
			t.Fatalf("ARM64 ZPMULLB .B->.H got %q, want +sve,+sve2", got)
		}

		arm64PMULLQ, err := Parse(ArchARM64, "TEXT F(SB),4,$0-0\nZPMULLB Z0.D, Z1.D, Z2.Q\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := inferFuncTargetFeaturesForGOARCH(ArchARM64, "arm64", arm64PMULLQ.Funcs[0]); got != "+sve,+sve2-aes" {
			t.Fatalf("ARM64 ZPMULLB .D->.Q got %q, want +sve,+sve2-aes", got)
		}

		reg := newFeatureAttrRegistry()
		merged, err := reg.merge("#200", "+aes")
		if err != nil {
			t.Fatalf("merge(#200, +aes) failed: %v", err)
		}
		if merged != "#200 #201" {
			t.Fatalf("merge(#200, +aes) = %q, want #200 #201 (no #200 collision)", merged)
		}
	})
}

// TestCrossArchX86FallbackCPUDispatch verifies P1-5 end-to-end: a function with
// runtime CPU dispatch between an SSE2 fallback and AVX-512/VAES/VPCLMUL/CRC32/RDRAND
// extended paths:
//  1. Compiles on baseline llc with ZERO -mattr;
//  2. Keeps the outer dispatched function free of VEX/EVEX encodings so executing
//     the fallback path on a low-feature x86_64 CPU (e.g. QEMU -cpu Nehalem) succeeds
//     without SIGILL;
//  3. Executes both fallback (on Nehalem/host) and extended path (when AVX-512 is present).
func TestCrossArchX86FallbackCPUDispatch(t *testing.T) {
	const triple = "x86_64-unknown-linux-gnu"
	const asmSrc = `
TEXT Dispatch(SB),NOSPLIT,$0-24
	TESTQ CX, CX
	JNE ext
	MOVOU (BX), X0
	MOVOU X0, (AX)
	RET
ext:
	VMOVDQU64 (BX), Z0
	VMOVDQU64 64(BX), Z1
	VMOVDQU64 128(BX), Z2
	VFIXUPIMMPD $0, Z0, Z1, Z2
	VMOVDQU64 Z2, (AX)
	RET

TEXT DispatchExt(SB),NOSPLIT,$0-24
	TESTQ CX, CX
	JNE aes_path
	MOVOU (BX), X0
	MOVOU X0, (AX)
	RET
aes_path:
	MOVOU (BX), X0
	MOVOU 16(BX), X1
	VAESENC X0, X1, X2
	VPCLMULQDQ $0, X0, X2, X3
	MOVOU X3, (AX)
	RET
`
	file, err := Parse(ArchAMD64, asmSrc)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(file, Options{
		Goarch:       "amd64",
		TargetTriple: triple,
		Sigs: map[string]FuncSig{
			"Dispatch":    {Name: "Dispatch", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
			"DispatchExt": {Name: "DispatchExt", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(Dispatch): %v", err)
	}
	opt := runOptO2(t, ir)
	verifyLLVMWithTargetLLC(t, opt, triple)

	// Inspect baseline llc assembly of @Dispatch and @DispatchExt:
	// - @Dispatch must contain ZERO VEX/EVEX/AES/PCLMUL encodings anywhere.
	// - @DispatchExt uses intrinsic-only +aes,+pclmul (never promoting VEX/EVEX/
	//   SSSE3/SSE4.1/SSE4.2), so it must contain ZERO VEX/EVEX encodings anywhere
	//   and ZERO aesenc/pclmul outside its guarded aes_path basic block.
	llc := findLLVM22Tool("llc")
	if llc == "" {
		t.Fatal("LLVM 22 llc not found")
	}
	cmd := exec.Command(llc, "-mtriple="+triple, "-filetype=asm", "-o", "-", "-")
	cmd.Stdin = strings.NewReader(opt)
	asmOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("llc asm failed: %v\n%s", err, asmOut)
	}
	for _, fnName := range []string{"Dispatch", "DispatchExt"} {
		outerAsm := extractASMFunc(string(asmOut), fnName)
		if outerAsm == "" {
			t.Fatalf("could not locate %s in llc asm output:\n%s", fnName, asmOut)
		}
		forbiddenAll := []string{"vmov", "vfixup", "vaes", "vzeroupper", "%ymm", "%zmm"}
		if fnName == "Dispatch" {
			forbiddenAll = append(forbiddenAll, "aesenc", "pclmul")
		}
		for _, forbidden := range forbiddenAll {
			if strings.Contains(outerAsm, forbidden) {
				t.Fatalf("outer @%s contains extended encoding %q (would SIGILL on baseline CPU):\n%s", fnName, forbidden, outerAsm)
			}
		}
		if fnName == "DispatchExt" {
			inGuardedPath := false
			for _, line := range strings.Split(outerAsm, "\n") {
				if strings.HasPrefix(line, "# %bb.") || strings.HasPrefix(line, ".LBB") {
					inGuardedPath = strings.Contains(line, "aes_path")
				}
				if !inGuardedPath {
					for _, extOp := range []string{"aesenc", "pclmul"} {
						if strings.Contains(line, extOp) {
							t.Fatalf("fallback path of @DispatchExt contains %q (would SIGILL on baseline CPU):\n%s", extOp, outerAsm)
						}
					}
				}
			}
		}
	}

	// Execute the fallback paths on any baseline CPU (including QEMU -cpu Nehalem),
	// and execute the outlined AES+PCLMUL extended path when PLAN9ASM_TEST_EXPECT_EXT=1.
	checkExt := 0
	if os.Getenv("PLAN9ASM_TEST_EXPECT_EXT") == "1" {
		checkExt = 1
	}
	harness := fmt.Sprintf(`
#include <stdint.h>
extern void Dispatch(uint8_t *out, const uint8_t *in, uint64_t use_ext);
extern void DispatchExt(uint8_t *out, const uint8_t *in, uint64_t use_ext);
int main(void) {
	uint8_t in[192];
	uint8_t out[64];
	for (int i = 0; i < 192; i++) in[i] = (uint8_t)(i + 1);
	for (int i = 0; i < 64; i++) out[i] = 0;
	Dispatch(out, in, 0);
	for (int i = 0; i < 16; i++) {
		if (out[i] != (uint8_t)(i + 1)) return 1 + i;
	}
	for (int i = 0; i < 64; i++) out[i] = 0;
	DispatchExt(out, in, 0);
	for (int i = 0; i < 16; i++) {
		if (out[i] != (uint8_t)(i + 1)) return 20 + i;
	}
	if (%d) {
		for (int i = 0; i < 64; i++) out[i] = 0x55;
		DispatchExt(out, in, 1);
		uint8_t any_diff = 0;
		for (int i = 0; i < 16; i++) {
			if (out[i] != 0x55) any_diff = 1;
		}
		if (!any_diff) return 50;
	}
	return 0;
}
`, checkExt)
	runFreestandingDifferential(t, triple, ir, harness, "PLAN9ASM_TEST_X86_64_QEMU")
}

func extractASMFunc(asmText, name string) string {
	lines := strings.Split(asmText, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), name+":") {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		if strings.Contains(lines[i], ".size\t"+name+",") || strings.Contains(lines[i], "# -- End function") {
			end = i + 1
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// TestARM64SVECoreBaselineSemantics verifies P1-6 and ARM64 SVE2 fixes using
// same-source Go assembler machine-code differential execution (and LLVM IR +
// baseline llc verification when QEMU is not configured).
func TestARM64SVECoreBaselineSemantics(t *testing.T) {
	tests := newSVERuntimeCases()
	const flags = "CSET MI, R4\nCSET EQ, R5\nCSET HS, R6\nCSET VS, R7\n" +
		"MOVB R4, 128(R1)\nMOVB R5, 129(R1)\nMOVB R6, 130(R1)\nMOVB R7, 131(R1)\n"
	const load2 = "MOVD $256, R27\nPWHILELO R27, ZR, P0.S\n" +
		"ZLD1W (VL*0)(R0), P0.Z, [Z1.S]\n" +
		"ZLD1W (VL*1)(R0), P0.Z, [Z2.S]\n"
	const load3 = load2 + "ZLD1W (VL*2)(R0), P0.Z, [Z3.S]\n"

	// Integer reg-reg compare operand order (Zn op Zm, not Zm op Zn).
	for _, op := range []string{"ZCMPGT", "ZCMPGE", "ZCMPHI", "ZCMPHS", "ZCMPEQ", "ZCMPNE"} {
		tests.add("cmp"+op, load2+
			op+" Z1.S, Z2.S, P0.Z, P1.S\n"+flags+"PSTR P1, (VL*0)(R1)")
	}
	// Wide-element integer compares (Zn.S vs Zm.D) and immediate compares.
	for _, op := range []string{"ZCMPGT", "ZCMPLT", "ZCMPLE", "ZCMPLO", "ZCMPLS"} {
		tests.add("cmpWide"+op, "MOVD $256, R27\nPWHILELO R27, ZR, P0.S\n"+
			"ZLD1D (VL*0)(R0), P0.Z, [Z1.D]\nZLD1W (VL*1)(R0), P0.Z, [Z2.S]\n"+
			op+" Z1.D, Z2.S, P0.Z, P1.S\n"+flags+"PSTR P1, (VL*0)(R1)")
	}
	for _, op := range []string{"ZCMPLT", "ZCMPLE", "ZCMPLO"} {
		tests.add("cmpImm"+op, load2+
			op+" $7, Z2.S, P0.Z, P1.S\n"+flags+"PSTR P1, (VL*0)(R1)")
	}

	// Floating-point compares: ZFCMNE with explicit NaN lanes + ZFCMGT/ZFACGT operand order.
	const loadFPWithNaN = load2 +
		"MOVW $0x7fc00000, R5\nMOVD $1, R6\nPWHILELO R6, ZR, P2.S\nZCPYW R5, P2.M, Z1.S\n" +
		"ZCPYW R5, P2.M, Z2.S\n"
	tests.add("fcmpNE_NaN", loadFPWithNaN+
		"ZFCMNE Z1.S, Z2.S, P0.Z, P1.S\n"+flags+"PSTR P1, (VL*0)(R1)")
	tests.add("fcmpGT_order", load2+
		"ZFCMGT Z1.S, Z2.S, P0.Z, P1.S\n"+flags+"PSTR P1, (VL*0)(R1)")
	tests.add("facGT_order", load2+
		"ZFACGT Z1.S, Z2.S, P0.Z, P1.S\n"+flags+"PSTR P1, (VL*0)(R1)")

	// SVE1 FP immediate forms (ZFADD/ZFSUB/ZFMUL/ZFMAX/ZFMIN with float immediate).
	for _, tc := range []struct{ name, ins string }{
		{"fpAddImm", "ZFADD $(0.5), Z1.S, P0.M, Z1.S"},
		{"fpSubImm", "ZFSUB $(1.0), Z1.S, P0.M, Z1.S"},
		{"fpMulImm", "ZFMUL $(2.0), Z1.S, P0.M, Z1.S"},
		{"fpMaxImm", "ZFMAX $(0.0), Z1.S, P0.M, Z1.S"},
		{"fpMinImm", "ZFMIN $(1.0), Z1.S, P0.M, Z1.S"},
	} {
		tests.add(tc.name, load2+tc.ins+"\nZST1W [Z1.S], P0, (VL*0)(R1)")
	}

	// ZFMAD/ZFMSB operand order (Zdn * Zm + Za and Za - Zdn * Zm).
	tests.add("fpMAD", load3+"ZFMAD Z1.S, Z2.S, P0.M, Z3.S\nZST1W [Z3.S], P0, (VL*0)(R1)")
	tests.add("fpMSB", load3+"ZFMSB Z1.S, Z2.S, P0.M, Z3.S\nZST1W [Z3.S], P0, (VL*0)(R1)")
	tests.add("fpRINTI", load2+"ZFRINTI Z1.S, P0.M, Z2.S\nZST1W [Z2.S], P0, (VL*0)(R1)")

	// Predicate element-sized permutes (PREV, PTRN1/2, PUZP1/2, PZIP1/2) on .H/.S/.D.
	for _, w := range []string{"H", "S", "D"} {
		tests.add("predREV"+w, "PLDR (VL*0)(R0), P1\nPREV P1."+w+", P2."+w+"\nPSTR P2, (VL*0)(R1)")
		tests.add("predTRN1"+w, "PLDR (VL*0)(R0), P1\nPLDR (VL*1)(R0), P2\nPTRN1 P1."+w+", P2."+w+", P3."+w+"\nPSTR P3, (VL*0)(R1)")
		tests.add("predUZP1"+w, "PLDR (VL*0)(R0), P1\nPLDR (VL*1)(R0), P2\nPUZP1 P1."+w+", P2."+w+", P3."+w+"\nPSTR P3, (VL*0)(R1)")
		tests.add("predZIP1"+w, "PLDR (VL*0)(R0), P1\nPLDR (VL*1)(R0), P2\nPZIP1 P1."+w+", P2."+w+", P3."+w+"\nPSTR P3, (VL*0)(R1)")
	}

	// PBRKA / PBRKB merging (.M) vs zeroing (.Z), and PBRKN 4-op.
	tests.add("predBRKA_M", "PLDR (VL*0)(R0), P0\nPLDR (VL*1)(R0), P1\nPLDR (VL*2)(R0), P2\nPBRKA P1.B, P0.M, P2.B\nPSTR P2, (VL*0)(R1)")
	tests.add("predBRKB_M", "PLDR (VL*0)(R0), P0\nPLDR (VL*1)(R0), P1\nPLDR (VL*2)(R0), P2\nPBRKB P1.B, P0.M, P2.B\nPSTR P2, (VL*0)(R1)")
	tests.add("predBRKN_4op", "PLDR (VL*0)(R0), P0\nPLDR (VL*1)(R0), P1\nPLDR (VL*2)(R0), P2\nPBRKN P2.B, P1.B, P0.Z, P2.B\nPSTR P2, (VL*0)(R1)")

	// PPTRUE pattern forms (oracle uses exact AArch64 ptrue machine word).
	tests.addCaseWithOracle(sveRuntimeCase{name: "ptrueVL4S", guardBytes: -1},
		"PPTRUE VL4, P0.S\nPSTR P0, (VL*0)(R1)",
		"WORD $0x2598e080\nPSTR P0, (VL*0)(R1)")
	tests.addCaseWithOracle(sveRuntimeCase{name: "ptrueVL2D", guardBytes: -1},
		"PPTRUE VL2, P0.D\nPSTR P0, (VL*0)(R1)",
		"WORD $0x25d8e040\nPSTR P0, (VL*0)(R1)")
	tests.addCaseWithOracle(sveRuntimeCase{name: "ptrueMUL4B", guardBytes: -1},
		"PPTRUE MUL4, P0.B\nPSTR P0, (VL*0)(R1)",
		"WORD $0x2518e3a0\nPSTR P0, (VL*0)(R1)")

	// SVE2 .S->.D ZPMULLB/ZPMULLT and .S indexed ZFCMLA with Z8..Z15.
	tests.add("pmullbSD", load2+"ZPMULLB Z1.S, Z2.S, Z3.D\nMOVD $256, R27\nPWHILELO R27, ZR, P7.B\nZST1B [Z3.B], P7, (VL*0)(R1)")
	tests.add("pmulltSD", load2+"ZPMULLT Z1.S, Z2.S, Z3.D\nMOVD $256, R27\nPWHILELO R27, ZR, P7.B\nZST1B [Z3.B], P7, (VL*0)(R1)")
	tests.add("fcmlaSIdx12", load2+"ZLD1W (VL*2)(R0), P0.Z, [Z12.S]\nZFCMLA $90, Z12.S[0], Z1.S, Z2.S\nZST1W [Z2.S], P0, (VL*0)(R1)")

	tests.run(t, []int{1, 2, 3, 4, 8}, os.Getenv("PLAN9ASM_SVE2P1_QEMU"))
}

// TestR29ARM64SVENativeAndFPGuards verifies P2 ARM64 SVE validation fixes.
func TestR29ARM64SVENativeAndFPGuards(t *testing.T) {
	run := func(triple, body string) error {
		file, err := Parse(ArchARM64, "TEXT F(SB),4,$0-0\n"+body+"\nRET\n")
		if err != nil {
			return err
		}
		_, err = Translate(file, Options{
			Goarch:       "arm64",
			TargetTriple: triple,
			Sigs:         map[string]FuncSig{"F": {Name: "F", Ret: Void}},
		})
		return err
	}

	if err := run("aarch64-unknown-linux-gnu", "PPTRUE BADPAT, P0.S"); err == nil {
		t.Fatal("expected error for unknown PPTRUE pattern BADPAT")
	}
	if err := run("aarch64-unknown-linux-gnu", "PPTRUE $4, P0.S"); err != nil {
		t.Fatalf("unexpected error for numeric PPTRUE $4: %v", err)
	}
	if err := run("aarch64-unknown-linux-gnu", "PPTRUE $99, P0.S"); err == nil {
		t.Fatal("expected error for out-of-range PPTRUE $99")
	}
	if err := run("aarch64-unknown-linux-gnu", "ZINDEXW R1, R2, Z0.D"); err == nil {
		t.Fatal("expected error for ZINDEXW with .D destination")
	}
	if err := run("aarch64-unknown-linux-gnu", "ZFCLAMP Z0.B, Z1.B, Z2.B"); err == nil || errors.Is(err, ErrProbeNeedsContext) {
		t.Fatalf("ZFCLAMP .B should fail with syntax/arrangement error (not ErrProbeNeedsContext), got %v", err)
	}
	for _, fpOp := range []string{"ZFADD Z1.S, Z2.S, P0.M, Z2.S", "ZFCMNE Z1.S, Z2.S, P0.Z, P1.S"} {
		if err := run("aarch64-unknown-linux-gnu", "MRS FPCR, R0\n"+fpOp); !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("expected ErrProbeNeedsContext for %q with explicit FPCR access, got %v", fpOp, err)
		}
	}
	for _, nativeOp := range []string{
		"ZDUP Z0.Q[0], Z1.Q",
		"ZZIP1 Z0.Q, Z1.Q, Z2.Q",
		"ZFRINT32X Z0.S, P0.Z, Z1.S",
		"PFIRSTP P0.B, P1, R0",
		"ZLUTI4 Z0[0], [Z1.H], Z2.H",
		"ZPMULLB Z0.S, Z1.S, Z2.D",
		"PREV P1.S, P2.S",
		"PTRN1 P1.S, P2.S, P3.S",
	} {
		if err := run("x86_64-unknown-linux-gnu", nativeOp); !errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("expected ErrProbeNeedsContext for %q on non-AArch64 target, got %v", nativeOp, err)
		}
	}
}

// TestR29WasmAndARMv7Fixes verifies Wasm labeled RESUMEPOINT, RESUMEPOINT error
// classification, TABLEINIT unused global elimination, $wasmimport collision,
// ARMv7 predicated MOVW.NE FPSR & MOVM.IA.W.NE, and ARM leading-space float immediate.
func TestR29WasmAndARMv7Fixes(t *testing.T) {
	t.Run("wasm_labeled_resumepoint_pc", func(t *testing.T) {
		translateWasm := func(src string) string {
			file, err := Parse(ArchWASM, src)
			if err != nil {
				t.Fatal(err)
			}
			ir, err := Translate(file, Options{
				Goarch:       "wasm",
				TargetTriple: "wasm32-unknown-unknown",
				WASMABI:      WASMABIGo,
				Sigs: map[string]FuncSig{
					"F":   {Name: "F", Ret: Void},
					"bar": {Name: "bar", Ret: Void},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			return ir
		}
		plain := extractLLVMFuncBody(t, translateWasm("TEXT F(SB),0,$0-0\nCALLNORESUME bar(SB)\nRESUMEPOINT\nRET\n"), "F")
		labeled := extractLLVMFuncBody(t, translateWasm("TEXT F(SB),0,$0-0\nCALLNORESUME bar(SB)\nresume_lbl:\nRESUMEPOINT\nRET\n"), "F")
		if plain != labeled {
			t.Fatalf("CALLNORESUME before labeled RESUMEPOINT diverged from unlabeled:\n--- plain ---\n%s\n--- labeled ---\n%s", plain, labeled)
		}
	})

	t.Run("wasm_invalid_resumepoint_is_plain_error", func(t *testing.T) {
		file, err := Parse(ArchWASM, "TEXT F(SB),0,$0-0\nBlock\nRESUMEPOINT\nEnd\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		_, err = Translate(file, Options{
			Goarch:       "wasm",
			TargetTriple: "wasm32-unknown-unknown",
			WASMABI:      WASMABIGo,
			Sigs:         map[string]FuncSig{"F": {Name: "F", Ret: Void}},
		})
		if err == nil || errors.Is(err, ErrProbeNeedsContext) {
			t.Fatalf("nested RESUMEPOINT should return plain error (not ErrProbeNeedsContext), got %v", err)
		}
	})

	t.Run("wasm_tableinit_no_unused_table_global", func(t *testing.T) {
		file, err := Parse(ArchWASM, "TEXT F(SB),NOSPLIT,$0\nI32Const $0\nI32Const $0\nI32Const $0\nTableInit $11,$3\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		ir, err := Translate(file, Options{
			Goarch:       "wasm",
			TargetTriple: "wasm32-unknown-unknown",
			WASMModule:   wasmModuleTestBindings(),
			Sigs:         map[string]FuncSig{"F": {Name: "F", Ret: Void}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ir, `@"funcs" = external addrspace(1) global`) {
			t.Fatalf("TABLEINIT emitted unused addrspace(1) global declaration:\n%s", ir)
		}
	})

	t.Run("arm_predicated_fpsr_and_movm", func(t *testing.T) {
		const triple = "armv7-unknown-linux-gnueabihf"
		file, err := Parse(ArchARM, `
TEXT F(SB),NOSPLIT,$0-0
	CMP R0, R0
	MOVW.NE FPSR, R0
	RET
TEXT M(SB),NOSPLIT,$0-0
	CMP R0, R0
	MOVM.IA.W.NE (R1), [R2, R3]
	RET
`)
		if err != nil {
			t.Fatal(err)
		}
		ir, err := Translate(file, Options{
			Goarch:       "arm",
			TargetTriple: triple,
			Sigs: map[string]FuncSig{
				"F": {Name: "F", Args: []LLVMType{I32}, Ret: I32},
				"M": {Name: "M", Args: []LLVMType{I32, Ptr}, Ret: Void},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		opt := runOptO2(t, ir)
		fBody := extractLLVMFuncBody(t, opt, "F")
		if strings.Contains(fBody, "vmrs") {
			t.Fatalf("predicated MOVW.NE FPSR executed unconditionally when R0 == R0:\n%s", fBody)
		}
		mBody := extractLLVMFuncBody(t, opt, "M")
		if strings.Contains(mBody, "load i32") {
			t.Fatalf("predicated MOVM.IA.W.NE executed unconditionally when R0 == R0:\n%s", mBody)
		}
	})

	t.Run("arm_float_imm_with_leading_space", func(t *testing.T) {
		if _, err := Parse(ArchARM, "TEXT F(SB),NOSPLIT,$0-0\nMOVD $ 0.5, F0\nRET\n"); err != nil {
			t.Fatalf("Parse ARM float imm with leading space failed: %v", err)
		}
	})
}
