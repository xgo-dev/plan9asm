package plan9asm

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/arm64"
)

func translateR31GoModuleErr(t *testing.T, pkgName, goSrc, asmSrc, goarch, triple string) (string, error) {
	t.Helper()
	fs := token.NewFileSet()
	decl, err := parser.ParseFile(fs, pkgName+".go", goSrc, 0)
	if err != nil {
		t.Fatalf("ParseFile(%s): %v", pkgName, err)
	}
	cfg := types.Config{}
	pkg, err := cfg.Check(pkgName, fs, []*ast.File{decl}, nil)
	if err != nil {
		t.Fatalf("types.Check(%s): %v", pkgName, err)
	}
	goPkg := GoPackage{Path: pkgName, Types: pkg, Syntax: []*ast.File{decl}}
	tr, err := TranslateGoModule(goPkg, []byte(asmSrc), GoModuleOptions{
		GOOS:         "linux",
		GOARCH:       goarch,
		TargetTriple: triple,
		ResolveSym:   func(sym string) string { return strings.TrimPrefix(sym, "·") },
	})
	if err != nil {
		return "", err
	}
	ir := tr.Module.String()
	tr.Module.Dispose()
	return ir, nil
}

func translateR31GoModule(t *testing.T, pkgName, goSrc, asmSrc, goarch, triple string) string {
	t.Helper()
	ir, err := translateR31GoModuleErr(t, pkgName, goSrc, asmSrc, goarch, triple)
	if err != nil {
		t.Fatalf("TranslateGoModule(%s): %v", pkgName, err)
	}
	return ir
}

func extractLLVMAttrGroupForFunc(t *testing.T, ir, sym string) (groupID, groupLine string) {
	t.Helper()
	defRe := regexp.MustCompile(`(?m)^define\b[^\n]*@"?` + regexp.QuoteMeta(sym) + `"?\([^\n]*\)(.*)$`)
	m := defRe.FindStringSubmatch(ir)
	if m == nil {
		t.Fatalf("function @%s not found in IR:\n%s", sym, ir)
	}
	attrRe := regexp.MustCompile(`#(\d+)`)
	am := attrRe.FindStringSubmatch(m[1])
	if am == nil {
		return "", ""
	}
	groupID = "#" + am[1]
	lineRe := regexp.MustCompile(`(?m)^attributes ` + regexp.QuoteMeta(groupID) + ` = \{[^\n]*\}$`)
	lm := lineRe.FindString(ir)
	if lm == "" {
		t.Fatalf("attribute group %s referenced by @%s not found in IR:\n%s", groupID, sym, ir)
	}
	return groupID, lm
}

// TestR31ARM64NestedSVE1ToSVE2Dispatch verifies that nested multi-tier ARM64
// feature dispatch (baseline -> +sve -> +sve2) scopes each outlined helper to
// the features guaranteed upon entering that tier:
//   - outer function carries no target-features and no scalable allocas;
//   - Tier-1 helper carries "+sve" ONLY (never "+sve2"), so LLVM -O2 cannot
//     fold two SVE1 ZEOR instructions into SVE2 eor3 (which would SIGILL on
//     SVE1-only CPUs such as A64FX);
//   - Tier-2 helper carries "+sve,+sve2" and receives live Z/P state from Tier-1.
func TestR31ARM64NestedSVE1ToSVE2Dispatch(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package nested

func NestedSVE(src, dst *byte, hasSVE, hasSVE2 uint64)
`
	const asmSrc = `TEXT ·NestedSVE(SB),4,$0-32
	CBZ R2, scalar
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZLD1B (VL*1)(R0), P0.Z, [Z1.B]
	ZLD1B (VL*2)(R0), P0.Z, [Z2.B]
	CBNZ R3, deep
	ZEOR Z0.D, Z1.D, Z3.D
	ZEOR Z3.D, Z2.D, Z4.D
	ZST1B [Z4.B], P0, (VL*0)(R1)
	RET
deep:
	ZBCAX Z2.D, Z0.D, Z1.D, Z1.D
	ZST1B [Z1.B], P0, (VL*0)(R1)
	RET
scalar:
	MOVD (R0), R4
	MOVD R4, (R1)
	RET
`
	ir := translateR31GoModule(t, "nested", goSrc, asmSrc, "arm64", triple)

	outerBody := extractLLVMFuncBody(t, ir, "NestedSVE")
	if strings.Contains(outerBody, "<vscale") {
		t.Fatalf("outer @NestedSVE must not allocate scalable vectors:\n%s", outerBody)
	}
	if _, outerAttr := extractLLVMAttrGroupForFunc(t, ir, "NestedSVE"); strings.Contains(outerAttr, "+sve") {
		t.Fatalf("outer @NestedSVE must not carry +sve target-features: %s", outerAttr)
	}

	// Verify Tier-1 helper is called directly by outer @NestedSVE and carries
	// ONLY +sve, while Tier-2 helper is called by Tier-1 and carries +sve,+sve2.
	tier1Calls := outlinedHelperCallRe.FindAllStringSubmatch(outerBody, -1)
	if len(tier1Calls) != 1 {
		t.Fatalf("expected exactly 1 Tier-1 helper call from @NestedSVE, got %d:\n%s", len(tier1Calls), outerBody)
	}
	tier1Sym := tier1Calls[0][1]
	tier1Body := extractLLVMFuncBody(t, ir, tier1Sym)
	tier2Calls := outlinedHelperCallRe.FindAllStringSubmatch(tier1Body, -1)
	if len(tier2Calls) != 1 {
		t.Fatalf("expected Tier-1 helper %s to call 1 Tier-2 helper, got %d:\n%s", tier1Sym, len(tier2Calls), tier1Body)
	}
	tier2Sym := tier2Calls[0][1]

	tier1ID, tier1Attr := extractLLVMAttrGroupForFunc(t, ir, tier1Sym)
	tier2ID, tier2Attr := extractLLVMAttrGroupForFunc(t, ir, tier2Sym)
	if tier1ID == "" || tier2ID == "" || tier1ID == tier2ID {
		t.Fatalf("expected distinct attr groups for Tier-1 (%q) and Tier-2 (%q):\n%s", tier1ID, tier2ID, ir)
	}
	if !strings.Contains(tier1Attr, `"target-features"="+sve"`) {
		t.Fatalf("Tier-1 helper %s attr must be strictly +sve, got %s", tier1Sym, tier1Attr)
	}
	if !strings.Contains(tier2Attr, `"target-features"="+sve,+sve2"`) {
		t.Fatalf("Tier-2 helper %s attr must be +sve,+sve2, got %s", tier2Sym, tier2Attr)
	}

	llc := requireLLVM22Tool(t, "llc")
	for _, tc := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run("llc_"+tc.name, func(t *testing.T) {
			cmd := exec.Command(llc, "-mtriple="+triple, tc.oFlag, "-filetype=asm", "-o", "-", "-")
			cmd.Stdin = strings.NewReader(tc.inIR)
			asmOut, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("llc %s asm failed: %v\n%s", tc.oFlag, err, asmOut)
			}
			asmStr := string(asmOut)
			outerAsm := extractASMFunc(asmStr, "NestedSVE")
			for _, forbidden := range []string{"addvl", "whilelo", "ld1b", "eor3", "bcax"} {
				if strings.Contains(outerAsm, forbidden) {
					t.Fatalf("outer NestedSVE (%s) contains %q:\n%s", tc.name, forbidden, outerAsm)
				}
			}
			tier1Asm := extractASMFunc(asmStr, ".L"+tier1Sym)
			if tier1Asm == "" {
				tier1Asm = extractASMFunc(asmStr, tier1Sym)
			}
			if tier1Asm == "" {
				t.Fatalf("Tier-1 helper %s missing from llc %s output:\n%s", tier1Sym, tc.oFlag, asmStr)
			}
			for _, forbidden := range []string{"eor3", "bcax"} {
				if strings.Contains(tier1Asm, forbidden) {
					t.Fatalf("Tier-1 +sve helper %s (%s) leaked SVE2 instruction %q (would SIGILL on A64FX):\n%s", tier1Sym, tc.name, forbidden, tier1Asm)
				}
			}
			tier2Asm := extractASMFunc(asmStr, ".L"+tier2Sym)
			if tier2Asm == "" {
				tier2Asm = extractASMFunc(asmStr, tier2Sym)
			}
			if !strings.Contains(tier2Asm, "bcax") {
				t.Fatalf("Tier-2 +sve,+sve2 helper %s (%s) missing bcax:\n%s", tier2Sym, tc.name, tier2Asm)
			}
		})
	}

	// Additional multi-tier edge cases:
	//  1. Multi-segment post-BL upgrades within a single block (BL -> +sve -> BL -> +sve2);
	//  2. Child Tier-2 allocating fresh Z/P registers (Z5, P1) not used by Tier-1;
	//  3. ZMOVPRFX paired with a post-BL +sve2 instruction when outer already has +sve.
	t.Run("multi_tier_edge_cases", func(t *testing.T) {
		const extraSrc = `
TEXT ·TwoPostBLUpgrades(SB),4,$0-0
	CBZ R2, done
	BL ·Hook(SB)
	MOVD $64, R5
	PWHILELO R5, ZR, P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	BL ·Hook(SB)
	ZBCAX Z0.D, Z0.D, Z5.D, Z5.D
	PPTRUE P1.B
	ZST1B [Z5.B], P1, (VL*0)(R1)
done:
	RET

TEXT ·OuterSVEWithZMovPrfxUpgrade(SB),4,$0-0
	MOVD $64, R5
	PWHILELO R5, ZR, P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZLD1B (VL*1)(R0), P0.Z, [Z2.B]
	CBZ R2, done
	BL ·Hook(SB)
	ZMOVPRFX Z0, Z1
	ZADD Z2.D, Z1.D, P0.M, Z1.D
	BL ·Hook(SB)
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
	ZST1B [Z1.B], P0, (VL*0)(R1)
done:
	RET
`
		f, err := Parse(ArchARM64, extraSrc)
		if err != nil {
			t.Fatal(err)
		}
		if got := arm64.AlwaysExecutedFeatures(f.Funcs[0]); got != "" {
			t.Fatalf("AlwaysExecutedFeatures(TwoPostBLUpgrades) = %q, want empty", got)
		}
		if got := arm64.AlwaysExecutedFeatures(f.Funcs[1]); got != "+sve" {
			t.Fatalf("AlwaysExecutedFeatures(OuterSVEWithZMovPrfxUpgrade) = %q, want +sve", got)
		}
		extraIR, err := Translate(f, Options{
			Goarch:       "arm64",
			TargetTriple: triple,
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			Sigs: map[string]FuncSig{
				"Hook":                        {Name: "Hook", Ret: Void},
				"TwoPostBLUpgrades":           {Name: "TwoPostBLUpgrades", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
				"OuterSVEWithZMovPrfxUpgrade": {Name: "OuterSVEWithZMovPrfxUpgrade", Args: []LLVMType{Ptr, Ptr, I64}, Ret: Void},
			},
		})
		if err != nil {
			t.Fatalf("Translate(extraSrc): %v", err)
		}
		verifyLLVMWithTargetLLC(t, extraIR, triple)
		verifyLLVMWithTargetLLC(t, runOptO2(t, extraIR), triple)
	})
}

// TestCrossArchARM64NestedSVE1ToSVE2 executes the nested baseline -> SVE1 -> SVE2
// dispatch translated through TranslateGoModule across three QEMU CPU tiers:
//   - QEMU_CPU=cortex-a53 (baseline): scalar path only;
//   - QEMU_CPU=a64fx (SVE1-only, PLAN9ASM_TEST_EXPECT_SVE=1): scalar + SVE1 paths
//     verified byte-for-byte with zero SIGILL at both -O0 and -O2;
//   - QEMU_CPU=max (PLAN9ASM_TEST_EXPECT_SVE=1, PLAN9ASM_TEST_EXPECT_SVE2=1):
//     scalar + SVE1 + SVE2 paths all verified byte-for-byte at both -O0 and -O2.
func TestCrossArchARM64NestedSVE1ToSVE2(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package nested

func NestedSVE(src, dst *byte, hasSVE, hasSVE2 uint64)
func GetVL(hasSVE uint64) uint64
`
	const asmSrc = `TEXT ·NestedSVE(SB),4,$0-32
	CBZ R2, scalar
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	ZLD1B (VL*0)(R0), P0.Z, [Z0.B]
	ZLD1B (VL*1)(R0), P0.Z, [Z1.B]
	ZLD1B (VL*2)(R0), P0.Z, [Z2.B]
	CBNZ R3, deep
	ZEOR Z0.D, Z1.D, Z3.D
	ZEOR Z3.D, Z2.D, Z4.D
	ZST1B [Z4.B], P0, (VL*0)(R1)
	RET
deep:
	ZBCAX Z2.D, Z0.D, Z1.D, Z1.D
	ZST1B [Z1.B], P0, (VL*0)(R1)
	RET
scalar:
	MOVD (R0), R4
	MOVD R4, (R1)
	RET

TEXT ·GetVL(SB),4,$0-16
	CBZ R0, zero
	RDVL $1, R0
	RET
zero:
	MOVD $0, R0
	RET
`
	ir := translateR31GoModule(t, "nested", goSrc, asmSrc, "arm64", triple)

	llc, clang := requireLlcAndClang(t)
	runner := os.Getenv("PLAN9ASM_TEST_ARM64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "arm64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-aarch64"
	}
	lld := requireLLVM22Tool(t, "ld.lld")

	expectSVE := 0
	if os.Getenv("PLAN9ASM_TEST_EXPECT_SVE") == "1" {
		expectSVE = 1
	}
	expectSVE2 := 0
	if os.Getenv("PLAN9ASM_TEST_EXPECT_SVE2") == "1" {
		expectSVE2 = 1
	}

	harness := fmt.Sprintf(`
#include <stdint.h>
extern void NestedSVE(const uint8_t *src, uint8_t *dst, uint64_t has_sve, uint64_t has_sve2);
extern uint64_t GetVL(uint64_t has_sve);

int main(void) {
	uint8_t src[768];
	uint8_t dst[256];
	for (int i = 0; i < 768; i++) {
		src[i] = (uint8_t)((i * 37 + 13) & 0xff);
	}
	for (int i = 0; i < 256; i++) dst[i] = 0;

	if (GetVL(0) != 0) return 1;

	// 1. Scalar fallback path (must work on every CPU including Cortex-A53).
	NestedSVE(src, dst, 0, 0);
	for (int i = 0; i < 8; i++) {
		if (dst[i] != src[i]) return 10 + i;
	}
	for (int i = 8; i < 256; i++) {
		if (dst[i] != 0) return 30;
	}

	// 2. SVE1-only path (must work on A64FX without SVE2 and on max).
	if (%d) {
		uint64_t vl = GetVL(1);
		if (vl < 16 || vl > 256) return 40;
		for (int i = 0; i < 256; i++) dst[i] = 0;
		NestedSVE(src, dst, 1, 0);
		for (uint64_t i = 0; i < vl; i++) {
			uint8_t want = (uint8_t)(src[i] ^ src[vl + i] ^ src[2 * vl + i]);
			if (dst[i] != want) return 50;
		}
		for (uint64_t i = vl; i < 256; i++) {
			if (dst[i] != 0) return 51;
		}
	}

	// 3. SVE2 path (must work on max; verifies Z0/Z1/Z2/P0 handoff across tiers).
	if (%d) {
		uint64_t vl = GetVL(1);
		if (vl < 16 || vl > 256) return 60;
		for (int i = 0; i < 256; i++) dst[i] = 0;
		NestedSVE(src, dst, 1, 1);
		for (uint64_t i = 0; i < vl; i++) {
			// ZBCAX Z2.D, Z0.D, Z1.D, Z1.D -> Z1 ^ (Z0 & ~Z2)
			uint8_t want = (uint8_t)(src[vl + i] ^ (src[i] & (uint8_t)(~src[2 * vl + i])));
			if (dst[i] != want) return 70;
		}
		for (uint64_t i = vl; i < 256; i++) {
			if (dst[i] != 0) return 71;
		}
	}
	return 0;
}
`, expectSVE, expectSVE2)

	for _, tc := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			obj := filepath.Join(dir, "nested.o")
			compile := exec.Command(llc, "-mtriple="+triple, tc.oFlag, "-filetype=obj", "-o", obj, "-")
			compile.Stdin = strings.NewReader(tc.inIR)
			if out, err := compile.CombinedOutput(); err != nil {
				t.Fatalf("llc %s obj failed: %v\n%s", tc.oFlag, err, out)
			}
			entry := filepath.Join(dir, "entry.s")
			if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: bl main; mov x8, #93; svc #0\n.section .note.GNU-stack,\"\",@progbits\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cfile := filepath.Join(dir, "harness.c")
			if err := os.WriteFile(cfile, []byte(harness), 0600); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(dir, "nested")
			link := exec.Command(clang, "-target", triple, tc.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
				"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
			if out, err := link.CombinedOutput(); err != nil {
				t.Fatalf("clang %s link failed: %v\n%s", tc.oFlag, err, out)
			}
			var runCmd *exec.Cmd
			if runner == "" {
				runCmd = exec.Command(exe)
			} else {
				runCmd = exec.Command(runner, exe)
			}
			if out, err := runCmd.CombinedOutput(); err != nil {
				t.Fatalf("arm64 NestedSVE (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// TestR31SyntheticLabelCollision verifies that source labels colliding with
// internal synthetic block names (__feat_split_1, anon_1, p9_pc_0, or their
// LLVMBlockName sanitizations such as __feat.split.1 / anon.1) never hijack
// branch targets across arm64, amd64, 386, and arm.
func TestR31SyntheticLabelCollision(t *testing.T) {
	t.Run("arm64_feat_split_and_anon_labels", func(t *testing.T) {
		const triple = "aarch64-unknown-linux-gnu"
		const goSrc = `package splitlbl

func p256Mul()
func WithFeatSplit(flag uint64) uint64
func WithAnonLabel(flag uint64) uint64
func WithSafeLabel(flag uint64) uint64
`
		const asmSrc = `TEXT ·WithFeatSplit(SB),4,$0-16
	CBZ R0, __feat_split_1
	BL ·p256Mul(SB)
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	PCNTP P0.B, P0, R0
	RET
__feat_split_1:
	MOVD $37, R0
	RET

TEXT ·WithAnonLabel(SB),4,$0-16
	CBZ R0, anon_1
	BL ·p256Mul(SB)
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	PCNTP P0.B, P0, R0
	RET
anon_1:
	MOVD $37, R0
	RET

TEXT ·WithSafeLabel(SB),4,$0-16
	CBZ R0, safe_target
	BL ·p256Mul(SB)
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	PCNTP P0.B, P0, R0
	RET
safe_target:
	MOVD $37, R0
	RET
`
		ir := translateR31GoModule(t, "splitlbl", goSrc, asmSrc, "arm64", triple)
		for _, fn := range []string{"WithFeatSplit", "WithAnonLabel", "WithSafeLabel"} {
			body := extractLLVMFuncBody(t, ir, fn)
			if strings.Contains(body, "<vscale") {
				t.Fatalf("outer @%s must not allocate scalable vectors:\n%s", fn, body)
			}
			if !strings.Contains(body, "store i64 37, ptr %reg_R0") {
				t.Fatalf("outer @%s lost user scalar target storing 37:\n%s", fn, body)
			}
		}
		verifyLLVMWithTargetLLC(t, ir, triple)
		verifyLLVMWithTargetLLC(t, runOptO2(t, ir), triple)
	})

	t.Run("x86_and_arm_anon_and_pc_labels", func(t *testing.T) {
		const x86Src = `TEXT ·X86Anon(SB),4,$0-16
	CMPQ DI, $0
	JE anon_1
	JMP 2(PC)
	MOVQ $99, AX
	RET
anon_1:
	MOVQ $37, AX
	RET
p9_pc_0:
	MOVQ $41, AX
	RET
`
		xf, err := Parse(ArchAMD64, x86Src)
		if err != nil {
			t.Fatal(err)
		}
		xir, err := Translate(xf, Options{
			Goarch:       "amd64",
			TargetTriple: "x86_64-unknown-linux-gnu",
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			Sigs: map[string]FuncSig{
				"X86Anon": {Name: "X86Anon", Args: []LLVMType{I64}, Ret: I64},
			},
		})
		if err != nil {
			t.Fatalf("Translate(X86Anon): %v", err)
		}
		verifyLLVMWithTargetLLC(t, xir, "x86_64-unknown-linux-gnu")

		const armSrc = `TEXT ·ARMAnon(SB),4,$0-8
	CMP $0, R0
	BEQ anon_1
	MOVW $99, R0
	RET
anon_1:
	MOVW $37, R0
	RET
`
		af, err := Parse(ArchARM, armSrc)
		if err != nil {
			t.Fatal(err)
		}
		air, err := Translate(af, Options{
			Goarch:       "arm",
			TargetTriple: "armv7-unknown-linux-gnueabihf",
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			Sigs: map[string]FuncSig{
				"ARMAnon": {Name: "ARMAnon", Args: []LLVMType{I32}, Ret: I32},
			},
		})
		if err != nil {
			t.Fatalf("Translate(ARMAnon): %v", err)
		}
		verifyLLVMWithTargetLLC(t, air, "armv7-unknown-linux-gnueabihf")
	})
}

// TestCrossArchARM64SyntheticLabelCollision verifies label-rename invariance
// under real QEMU execution on cortex-a53, a64fx, and max at both -O0 and -O2:
// renaming __feat_split_1 or anon_1 to safe_target must yield identical return
// values (37 on the scalar path; VL on the SVE path after BL p256Mul).
func TestCrossArchARM64SyntheticLabelCollision(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package splitlbl

func p256Mul()
func WithFeatSplit(flag uint64) uint64
func WithAnonLabel(flag uint64) uint64
func WithSafeLabel(flag uint64) uint64
`
	const asmSrc = `TEXT ·WithFeatSplit(SB),4,$0-16
	CBZ R0, __feat_split_1
	BL ·p256Mul(SB)
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	PCNTP P0.B, P0, R0
	RET
__feat_split_1:
	MOVD $37, R0
	RET

TEXT ·WithAnonLabel(SB),4,$0-16
	CBZ R0, anon_1
	BL ·p256Mul(SB)
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	PCNTP P0.B, P0, R0
	RET
anon_1:
	MOVD $37, R0
	RET

TEXT ·WithSafeLabel(SB),4,$0-16
	CBZ R0, safe_target
	BL ·p256Mul(SB)
	MOVD $256, R5
	PWHILELO R5, ZR, P0.B
	PCNTP P0.B, P0, R0
	RET
safe_target:
	MOVD $37, R0
	RET
`
	ir := translateR31GoModule(t, "splitlbl", goSrc, asmSrc, "arm64", triple)

	llc, clang := requireLlcAndClang(t)
	runner := os.Getenv("PLAN9ASM_TEST_ARM64_QEMU")
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != "arm64") {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = "qemu-aarch64"
	}
	lld := requireLLVM22Tool(t, "ld.lld")

	expectSVE := 0
	if os.Getenv("PLAN9ASM_TEST_EXPECT_SVE") == "1" {
		expectSVE = 1
	}

	harness := fmt.Sprintf(`
#include <stdint.h>
static volatile uint64_t mul_calls = 0;
void p256Mul(void) { mul_calls++; }

extern uint64_t WithFeatSplit(uint64_t flag);
extern uint64_t WithAnonLabel(uint64_t flag);
extern uint64_t WithSafeLabel(uint64_t flag);

int main(void) {
	// Scalar branch (flag == 0): renaming the label must yield identical 37
	// and never invoke p256Mul or any SVE instruction.
	uint64_t a = WithFeatSplit(0);
	uint64_t b = WithAnonLabel(0);
	uint64_t c = WithSafeLabel(0);
	if (a != 37 || b != 37 || c != 37) return 10;
	if (mul_calls != 0) return 11;

	if (%d) {
		uint64_t sa = WithFeatSplit(1);
		uint64_t sb = WithAnonLabel(1);
		uint64_t sc = WithSafeLabel(1);
		if (sa < 16 || sa != sc || sb != sc) return 20;
		if (mul_calls != 3) return 21;
	}
	return 0;
}
`, expectSVE)

	for _, tc := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", runOptO2(t, ir), "-O2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			obj := filepath.Join(dir, "splitlbl.o")
			compile := exec.Command(llc, "-mtriple="+triple, tc.oFlag, "-filetype=obj", "-o", obj, "-")
			compile.Stdin = strings.NewReader(tc.inIR)
			if out, err := compile.CombinedOutput(); err != nil {
				t.Fatalf("llc %s obj failed: %v\n%s", tc.oFlag, err, out)
			}
			entry := filepath.Join(dir, "entry.s")
			if err := os.WriteFile(entry, []byte(".text\n.globl _start\n_start: bl main; mov x8, #93; svc #0\n.section .note.GNU-stack,\"\",@progbits\n"), 0600); err != nil {
				t.Fatal(err)
			}
			cfile := filepath.Join(dir, "harness.c")
			if err := os.WriteFile(cfile, []byte(harness), 0600); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(dir, "splitlbl")
			link := exec.Command(clang, "-target", triple, tc.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
				"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, "-o", exe)
			if out, err := link.CombinedOutput(); err != nil {
				t.Fatalf("clang %s link failed: %v\n%s", tc.oFlag, err, out)
			}
			var runCmd *exec.Cmd
			if runner == "" {
				runCmd = exec.Command(exe)
			} else {
				runCmd = exec.Command(runner, exe)
			}
			if out, err := runCmd.CombinedOutput(); err != nil {
				t.Fatalf("arm64 SyntheticLabelCollision (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}
