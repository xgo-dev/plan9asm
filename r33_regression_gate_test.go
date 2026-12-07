package plan9asm

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/arm64"
)

// TestR33ARM64ADRCanonicalEquality verifies that:
//   - Every local-label / PC-relative ARM64 ADR or ADRP form (consecutive label
//     aliases, distinct label equality, unreachable literal-pool labels with or
//     without SVE, page checks, and cross-helper label addresses) is explicitly
//     rejected with ErrProbeNeedsContext instead of silently miscomputing via
//     LLVM blockaddress;
//   - Consecutive source labels (synonym: followed by join:) merge onto one
//     LLVM basic block in both pure-scalar and conditional-SVE functions;
//   - Global (SB) symbol ADR / ADRP across outer, +sve carrier, and +sve2
//     helpers emit zero blockaddress constants and pass opt -O2 + llc.
func TestR33ARM64ADRCanonicalEquality(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33adr

func F(a uint64) uint64
`
	rejected := []struct {
		name string
		asm  string
	}{
		{
			name: "aliases_with_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR synonym, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
synonym:
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "aliases_plain_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR synonym, R5
	CBZ R0, join
	ADD $1, R2, R2
synonym:
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "different_labels_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR left, R5
	ADR right, R6
	CMP R5, R6
	CSET EQ, R1
	CBZ R0, left
right:
	ADD $1, R0, R0
	B done
left:
	SUB $1, R0, R0
done:
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "dead_aligned_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR datum, R5
	AND $3, R5, R1
	MOVD R1, ret+8(FP)
	RET
datum:
	WORD $0xd503201f
	RET
`,
		},
		{
			name: "dead_page_adrp_scalar",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADRP datum, R5
	CMP $0, R5
	CSET NE, R1
	MOVD R1, ret+8(FP)
	RET
datum:
	WORD $0xd503201f
	RET
`,
		},
		{
			name: "dead_aligned_with_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	ADR datum, R5
	CBZ R0, join
	PWHILELO R0, ZR, P0.B
join:
	AND $3, R5, R1
	MOVD R1, ret+8(FP)
	RET
datum:
	WORD $0xd503201f
	RET
`,
		},
		{
			name: "addrcheck_across_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR join, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADR join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
		{
			name: "page_adrp_across_sve",
			asm: `TEXT ·F(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADRP join, R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
join:
	ADRP join, R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`,
		},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, err := translateR31GoModuleErr(t, "r33adr", goSrc, tc.asm, "arm64", triple)
			if !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("%s: TranslateGoModule err = %v, want ErrProbeNeedsContext", tc.name, err)
			}
		})
	}

	const okGoSrc = `package r33ok

func AliasPlain(a uint64) uint64
func AliasSVE(a uint64) uint64
func MovdSBExpr(a uint64) uint64
func SymMultiTierExt(a uint64) uint64
`
	const okAsmSrc = `DATA ·symtbl+0(SB)/8, $0x0123456789abcdef
DATA ·symtbl+8(SB)/8, $0xfedcba9876543210
GLOBL ·symtbl(SB), 24, $8200

TEXT ·AliasPlain(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $10, R1
	CBZ R0, join
	MOVD $20, R1
	B synonym
synonym:
join:
	ADD $5, R1, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AliasSVE(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	MOVD $10, R1
	CBZ R0, join
	TBZ $1, R0, alt
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADD $20, R2, R1
	B synonym
alt:
	MOVD $20, R1
synonym:
join:
	ADD $5, R1, R1
	MOVD R1, ret+8(FP)
	RET

// Go-native static-base addressing with constant-expression offsets:
// accepted by Go's cmd/asm and linked against @symtbl with zero bogus externs.
TEXT ·MovdSBExpr(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $·symtbl(SB), R4
	MOVD $·symtbl+(4+4)(SB), R5
	MOVD $·symtbl+4*2(SB), R6
	MOVD $·symtbl-(2+6)(SB), R7
	MOVD $·symtbl+(1<<12)(SB), R8
	MOVD ·symtbl+(4+4)(SB), R9
	SUB R4, R5, R1
	ADD R6, R1, R1
	SUB R4, R1, R1
	ADD R7, R1, R1
	SUB R4, R1, R1
	ADD R8, R1, R1
	SUB R4, R1, R1
	EOR R9, R1, R1
	MOVD R1, ret+8(FP)
	RET

// plan9asm translator extension: ADR with (SB) symbol (Go cmd/asm uses MOVD $sym(SB)).
TEXT ·SymMultiTierExt(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR ·symtbl+(4+4)(SB), R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR ·symtbl+4*2(SB), R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r33ok", okGoSrc, okAsmSrc, "arm64", triple)
	if strings.Contains(ir, "blockaddress(") {
		t.Fatalf("unexpected blockaddress in ARM64 IR:\n%s", ir)
	}
	for _, bogus := range []string{`symtbl+(4+4)`, `symtbl+4*2`, `symtbl-(2+6)`, `symtbl+(1<<12)`} {
		if strings.Contains(ir, bogus) {
			t.Fatalf("found unparsed SB offset expression symbol %q in IR:\n%s", bogus, ir)
		}
	}
	for _, fn := range []string{"AliasPlain", "AliasSVE"} {
		body := extractLLVMFuncBody(t, ir, fn)
		if strings.Contains(body, "_join:") {
			t.Fatalf("@%s did not merge consecutive labels synonym:/join: into a single LLVM block:\n%s", fn, body)
		}
		if !strings.Contains(body, "_synonym:") {
			t.Fatalf("@%s missing merged synonym block label:\n%s", fn, body)
		}
	}
	verifyLLVMWithTargetLLC(t, ir, triple)
	verifyLLVMWithTargetLLC(t, runOptO2(t, ir), triple)

	// Verify final ld.lld link resolves all SB constant-expression relocations
	// cleanly with zero undefined external symbols (catching symtbl+(4+4) / +4*2).
	// Invoke via clang -target <triple> --ld-path=<lld> so MSYS2 Windows lld
	// (built with LLD_DEFAULT_LD_LLD_IS_MINGW=ON) receives -m aarch64linux.
	if llc, clang, lld := findLLVM22Tool("llc"), findLLVM22Tool("clang"), findLLVM22Tool("ld.lld"); llc != "" && clang != "" && lld != "" {
		dir := t.TempDir()
		obj := filepath.Join(dir, "sbexpr.o")
		compile := exec.Command(llc, "-mtriple="+triple, "-O2", "-filetype=obj", "-o", obj, "-")
		compile.Stdin = strings.NewReader(runOptO2(t, ir))
		if out, err := compile.CombinedOutput(); err != nil {
			t.Fatalf("llc obj failed: %v\n%s", err, out)
		}
		exe := filepath.Join(dir, "sbexpr.elf")
		link := exec.Command(clang, "-target", triple, "-nostdlib", "-static", "--ld-path="+lld, "-Wl,-e,MovdSBExpr", "-o", exe, obj)
		if out, err := link.CombinedOutput(); err != nil {
			t.Fatalf("ld.lld final link failed (unresolved SB offset symbol?): %v\n%s", err, out)
		}
	}

	// Documented support boundary: intra-function BL to a local label or n(PC)
	// is rejected cleanly rather than silently miscompiled.
	for _, localBL := range []struct {
		name string
		asm  string
	}{
		{
			name: "local_BL_second_alias",
			asm: `TEXT ·F(SB),4,$0-16
	BL second
	MOVD R1, ret+8(FP)
	RET
first:
second:
	MOVD $37, R1
	B (R30)
`,
		},
		{
			name: "local_BL_pc_offset",
			asm: `TEXT ·F(SB),4,$0-16
	BL 3(PC)
	MOVD R1, ret+8(FP)
	RET
first:
second:
	MOVD $37, R1
	B (R30)
`,
		},
	} {
		t.Run("boundary_"+localBL.name, func(t *testing.T) {
			if _, err := translateR31GoModuleErr(t, "r33bl", goSrc, localBL.asm, "arm64", triple); err == nil {
				t.Fatalf("%s unexpectedly succeeded; intra-function local BL must be rejected", localBL.name)
			}
		})
	}

	// Cross-arch (SB) constant-expression offsets must also avoid bogus externs.
	for _, tc := range []struct {
		name   string
		goarch string
		triple string
		asm    string
	}{
		{
			name:   "amd64_sb_expr_and_indexed",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asm: `DATA ·symtbl+0(SB)/8, $1
DATA ·symtbl+8(SB)/8, $2
GLOBL ·symtbl(SB), 24, $64
TEXT ·F(SB),4,$0-16
	MOVQ a+0(FP), BX
	LEAQ ·symtbl+(4+4)(SB), AX
	MOVQ ·symtbl+4*2(SB), CX
	ADDQ ·symtbl+(4+4)(SB)(BX*8), CX
	ADDQ CX, AX
	MOVQ AX, ret+8(FP)
	RET
`,
		},
		{
			name:   "386_sb_expr",
			goarch: "386",
			triple: "i386-unknown-linux-gnu",
			asm: `DATA ·symtbl+0(SB)/4, $1
DATA ·symtbl+4(SB)/4, $2
GLOBL ·symtbl(SB), 24, $32
TEXT ·F(SB),4,$0-16
	LEAL ·symtbl+(2+2)(SB), AX
	ADDL ·symtbl+2*2(SB), AX
	MOVL AX, ret+8(FP)
	MOVL $0, ret+12(FP)
	RET
`,
		},
		{
			name:   "arm_sb_expr",
			goarch: "arm",
			triple: "armv7-unknown-linux-gnueabihf",
			asm: `DATA ·symtbl+0(SB)/4, $1
DATA ·symtbl+4(SB)/4, $2
GLOBL ·symtbl(SB), 24, $32
TEXT ·F(SB),4,$0-16
	MOVW $·symtbl+(2+2)(SB), R0
	MOVW $·symtbl+2*2(SB), R1
	SUB R0, R1, R2
	MOVW R2, ret+8(FP)
	MOVW $0, ret+12(FP)
	RET
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xir := translateR31GoModule(t, "r33sb", goSrc, tc.asm, tc.goarch, tc.triple)
			for _, bogus := range []string{`symtbl+(4+4)`, `symtbl+4*2`, `symtbl+(2+2)`, `symtbl+2*2`} {
				if strings.Contains(xir, bogus) {
					t.Fatalf("%s emitted unparsed SB offset symbol %q:\n%s", tc.name, bogus, xir)
				}
			}
			verifyLLVMWithTargetLLC(t, xir, tc.triple)
		})
	}
}

// TestCrossArchARM64ADRCanonicalEquality verifies end-to-end LLVM compile,
// ld.lld final link, and QEMU execution at -O0 and -O2 across cortex-a53,
// a64fx, and max for:
//   - Go-native static-base addressing (MOVD $sym(SB) and constant-expression
//     offsets +(4+4), +4*2, -(2+6), +(1<<12), plus direct load MOVD sym+(4+4)(SB)),
//     checked against Go's cmd/asm acceptance and final ld.lld link resolution;
//   - plan9asm translator extension for global (SB) symbol ADR / ADRP across
//     outer, +sve carrier, and +sve2 helpers;
//   - Consecutive source labels (synonym: / join:) merged onto a single block;
//   - EarlyReturn (early.s) returning 36 (scalar), 37 (SVE1), and 38 (SVE2).
func TestCrossArchARM64ADRCanonicalEquality(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33ok

func MovdBase(a uint64) uint64
func MovdAddParenOff(a uint64) uint64
func MovdMulOff(a uint64) uint64
func MovdSubParenOff(a uint64) uint64
func MovdShiftOff(a uint64) uint64
func MovdLoadExpr(a uint64) uint64
func SymAddrCheckExt(a uint64) uint64
func SymAddrValExt(a uint64) uint64
func SymPageValExt(a uint64) uint64
func AliasSVE(a uint64) uint64
func EarlyReturn(a uint64) uint64
`
	const goNativeAsm = `DATA ·symtbl+0(SB)/8, $0x0123456789abcdef
DATA ·symtbl+8(SB)/8, $0xfedcba9876543210
GLOBL ·symtbl(SB), 24, $8200

TEXT ·MovdAddParenOff(SB),4,$0-16
	MOVD $·symtbl+(4+4)(SB), R5
	MOVD $·symtbl(SB), R4
	SUB R4, R5, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·MovdMulOff(SB),4,$0-16
	MOVD $·symtbl+4*2(SB), R5
	MOVD $·symtbl(SB), R4
	SUB R4, R5, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·MovdSubParenOff(SB),4,$0-16
	MOVD $·symtbl-(2+6)(SB), R5
	MOVD $·symtbl(SB), R4
	SUB R4, R5, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·MovdShiftOff(SB),4,$0-16
	MOVD $·symtbl+(1<<12)(SB), R5
	MOVD $·symtbl(SB), R4
	SUB R4, R5, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·MovdLoadExpr(SB),4,$0-16
	MOVD ·symtbl+(4+4)(SB), R1
	MOVD R1, ret+8(FP)
	RET
`
	const extAndMiscAsm = `
TEXT ·MovdBase(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	MOVD $·symtbl(SB), R1
	MOVD R1, ret+8(FP)
	RET

// plan9asm translator extensions: global (SB) ADR/ADRP across tiers.
TEXT ·SymAddrCheckExt(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	ADR ·symtbl+(4+4)(SB), R5
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR ·symtbl+4*2(SB), R6
	CMP R5, R6
	CSET EQ, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·SymAddrValExt(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADR ·symtbl(SB), R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·SymPageValExt(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, join
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, join
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
join:
	ADRP ·symtbl+(1<<12)(SB), R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·AliasSVE(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	MOVD $10, R1
	CBZ R0, join
	TBZ $1, R0, alt
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	ADD $20, R2, R1
	B synonym
alt:
	MOVD $20, R1
synonym:
join:
	ADD $5, R1, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·EarlyReturn(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	CBZ R0, base
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	TBZ $1, R0, one
	ZBCAX Z0.D, Z0.D, Z1.D, Z1.D
	MOVD $38, R1
	MOVD R1, ret+8(FP)
	RET
one:
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
base:
	MOVD $36, R1
	MOVD R1, ret+8(FP)
	RET
`
	// Verify Go's native arm64 assembler accepts the Go-native MOVD $sym+expr(SB)
	// portion verbatim (unlike the plan9asm ADR/ADRP sym(SB) extension).
	if goExe, err := exec.LookPath("go"); err == nil {
		asmDir := t.TempDir()
		asmPath := filepath.Join(asmDir, "native_movd.s")
		objPath := filepath.Join(asmDir, "native_movd.o")
		if err := os.WriteFile(asmPath, []byte(goNativeAsm), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(goExe, "tool", "asm", "-p", "r33ok", "-o", objPath, asmPath)
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go tool asm rejected Go-native MOVD SB expression source: %v\n%s", err, out)
		}
	}

	ir := translateR31GoModule(t, "r33ok", goSrc, goNativeAsm+extAndMiscAsm, "arm64", triple)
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
extern uint64_t MovdBase(uint64_t);
extern uint64_t MovdAddParenOff(uint64_t);
extern uint64_t MovdMulOff(uint64_t);
extern uint64_t MovdSubParenOff(uint64_t);
extern uint64_t MovdShiftOff(uint64_t);
extern uint64_t MovdLoadExpr(uint64_t);
extern uint64_t SymAddrCheckExt(uint64_t);
extern uint64_t SymAddrValExt(uint64_t);
extern uint64_t SymPageValExt(uint64_t);
extern uint64_t AliasSVE(uint64_t);
extern uint64_t EarlyReturn(uint64_t);

int main(void) {
	uint64_t b0 = MovdBase(0);
	if (b0 == 0) return 1;
	if (*(const uint64_t *)b0 != 0x0123456789abcdefULL) return 2;
	if (MovdAddParenOff(0) != 8ULL) return 3;
	if (MovdMulOff(0) != 8ULL) return 4;
	if (MovdSubParenOff(0) != (uint64_t)(-8LL)) return 5;
	if (MovdShiftOff(0) != 4096ULL) return 6;
	if (MovdLoadExpr(0) != 0xfedcba9876543210ULL) return 7;

	if (SymAddrCheckExt(0) != 1) return 8;
	uint64_t a0 = SymAddrValExt(0);
	uint64_t p0 = SymPageValExt(0);
	if (a0 != b0 || p0 == 0) return 9;
	if (((a0 + 4096ULL) & ~4095ULL) != p0) return 10;
	if (AliasSVE(0) != 15) return 11;
	if (AliasSVE(1) != 25) return 12;
	if (EarlyReturn(0) != 36) return 13;

	if (%d) {
		if (MovdBase(1) != b0) return 20;
		if (SymAddrCheckExt(1) != 1) return 21;
		if (SymAddrValExt(1) != b0) return 22;
		if (SymPageValExt(1) != p0) return 23;
		if (AliasSVE(3) != 33) return 24;
		if (EarlyReturn(1) != 37) return 25;
	}
	if (%d) {
		if (MovdBase(3) != b0) return 30;
		if (SymAddrCheckExt(3) != 1) return 31;
		if (SymAddrValExt(3) != b0) return 32;
		if (SymPageValExt(3) != p0) return 33;
		if (EarlyReturn(3) != 38) return 34;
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
			obj := filepath.Join(dir, "adreq.o")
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
			exe := filepath.Join(dir, "adreq")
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
				t.Fatalf("arm64 ADRCanonicalEquality (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// TestR33ARM64BRKImmediateSVEAndResume verifies that WORD $0xd4200000 (raw BRK #0)
// or named BRK $0 immediately followed by SVE instructions (either directly or
// across a resume: label) translates cleanly through TranslateGoModule, retains
// the fallthrough CFG edge to the outlined SVE helper, and keeps +sve/addvl out
// of the outer function prologue before brk #0.
func TestR33ARM64BRKImmediateSVEAndResume(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33brk

func RawNext(a uint64) uint64
func NameNext(a uint64) uint64
func RawLabel(a uint64) uint64
`
	const asmSrc = `TEXT ·RawNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·NameNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	BRK $0
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·RawLabel(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
resume:
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
`
	f, err := Parse(ArchARM64, asmSrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range f.Funcs {
		if got := arm64.AlwaysExecutedFeatures(fn); got != "" {
			t.Fatalf("AlwaysExecutedFeatures(%s) = %q, want empty", fn.Sym, got)
		}
	}

	ir := translateR31GoModule(t, "r33brk", goSrc, asmSrc, "arm64", triple)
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
			for _, fn := range []string{"RawNext", "NameNext", "RawLabel"} {
				outerAsm := extractASMFunc(string(asmOut), fn)
				if !strings.Contains(outerAsm, "brk\t#0") && !strings.Contains(outerAsm, "brk #0") {
					t.Fatalf("outer %s (%s) missing brk #0:\n%s", fn, tc.name, outerAsm)
				}
				for _, forbidden := range []string{"addvl", "addpl", "whilelo", "cntp"} {
					if strings.Contains(outerAsm, forbidden) {
						t.Fatalf("outer %s (%s) leaked SVE instruction %q before brk #0:\n%s", fn, tc.name, forbidden, outerAsm)
					}
				}
			}
		})
	}
}

// TestCrossArchARM64BRKResumeExecution verifies BRK immediately before SVE
// under QEMU at -O0 and -O2 across all three ARM64 CPU tiers:
//   - On cortex-a53 (baseline): SIGTRAP is delivered BEFORE any SVE instruction
//     (never SIGILL);
//   - On a64fx and max (PLAN9ASM_TEST_EXPECT_SVE=1): a SA_SIGINFO SIGTRAP
//     handler advances uc_mcontext.pc past the 4-byte brk #0 instruction,
//     resumes into the outlined SVE helper, and verifies SIGTRAP count == 1
//     and return value == 37 for RawNext, NameNext, and RawLabel.
func TestCrossArchARM64BRKResumeExecution(t *testing.T) {
	const triple = "aarch64-unknown-linux-gnu"
	const goSrc = `package r33brk

func RawNext(a uint64) uint64
func NameNext(a uint64) uint64
func RawLabel(a uint64) uint64
`
	const asmSrc = `TEXT ·RawNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·NameNext(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	BRK $0
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET

TEXT ·RawLabel(SB),4,$0-16
	MOVD a+0(FP), R0
	MOVD $8, R3
	WORD $0xd4200000
resume:
	MOVD $8, R3
	PWHILELO R3, ZR, P0.B
	PCNTP P0.B, P0, R2
	MOVD $37, R1
	MOVD R1, ret+8(FP)
	RET
`
	ir := translateR31GoModule(t, "r33brk", goSrc, asmSrc, "arm64", triple)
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
extern uint64_t RawNext(uint64_t);
extern uint64_t NameNext(uint64_t);
extern uint64_t RawLabel(uint64_t);

struct k_sigaction {
	void (*sa_sigaction)(int, void *, void *);
	uint64_t sa_flags;
	void (*sa_restorer)(void);
	uint64_t sa_mask;
};

static volatile uint64_t trap_count = 0;

static void sys_exit(int code) {
	register int64_t x0 __asm__("x0") = code;
	register int64_t x8 __asm__("x8") = 93;
	__asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
	for (;;) {}
}

static void on_sigill(int sig, void *info, void *uctx) {
	(void)sig; (void)info; (void)uctx;
	sys_exit(44);
}

static void on_sigtrap_exit(int sig, void *info, void *uctx) {
	(void)sig; (void)info; (void)uctx;
	sys_exit(0);
}

static void on_sigtrap_resume(int sig, void *info, void *uctx) {
	(void)sig; (void)info;
	trap_count++;
	// On Linux AArch64, offsetof(ucontext_t, uc_mcontext.pc) == 440.
	uint64_t *pc = (uint64_t *)((uint8_t *)uctx + 440);
	*pc += 4;
}

static int install_handler(int sig, void (*fn)(int, void *, void *)) {
	struct k_sigaction act;
	act.sa_sigaction = fn;
	act.sa_flags = 4; // SA_SIGINFO
	act.sa_restorer = 0;
	act.sa_mask = 0;
	register int64_t x0 __asm__("x0") = sig;
	register int64_t x1 __asm__("x1") = (int64_t)(uintptr_t)&act;
	register int64_t x2 __asm__("x2") = 0;
	register int64_t x3 __asm__("x3") = 8;
	register int64_t x8 __asm__("x8") = 134; // SYS_rt_sigaction
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
	return (int)x0;
}

int main(void) {
	if (install_handler(4, on_sigill) != 0) return 91;
	if (!%d) {
		// On baseline CPU (no SVE): verify SIGTRAP arrives before any SVE instruction.
		if (install_handler(5, on_sigtrap_exit) != 0) return 92;
		(void)RawNext(1);
		return 99;
	}
	if (install_handler(5, on_sigtrap_resume) != 0) return 93;

	trap_count = 0;
	if (RawNext(1) != 37 || trap_count != 1) return 10;

	trap_count = 0;
	if (NameNext(1) != 37 || trap_count != 1) return 11;

	trap_count = 0;
	if (RawLabel(1) != 37 || trap_count != 1) return 12;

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
			obj := filepath.Join(dir, "brkresume.o")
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
			exe := filepath.Join(dir, "brkresume")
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
				t.Fatalf("arm64 BRKResumeExecution (%s) failed: %v\n%s", tc.name, err, out)
			}
		})
	}
}
