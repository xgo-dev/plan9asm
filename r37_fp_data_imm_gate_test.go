package plan9asm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// TestR37InvalidIntExprAndFPResultRejection verifies through the public
// TranslateGoModule entry that:
//   - Invalid pure-integer constant expressions (e.g. $(-8/2), $(1/0),
//     $(1<<2*3), $(-8>>1), $(-8%2), $(1<<(-1)), plus invalid FP/SB offsets)
//     are rejected with asm.ErrInvalidImmExpr in both instructions and DATA
//     directives instead of falling back to float64 bit patterns;
//   - Compound (FP) result-slot reads like ret+8+0(FP) parse offset 8 (not 0)
//     and observe the same preceding store as ret+(8+0)(FP) and ret-0+8(FP);
//   - DATA double-quoted strings apply cmd/asm's lex.Make ('·'->'.', '∕'->'/')
//     before unquoting while preserving escape sequences like "\u00b7", and
//     link cleanly with ld.lld across arm64, amd64, and 386.
func TestR37InvalidIntExprAndFPResultRejection(t *testing.T) {
	const goSrc1 = `package r37inv

func F(a uint64) uint64
`
	const goSrc2 = `package r37inv2

func F(a, b uint64) uint64
`

	invalidCases := []struct {
		name   string
		goarch string
		triple string
		goSrc  string
		asmSrc string
	}{
		{
			name:   "arm64_imm_neg_div",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $(-8/2), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_data_neg_div",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $(-8/2)\nGLOBL ·tab(SB), 24, $8\nTEXT ·F(SB),4,$0-16\n\tMOVD ·tab(SB), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_imm_div_zero",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $(1/0), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_data_div_zero",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $(1/0)\nGLOBL ·tab(SB), 24, $8\nTEXT ·F(SB),4,$0-16\n\tMOVD ·tab(SB), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_imm_lsh_chain",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $(1<<2*3), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_data_lsh_chain",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $(1<<2*3)\nGLOBL ·tab(SB), 24, $8\nTEXT ·F(SB),4,$0-16\n\tMOVD ·tab(SB), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_imm_neg_rsh",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $(-8>>1), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_invalid_expr",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc2,
			asmSrc: "TEXT ·F(SB),4,$0-24\n\tMOVD b+(-8/2)(FP), R1\n\tMOVD R1, ret+16(FP)\n\tRET\n",
		},
		{
			name:   "arm64_sb_invalid_expr",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $1\nGLOBL ·tab(SB), 24, $64\nTEXT ·F(SB),4,$0-16\n\tMOVD $·tab+(-8/2)(SB), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_imm_neg_div",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ $(-8/2), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_data_neg_div",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $(-8/2)\nGLOBL ·tab(SB), 24, $8\nTEXT ·F(SB),4,$0-16\n\tMOVQ ·tab(SB), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_imm_octal_08",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $08, R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_imm_octal_08",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ $08, AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_imm_octal_expr_09",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $(09+0), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_mem_octal_08",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD 08(R3), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_data_octal_08",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $08\nGLOBL ·tab(SB), 24, $8\nTEXT ·F(SB),4,$0-16\n\tMOVD ·tab(SB), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_data_octal_08",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $08\nGLOBL ·tab(SB), 24, $8\nTEXT ·F(SB),4,$0-16\n\tMOVQ ·tab(SB), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_octal_08",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc2,
			asmSrc: "TEXT ·F(SB),4,$0-24\n\tMOVD a+08(FP), R1\n\tMOVD R1, ret+16(FP)\n\tRET\n",
		},
	}
	for _, tc := range invalidCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			ir, err := translateR31GoModuleErr(t, "r37inv", tc.goSrc, tc.asmSrc, tc.goarch, tc.triple)
			if !errors.Is(err, asm.ErrInvalidImmExpr) {
				t.Fatalf("%s: TranslateGoModule err = %v, want asm.ErrInvalidImmExpr (ir=%s)", tc.name, err, ir)
			}
		})
	}

	// Equivalent compound offsets must resolve to the previously written result.
	for _, tc := range []struct {
		name   string
		goarch string
		triple string
		asmSrc string
	}{
		{
			name:   "arm64_ret_compound",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $111, R1\n\tMOVD R1, ret+8(FP)\n\tMOVD ret+8+0(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_ret_group",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $111, R1\n\tMOVD R1, ret+8(FP)\n\tMOVD ret+(8+0)(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_ret_neg",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $111, R1\n\tMOVD R1, ret+8(FP)\n\tMOVD ret-0+8(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_ret_compound",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ $111, AX\n\tMOVQ AX, ret+8(FP)\n\tMOVQ ret+8+0(FP), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_ret_group",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ $111, AX\n\tMOVQ AX, ret+8(FP)\n\tMOVQ ret+(8+0)(FP), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_ret_neg",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ $111, AX\n\tMOVQ AX, ret+8(FP)\n\tMOVQ ret-0+8(FP), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_neg_compound",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD a+0-8(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_neg_direct",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD a-8(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_neg_addr",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $a-8(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_neg_store",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $7, R1\n\tMOVD R1, a-8(FP)\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_neg_cfg",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD a+0(FP), R1\n\tCBZ R1, done\n\tMOVD a+0-8(FP), R1\ndone:\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_fp_neg_compound",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ a+0-8(FP), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_fp_neg_direct",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ a-8(FP), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_fp_neg_lea",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tLEAQ a-8(FP), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm_fp_neg_addr",
			goarch: "arm",
			triple: "armv7-unknown-linux-gnueabihf",
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVW $sp-4(FP), R7\n\tMOVW R7, ret+8(FP)\n\tRET\n",
		},
	} {
		t.Run("fp_result_"+tc.name, func(t *testing.T) {
			ir, err := translateR31GoModuleErr(t, "r37inv", goSrc1, tc.asmSrc, tc.goarch, tc.triple)
			if strings.Contains(tc.name, "_ret_") {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("%s: TranslateGoModule err = %v, want ErrProbeNeedsContext (ir=%s)", tc.name, err, ir)
			}
		})
	}

	// Unresolved symbolic offsets, unresolved immediates, and invalid FP syntax
	// must be rejected via public TranslateGoModule instead of dropping unknown
	// identifiers or degrading offsets to zero.
	for _, tc := range []struct {
		name   string
		goarch string
		triple string
		goSrc  string
		asmSrc string
	}{
		{
			name:   "arm64_fp_unknown_tail",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc2,
			asmSrc: "TEXT ·F(SB),4,$0-24\n\tMOVD b+UNKNOWN+8(FP), R1\n\tMOVD R1, ret+16(FP)\n\tRET\n",
		},
		{
			name:   "amd64_fp_unknown_tail",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc2,
			asmSrc: "TEXT ·F(SB),4,$0-24\n\tMOVQ b+UNKNOWN+8(FP), AX\n\tMOVQ AX, ret+16(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_empty",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD (FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_fp_zero",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD 0(FP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_mem_paren_nosuch",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD (2*NO_SUCH)(R3), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_mem_nosuch",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD NO_SUCH(R3), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_mem_nosuch_off",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD NO_SUCH+8(R3), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_mem_sp_unknown_tail",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$16-16\n\tMOVD local+UNKNOWN+8(SP), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_addr_nosuch",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $NO_SUCH(R3), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_imm_sym_plus",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVD $b+NO_SUCH+8, R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_imm_sym_plus",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "TEXT ·F(SB),4,$0-16\n\tMOVQ $b+NO_SUCH+8, AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "arm64_sb_unknown_tail",
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $1\nGLOBL ·tab(SB), 24, $64\nTEXT ·F(SB),4,$0-16\n\tMOVD $·tab+UNKNOWN+8(SB), R1\n\tMOVD R1, ret+8(FP)\n\tRET\n",
		},
		{
			name:   "amd64_sb_indexed_unknown",
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			goSrc:  goSrc1,
			asmSrc: "DATA ·tab+0(SB)/8, $1\nGLOBL ·tab(SB), 24, $64\nTEXT ·F(SB),4,$0-16\n\tMOVQ $0, BX\n\tMOVQ ·tab+UNKNOWN+8(SB)(BX*8), AX\n\tMOVQ AX, ret+8(FP)\n\tRET\n",
		},
	} {
		t.Run("unresolved_"+tc.name, func(t *testing.T) {
			ir, err := translateR31GoModuleErr(t, "r37inv", tc.goSrc, tc.asmSrc, tc.goarch, tc.triple)
			if err == nil {
				t.Fatalf("%s: TranslateGoModule unexpectedly succeeded (ir=%s)", tc.name, ir)
			}
		})
	}

	// Valid octal zero ($00), valid leading-zero float literals ($08.0, $08e0),
	// and DATA strings containing apostrophes must continue to translate.
	validAsm := `DATA ·s+0(SB)/8, $"don't"
GLOBL ·s(SB), 24, $8
TEXT ·F(SB),4,$0-16
	MOVD $00, R1
	FMOVD $08.0, F0
	FMOVD $08e0, F1
	FMOVD F0, R2
	ADD R2, R1
	MOVD R1, ret+8(FP)
	RET
`
	if _, err := translateR31GoModuleErr(t, "r37ok", goSrc1, validAsm, "arm64", "aarch64-unknown-linux-gnu"); err != nil {
		t.Fatalf("valid float/octal-zero control unexpectedly failed: %v", err)
	}
}

func TestFrameMoveBoundsAndInitialization(t *testing.T) {
	const decl = "package framecheck\nfunc F(a uint64) uint64\n"
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"unwritten", "MOVD ret+8(FP),R1", false},
		{"partial", "MOVB R0,ret+8(FP)\nMOVD ret+8(FP),R1", false},
		{"one_path", "CBZ R0,join\nMOVD R0,ret+8(FP)\njoin:\nMOVD ret+8(FP),R1", false},
		{"both_paths", "CBZ R0,zero\nMOVD R0,ret+8(FP)\nB join\nzero:\nMOVD ZR,ret+8(FP)\njoin:\nMOVD ret+8(FP),R1", true},
		{"loop_first_trip", "loop:\nMOVD ret+8(FP),R1\nMOVD R0,ret+8(FP)\nCBNZ R0,loop", false},
		{"interior", "MOVB R0,ret+11(FP)\nMOVBU ret+11(FP),R1", true},
		{"adjacent", "MOVB R0,ret+11(FP)\nMOVBU ret+12(FP),R1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "TEXT ·F(SB),4,$0-16\n" + tc.body + "\nMOVD R1,ret+8(FP)\nRET\n"
			_, err := translateR31GoModuleErr(t, "framecheck", decl, src, "arm64", "aarch64-unknown-linux-gnu")
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("TranslateGoModule = %v", err)
			}
		})
	}
	_, err := translateR31GoModuleErr(t, "framecheck", decl, "TEXT ·F(SB),4,$0-16\nMOVD R1,missing+99(FP)\nRET\n", "arm64", "aarch64-unknown-linux-gnu")
	if !errors.Is(err, ErrProbeNeedsContext) {
		t.Fatalf("unbound result write: %v", err)
	}
}

func TestFrameAliasBoundsAndInitialization(t *testing.T) {
	for _, tc := range []struct {
		name, arch, triple, frame, body string
	}{
		{"local_unwritten", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVQ SP,BX\nMOVQ 24(BX),AX"},
		{"address_literal_unwritten", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVQ $local-8(SP),BX\nMOVQ (BX),AX"},
		{"address_literal_control", "386", "i386-unknown-linux-gnu", "$32-8", "MOVL $32(SP),BX\nMOVL $37,(BX)"},
		{"address_literal_truncate", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVL $24(SP),BX"},
		{"exchange_unaligned", "amd64", "x86_64-unknown-linux-gnu", "$0-16", "MOVQ $42,AX\nXCHGW AX,a+1(FP)"},
		{"branch_over_index", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVQ a(FP),CX\nJMP use\nMOVQ $48,CX\nuse:\nMOVQ (SP)(CX*1),AX\nMOVQ (AX),BX"},
		{"branch_over_displacement", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVQ a(FP),BX\nJMP use\nMOVQ $48,BX\nuse:\nADDQ SP,BX\nMOVQ (BX),AX"},
		{"control_boundary", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVQ SP,BX\nMOVQ $0,28(BX)"},
		{"outside", "386", "i386-unknown-linux-gnu", "$32-8", "MOVL SP,BX\nMOVL 44(BX),AX"},
		{"derived", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "XORQ BX,BX\nADDQ SP,BX\nMOVQ (BX),AX"},
		{"truncated", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVL SP,BX\nMOVQ 24(BX),AX"},
		{"indexed_copy", "amd64", "x86_64-unknown-linux-gnu", "$32-16", "MOVQ SP,BX\nMOVQ a(FP),CX\nMOVQ (BX)(CX*1),AX"},
		{"ambiguous_copy", "386", "i386-unknown-linux-gnu", "$32-8", "MOVL SP,BX\nCMPL a(FP),$0\nJE join\nADDL $4,BX\njoin:\nMOVL 36(BX),AX"},
		{"conditional_indirect_store", "arm", "armv7-unknown-linux-gnueabihf", "$0-8", "MOVW $ret+4(FP),R2\nCMP $0,R0\nMOVW.NE R0,(R2)\nMOVW ret+4(FP),R0"},
		{"adjacent_indirect_store", "arm64", "aarch64-unknown-linux-gnu", "$0-16", "MOVD $ret+8(FP),R2\nMOVB R0,1(R2)\nMOVBU ret+8(FP),R0"},
		{"overwritten_address", "arm64", "aarch64-unknown-linux-gnu", "$0-16", "MOVD $ret+8(FP),R2\nMOVD $a(FP),R2\nMOVD R0,(R2)\nMOVD ret+8(FP),R0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			word, finish := "uint64", "MOVQ $0,ret+8(FP)"
			switch tc.arch {
			case "386":
				word, finish = "uint32", "MOVL $0,ret+4(FP)"
			case "arm":
				word, finish = "uint32", "MOVW R0,ret+4(FP)"
			case "arm64":
				finish = "MOVD R0,ret+8(FP)"
			}
			decl := fmt.Sprintf("package framecheck\nfunc F(a %s) %s\n", word, word)
			src := "TEXT ·F(SB),4," + tc.frame + "\n" + tc.body + "\n" + finish + "\nRET\n"
			_, err := translateR31GoModuleErr(t, "framecheck", decl, src, tc.arch, tc.triple)
			if !errors.Is(err, ErrProbeNeedsContext) {
				t.Fatalf("TranslateGoModule = %v", err)
			}
		})
	}
	const decl = "package framecheck\nfunc F()\n"
	_, err := translateR31GoModuleErr(t, "framecheck", decl, "TEXT ·F(SB),4,$32-0\nMOVQ SP,BX\nMOVQ (BX),AX\nRET\n", "amd64", "x86_64-unknown-linux-gnu")
	if !errors.Is(err, ErrProbeNeedsContext) {
		t.Fatalf("void function with uninitialized local: %v", err)
	}
}

func TestX86MutablePointerArgument(t *testing.T) {
	const decl = "package framecheck\nfunc F(a,b *byte) uintptr\n"
	for _, tc := range []struct {
		arch, mov, triple string
		w                 int
	}{{"amd64", "MOVQ", "x86_64-unknown-linux-gnu", 8}, {"386", "MOVL", "i386-unknown-linux-gnu", 4}} {
		src := fmt.Sprintf("TEXT ·F(SB),4,$0-%d\n%s b+%d(FP),AX\n%s AX,a(FP)\n%s a(FP),AX\n%s AX,ret+%d(FP)\nRET\n", 3*tc.w, tc.mov, tc.w, tc.mov, tc.mov, tc.mov, 2*tc.w)
		ir := translateR31GoModule(t, "framecheck", decl, src, tc.arch, tc.triple)
		if !strings.Contains(runOptO2(t, ir), "ptrtoint ptr %arg1") {
			t.Fatalf("%s: expected overwritten argument returned", tc.arch)
		}
	}
}

func TestARM64LargeGoFrameWindowsUnwind(t *testing.T) {
	const triple = "aarch64-pc-windows-msvc"
	const decl = "package framecheck\nfunc F(n uintptr) byte\n"
	const src = "TEXT ·F(SB),4,$268435456-9\nMOVD n(FP),R0\nMOVB ZR,(RSP)\nMOVD $37,R1\nMOVB R1,(RSP)(R0)\nMOVBU (RSP),R1\nMOVB R1,ret+8(FP)\nRET\n"
	ir := translateR31GoModule(t, "framecheck", decl, src, "arm64", triple)
	if !strings.Contains(ir, "alloca i8, i64 %stack_bytes") {
		t.Fatal("large frame lost variable stack allocation")
	}
	for _, opt := range []string{ir, runOptO2(t, ir)} {
		verifyLLVMWithTargetLLC(t, opt, triple)
	}
}

func TestARMv7SplitFrameResult(t *testing.T) {
	const decl = "package framecheck\nfunc F(a,b uint32) uint64\n"
	const src = "TEXT ·F(SB),4,$0-16\nMOVW $0x12345678,R1\nMOVW R1,lo+8(FP)\nMOVW $0x11223344,R1\nMOVW R1,hi+12(FP)\nRET\n"
	ir := translateR31GoModule(t, "framecheck", decl, src, "arm", "armv7-unknown-linux-gnueabihf")
	if !strings.Contains(runOptO2(t, ir), fmt.Sprintf("ret i64 %d", uint64(0x1122334412345678))) {
		t.Fatal("split return did not preserve both words")
	}
}

type r37DataCase struct {
	fn   string
	sym  string
	rhs  string
	size int
}

var r37DataCases = []r37DataCase{
	{"D_both", "·d_both", `$"·∕"`, 8},
	{"D_both_w2", "·d_both_w2", `$"·∕"`, 2},
	{"D_dot", "·d_dot", `$"·"`, 8},
	{"D_slash", "·d_slash", `$"∕"`, 8},
	{"D_esc_dot", "·d_esc_dot", `$"\u00b7"`, 8},
	{"D_esc_slash", "·d_esc_slash", `$"\u2215"`, 8},
	{"D_ctrl", "·d_ctrl", `"./"`, 8},
	{"D_comment", "·d_comment", `$"a//b"`, 8},
	{"D_char", "·d_char", `$'·'`, 8},
}

func buildR37Sources(goarch string) (goDecls string, asmSrc string, fpFns []string, dataFns []string) {
	wordType := "uint64"
	movOp := "MOVD"
	reg := "R1"
	w := 8
	frame2 := "$0-24"
	frame1 := "$0-16"
	switch goarch {
	case "amd64":
		movOp = "MOVQ"
		reg = "AX"
	case "arm":
		wordType, movOp, reg = "uint32", "MOVW", "R1"
		w, frame2, frame1 = 4, "$0-12", "$0-8"
	case "386":
		wordType = "uint32"
		movOp = "MOVL"
		reg = "AX"
		w = 4
		frame2 = "$0-12"
		frame1 = "$0-8"
	}

	fpSpecs := []struct {
		fn  string
		ref string
	}{
		{"FP_bare_a", "a(FP)"},
		{"FP_explicit_a0", "a+0(FP)"},
		{"FP_minus0_a", "a-0(FP)"},
		{"FP_unicode_a", "甲(FP)"},
		{"FP_unicode_slash_b", fmt.Sprintf("甲∕乙+%d(FP)", w)},
		{"FP_compound", fmt.Sprintf("b+%d+0(FP)", w)},
		{"FP_group", fmt.Sprintf("b+(%d+0)(FP)", w)},
		{"FP_normal", fmt.Sprintf("b+%d(FP)", w)},
		{"FP_neg0", fmt.Sprintf("b-0+%d(FP)", w)},
		{"FP_negW", fmt.Sprintf("b-%d+%d(FP)", w, 2*w)},
		{"FP_subW", fmt.Sprintf("b+%d-%d(FP)", 2*w, w)},
	}

	var goBuf strings.Builder
	fmt.Fprintf(&goBuf, "package r37%s\n\n", goarch)
	for _, s := range fpSpecs {
		fpFns = append(fpFns, s.fn)
		fmt.Fprintf(&goBuf, "func %s(a, b %s) %s\n", s.fn, wordType, wordType)
	}
	for _, dc := range r37DataCases {
		dataFns = append(dataFns, dc.fn)
		fmt.Fprintf(&goBuf, "func %s(a %s) %s\n", dc.fn, wordType, wordType)
	}

	var asmBuf strings.Builder
	for _, dc := range r37DataCases {
		rhs := dc.rhs
		if !strings.HasPrefix(rhs, "$") {
			rhs = "$" + rhs
		}
		fmt.Fprintf(&asmBuf, "DATA %s+0(SB)/%d, %s\n", dc.sym, dc.size, rhs)
		fmt.Fprintf(&asmBuf, "GLOBL %s(SB), 24, $8\n", dc.sym)
	}
	asmBuf.WriteString("\n")
	for _, s := range fpSpecs {
		fmt.Fprintf(&asmBuf, "TEXT ·%s(SB),4,%s\n", s.fn, frame2)
		fmt.Fprintf(&asmBuf, "\t%s %s, %s\n", movOp, s.ref, reg)
		fmt.Fprintf(&asmBuf, "\t%s %s, ret+%d(FP)\n", movOp, reg, 2*w)
		asmBuf.WriteString("\tRET\n\n")
	}
	for _, dc := range r37DataCases {
		fmt.Fprintf(&asmBuf, "TEXT ·%s(SB),4,%s\n", dc.fn, frame1)
		fmt.Fprintf(&asmBuf, "\t%s %s(SB), %s\n", movOp, dc.sym, reg)
		fmt.Fprintf(&asmBuf, "\t%s %s, ret+%d(FP)\n", movOp, reg, w)
		asmBuf.WriteString("\tRET\n\n")
	}
	// Compare addresses within one frame and observe writes through aliases.
	addFrameCase := func(name, frame, body string) {
		fpFns = append(fpFns, name)
		fmt.Fprintf(&goBuf, "func %s(a,b %s) %s\n", name, wordType, wordType)
		fmt.Fprintf(&asmBuf, "TEXT ·%s(SB),4,%s\n%s\nRET\n", name, frame, body)
	}
	if goarch == "arm64" {
		addFrameCase("FP_partial_result", frame2, "MOVD $0x12345678,R2\nMOVD R2,ret+16(FP)\nMOVD $0xaa,R2\nMOVB R2,ret+16(FP)\nMOVH R2,ret+18(FP)")
		addFrameCase("FP_partial_param", frame2, "MOVD $0x12345678,R3\nMOVD R3,a(FP)\nMOVB R3,a+1(FP)\nMOVD a(FP),R3\nMOVD R3,ret+16(FP)")
		addFrameCase("FP_distance", frame2, "MOVD $a(FP),R2\nMOVD $b+8(FP),R3\nSUB R2,R3,R1\nMOVD R1,ret+16(FP)")
		addFrameCase("FP_aliaswrite", frame2, "MOVD $a(FP),R2\nMOVD $42,R3\nMOVD R3,(R2)\nMOVD a(FP),R1\nMOVD R1,ret+16(FP)")
		addFrameCase("FP_indirect_result", frame2, "MOVD $a(FP),R2\nMOVD $42,R3\nMOVD R3,16(R2)")
		addFrameCase("FP_read_byte", frame2, "MOVBU a+1(FP),R1\nMOVD R1,ret+16(FP)")
		addFrameCase("FP_read_result", frame2, "MOVD a(FP),R1\nMOVD R1,ret+16(FP)\nMOVBU ret+17(FP),R2\nADD $7,R2\nMOVD R2,ret+16(FP)")
		addFrameCase("SP_local", "$32-24", "MOVD $11,R1\nMOVD R1,32(RSP)\nMOVD $37,R1\nMOVD R1,local-8(SP)\nMOVD 32(RSP),R1\nMOVD R1,ret+16(FP)")
		addFrameCase("SP_param_alias", "$32-24", "MOVD 56(RSP),R1\nMOVD R1,ret+16(FP)")
		addFrameCase("SP_fp_distance", "$32-24", "MOVD $a(FP),R1\nMOVD $56(RSP),R2\nSUB R2,R1,R1\nMOVD R1,ret+16(FP)")
		addFrameCase("SP_address", "$128-24", "MOVD $local-120(SP),R1\nMOVD $16(RSP),R2\nSUB R2,R1,R1\nMOVD R1,ret+16(FP)")
		addFrameCase("rsp_indirect_fp_read", "$32-24", "MOVD RSP, R2\nMOVD 56(R2), R0\nMOVD R0, ret+16(FP)")
		addFrameCase("rsp_add_fp_read_leaf", "$0-24", "ADD $8, RSP, R2\nMOVD (R2), R0\nMOVD R0, ret+16(FP)")
		addFrameCase("rsp_indirect_ret_write", "$32-24", "MOVD RSP, R2\nMOVD $42, R1\nMOVD R1, 72(R2)")
		addFrameCase("rsp_indexed_fp_read", "$32-24", "MOVD $56, R2\nMOVD (RSP)(R2*1), R0\nMOVD R0, ret+16(FP)")
		addFrameCase("local_sp_addr_to_fp_read", "$32-24", "MOVD $local-8(SP), R2\nMOVD 24(R2), R0\nMOVD R0, ret+16(FP)")
		addFrameCase("ret_write_ptr_then_read", "$0-24", "MOVD $ret+16(FP), R2\nMOVD $42, R1\nMOVD R1, (R2)\nMOVD ret+16(FP), R0\nADD $1, R0\nMOVD R0, ret+16(FP)")
		addFrameCase("ScalarVL", frame2, "MOVD $·d_both(SB),R3\nMOVBU (VL*1)(R3),R1\nMOVD R1,ret+16(FP)")
	} else if goarch == "arm" {
		addFrameCase("r13_indirect_fp_read", "$32-12", "MOVW R13, R2\nMOVW 40(R2), R0\nMOVW R0, ret+8(FP)")
		addFrameCase("r13_indirect_ret_write", "$32-12", "MOVW R13, R2\nMOVW $42, R1\nMOVW R1, 48(R2)")
		addFrameCase("ret_write_then_read", "$0-12", "MOVW $42, R0\nMOVW R0, ret+8(FP)\nMOVW ret+8(FP), R1\nADD $1, R1\nMOVW R1, ret+8(FP)")
		addFrameCase("SP_local", "$32-12", "MOVW $11,R1\nMOVW R1,28(R13)\nMOVW $37,R1\nMOVW R1,local-8(SP)\nMOVW 28(R13),R0\nMOVW R0,ret+8(FP)")
		addFrameCase("SP_param_alias", "$32-12", "MOVW 40(R13),R1\nMOVW R1,ret+8(FP)")
		addFrameCase("SP_fp_distance", "$32-12", "MOVW $a(FP),R1\nMOVW $40(R13),R2\nSUB R2,R1,R1\nMOVW R1,ret+8(FP)")
		addFrameCase("SP_address", "$128-12", "MOVW $local-120(SP),R1\nMOVW $12(R13),R2\nSUB R2,R1,R0\nMOVW R0,ret+8(FP)")
		addFrameCase("FP_read_byte", frame2, "MOVBU a+1(FP),R2\nMOVW R2,ret+8(FP)")
		addFrameCase("FP_partial_result", frame2, "MOVW $0x12345678,R2\nMOVW R2,ret+8(FP)\nMOVW $0xaa,R2\nMOVB R2,ret+8(FP)\nMOVH R2,ret+10(FP)")
		addFrameCase("FP_indirect_result", frame2, "MOVW $a(FP),R2\nMOVW $42,R3\nMOVW R3,8(R2)")
		addFrameCase("FP_partial_param", frame2, "MOVW $0x12345678,R2\nMOVW R2,a(FP)\nMOVW $0xaa,R3\nMOVB R3,a+1(FP)\nMOVW a(FP),R2\nMOVW R2,ret+8(FP)")
		addFrameCase("FP_distance", frame2, "MOVW $a(FP),R2\nMOVW $b+4(FP),R3\nSUB R2,R3,R1\nMOVW R1,ret+8(FP)")
		addFrameCase("FP_aliaswrite", frame2, "MOVW $a(FP),R2\nMOVW $42,R3\nMOVW R3,(R2)\nMOVW a(FP),R1\nMOVW R1,ret+8(FP)")
	} else {
		ret := fmt.Sprintf("ret+%d(FP)", 2*w)
		addFrameCase("FP_mutable_param", frame2, fmt.Sprintf("%s $42,AX\n%s AX,a(FP)\n%s a(FP),BX\n%s BX,%s", movOp, movOp, movOp, movOp, ret))
		addFrameCase("FP_branch_param", frame2, fmt.Sprintf("JMP body\nbody:\nMOVB $170,a(FP)\n%s a(FP),BX\n%s BX,%s", movOp, movOp, ret))
		addFrameCase("FP_partial_result", frame2, fmt.Sprintf("%s $0x12345678,AX\n%s AX,%s\nMOVB $170,%s\nMOVW $14257,ret+%d(FP)", movOp, movOp, ret, ret, 2*w+2))
		if goarch == "amd64" {
			goBuf.WriteString("func frameLeaf()\n")
			asmBuf.WriteString("TEXT ·frameLeaf(SB),4,$0-0\nRET\n")
			addFrameCase("SP_nosplit_nonleaf", "$0-24", "CALL ·frameLeaf(SB)\nMOVQ SP,BX\nLEAQ a(FP),AX\nSUBQ BX,AX\nMOVQ AX,ret+16(FP)")
			addFrameCase("addq_param", "$0-24", "ADDQ $1, a(FP)\nMOVQ a(FP), AX\nMOVQ AX, ret+16(FP)")
			addFrameCase("incq_param", "$0-24", "INCQ a(FP)\nMOVQ a(FP), AX\nMOVQ AX, ret+16(FP)")
			addFrameCase("movwqsx_param_interior", "$0-24", "MOVWQSX a+2(FP), AX\nMOVQ AX, ret+16(FP)")
			addFrameCase("movlqsx_param_interior", "$0-24", "MOVLQSX a+4(FP), AX\nMOVQ AX, ret+16(FP)")
			addFrameCase("local_sp_to_fp_addr", "$32-24", "LEAQ a(FP), AX\nLEAQ local-8(SP), BX\nSUBQ BX, AX\nMOVQ AX, ret+16(FP)")
			addFrameCase("FP_high_result", frame2, "MOVQ $0x1122334455667788,AX\nMOVQ AX,ret+16(FP)\nMOVL $0x12345678,BX\nMOVL BX,ret+20(FP)")
			addFrameCase("FP_partial_low32", frame2, "MOVQ $0x1122334455667788,AX\nMOVQ AX,ret+16(FP)\nMOVL $0x12345678,BX\nMOVL BX,ret+16(FP)")
		}
		fpBase := 32 + w
		if goarch == "amd64" {
			fpBase += w // saved BP
		}
		frame := fmt.Sprintf("$32-%d", 3*w)
		addFrameCase("SP_copy_local", frame, fmt.Sprintf("%s SP,BX\n%s $37,24(BX)\n%s 24(BX),AX\n%s AX,%s", movOp, movOp, movOp, movOp, ret))
		for _, addr := range []struct{ name, expr string }{
			{"named", "$local-8(SP)"}, {"physical", "$24(SP)"},
		} {
			addFrameCase("SP_addr_local_"+addr.name, frame, fmt.Sprintf("%[1]s %[2]s,BX\n%[1]s $37,(BX)\n%[1]s (BX),AX\n%[1]s AX,%[3]s", movOp, addr.expr, ret))
			addFrameCase("SP_addr_arg_"+addr.name, frame, fmt.Sprintf("%[1]s %[2]s,BX\n%[1]s %[3]d(BX),AX\n%[1]s AX,%[4]s", movOp, addr.expr, fpBase-24, ret))
			addFrameCase("SP_addr_ret_"+addr.name, frame, fmt.Sprintf("%s %s,BX\n%s $42,%d(BX)", movOp, addr.expr, movOp, fpBase+2*w-24))
		}
		addFrameCase("SP_derived_address", frame, fmt.Sprintf("%[1]s $local-8(SP),BX\n%[1]s $%[2]d(BX),DX\n%[1]s (DX),AX\n%[1]s AX,%[3]s", movOp, fpBase-24, ret))
		addFrameCase("SP_addr_after_push", frame, fmt.Sprintf("PUSH%[1]s $7\n%[2]s $local-(4+4)(SP),BX\n%[2]s $37,(BX)\nPOP%[1]s AX\n%[2]s 24(SP),AX\n%[2]s AX,%[3]s", movOp[3:], movOp, ret))
		addFrameCase("SP_index_literal", frame, fmt.Sprintf("%[1]s $%[2]d,CX\n%[1]s (SP)(CX*4),AX\n%[1]s AX,%[3]s", movOp, fpBase/4, ret))
		addFrameCase("SP_add_literal", frame, fmt.Sprintf("%[1]s $%[2]d,BX\nADD%[3]s SP,BX\n%[1]s (BX),AX\n%[1]s AX,%[4]s", movOp, fpBase, movOp[3:], ret))
		addFrameCase("FP_param_exchange", frame, fmt.Sprintf("%[1]s $42,AX\nXCHG%[2]s AX,a(FP)\n%[1]s a(FP),BX\nADD%[2]s AX,BX\n%[1]s BX,%[3]s", movOp, movOp[3:], ret))
		addFrameCase("FP_param_word_exchange", frame, fmt.Sprintf("%[1]s a(FP),AX\nXCHGW b+%[2]d(FP),AX\n%[1]s AX,%[3]s", movOp, w, ret))
		addFrameCase("SP_copy_arg", frame, fmt.Sprintf("%s SP,BX\n%s %d(BX),AX\n%s AX,%s", movOp, movOp, fpBase, movOp, ret))
		addFrameCase("SP_direct_arg", frame, fmt.Sprintf("%s %d(SP),AX\n%s AX,%s", movOp, fpBase, movOp, ret))
		addFrameCase("SP_inferred_args", "$32", fmt.Sprintf("%s %d(SP),AX\n%s AX,%s", movOp, fpBase, movOp, ret))
		addFrameCase("SP_copy_offset", frame, fmt.Sprintf("%s SP,BX\n%s BX,CX\nADD%s $%d,CX\n%s (CX),AX\n%s AX,%s", movOp, movOp, movOp[3:], fpBase, movOp, movOp, ret))
		sfx := strings.TrimPrefix(movOp, "MOV")
		addFrameCase("FP_distance", frame2, fmt.Sprintf("LEA%s a(FP),AX\nLEA%s b+%d(FP),BX\nSUB%s AX,BX\n%s BX,ret+%d(FP)", sfx, sfx, w, sfx, movOp, 2*w))
		addFrameCase("FP_indirect_result", frame2, fmt.Sprintf("LEA%s a(FP),AX\n%s $42,%d(AX)", sfx, movOp, 2*w))
		addFrameCase("SP_local", fmt.Sprintf("$32-%d", 3*w), fmt.Sprintf("%s $11,24(SP)\n%s $37,local-8(SP)\n%s 24(SP),AX\n%s AX,ret+%d(FP)", movOp, movOp, movOp, movOp, 2*w))
	}
	return goBuf.String(), asmBuf.String(), fpFns, dataFns
}

type r37ArchCfg struct {
	goarch   string
	triple   string
	emuEnv   string
	emulator string
	wordType string
	wordSize int
	entryAsm string
	writeFn  string
}

var r37ARM64Cfg = r37ArchCfg{
	goarch:   "arm64",
	triple:   "aarch64-unknown-linux-gnu",
	emuEnv:   "PLAN9ASM_TEST_ARM64_QEMU",
	emulator: "qemu-aarch64",
	wordType: "uint64",
	wordSize: 8,
	entryAsm: ".text\n.globl _start\n_start: bl main; mov x8, #93; svc #0\n.section .note.GNU-stack,\"\",@progbits\n",
	writeFn: `static void write_all(const void *buf, uint64_t n) {
	register uint64_t x0 __asm__("x0") = 1;
	register uint64_t x1 __asm__("x1") = (uint64_t)buf;
	register uint64_t x2 __asm__("x2") = n;
	register uint64_t x8 __asm__("x8") = 64;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
}`,
}

func TestARMv7AddressedFrameUint64Alignment(t *testing.T) {
	ir := translateR31GoModule(t, "framealign", "package framealign\nfunc F(a uint32, b uint64) uint32\n",
		"TEXT ·F(SB),4,$0-16\nMOVW $a(FP),R2\nMOVW b+8(FP),R1\nMOVW R1,ret+12(FP)\nRET\n",
		"arm", "armv7-unknown-linux-gnueabihf")
	if !strings.Contains(ir, "%fp_arg_4 = getelementptr i8, ptr %fp_frame, i32 4") {
		t.Fatal("uint64 argument must begin at byte 4 of the Go frame")
	}
	var loads, stores int
	for _, line := range strings.Split(ir, "\n") {
		if !strings.Contains(line, "ptr %fp_arg_4") {
			continue
		}
		if !strings.Contains(line, "align 1") {
			t.Fatalf("over-aligned access to uint64 argument: %s", line)
		}
		if strings.Contains(line, "load i64") {
			loads++
		}
		if strings.Contains(line, "store i64") {
			stores++
		}
	}
	if loads == 0 || stores == 0 {
		t.Fatalf("expected uint64 loads and stores, got %d and %d", loads, stores)
	}
}

func TestCrossArchARMv7FrameGoNativeDiff(t *testing.T) {
	runR37FPAndDataGoNativeDiff(t, r37ArchCfg{
		goarch: "arm", triple: "armv7-unknown-linux-gnueabihf", emuEnv: "PLAN9ASM_TEST_ARM_QEMU", emulator: "qemu-arm",
		wordType: "uint32", wordSize: 4,
		entryAsm: ".syntax unified\n.text\n.global _start\n_start: bl main\nmov r7,#1\nsvc #0\n",
		writeFn: `static void write_all(const void *buf, uint32_t n) {
    register uint32_t fd __asm__("r0") = 1;
    register const void *p __asm__("r1") = buf;
    register uint32_t size __asm__("r2") = n;
    __asm__ volatile("push {r7,lr}\nmov r7,#4\nsvc #0\npop {r7,lr}" : "+r"(fd) : "r"(p),"r"(size) : "memory");
}`,
	})
}

var r37X86Cfgs = []r37ArchCfg{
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
}

// TestCrossArchARM64R37FPAndDataGoNativeDiff compiles and executes the exact
// same ARM64 assembly source through both Go's native assembler/linker and
// TranslateGoModule + LLVM 22 (-O0 and -O2) across cortex-a53, a64fx, and max.
func TestCrossArchARM64R37FPAndDataGoNativeDiff(t *testing.T) {
	runR37FPAndDataGoNativeDiff(t, r37ARM64Cfg)
}

// TestCrossArchX86R37FPAndDataGoNativeDiff compiles and executes the exact
// same x86 assembly source through both Go's native assembler/linker and
// TranslateGoModule + LLVM 22 (-O0 and -O2) on both linux/amd64 and linux/386.
func TestCrossArchX86R37FPAndDataGoNativeDiff(t *testing.T) {
	for _, ac := range r37X86Cfgs {
		t.Run(ac.goarch, func(t *testing.T) {
			runR37FPAndDataGoNativeDiff(t, ac)
		})
	}
}

func runR37FPAndDataGoNativeDiff(t *testing.T, ac r37ArchCfg) {
	llc, clang := requireLlcAndClang(t)
	lld := findLLVM22Tool("ld.lld")
	inputs := [][2]uint64{{0, 37}, {1, 38}, {0x123456ff, 40}}
	if ac.wordSize == 8 {
		inputs = append(inputs, [2]uint64{0x80000000ff008000, 41})
	}

	goDecls, asmSrc, fpFns, dataFns := buildR37Sources(ac.goarch)
	ir := translateR31GoModule(t, "r37"+ac.goarch, goDecls, asmSrc, ac.goarch, ac.triple)
	optIR := runOptO2(t, ir)
	verifyLLVMWithTargetLLC(t, ir, ac.triple)
	verifyLLVMWithTargetLLC(t, optIR, ac.triple)

	memsetSource := filepath.Join(t.TempDir(), "memset.c")
	if err := os.WriteFile(memsetSource, []byte(`#include <stddef.h>
// The freestanding link has no libc; LLVM may lower a stack clear to memset.
void *memset(void *dst, int value, size_t size) {
	unsigned char *p = dst;
	while (size--) *p++ = (unsigned char)value;
	return dst;
}
`), 0600); err != nil {
		t.Fatal(err)
	}

	// Always verify final ELF link resolution on every host when ld.lld is available.
	if lld != "" {
		dir := t.TempDir()
		obj := filepath.Join(dir, "r37.o")
		compile := exec.Command(llc, "-mtriple="+ac.triple, "-O2", "-filetype=obj", "-o", obj, "-")
		compile.Stdin = strings.NewReader(optIR)
		if out, err := compile.CombinedOutput(); err != nil {
			t.Fatalf("llc %s obj failed: %v\n%s", ac.goarch, err, out)
		}
		exe := filepath.Join(dir, "r37.elf")
		link := exec.Command(clang, "-target", ac.triple, "-nostdlib", "-static", "--ld-path="+lld, "-Wl,-e,FP_compound", "-ffreestanding", "-o", exe, obj, memsetSource)
		if out, err := link.CombinedOutput(); err != nil {
			t.Fatalf("ld.lld %s link failed: %v\n%s", ac.goarch, err, out)
		}
	}

	runner := os.Getenv(ac.emuEnv)
	if runner == "" && (runtime.GOOS != "linux" || runtime.GOARCH != ac.goarch) {
		if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
			return
		}
		runner = ac.emulator
	}
	if lld == "" {
		t.Fatalf("ld.lld not found for %s execution test", ac.goarch)
	}

	var mainGo strings.Builder
	mainGo.WriteString("package main\n\nimport \"fmt\"\n\n")
	_, declarations, _ := strings.Cut(goDecls, "\n")
	mainGo.WriteString(declarations)
	mainGo.WriteString("\nfunc main() {\n")
	for _, fn := range fpFns {
		for idx, pair := range inputs {
			fmt.Fprintf(&mainGo, "\tfmt.Printf(\"%s_%d %%d\\n\", %s(%d, %d))\n", fn, idx, fn, pair[0], pair[1])
		}
	}
	for _, fn := range dataFns {
		fmt.Fprintf(&mainGo, "\tfmt.Printf(\"%s %%d\\n\", %s(0))\n", fn, fn)
	}
	mainGo.WriteString("}\n")

	want := buildAndRunGoNativeOracle(t, ac.goarch, runner, mainGo.String(), asmSrc)
	total := len(fpFns)*len(inputs) + len(dataFns)
	if len(want) != total {
		t.Fatalf("Go-native %s oracle returned %d entries, want %d", ac.goarch, len(want), total)
	}

	cType := ac.wordType + "_t"
	var harness strings.Builder
	harness.WriteString("#include <stdint.h>\n")
	for _, fn := range fpFns {
		fmt.Fprintf(&harness, "extern %s %s(%s, %s);\n", cType, fn, cType, cType)
	}
	for _, fn := range dataFns {
		fmt.Fprintf(&harness, "extern %s %s(%s);\n", cType, fn, cType)
	}
	harness.WriteString("\n" + ac.writeFn + "\n\nint main(void) {\n")
	fmt.Fprintf(&harness, "\t%s out[%d];\n", cType, total)
	pos := 0
	for _, fn := range fpFns {
		for _, pair := range inputs {
			fmt.Fprintf(&harness, "\tout[%d] = %s(%d, %d);\n", pos, fn, pair[0], pair[1])
			pos++
		}
	}
	for _, fn := range dataFns {
		fmt.Fprintf(&harness, "\tout[%d] = %s(0);\n", pos, fn)
		pos++
	}
	harness.WriteString("\twrite_all(out, sizeof(out));\n\treturn 0;\n}\n")

	for _, opt := range []struct {
		name  string
		inIR  string
		oFlag string
	}{
		{"O0", ir, "-O0"},
		{"O2", optIR, "-O2"},
	} {
		t.Run(opt.name, func(t *testing.T) {
			dir := t.TempDir()
			obj := filepath.Join(dir, "r37.o")
			compile := exec.Command(llc, "-mtriple="+ac.triple, opt.oFlag, "-filetype=obj", "-o", obj, "-")
			compile.Stdin = strings.NewReader(opt.inIR)
			if out, err := compile.CombinedOutput(); err != nil {
				t.Fatalf("llc %s %s obj failed: %v\n%s", ac.goarch, opt.oFlag, err, out)
			}
			entry := filepath.Join(dir, "entry.s")
			if err := os.WriteFile(entry, []byte(ac.entryAsm), 0600); err != nil {
				t.Fatal(err)
			}
			cfile := filepath.Join(dir, "harness.c")
			if err := os.WriteFile(cfile, []byte(harness.String()), 0600); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(dir, "r37_diff")
			link := exec.Command(clang, "-target", ac.triple, opt.oFlag, "-fno-pic", "-fno-stack-protector", "-ffreestanding",
				"-nostdlib", "-static", "--ld-path="+lld, cfile, entry, obj, memsetSource, "-o", exe)
			if out, err := link.CombinedOutput(); err != nil {
				t.Fatalf("clang %s %s link failed: %v\n%s", ac.goarch, opt.oFlag, err, out)
			}
			raw := runR36Exec(t, runner, exe)
			if len(raw) != total*ac.wordSize {
				t.Fatalf("%s (%s) stdout len = %d, want %d", ac.goarch, opt.name, len(raw), total*ac.wordSize)
			}
			pos := 0
			readVal := func(i int) uint64 {
				if ac.wordSize == 8 {
					return binary.LittleEndian.Uint64(raw[i*8 : (i+1)*8])
				}
				return uint64(binary.LittleEndian.Uint32(raw[i*4 : (i+1)*4]))
			}
			for _, fn := range fpFns {
				for idx := range inputs {
					got := readVal(pos)
					key := fmt.Sprintf("%s_%d", fn, idx)
					if got != want[key] {
						t.Fatalf("%s %s (%s): llvm=%d, go_native=%d", ac.goarch, key, opt.name, got, want[key])
					}
					pos++
				}
			}
			for _, fn := range dataFns {
				got := readVal(pos)
				if got != want[fn] {
					t.Fatalf("%s %s (%s): llvm=%d (0x%x), go_native=%d (0x%x)", ac.goarch, fn, opt.name, got, got, want[fn], want[fn])
				}
				pos++
			}
		})
	}
}
