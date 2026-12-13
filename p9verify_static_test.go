package plan9asm

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestP9VerifyLayer1ImplicitRegsAndKShift verifies the Layer 1 fail-closed
// implicit-register allocation guarantees and KSHIFT imm8 >= width saturation.
func TestP9VerifyLayer1ImplicitRegsAndKShift(t *testing.T) {
	t.Run("v4fmaddps_allocates_4reg_group_and_preserves_y1", func(t *testing.T) {
		src := `
TEXT ·v4fma(SB),NOSPLIT,$0-16
	MOVQ ptr+0(FP), SI
	VMOVDQU (SI), Y1
	V4FMADDPS 0(SI), Z0, Z4
	VMOVDQU64 Z4, (SI)
	RET
`
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "x86_64-unknown-linux-gnu",
			Goarch:       "amd64",
			Sigs: map[string]FuncSig{
				"v4fma": {
					Name:  "v4fma",
					Args:  []LLVMType{Ptr},
					Ret:   Void,
					Frame: FrameLayout{Params: []FrameSlot{{Offset: 0, Type: Ptr, Index: 0, Field: -1}}},
				},
			},
			ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(V4FMADDPS) error = %v", err)
		}
		for _, want := range []string{"%z0 = alloca <64 x i8>", "%z1 = alloca <64 x i8>", "%z2 = alloca <64 x i8>", "%z3 = alloca <64 x i8>"} {
			if !strings.Contains(ll, want) {
				t.Fatalf("missing %q in V4FMADDPS IR (4-reg group not allocated):\n%s", want, ll)
			}
		}
	})

	t.Run("maskmovou_and_vmaskmovdqu_allocate_implicit_di", func(t *testing.T) {
		for _, op := range []string{"MASKMOVOU X0, X1", "VMASKMOVDQU X0, X1"} {
			src := "TEXT ·mmov(SB),NOSPLIT,$0-8\n\t" + op + "\n\tRET\n"
			f, err := Parse(ArchAMD64, src)
			if err != nil {
				t.Fatal(err)
			}
			ll, err := Translate(f, Options{
				TargetTriple: "x86_64-unknown-linux-gnu",
				Goarch:       "amd64",
				Sigs:         map[string]FuncSig{"mmov": {Name: "mmov", Ret: Void}},
				ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if err != nil {
				t.Fatalf("Translate(%s) error = %v", op, err)
			}
			if !strings.Contains(ll, "%reg_DI = alloca i64") {
				t.Fatalf("missing %%reg_DI alloca for %s:\n%s", op, ll)
			}
		}
	})

	t.Run("386_pushal_popal_allocates_all_8_gprs", func(t *testing.T) {
		src := `
TEXT ·saveall(SB),NOSPLIT,$0-0
	PUSHAL
	POPAL
	RET
`
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "i386-unknown-linux-gnu",
			Goarch:       "386",
			Sigs:         map[string]FuncSig{"saveall": {Name: "saveall", Ret: Void}},
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(PUSHAL/POPAL) error = %v", err)
		}
		for _, reg := range []string{"AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"} {
			want := "%reg_" + reg + " = alloca i64"
			if !strings.Contains(ll, want) {
				t.Fatalf("missing %q for PUSHAL/POPAL:\n%s", want, ll)
			}
		}
	})

	t.Run("kshiftlq_imm64_saturates_to_zero", func(t *testing.T) {
		src := `
TEXT ·ksh64(SB),NOSPLIT,$0-16
	MOVQ a+0(FP), AX
	KMOVQ AX, K1
	KSHIFTLQ $64, K1, K2
	KMOVQ K2, AX
	MOVQ AX, ret+8(FP)
	RET
`
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "x86_64-unknown-linux-gnu",
			Goarch:       "amd64",
			Sigs: map[string]FuncSig{
				"ksh64": {
					Name: "ksh64",
					Args: []LLVMType{I64},
					Ret:  I64,
					Frame: FrameLayout{
						Params:  []FrameSlot{{Offset: 0, Type: I64, Index: 0, Field: -1}},
						Results: []FrameSlot{{Offset: 8, Type: I64, Index: 0, Field: -1}},
					},
				},
			},
			ResolveSym: func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(KSHIFTLQ $64) error = %v", err)
		}
		if !strings.Contains(ll, "store i64 0, ptr %k2") {
			t.Fatalf("expected KSHIFTLQ $64 to saturate K2 to 0, got:\n%s", ll)
		}
	})

	t.Run("indirect_star_call_declares_extern_global", func(t *testing.T) {
		src := "TEXT ·icall(SB),NOSPLIT,$0-0\n\tCALL *foo(SB)\n\tRET\n"
		f, err := Parse(ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		ll, err := Translate(f, Options{
			TargetTriple: "i386-unknown-linux-gnu",
			Goarch:       "386",
			Sigs:         map[string]FuncSig{"icall": {Name: "icall", Ret: Void}},
			ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
		})
		if err != nil {
			t.Fatalf("Translate(CALL *foo(SB)) error = %v", err)
		}
		if !strings.Contains(ll, "@foo = external global i8") || !strings.Contains(ll, "load ptr, ptr @foo") {
			t.Fatalf("expected @foo external global and indirect load, got:\n%s", ll)
		}
	})
}

type p9VerifyCorpusCase struct {
	name   string
	arch   Arch
	goarch string
	triple string
	src    string
	sigs   map[string]FuncSig
}

func p9VerifyMultiArchCorpus() []p9VerifyCorpusCase {
	sig1 := func(name string, ty LLVMType, sz int64) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{ty},
			Ret:  ty,
			Frame: FrameLayout{
				Params:  []FrameSlot{{Offset: 0, Type: ty, Index: 0, Field: -1}},
				Results: []FrameSlot{{Offset: sz, Type: ty, Index: 0, Field: -1}},
			},
		}
	}
	sig2 := func(name string, ty LLVMType, sz int64) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{ty, ty},
			Ret:  ty,
			Frame: FrameLayout{
				Params: []FrameSlot{
					{Offset: 0, Type: ty, Index: 0, Field: -1},
					{Offset: sz, Type: ty, Index: 1, Field: -1},
				},
				Results: []FrameSlot{{Offset: sz * 2, Type: ty, Index: 0, Field: -1}},
			},
		}
	}
	sig3 := func(name string, ty LLVMType, sz int64) FuncSig {
		return FuncSig{
			Name: name,
			Args: []LLVMType{ty, ty, ty},
			Ret:  ty,
			Frame: FrameLayout{
				Params: []FrameSlot{
					{Offset: 0, Type: ty, Index: 0, Field: -1},
					{Offset: sz, Type: ty, Index: 1, Field: -1},
					{Offset: sz * 2, Type: ty, Index: 2, Field: -1},
				},
				Results: []FrameSlot{{Offset: sz * 3, Type: ty, Index: 0, Field: -1}},
			},
		}
	}
	return []p9VerifyCorpusCase{
		{
			name:   "amd64_rich",
			arch:   ArchAMD64,
			goarch: "amd64",
			triple: "x86_64-unknown-linux-gnu",
			src: `
DATA ·tbl<>+0(SB)/8, $0x0123456789abcdef
GLOBL ·tbl<>(SB), RODATA, $8

TEXT ·alu64(SB),NOSPLIT,$0-24
	MOVQ a+0(FP), AX
	MOVQ b+8(FP), BX
	ADDQ BX, AX
	ADCQ $1, AX
	SUBQ BX, AX
	SBBQ $0, AX
	ANDNQ BX, AX, CX
	RORXQ $7, CX, DX
	LZCNTQ DX, SI
	TZCNTQ DX, DI
	POPCNTQ DX, R8
	ADDQ SI, R8
	ADDQ DI, R8
	MOVQ R8, ret+16(FP)
	RET

TEXT ·div64(SB),NOSPLIT,$0-16
	MOVQ a+0(FP), AX
	CQO
	MOVQ $-7, CX
	IDIVQ CX
	MOVQ AX, ret+8(FP)
	RET

TEXT ·simd64(SB),NOSPLIT,$0-24
	MOVQ a+0(FP), X0
	MOVQ b+8(FP), X1
	PADDQ X1, X0
	PSLLQ $5, X0
	PSHUFHW $0x1b, X0, X0
	MOVQ X0, AX
	KMOVQ AX, K1
	KNOTW K1, K2
	KSHIFTLQ $64, K2, K3
	KMOVW K2, BX
	XORQ BX, AX
	MOVQ AX, ret+16(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"alu64":  sig2("alu64", I64, 8),
				"div64":  sig1("div64", I64, 8),
				"simd64": sig2("simd64", I64, 8),
			},
		},
		{
			name:   "386_rich",
			arch:   ArchAMD64,
			goarch: "386",
			triple: "i386-unknown-linux-gnu",
			src: `
TEXT ·alu32(SB),NOSPLIT,$0-12
	MOVL a+0(FP), AX
	MOVL b+4(FP), BX
	ADDL BX, AX
	ADCL $1, AX
	ROLL $3, AX
	RCRB $2, AL
	BSWAPL AX
	MOVL AX, ret+8(FP)
	RET

TEXT ·div32(SB),NOSPLIT,$0-8
	MOVL a+0(FP), AX
	CDQ
	MOVL $-7, CX
	IDIVL CX
	MOVL AX, ret+4(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"alu32": sig2("alu32", I32, 4),
				"div32": sig1("div32", I32, 4),
			},
		},
		{
			name:   "arm64_rich",
			arch:   ArchARM64,
			goarch: "arm64",
			triple: "aarch64-unknown-linux-gnu",
			src: `
TEXT ·arm64ops(SB),NOSPLIT,$0-32
	MOVD a+0(FP), R0
	MOVD b+8(FP), R1
	MOVD c+16(FP), R2
	MADD R0, R1, R2, R3
	CMP R1, R0
	CCMP EQ, R0, R2, $4
	CSEL EQ, R3, R2, R4
	CLZ R4, R5
	RBIT R4, R6
	REV R6, R7
	ADD R5, R7, R8
	VMOV R8, V0.D[0]
	VMOV R4, V0.D[1]
	VADD V0.B16, V0.B16, V1.B16
	VREV64 V1.H8, V2.H8
	VZIP1 V1.B16, V2.B16, V3.B16
	VMOV V3.D[0], R9
	MOVD R9, ret+24(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"arm64ops": sig3("arm64ops", I64, 8),
			},
		},
		{
			name:   "arm_rich",
			arch:   ArchARM,
			goarch: "arm",
			triple: "armv7-unknown-linux-gnueabihf",
			src: `
TEXT ·armops(SB),NOSPLIT,$0-16
	MOVW a+0(FP), R0
	MOVW b+4(FP), R1
	MOVW c+8(FP), R2
	MULAWT R0, R1, R2, R3
	ADD R0<<R1, R3, R4
	EOR R4->R2, R3, R5
	BFI $8, $4, R1, R5
	REV R5, R6
	CLZ R6, R7
	ADD R7, R6, R0
	MOVW R0, ret+12(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"armops": sig3("armops", I32, 4),
			},
		},
		{
			name:   "wasm_rich",
			arch:   ArchWASM,
			goarch: "wasm",
			triple: "wasm32-unknown-unknown",
			src: `
TEXT ·wasmops(SB),NOSPLIT,$0-24
	Get SP
	I64Load a+0(FP)
	I64Load b+8(FP)
	I64Add
	I64Clz
	I64Load a+0(FP)
	I64Rotl
	I64Store ret+16(FP)
	RET
`,
			sigs: map[string]FuncSig{
				"wasmops": sig2("wasmops", I64, 8),
			},
		},
	}
}

var (
	reShuffleSafePoison = regexp.MustCompile(`shufflevector\s+<(\d+)\s+x\s+[^>]+>\s+%[^,]+,\s*(?:<[^>]+>\s+)?(?:poison|undef),\s*<\d+\s+x\s+i32>\s*<([^>]+)>`)
	reShuffleZeroPoison = regexp.MustCompile(`shufflevector\s+<\d+\s+x\s+[^>]+>\s+%[^,]+,\s*(?:<[^>]+>\s+)?(?:poison|undef),\s*<\d+\s+x\s+i32>\s*zeroinitializer`)
	reInsertSplatSeed   = regexp.MustCompile(`insertelement\s+<[^>]+>\s+(?:poison|undef),\s*[^,]+,\s*i(?:32|64)\s+0\b`)
	reInsertAggUndef    = regexp.MustCompile(`insertvalue\s+\{[^}]+\}\s+(?:undef|poison),`)
)

// auditMem2RegUndefPoison scans post-mem2reg LLVM IR for undef/poison tokens
// outside the well-known safe vector-splat / shufflevector-single-input idioms.
func auditMem2RegUndefPoison(ir string) []string {
	var leaks []string
	for lineNo, raw := range strings.Split(ir, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "declare ") || strings.HasPrefix(line, "attributes #") {
			continue
		}
		if !strings.Contains(line, "undef") && !strings.Contains(line, "poison") {
			continue
		}
		if reShuffleZeroPoison.MatchString(line) || reInsertSplatSeed.MatchString(line) || reInsertAggUndef.MatchString(line) {
			continue
		}
		if m := reShuffleSafePoison.FindStringSubmatch(line); m != nil {
			// Safe iff every shuffle mask lane references only the first operand (< N) and never poison.
			var n int
			fmt.Sscanf(m[1], "%d", &n)
			safe := true
			for _, part := range strings.Split(m[2], ",") {
				tok := strings.TrimSpace(part)
				if strings.Contains(tok, "poison") || strings.Contains(tok, "undef") {
					safe = false
					break
				}
				var idx int
				if _, err := fmt.Sscanf(tok, "i32 %d", &idx); err != nil || idx < 0 || idx >= n {
					safe = false
					break
				}
			}
			if safe {
				continue
			}
		}
		leaks = append(leaks, fmt.Sprintf("line %d: %s", lineNo+1, line))
	}
	return leaks
}

// TestP9VerifyPostMem2RegNoUndefPoison translates a multi-arch corpus across
// all 5 architectures, runs `opt -S -passes=verify,mem2reg`, and fails if any
// uninitialized alloca or missing-register undef/poison value leaks into SSA.
func TestP9VerifyPostMem2RegNoUndefPoison(t *testing.T) {
	opt := findLLVM22Tool("opt")
	if opt == "" {
		t.Skip("opt not found in PATH")
	}
	for _, tc := range p9VerifyMultiArchCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse(tc.arch, tc.src)
			if err != nil {
				t.Fatalf("Parse(%s) error = %v", tc.name, err)
			}
			ll, err := Translate(f, Options{
				TargetTriple: tc.triple,
				Goarch:       tc.goarch,
				Sigs:         tc.sigs,
				ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if err != nil {
				t.Fatalf("Translate(%s) error = %v", tc.name, err)
			}
			cmd := exec.Command(opt, "-S", "-passes=verify,mem2reg")
			cmd.Stdin = strings.NewReader(ll)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("opt -passes=verify,mem2reg failed: %v\n%s", err, out)
			}
			if leaks := auditMem2RegUndefPoison(string(out)); len(leaks) > 0 {
				t.Fatalf("post-mem2reg undef/poison leaks detected in %s:\n%s", tc.name, strings.Join(leaks, "\n"))
			}
		})
	}
}

// stripModuleTempHeader removes only the `; ModuleID = ...` and
// `source_filename = ...` lines populated from parseIRModule's temp filename.
func stripModuleTempHeader(ll string) string {
	lines := strings.Split(ll, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.HasPrefix(ln, "; ModuleID = ") || strings.HasPrefix(ln, "source_filename = ") {
			continue
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// TestP9VerifyTranslationDeterminism20x translates the full 5-architecture
// corpus 20 consecutive times and verifies 100% byte-for-byte identical IR
// (catching any nondeterministic Go map iteration leaking into emitted LLVM IR).
func TestP9VerifyTranslationDeterminism20x(t *testing.T) {
	for _, tc := range p9VerifyMultiArchCorpus() {
		t.Run(tc.name, func(t *testing.T) {
			var baselineRaw, baselineMod string
			for iter := 0; iter < 20; iter++ {
				f, err := Parse(tc.arch, tc.src)
				if err != nil {
					t.Fatalf("iter %d Parse error = %v", iter, err)
				}
				opts := Options{
					TargetTriple: tc.triple,
					Goarch:       tc.goarch,
					Sigs:         tc.sigs,
					ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
				}
				raw, err := translateIRText(f, opts)
				if err != nil {
					t.Fatalf("iter %d translateIRText error = %v", iter, err)
				}
				ll, err := Translate(f, opts)
				if err != nil {
					t.Fatalf("iter %d Translate error = %v", iter, err)
				}
				norm := stripModuleTempHeader(ll)
				if iter == 0 {
					baselineRaw = raw
					baselineMod = norm
				} else {
					if raw != baselineRaw {
						t.Fatalf("nondeterministic raw IR on iter %d for %s (len %d vs baseline %d)", iter, tc.name, len(raw), len(baselineRaw))
					}
					if norm != baselineMod {
						t.Fatalf("nondeterministic module IR on iter %d for %s (len %d vs baseline %d)", iter, tc.name, len(norm), len(baselineMod))
					}
				}
			}
		})
	}
}
