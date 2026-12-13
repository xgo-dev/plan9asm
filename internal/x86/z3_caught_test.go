package x86

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

var (
	reStoreDXVal = regexp.MustCompile(`store i64 %[A-Za-z0-9_]+, ptr %reg_DX\b`)
	reLoadDXVal  = regexp.MustCompile(`%[A-Za-z0-9_]+ = load i64, ptr %reg_DX\b`)
)

func TestImplicitDXAllocatedForCQOAndCDQWithIDIV(t *testing.T) {
	tests := []struct {
		name         string
		goarch       string
		src          string
		wantDXStores int
		wantDXLoads  int
		wantSubstrIR string
	}{
		{
			name:   "amd64 CQO+IDIVQ without explicit DX",
			goarch: "amd64",
			src: `TEXT ·divNeg7(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	CQO
	MOVQ	$-7, CX
	IDIVQ	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
			wantDXStores: 2, // CQO high-half write + IDIVQ remainder write
			wantDXLoads:  1, // IDIVQ high-half dividend read
			wantSubstrIR: "ashr i64 ",
		},
		{
			name:   "amd64 CDQ+IDIVL without explicit DX",
			goarch: "amd64",
			src: `TEXT ·div32Neg7(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	CDQ
	MOVL	$-7, CX
	IDIVL	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
			wantDXStores: 2, // CDQ high-half write + IDIVL remainder write
			wantDXLoads:  1, // IDIVL high-half dividend read
			wantSubstrIR: "ashr i32 ",
		},
		{
			name:   "386 CDQ+IDIVL without explicit DX",
			goarch: "386",
			src: `TEXT ·div32Neg7(SB),NOSPLIT,$0-8
	MOVL	a+0(FP), AX
	CDQ
	MOVL	$-7, CX
	IDIVL	CX
	MOVL	AX, ret+4(FP)
	RET
`,
			wantDXStores: 2,
			wantDXLoads:  1,
			wantSubstrIR: "ashr i32 ",
		},
		{
			name:   "amd64 standalone IDIVQ without CQO allocates implicit DX from OpTable",
			goarch: "amd64",
			src: `TEXT ·idivOnly(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	MOVQ	$-7, CX
	IDIVQ	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
			wantDXStores: 1, // IDIVQ remainder write
			wantDXLoads:  1, // IDIVQ high-half dividend read
			wantSubstrIR: "sdiv i128 ",
		},
		{
			name:   "amd64 1-op IMULQ allocates implicit DX",
			goarch: "amd64",
			src: `TEXT ·imul1(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	MOVQ	$3, CX
	IMULQ	CX
	MOVQ	AX, ret+8(FP)
	RET
`,
			wantDXStores: 1, // IMULQ high-half write
			wantDXLoads:  0,
			wantSubstrIR: "mul i128 ",
		},
		{
			name:   "amd64 CWD allocates implicit DX and stores sign extension",
			goarch: "amd64",
			src: `TEXT ·cwd(SB),NOSPLIT,$0-16
	MOVQ	a+0(FP), AX
	CWD
	MOVQ	AX, ret+8(FP)
	RET
`,
			wantDXStores: 1, // CWD 16-bit sign-extension merged & stored to %reg_DX
			wantDXLoads:  1, // storeRegSized(DX, I16) reads %reg_DX to preserve upper bits
			wantSubstrIR: "ashr i16 ",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			file, err := asm.Parse(asm.ArchAMD64, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			slotTy, off := asm.I64, int64(8)
			if tc.goarch == "386" {
				slotTy, off = asm.I32, 4
			}
			sig := asm.FuncSig{
				Name: "example.fn",
				Args: []asm.LLVMType{slotTy},
				Ret:  slotTy,
				Frame: asm.FrameLayout{
					Params:  []asm.FrameSlot{{Offset: 0, Type: slotTy, Index: 0, Field: -1}},
					Results: []asm.FrameSlot{{Offset: off, Type: slotTy, Index: 0, Field: -1}},
				},
			}
			var b strings.Builder
			if err := TranslateFunc(&b, file.Funcs[0], sig, testResolveSym("example"), nil, tc.goarch, "", asm.X87Auto, false); err != nil {
				t.Fatalf("TranslateFunc error = %v", err)
			}
			ir := b.String()
			if !strings.Contains(ir, "%reg_DX = alloca i64") {
				t.Fatalf("expected %%reg_DX alloca for implicit DX write/read, got:\n%s", ir)
			}
			if got := len(reStoreDXVal.FindAllString(ir, -1)); got < tc.wantDXStores {
				t.Fatalf("expected >= %d computed stores to %%reg_DX, got %d:\n%s", tc.wantDXStores, got, ir)
			}
			if got := len(reLoadDXVal.FindAllString(ir, -1)); got < tc.wantDXLoads {
				t.Fatalf("expected >= %d loads from %%reg_DX, got %d:\n%s", tc.wantDXLoads, got, ir)
			}
			if tc.wantSubstrIR != "" && !strings.Contains(ir, tc.wantSubstrIR) {
				t.Fatalf("expected %q in IR, got:\n%s", tc.wantSubstrIR, ir)
			}
			// When both CQO/CDQ store and IDIV load are present, verify the store precedes the load
			// (data flows from sign-extension through %reg_DX into the dividend).
			if tc.wantDXStores >= 2 && tc.wantDXLoads >= 1 {
				stIdx := reStoreDXVal.FindStringIndex(ir)[0]
				ldIdx := reLoadDXVal.FindStringIndex(ir)[0]
				if stIdx >= ldIdx {
					t.Fatalf("expected %%reg_DX store before %%reg_DX load (store=%d, load=%d):\n%s", stIdx, ldIdx, ir)
				}
			}
		})
	}
}

func TestX86DuplicateOpSpecsAgreeOnImplicit(t *testing.T) {
	groups := []struct {
		name  string
		specs []asm.OpSpec
	}{
		{"x86ScalarSpecs", x86ScalarSpecs},
		{"x86BranchAndSystemSpecs", x86BranchAndSystemSpecs},
		{"x86VecBinOpSpecs", x86VecBinOpSpecs},
		{"x86VecOtherSpecs", x86VecOtherSpecs},
		{"x86ExtraScalarSpecs", x86ExtraScalarSpecs},
		{"x86ExtraSIMDSpecs", x86ExtraSIMDSpecs},
		{"x86M2FMACVTSpecs", x86M2FMACVTSpecs},
		{"x86M2VecExtSpecs", x86M2VecExtSpecs},
		{"x86M3TailSpecs", x86M3TailSpecs},
	}
	type firstSeen struct {
		group    string
		implicit asm.RegMask
	}
	seen := make(map[asm.Op]firstSeen)
	for _, g := range groups {
		for _, spec := range g.specs {
			op := asm.Op(strings.ToUpper(string(spec.Op)))
			if prev, ok := seen[op]; ok {
				if prev.implicit != spec.Implicit {
					t.Errorf("op %s has conflicting Implicit masks: %s=%#x vs %s=%#x", op, prev.group, prev.implicit, g.name, spec.Implicit)
				}
			} else {
				seen[op] = firstSeen{group: g.name, implicit: spec.Implicit}
			}
		}
	}
	for _, tc := range []struct {
		op   asm.Op
		want asm.RegMask
	}{
		{"DIVQ", asm.ImplicitAX | asm.ImplicitDX},
		{"IDIVL", asm.ImplicitAX | asm.ImplicitDX},
		{"IDIVQ", asm.ImplicitAX | asm.ImplicitDX},
		{"CWD", asm.ImplicitAX | asm.ImplicitDX},
		{"XLAT", asm.ImplicitAX | asm.ImplicitBX},
	} {
		spec, ok := OpTable.Lookup(tc.op)
		if !ok || spec.Implicit != tc.want {
			t.Errorf("OpTable.Lookup(%s).Implicit = (%v, %#x), want (true, %#x)", tc.op, ok, spec.Implicit, tc.want)
		}
	}

	// Verify x86ExtraImplicitRegs allocates implicit CX/DI for REP STOSQ.
	repSrc := "TEXT ·repStos(SB),NOSPLIT,$0-0\n\tREP\n\tSTOSQ\n\tRET\n"
	repFile, err := asm.Parse(asm.ArchAMD64, repSrc)
	if err != nil {
		t.Fatal(err)
	}
	var repOut strings.Builder
	if err := TranslateFunc(&repOut, repFile.Funcs[0], asm.FuncSig{Name: "example.repStos", Ret: asm.Void}, testResolveSym("example"), nil, "amd64", "", asm.X87Auto, false); err != nil {
		t.Fatalf("TranslateFunc(REP STOSQ) error = %v", err)
	}
	for _, want := range []string{"%reg_CX = alloca i64", "%reg_DI = alloca i64"} {
		if !strings.Contains(repOut.String(), want) {
			t.Fatalf("expected %q for REP STOSQ, got:\n%s", want, repOut.String())
		}
	}
}

func TestX86StrictAllocasAndImplicitRegsCoverage(t *testing.T) {
	if len(AllOpSpecs()) == 0 {
		t.Fatalf("AllOpSpecs() returned empty slice")
	}

	// Verify strictAllocas fails closed on every register file when scanUsedRegs missed a register.
	fn := asm.Func{
		Instrs: []asm.Instr{
			{Op: "MOVQ", Args: []asm.Operand{{Kind: asm.OpReg, Reg: asm.AX}, {Kind: asm.OpReg, Reg: asm.AX}}},
		},
	}
	sig := asm.FuncSig{Name: "example.strict", Args: []asm.LLVMType{asm.I64}, ArgRegs: []asm.Reg{asm.AX}, Ret: asm.Void}
	var b strings.Builder
	c := newAMD64Ctx(&b, fn, sig, testResolveSym("example"), nil, false)
	if err := c.emitEntryAllocas(); err != nil {
		t.Fatalf("emitEntryAllocas error = %v", err)
	}
	if _, err := c.loadReg(asm.Reg("R15")); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated GP read")
	}
	if err := c.storeRegUnchecked(asm.Reg("R15"), "0"); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated GP write")
	}
	if _, err := c.loadY(asm.Reg("Y7")); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated Y read")
	}
	if err := c.storeY(asm.Reg("Y7"), "<32 x i8> zeroinitializer"); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated Y write")
	}
	if _, err := c.loadX(asm.Reg("X7")); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated X read")
	}
	if _, err := c.loadK(asm.Reg("K3")); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated K read")
	}
	if err := c.storeK(asm.Reg("K3"), "0"); err == nil {
		t.Fatalf("expected strictAllocas error on unallocated K write")
	}
	if got := c.loadRegOrZero(asm.Reg("R15")); got != "0" {
		t.Fatalf("loadRegOrZero(R15) = %q, want 0", got)
	}
	if got, err := c.loadRetFloatRegTyped(0, asm.LLVMType("double")); err != nil || got != asm.LLVMZeroValue(asm.LLVMType("double")) {
		t.Fatalf("loadRetFloatRegTyped(unallocated) = (%q, %v), want (%q, nil)", got, err, asm.LLVMZeroValue(asm.LLVMType("double")))
	}
	if got, err := c.addrFromPlainMem(asm.MemRef{Segment: asm.GS, Off: 0x30}); err != nil || got == "" {
		t.Fatalf("addrFromPlainMem(0x30(GS)) = (%q, %v)", got, err)
	}
	// Non-strict fallback for K regs (used by direct helper unit tests).
	c.strictAllocas = false
	if got, err := c.loadK(asm.Reg("K3")); err != nil || got != "0" {
		t.Fatalf("non-strict loadK(K3) = (%q, %v), want (0, nil)", got, err)
	}
	if err := c.storeK(asm.Reg("K3"), "1"); err != nil {
		t.Fatalf("non-strict storeK(K3) error = %v", err)
	}

	// Verify V4FMADDPS.BCST (dotted op), 386 INT $0x80, and KSHIFTLB imm >= width saturation.
	t.Run("v4fmaddps_bcst_and_kshift", func(t *testing.T) {
		src := `TEXT ·v4k(SB),NOSPLIT,$0-16
	MOVQ	ptr+0(FP), SI
	V4FMADDPS.BCST	0(SI), Z0, Z4
	KMOVB	AX, K1
	KSHIFTLB	$8, K1, K2
	KSHIFTLB	$2, K1, K3
	RET
`
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		s := asm.FuncSig{
			Name:  "example.v4k",
			Args:  []asm.LLVMType{asm.Ptr},
			Ret:   asm.Void,
			Frame: asm.FrameLayout{Params: []asm.FrameSlot{{Offset: 0, Type: asm.Ptr, Index: 0, Field: -1}}},
		}
		if err := TranslateFunc(&out, f.Funcs[0], s, testResolveSym("example"), nil, "amd64", "", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc error = %v", err)
		}
		ir := out.String()
		if !strings.Contains(ir, "%z3 = alloca <64 x i8>") || !strings.Contains(ir, "store i64 0, ptr %k2") {
			t.Fatalf("unexpected IR:\n%s", ir)
		}
	})

	t.Run("386_int80_allocates_implicit_gprs", func(t *testing.T) {
		src := `TEXT ·int80(SB),NOSPLIT,$0-0
	INT	$0x80
	RET
`
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		s := asm.FuncSig{Name: "example.int80", Ret: asm.Void}
		if err := TranslateFunc(&out, f.Funcs[0], s, testResolveSym("example"), nil, "386", "i386-unknown-linux-gnu", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(INT 0x80) error = %v", err)
		}
		for _, reg := range []string{"AX", "BX", "CX", "DX", "SI", "DI", "BP"} {
			if !strings.Contains(out.String(), "%reg_"+reg+" = alloca i64") {
				t.Fatalf("missing %%reg_%s alloca for 386 INT $0x80:\n%s", reg, out.String())
			}
		}
	})

	t.Run("386_int3_keeps_only_base_registers", func(t *testing.T) {
		f, err := asm.Parse(asm.ArchAMD64, "TEXT ·breakpoint(SB),NOSPLIT,$0-0\nINT $3\nRET\n")
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		s := asm.FuncSig{Name: "example.breakpoint", Ret: asm.Void}
		if err := TranslateFunc(&out, f.Funcs[0], s, testResolveSym("example"), nil, "386", "i386-unknown-linux-gnu", asm.X87Auto, false); err != nil {
			t.Fatal(err)
		}
		for _, reg := range []string{"BX", "CX", "DX", "SI", "DI", "BP"} {
			if strings.Contains(out.String(), "%reg_"+reg+" = alloca") {
				t.Errorf("INT $3 allocated a syscall register %s", reg)
			}
		}
	})

	t.Run("call_multi_field_return_allocates_abi_return_regs", func(t *testing.T) {
		src := `TEXT ·caller(SB),NOSPLIT,$0-0
	CALL	·callee(SB)
	RET
`
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		sigs := map[string]asm.FuncSig{
			"example.callee": {Name: "example.callee", Ret: asm.LLVMType("{ptr, i64}")},
		}
		var out strings.Builder
		s := asm.FuncSig{Name: "example.caller", Ret: asm.Void}
		if err := TranslateFunc(&out, f.Funcs[0], s, testResolveSym("example"), sigs, "386", "i386-unknown-linux-gnu", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(CALL multi-field) error = %v", err)
		}
		if !strings.Contains(out.String(), "%reg_BX = alloca i64") {
			t.Fatalf("missing %%reg_BX alloca for multi-field CALL return:\n%s", out.String())
		}
	})

	t.Run("known_call_rejects_missing_argument_register", func(t *testing.T) {
		for _, op := range []string{"CALL", "JMP"} {
			src := "TEXT ·caller(SB),NOSPLIT,$0-0\n\t" + op + " ·callee(SB)\n\tRET\n"
			f, err := asm.Parse(asm.ArchAMD64, src)
			if err != nil {
				t.Fatal(err)
			}
			sigs := map[string]asm.FuncSig{
				"example.callee": {
					Name: "example.callee", Args: []asm.LLVMType{asm.I64},
					ArgRegs: []asm.Reg{asm.Reg("R15")}, Ret: asm.Void,
				},
			}
			var out strings.Builder
			caller := asm.FuncSig{Name: "example.caller", Ret: asm.Void}
			err = TranslateFunc(&out, f.Funcs[0], caller, testResolveSym("example"), sigs, "amd64", "", asm.X87Auto, false)
			if err == nil || !strings.Contains(err.Error(), "read of unallocated register R15") {
				t.Errorf("%s with missing R15: got %v", op, err)
			}
		}
	})

	t.Run("tailcall_requires_all_explicit_argument_registers", func(t *testing.T) {
		src := "TEXT ·caller(SB),NOSPLIT,$0-0\nJMP ·callee(SB)\n"
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		sig := asm.FuncSig{Name: "example.caller", Ret: asm.Void}
		sigs := map[string]asm.FuncSig{"example.callee": {
			Args: []asm.LLVMType{asm.I64, asm.I64}, ArgRegs: []asm.Reg{asm.AX}, Ret: asm.Void,
		}}
		var out strings.Builder
		err = TranslateFunc(&out, f.Funcs[0], sig, testResolveSym("example"), sigs, "amd64", "x86_64-unknown-linux-gnu", asm.X87Auto, false)
		if err == nil || !strings.Contains(err.Error(), "1 argument registers for 2 arguments") {
			t.Fatalf("JMP with missing argument register: %v", err)
		}
	})

	t.Run("386_indirect_call_rejects_dynamic_stack_size", func(t *testing.T) {
		src := "TEXT ·caller(SB),NOSPLIT,$0-0\nSUBL AX, SP\nCALL *foo(SB)\nRET\n"
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		sig := asm.FuncSig{Name: "example.caller", Ret: asm.Void}
		err = TranslateFunc(&out, f.Funcs[0], sig, testResolveSym("example"), nil, "386", "i386-unknown-linux-gnu", asm.X87Auto, false)
		if !errors.Is(err, asm.ErrProbeNeedsContext) || !strings.Contains(err.Error(), "outgoing stack size") {
			t.Fatalf("CALL with indeterminate outgoing size: %v", err)
		}
	})

	t.Run("indirect_star_call_and_jmp_symbol_or_reg", func(t *testing.T) {
		src := `TEXT ·indCall(SB),NOSPLIT,$0-0
	CALL	*foo(SB)
	JMP	*foo(SB)
`
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		s := asm.FuncSig{Name: "example.indCall", Ret: asm.Void}
		if err := TranslateFunc(&out, f.Funcs[0], s, testResolveSym("example"), nil, "386", "i386-unknown-linux-gnu", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(CALL *foo(SB)) error = %v", err)
		}
		ir := out.String()
		if !strings.Contains(ir, `load ptr, ptr @"example.foo", align 1`) || !strings.Contains(ir, "ptrtoint ptr ") {
			t.Fatalf("expected indirect pointer load from @\"example.foo\", got:\n%s", ir)
		}

		// Also cover *REG tokenized as OpSym (plus error path for malformed *sym(SB)).
		fnReg := asm.Func{
			Instrs: []asm.Instr{
				{Op: "CALL", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "*CX"}}},
				{Op: "JMP", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "*DX"}}},
			},
		}
		var outReg strings.Builder
		if err := TranslateFunc(&outReg, fnReg, s, testResolveSym("example"), nil, "amd64", "x86_64-unknown-linux-gnu", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(CALL *CX / JMP *DX) error = %v", err)
		}
		if !strings.Contains(outReg.String(), "%reg_CX = alloca i64") || !strings.Contains(outReg.String(), "%reg_DX = alloca i64") {
			t.Fatalf("expected CX/DX allocas for *REG OpSym, got:\n%s", outReg.String())
		}
		fnBad := asm.Func{
			Instrs: []asm.Instr{
				{Op: "CALL", Args: []asm.Operand{{Kind: asm.OpSym, Sym: "*(SB)"}}},
			},
		}
		var outBad strings.Builder
		if err := TranslateFunc(&outBad, fnBad, s, testResolveSym("example"), nil, "amd64", "x86_64-unknown-linux-gnu", asm.X87Auto, false); err == nil {
			t.Fatalf("expected error for malformed CALL *(SB)")
		}
	})

	t.Run("386_indirect_call_passes_stack_args", func(t *testing.T) {
		src := `TEXT ·pushAndCall(SB),NOSPLIT,$0-0
	PUSHL	$7
	CALL	*foo(SB)
	POPL	CX
	RET
`
		f, err := asm.Parse(asm.ArchAMD64, src)
		if err != nil {
			t.Fatal(err)
		}
		s := asm.FuncSig{Name: "example.pushAndCall", Ret: asm.I32}
		for _, triple := range []string{"i386-unknown-linux-gnu", "i686-pc-windows-msvc", ""} {
			var out strings.Builder
			if err := TranslateFunc(&out, f.Funcs[0], s, testResolveSym("example"), nil, "386", triple, asm.X87Auto, false); err != nil {
				t.Fatalf("TranslateFunc(386 PUSHL $7; CALL *foo(SB), triple=%q) error = %v", triple, err)
			}
			ir := out.String()
			if !strings.Contains(ir, "store i32 7, ptr ") || !strings.Contains(ir, "call i32 ") || strings.Contains(ir, "call i64 ") {
				t.Fatalf("expected 386 i32 stack-arg indirect call for triple=%q, got:\n%s", triple, ir)
			}
			if !strings.Contains(ir, "zext i32 ") {
				t.Fatalf("expected i32 return zero-extended into AX slot for triple=%q, got:\n%s", triple, ir)
			}
		}

		// Windows/386 stdlib asmstdcall pattern (CALL 0(BX) after copying args to SP) must also lower cleanly.
		winSrc := `TEXT ·asmstdcall(SB),NOSPLIT,$0-4
	MOVL	fn+0(FP), BX
	MOVL	SP, BP
	CALL	0(BX)
	MOVL	BP, SP
	RET
`
		wf, err := asm.Parse(asm.ArchAMD64, winSrc)
		if err != nil {
			t.Fatal(err)
		}
		ws := asm.FuncSig{
			Name:  "example.asmstdcall",
			Args:  []asm.LLVMType{asm.Ptr},
			Ret:   asm.Void,
			Frame: asm.FrameLayout{Params: []asm.FrameSlot{{Offset: 0, Type: asm.Ptr, Index: 0, Field: -1}}},
		}
		var winOut strings.Builder
		if err := TranslateFunc(&winOut, wf.Funcs[0], ws, testResolveSym("example"), nil, "386", "i686-pc-windows-msvc", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(windows/386 CALL 0(BX)) error = %v", err)
		}
		if !strings.Contains(winOut.String(), "load ptr, ptr ") || !strings.Contains(winOut.String(), "call i32 ") {
			t.Fatalf("expected pointer-width load + i32 stack-arg indirect call for windows/386 CALL 0(BX):\n%s", winOut.String())
		}

		// Offset-adjusted JMP sym+8(SB) also lowers through tailCallIndirectAddrAndRet and must allocate local_stack on 386.
		jmpSrc := "TEXT ·jmpOff(SB),NOSPLIT,$0-0\n\tJMP\tsym+8(SB)\n"
		jf, err := asm.Parse(asm.ArchAMD64, jmpSrc)
		if err != nil {
			t.Fatal(err)
		}
		var jmpOut strings.Builder
		if err := TranslateFunc(&jmpOut, jf.Funcs[0], asm.FuncSig{Name: "example.jmpOff", Ret: asm.Void}, testResolveSym("example"), nil, "386", "i386-unknown-linux-gnu", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(386 JMP sym+8(SB)) error = %v", err)
		}
		if !strings.Contains(jmpOut.String(), "%local_stack = alloca") || !strings.Contains(jmpOut.String(), "call i32 ") {
			t.Fatalf("expected 386 JMP sym+8(SB) to allocate local_stack and pass i32 stack args, got:\n%s", jmpOut.String())
		}
	})
}

func TestImplicitDIAllocatedForPopalAndMaskmov(t *testing.T) {
	// Reproduces 386 POPAL -> MASKMOVOU where DI is only ever accessed implicitly:
	// POPAL restores DI from the stack and MASKMOVOU uses DI as the masked store destination.
	// Without allocating %reg_DI, MASKMOVOU silently passed `inttoptr i64 0 to ptr`.
	src := `TEXT ·popalMaskmov(SB),NOSPLIT,$0-4
	MOVL	dst+0(FP), AX
	PUSHL	AX
	PUSHL	AX
	PUSHL	AX
	PUSHL	AX
	PUSHL	AX
	PUSHL	AX
	PUSHL	AX
	PUSHL	AX
	POPAL
	MASKMOVOU	X1, X0
	RET
`
	file, err := asm.Parse(asm.ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	sig := asm.FuncSig{
		Name: "example.popalMaskmov",
		Args: []asm.LLVMType{asm.I32},
		Ret:  asm.Void,
		Frame: asm.FrameLayout{
			Params: []asm.FrameSlot{{Offset: 0, Type: asm.I32, Index: 0, Field: -1}},
		},
	}
	var out strings.Builder
	if err := TranslateFunc(&out, file.Funcs[0], sig, testResolveSym("example"), nil, "386", "", asm.X87Auto, false); err != nil {
		t.Fatalf("TranslateFunc(POPAL+MASKMOVOU) error = %v", err)
	}
	ir := out.String()
	if !strings.Contains(ir, "%reg_DI = alloca i64") {
		t.Fatalf("expected %%reg_DI alloca for POPAL -> MASKMOVOU, got:\n%s", ir)
	}
	if strings.Contains(ir, "inttoptr i64 0 to ptr") {
		t.Fatalf("MASKMOVOU passed NULL inttoptr i64 0 instead of loaded %%reg_DI:\n%s", ir)
	}
	reStoreDI := regexp.MustCompile(`store i64 %[A-Za-z0-9_]+, ptr %reg_DI\b`)
	reLoadDI := regexp.MustCompile(`(%[A-Za-z0-9_]+) = load i64, ptr %reg_DI\b`)
	stLoc := reStoreDI.FindStringIndex(ir)
	ldMatch := reLoadDI.FindStringSubmatchIndex(ir)
	if stLoc == nil || ldMatch == nil || stLoc[0] >= ldMatch[0] {
		t.Fatalf("expected POPAL store to %%reg_DI before MASKMOVOU load from %%reg_DI:\n%s", ir)
	}
	diVal := ir[ldMatch[2]:ldMatch[3]]
	if !strings.Contains(ir, "inttoptr i64 "+diVal+" to ptr") {
		t.Fatalf("expected MASKMOVOU destination ptr from loaded %%reg_DI (%s), got:\n%s", diVal, ir)
	}

	// Also verify standalone MASKMOVQ / VMASKMOVDQU allocate implicit DI via implicitRegByteEffects.
	for _, op := range []string{"MASKMOVQ", "MASKMOVOU", "VMASKMOVDQU"} {
		s := "TEXT ·m(SB),NOSPLIT,$0-0\n\t" + op + " X1, X0\n\tRET\n"
		if op == "MASKMOVQ" {
			s = "TEXT ·m(SB),NOSPLIT,$0-0\n\tMASKMOVQ M1, M0\n\tRET\n"
		}
		f, err := asm.Parse(asm.ArchAMD64, s)
		if err != nil {
			t.Fatalf("parse %s: %v", op, err)
		}
		var b strings.Builder
		if err := TranslateFunc(&b, f.Funcs[0], asm.FuncSig{Name: "example.m", Ret: asm.Void}, testResolveSym("example"), nil, "amd64", "", asm.X87Auto, false); err != nil {
			t.Fatalf("TranslateFunc(%s) error = %v", op, err)
		}
		if !strings.Contains(b.String(), "%reg_DI = alloca i64") || strings.Contains(b.String(), "inttoptr i64 0 to ptr") {
			t.Fatalf("%s did not allocate/load %%reg_DI:\n%s", op, b.String())
		}
	}
}
