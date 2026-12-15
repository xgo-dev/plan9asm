package x86

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"strings"
)

type amd64EmitBr func(target string)
type amd64EmitCondBr func(cond string, target string, fall string) error

func EmitPrelude(b *strings.Builder, goarch string, file *asm.File) {
	EmitPreludeWithX87Mode(b, goarch, asm.X87Auto, file)
}

func EmitPreludeWithX87Mode(b *strings.Builder, goarch string, x87Mode asm.X87Mode, file *asm.File) {
	if file != nil {
		usesTLS := false
		for _, fn := range file.Funcs {
			for _, ins := range fn.Instrs {
				for _, arg := range ins.Args {
					if arg.Kind == asm.OpMem && arg.Mem.GoTLSOffset {
						usesTLS = true
						break
					}
				}
				if usesTLS {
					break
				}
			}
			if usesTLS {
				break
			}
		}
		if usesTLS {
			b.WriteString("@runtime.tlsg = external thread_local(localexec) global i8\ndeclare ptr @llvm.threadlocal.address.p0(ptr)\ndeclare ptr @llvm.thread.pointer()\n")
		}
	}
	// Generic LLVM intrinsics used by amd64 lowering.
	b.WriteString("declare i64 @llvm.cttz.i64(i64, i1)\n")
	b.WriteString("declare i32 @llvm.cttz.i32(i32, i1)\n")
	b.WriteString("declare i64 @llvm.ctlz.i64(i64, i1)\n")
	b.WriteString("declare i32 @llvm.ctlz.i32(i32, i1)\n")
	b.WriteString("declare i64 @llvm.ctpop.i64(i64)\n")
	b.WriteString("declare i32 @llvm.ctpop.i32(i32)\n")
	b.WriteString("declare i64 @llvm.bswap.i64(i64)\n")
	b.WriteString("declare i32 @llvm.bswap.i32(i32)\n")
	b.WriteString("declare double @llvm.sqrt.f64(double)\n")
	b.WriteString("declare double @llvm.rint.f64(double)\n")
	if goarch == "386" {
		b.WriteString("declare double @llvm.floor.f64(double)\n")
		b.WriteString("declare double @llvm.ceil.f64(double)\n")
		b.WriteString("declare double @llvm.trunc.f64(double)\n")
		b.WriteString("declare double @llvm.fabs.f64(double)\n")
	}
	b.WriteString("declare <16 x i8> @llvm.x86.ssse3.pshuf.b.128(<16 x i8>, <16 x i8>)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.aesni.aesenc(<2 x i64>, <2 x i64>)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.aesni.aesenclast(<2 x i64>, <2 x i64>)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.aesni.aesdec(<2 x i64>, <2 x i64>)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.aesni.aesdeclast(<2 x i64>, <2 x i64>)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.aesni.aesimc(<2 x i64>)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.aesni.aeskeygenassist(<2 x i64>, i8 immarg)\n")
	b.WriteString("\n")
	// x86-64 CRC32 (SSE4.2) and PCLMULQDQ intrinsics.
	b.WriteString("declare i64 @llvm.x86.sse42.crc32.64.64(i64, i64)\n")
	b.WriteString("declare i32 @llvm.x86.sse42.crc32.32.32(i32, i32)\n")
	b.WriteString("declare i32 @llvm.x86.sse42.crc32.32.16(i32, i16)\n")
	b.WriteString("declare i32 @llvm.x86.sse42.crc32.32.8(i32, i8)\n")
	b.WriteString("declare <2 x i64> @llvm.x86.pclmulqdq(<2 x i64>, <2 x i64>, i8 immarg)\n")
	// SSE2 helpers used by stdlib asm (e.g. internal/bytealg).
	b.WriteString("declare i32 @llvm.x86.sse2.pmovmskb.128(<16 x i8>)\n")
	b.WriteString("\n")
	b.WriteString("\n")
	if goarch == "386" {
		emit386StringHelpers(b, file)
	}
	if x87Mode == asm.X87Software && file != nil {
		emitX87SoftwareArithHelpers(b, file)
	}
}

func emit386StringHelpers(b *strings.Builder, file *asm.File) {
	needMOVSB, needMOVSL, needSTOSL, needSCASB := false, false, false, false
	for _, fn := range file.Funcs {
		for _, ins := range fn.Instrs {
			switch strings.ToUpper(string(ins.Op)) {
			case "MOVSB":
				needMOVSB = true
			case "MOVSL":
				needMOVSL = true
			case "STOSL":
				needSTOSL = true
			case "SCASB":
				needSCASB = true
			}
		}
	}
	if needMOVSB {
		emit386MOVSHelper(b, "__plan9asm_movsb", "i8", 1)
	}
	if needMOVSL {
		emit386MOVSHelper(b, "__plan9asm_movsl", "i32", 4)
	}
	if needSTOSL {
		b.WriteString(`define internal void @__plan9asm_rep_stosl(i64 %addr, i32 %value, i64 %count, i1 %backward) {
entry:
  br label %loop
loop:
  %cur = phi i64 [ %addr, %entry ], [ %next, %body ]
  %left = phi i64 [ %count, %entry ], [ %remaining, %body ]
  %done = icmp eq i64 %left, 0
  br i1 %done, label %exit, label %body
body:
  %ptr = inttoptr i64 %cur to ptr
  store i32 %value, ptr %ptr, align 1
  %step = select i1 %backward, i64 -4, i64 4
  %next = add i64 %cur, %step
  %remaining = sub i64 %left, 1
  br label %loop
exit:
  ret void
}

`)
	}
	if needSCASB {
		b.WriteString(`define internal { i64, i64, i1 } @__plan9asm_repne_scasb(i64 %addr, i8 %needle, i64 %count, i1 %backward) {
entry:
  br label %loop
loop:
  %cur = phi i64 [ %addr, %entry ], [ %next, %miss ]
  %left = phi i64 [ %count, %entry ], [ %remaining, %miss ]
  %empty = icmp eq i64 %left, 0
  br i1 %empty, label %not_found, label %scan
scan:
  %ptr = inttoptr i64 %cur to ptr
  %value = load i8, ptr %ptr, align 1
  %equal = icmp eq i8 %value, %needle
  %step = select i1 %backward, i64 -1, i64 1
  %scan_next = add i64 %cur, %step
  %scan_remaining = sub i64 %left, 1
  br i1 %equal, label %found, label %miss
miss:
  %next = phi i64 [ %scan_next, %scan ]
  %remaining = phi i64 [ %scan_remaining, %scan ]
  br label %loop
found:
  %found0 = insertvalue { i64, i64, i1 } undef, i64 %scan_next, 0
  %found1 = insertvalue { i64, i64, i1 } %found0, i64 %scan_remaining, 1
  %found2 = insertvalue { i64, i64, i1 } %found1, i1 true, 2
  ret { i64, i64, i1 } %found2
not_found:
  %miss0 = insertvalue { i64, i64, i1 } undef, i64 %cur, 0
  %miss1 = insertvalue { i64, i64, i1 } %miss0, i64 %left, 1
  %miss2 = insertvalue { i64, i64, i1 } %miss1, i1 false, 2
  ret { i64, i64, i1 } %miss2
}

`)
	}
}

func emit386MOVSHelper(b *strings.Builder, name, ty string, width int) {
	fmt.Fprintf(b, "define internal void @%s(i64 %%dst, i64 %%src, i64 %%count, i1 %%backward) {\n", name)
	b.WriteString(`entry:
  %step = select i1 %backward, i64 `)
	fmt.Fprintf(b, "-%d, i64 %d\n", width, width)
	b.WriteString(`  br label %loop
loop:
  %cur_dst = phi i64 [ %dst, %entry ], [ %next_dst, %body ]
  %cur_src = phi i64 [ %src, %entry ], [ %next_src, %body ]
  %left = phi i64 [ %count, %entry ], [ %remaining, %body ]
  %done = icmp eq i64 %left, 0
  br i1 %done, label %exit, label %body
body:
  %dst_ptr = inttoptr i64 %cur_dst to ptr
  %src_ptr = inttoptr i64 %cur_src to ptr
`)
	fmt.Fprintf(b, "  %%value = load %s, ptr %%src_ptr, align 1\n", ty)
	fmt.Fprintf(b, "  store %s %%value, ptr %%dst_ptr, align 1\n", ty)
	b.WriteString(`  %next_dst = add i64 %cur_dst, %step
  %next_src = add i64 %cur_src, %step
  %remaining = sub i64 %left, 1
  br label %loop
exit:
  ret void
}

`)
}

func translateFuncAMD64(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, annotateSource bool) error {
	return TranslateFunc(b, fn, sig, resolve, sigs, "amd64", "", asm.X87Auto, annotateSource)
}

func TranslateFunc(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, goarch, targetTriple string, x87Mode asm.X87Mode, annotateSource bool) error {
	return TranslateFuncWithOptions(b, fn, sig, asm.Options{
		ResolveSym:     resolve,
		Sigs:           sigs,
		Goarch:         goarch,
		TargetTriple:   targetTriple,
		X87Mode:        x87Mode,
		AnnotateSource: annotateSource,
	})
}

func TranslateFuncWithOptions(b *strings.Builder, fn asm.Func, sig asm.FuncSig, opt asm.Options) error {
	return TranslateFuncWithFeatureAttrs(b, fn, sig, opt, nil, nil)
}

func TranslateFuncWithFeatureAttrs(b *strings.Builder, fn asm.Func, sig asm.FuncSig, opt asm.Options, featureAttrRef func(string) string, usedSymbols map[string]bool) error {
	if ok, err := translateWindows386StdCall(b, fn, sig, opt); ok {
		return err
	}
	if ok, err := translateWindows386Entry(b, fn, sig, opt); ok {
		return err
	}
	if ok, err := translateWindowsAMD64StdCall(b, fn, sig, opt); ok {
		return err
	}
	fmt.Fprintf(b, "define %s %s(", sig.Ret, asm.LLVMGlobal(sig.Name))
	for i, t := range sig.Args {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(b, "%s %%arg%d", t, i)
	}
	b.WriteString(")")
	if sig.Attrs != "" {
		b.WriteString(" " + sig.Attrs)
	}
	for _, ins := range fn.Instrs {
		if ReadsCallerPC(ins, opt.Goarch) {
			b.WriteString(" noinline")
			break
		}
	}
	if marker, thunk := rawFunctionPayload(fn); marker != nil {
		if !thunk && sig.Ret != asm.Void {
			return fmt.Errorf("%w: raw jump-to-return marker has no defined result", asm.ErrProbeNeedsContext)
		}
		// Prefix data stays in the owning function's text section. On x86 the
		// original sequence can execute directly at the function entry.
		kind := "prefix"
		t := opt.TargetTriple
		if matchesX86Target(opt.Goarch, t) {
			kind = "prologue"
		}
		if thunk && (opt.Goarch != "amd64" || !matchesX86Target("amd64", t)) {
			return fmt.Errorf("%w: native x86-64 register thunk requires an explicit x86-64 target", asm.ErrProbeNeedsContext)
		}
		fmt.Fprintf(b, " noinline %s [%d x i8] c\"", kind, len(marker))
		for _, v := range marker {
			fmt.Fprintf(b, "\\%02X", v)
		}
		b.WriteString("\" {\n  call void asm sideeffect \"\", \"~{memory}\"()\n")
		if sig.Ret == asm.Void {
			b.WriteString("  ret void\n")
		} else {
			if sig.Ret != asm.I64 && sig.Ret != asm.I32 {
				return fmt.Errorf("%w: unsupported register thunk result %s", asm.ErrProbeNeedsContext, sig.Ret)
			}
			fmt.Fprintf(b, "  %%native_result = call %s asm sideeffect \"\", \"={ax}\"()\n  ret %s %%native_result\n", sig.Ret, sig.Ret)
		}
		b.WriteString("}\n")
		return nil
	}
	b.WriteString(" {\n")

	c := newX86Ctx(b, fn, sig, opt.ResolveSym, opt.Sigs, opt.Goarch, opt.TargetTriple, opt.AnnotateSource)
	c.x87Mode = opt.X87Mode
	c.initFeatureOutlining(fn, featureAttrRef, usedSymbols)
	c.fxSpill = usesFXSpill(fn)
	if c.fxSpill {
		if _, err := CheckPreparedABI0ResultInit(fn, sig, opt.Goarch, opt.ResolveSym, opt.Sigs, opt.X87Mode, opt.TargetTriple); err != nil {
			return err
		}
	}
	c.volatileGlobals = opt.VolatileGlobals
	if layout := c.stackCallLayout(); layout.wordSize != 0 {
		c.findStackCallWords(layout)
	}
	if err := c.emitEntryAllocas(); err != nil {
		return err
	}
	if err := c.lowerBlocks(); err != nil {
		return err
	}

	b.WriteString("}\n")
	if c.helperDefs.Len() > 0 {
		b.WriteString(c.helperDefs.String())
	}
	return nil
}

func (c *amd64Ctx) initBlockLabels() {
	names := make([]string, len(c.blocks))
	for i, blk := range c.blocks {
		names[i] = blk.name
	}
	c.blockLabels = asm.NewBlockLabelTable(names)
}

func (c *amd64Ctx) blockLabel(bi int) string {
	if c.blockLabels == nil {
		c.initBlockLabels()
	}
	return c.blockLabels.Block(bi)
}

func (c *amd64Ctx) targetLabel(name string) string {
	if c.blockLabels == nil {
		c.initBlockLabels()
	}
	return c.blockLabels.Target(name)
}

func (c *amd64Ctx) lowerBlocks() error {
	emitBr := func(target string) {
		fmt.Fprintf(c.b, "  br label %%%s\n", c.targetLabel(target))
	}
	emitCondBr := func(cond string, target string, fall string) error {
		fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n", cond, c.targetLabel(target), c.targetLabel(fall))
		return nil
	}

	if c.usedX87 && !c.useHardwareX87() {
		c.x87CWInitInBlock = c.computeX87SWCWInit()
	}

	for bi := 0; bi < len(c.blocks); bi++ {
		if len(c.x87CWInitInBlock) == len(c.blocks) {
			c.x87CWInitialized = c.x87CWInitInBlock[bi]
		}
		blk := c.blocks[bi]
		if bi != 0 {
			fmt.Fprintf(c.b, "\n%s:\n", c.blockLabel(bi))
		}

		terminated := false
		for ii, ins := range blk.instrs {
			c.emitSourceComment(ins)
			term, err := c.lowerInstr(bi, ii, ins, emitBr, emitCondBr)
			if err != nil {
				return fmt.Errorf("%q: %w", ins.Raw, err)
			}
			if term {
				terminated = true
				break
			}
		}
		if terminated {
			continue
		}
		if c.repeatPrefix != "" && bi+1 == len(c.blocks) {
			prefix := c.repeatPrefix
			c.repeatPrefix = ""
			if c.goarch == "386" {
				return fmt.Errorf("386 %s prefix has no following string instruction", prefix)
			}
		}
		// Fallthrough.
		if bi+1 < len(c.blocks) {
			emitBr(c.blocks[bi+1].name)
			continue
		}
		c.lowerRetZero()
	}
	return nil
}

func (c *amd64Ctx) lowerInstr(bi int, ii int, ins asm.Instr, emitBr amd64EmitBr, emitCondBr amd64EmitCondBr) (terminated bool, err error) {
	c.allowSPWrite = models386SPWrite(ins)
	defer func() { c.allowSPWrite = false }()
	op := strings.ToUpper(string(ins.Op))
	c.indirectStackWords = 0
	if c.stackCallLayout().wordSize != 0 && c.isIndirectControlTransfer(op, ins) {
		words := c.stackCallWords[c.blockBase[bi]+ii]
		if words < 0 {
			return false, fmt.Errorf("%w: cannot determine the outgoing stack size for %s indirect %s", asm.ErrProbeNeedsContext, c.goarch, op)
		}
		c.indirectStackWords = words
	}
	locked := c.lockPrefix
	if op != "LOCK" {
		c.lockPrefix = false
	}
	c.zeroUpperVector = strings.HasPrefix(op, "V")
	if c.repeatPrefix != "" && op != "MOVSB" && op != "MOVSW" && op != "MOVSL" && op != "MOVSQ" &&
		op != "STOSB" && op != "STOSW" && op != "STOSL" && op != "STOSQ" &&
		op != "SCASB" && op != "SCASW" && op != "SCASL" && op != "SCASQ" &&
		op != "CMPSB" && op != "CMPSW" && op != "CMPSL" && op != "CMPSQ" &&
		op != "LODSB" && op != "LODSW" && op != "LODSL" && op != "LODSQ" {
		prefix := c.repeatPrefix
		c.repeatPrefix = ""
		if c.goarch == "386" {
			return false, fmt.Errorf("386 %s prefix is unsupported for %s", prefix, op)
		}
	}
	if strings.HasPrefix(op, "GET_TLS(") || op == "PUSH_REGS_HOST_TO_ABI0()" || op == "POP_REGS_HOST_TO_ABI0()" {
		return false, fmt.Errorf("%w: expand runtime assembly macro %s before x86 translation", asm.ErrProbeNeedsContext, op)
	}
	if c.fxSpill {
		if format, ok := fpSpillAt(c.blocks[bi].instrs, ii); ok {
			return false, c.emitFXSpill(format, ins)
		}
	}
	switch asm.Op(op) {
	case asm.OpTEXT, asm.OpBYTE, asm.OpWORD, asm.OpLONG, asm.OpQUAD:
		return false, nil
	case asm.OpRET:
		if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpSym && strings.HasSuffix(ins.Args[0].Sym, "(SB)") {
			return true, c.tailCallAndRet(ins.Args[0])
		}
		if len(ins.Args) > 1 {
			return true, fmt.Errorf("amd64 RET expects at most 1 operand: %q", ins.Raw)
		}
		return true, c.lowerRET()
	case "PCALIGN", "NO_LOCAL_POINTERS", "PCDATA", "FUNCDATA", "NOP":
		// Alignment directive emitted by stdlib asm; no semantic effect in our IR.
		return false, nil
	case "PREFETCHT0", "PREFETCHT1", "PREFETCHT2", "PREFETCHNTA", "PREFETCHW":
		// Cache prefetch hints take one memory operand and do not modify
		// architectural registers, flags, or memory contents.
		if len(ins.Args) != 1 || (ins.Args[0].Kind != asm.OpMem && ins.Args[0].Kind != asm.OpSym && ins.Args[0].Kind != asm.OpFP) {
			return false, fmt.Errorf("amd64 %s expects memory operand: %q", op, ins.Raw)
		}
		return false, nil
	case "ADJSP":
		if c.goarch != "386" {
			return false, nil
		}
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpImm {
			return false, fmt.Errorf("386 ADJSP expects an immediate: %q", ins.Raw)
		}
		sp, err := c.loadReg(asm.SP)
		if err != nil {
			return false, err
		}
		next := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = sub i64 %s, %d\n", next, sp, int64(ins.Args[0].Imm))
		return false, c.storeRegUnchecked(asm.SP, "%"+next)
	case "CLD":
		if c.goarch == "386" && len(ins.Args) != 0 {
			return false, fmt.Errorf("386 CLD takes no operands: %q", ins.Raw)
		}
		if c.directionSlot != "" {
			fmt.Fprintf(c.b, "  store i1 false, ptr %s\n", c.directionSlot)
		}
		return false, nil
	case "STD":
		if c.goarch == "386" && len(ins.Args) != 0 {
			return false, fmt.Errorf("386 STD takes no operands: %q", ins.Raw)
		}
		if c.directionSlot != "" {
			fmt.Fprintf(c.b, "  store i1 true, ptr %s\n", c.directionSlot)
		}
		return false, nil
	case "REP", "REPN":
		if len(ins.Args) != 0 {
			if c.goarch == "386" {
				return false, fmt.Errorf("386 %s takes no operands: %q", op, ins.Raw)
			}
			return false, nil
		}
		c.repeatPrefix = op
		return false, nil
	}
	if locked {
		spec, _ := OpTable.Lookup(asm.Op(op))
		_, segmentMove := nativeSegmentMove(ins)
		if isNativeStateOp(spec) || segmentMove || nativeSegmentPush(ins) != "" {
			return false, fmt.Errorf("%s: unsupported LOCK prefix on %s", c.goarch, op)
		}
		if ok, term, err := c.lowerLockedRMW(asm.Op(op), ins); ok {
			return term, err
		}
	}
	if ok, term, err := c.lowerBranch(bi, ii, asm.Op(op), ins, emitBr, emitCondBr); ok {
		return term, err
	}
	if ok, term, err := c.lowerCmpBt(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerX87(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerFP(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerCrc32(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerVec(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerAtomic(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerSyscall(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerString(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerMov(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerArith(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerDeclarativeVecBinOp(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerSIMDDeclarative(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerM2FMACVT(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerM2VecExt(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerM3Tail(asm.Op(op), ins); ok {
		return term, err
	}
	if ok, term, err := c.lowerScalarDeclarative(asm.Op(op), ins); ok {
		return term, err
	}
	return false, fmt.Errorf("amd64: unsupported instruction %s", ins.Op)
}

func (c *amd64Ctx) lowerRET() error {
	// Prefer classic Go asm return slots if present.
	if len(c.fpResults) == 0 {
		rax, err := c.loadReg(asm.AX)
		if err != nil {
			return err
		}
		if c.goarch == "386" && c.sig.Ret == asm.I64 {
			rax, err = c.load386WideResult(rax)
			if err != nil {
				return err
			}
		}
		switch c.sig.Ret {
		case asm.Void:
			c.b.WriteString("  ret void\n")
		case asm.I1:
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i1\n", t, rax)
			fmt.Fprintf(c.b, "  ret i1 %%%s\n", t)
		case asm.I8:
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i8\n", t, rax)
			fmt.Fprintf(c.b, "  ret i8 %%%s\n", t)
		case asm.I16:
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i16\n", t, rax)
			fmt.Fprintf(c.b, "  ret i16 %%%s\n", t)
		case asm.I32:
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i32\n", t, rax)
			fmt.Fprintf(c.b, "  ret i32 %%%s\n", t)
		default:
			fmt.Fprintf(c.b, "  ret %s %s\n", c.sig.Ret, rax)
		}
		return nil
	}

	if len(c.fpResults) == 1 {
		slot := c.fpResults[0]
		var v string
		var err error
		if c.fpResWritten[slot.Index] || c.fpResAddrTaken[slot.Index] {
			v, err = c.loadFPResult(slot)
		} else {
			v, err = c.loadRetSlotFallback(slot)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(c.b, "  ret %s %s\n", c.sig.Ret, v)
		return nil
	}

	cur := "undef"
	last := ""
	for _, slot := range c.fpResults {
		var v string
		var err error
		if c.fpResWritten[slot.Index] || c.fpResAddrTaken[slot.Index] {
			v, err = c.loadFPResult(slot)
		} else {
			v, err = c.loadRetSlotFallback(slot)
		}
		if err != nil {
			return err
		}
		name := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertvalue %s %s, %s %s, %d\n", name, c.sig.Ret, cur, slot.Type, v, slot.Index)
		cur = "%" + name
		last = cur
	}
	fmt.Fprintf(c.b, "  ret %s %s\n", c.sig.Ret, last)
	return nil
}

func (c *amd64Ctx) lowerRetZero() {
	switch c.sig.Ret {
	case asm.Void:
		c.b.WriteString("  ret void\n")
	case asm.I32:
		c.b.WriteString("  ret i32 0\n")
	default:
		fmt.Fprintf(c.b, "  ret %s 0\n", c.sig.Ret)
	}
}
