package arm64

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"github.com/xgo-dev/plan9asm/internal/exclusive"
	"sort"
	"strconv"
	"strings"
)

type arm64Ctx struct {
	exclusive     []exclusive.Region
	exclusiveExit string
	nativeAArch64 bool
	targetTriple  string
	b             *strings.Builder
	sig           asm.FuncSig
	resolve       func(string) string
	sigs          map[string]asm.FuncSig
	annotate      bool

	tmp int
	pc  int64

	blocks      []arm64Block
	blockLabels *asm.BlockLabelTable

	stack    asm.ARMStackFrame
	usedRegs map[asm.Reg]bool
	regSlot  map[asm.Reg]string // reg -> alloca name

	usedVRegs map[int]bool
	vRegSlot  map[int]string // vreg index -> alloca name (<16 x i8>)

	usedZRegs map[int]bool
	zRegSlot  map[int]string // SVE zreg index -> alloca name (<vscale x 16 x i8>)

	usedPRegs             map[int]bool
	pRegSlot              map[int]string // SVE predicate bits shared by P and PN views
	explicitFPEnvironment bool

	flagsNSlot   string
	flagsZSlot   string
	flagsCSlot   string
	flagsVSlot   string
	flagsDefined flagMask
	flagFlow     *flagBlock

	curPreInc bool

	fpFrameBytes   int64                   // nonzero when FP addresses share a contiguous frame
	fpParams       map[int64]asm.FrameSlot // off(FP) -> slot
	fpResults      []asm.FrameSlot         // result slots (Index is result index)
	fpResAllocaOff map[int64]string        // off(FP) -> alloca
	fpResAllocaIdx map[int]string          // result index -> alloca
	fpResWritten   map[int]bool            // result index -> direct writes to fp slot
	fpResAddrTaken map[int]bool            // result index -> fp result slot address escaped

	outerFeatures               map[string]bool
	featureOutliningInitialized bool
	featureAttrRef              func(string) string
	usedSymbols                 map[string]bool
	helperSeq                   *int
	featHelpers                 map[string]string
	helperDefs                  strings.Builder
	cfgSuccs                    [][]int
	cfgExits                    []bool
	retSlot                     string
	returnableHelper            bool
	regionPlan                  *arm64RegionPlan
}

func newARM64Ctx(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, annotate bool) *arm64Ctx {
	c := &arm64Ctx{
		b:              b,
		sig:            sig,
		resolve:        resolve,
		sigs:           sigs,
		annotate:       annotate,
		blocks:         arm64SplitBlocks(fn),
		usedRegs:       map[asm.Reg]bool{},
		regSlot:        map[asm.Reg]string{},
		usedVRegs:      map[int]bool{},
		vRegSlot:       map[int]string{},
		usedZRegs:      map[int]bool{},
		zRegSlot:       map[int]string{},
		usedPRegs:      map[int]bool{},
		pRegSlot:       map[int]string{},
		fpParams:       map[int64]asm.FrameSlot{},
		fpResAllocaOff: map[int64]string{},
		fpResAllocaIdx: map[int]string{},
		fpResWritten:   map[int]bool{},
		fpResAddrTaken: map[int]bool{},
	}
	for _, s := range sig.Frame.Params {
		c.fpParams[s.Offset] = s
	}
	c.fpResults = append([]asm.FrameSlot(nil), sig.Frame.Results...)
	return c
}

func (c *arm64Ctx) emitSourceComment(ins asm.Instr) {
	if !c.annotate {
		return
	}
	asm.EmitIRSourceComment(c.b, ins.Raw)
}

func (c *arm64Ctx) newTmp() string {
	c.tmp++
	return fmt.Sprintf("t%d", c.tmp)
}

func (c *arm64Ctx) slotName(r asm.Reg) string {
	// Make the name LLVM-label friendly to keep the IR readable.
	return "%" + asm.LLVMBlockName("reg_"+string(r))
}

func (c *arm64Ctx) vSlotName(idx int) string {
	return fmt.Sprintf("%%v%d", idx)
}

func arm64ParseVReg(r asm.Reg) (idx int, ok bool) {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	if !strings.HasPrefix(s, "V") {
		return 0, false
	}
	// Strip optional lane suffix: V8.D[0], V5.B16, etc.
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		s = s[:dot]
	}
	n, err := strconv.Atoi(strings.TrimPrefix(s, "V"))
	if err != nil || n < 0 || n > 31 {
		return 0, false
	}
	return n, true
}

func arm64ParseFReg(r asm.Reg) (idx int, ok bool) {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	if !strings.HasPrefix(s, "F") {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(s, "F"))
	if err != nil || n < 0 || n > 31 {
		return 0, false
	}
	return n, true
}

func (c *arm64Ctx) scanUsedRegs() {
	markReg := func(r asm.Reg) {
		if r == "" {
			return
		}
		if r == "RSP" {
			r = asm.SP
		}
		if idx, ok := arm64ParseVReg(r); ok {
			c.usedVRegs[idx] = true
			return
		}
		// ARM64 F registers alias the corresponding 128-bit V registers. Keep a
		// single vector slot so scalar and vector operations observe each
		// other's writes.
		if idx, ok := arm64ParseFReg(r); ok {
			c.usedVRegs[idx] = true
			return
		}
		if idx, _, _, ok := arm64ParseZReg(string(r)); ok {
			c.usedZRegs[idx] = true
			return
		}
		if idx, _, _, ok := arm64ParsePReg(string(r)); ok {
			c.usedPRegs[idx] = true
			return
		}
		if idx, _, ok := parseSVECountReg(string(r)); ok {
			c.usedPRegs[idx] = true
			return
		}
		c.usedRegs[r] = true
	}
	markOp := func(op asm.Operand) {
		switch op.Kind {
		case asm.OpReg:
			markReg(op.Reg)
		case asm.OpSym, asm.OpIdent:
			name := arm64OpText(op)
			if idx, _, _, ok := arm64ParseZReg(name); ok {
				c.usedZRegs[idx] = true
			} else if idx, _, _, ok := arm64ParsePReg(name); ok {
				c.usedPRegs[idx] = true
			} else if idx, _, ok := parseSVECountReg(name); ok {
				c.usedPRegs[idx] = true
			} else if idx, _, ok := sveExtractCounterSource(name); ok {
				c.usedPRegs[idx] = true
			}
		case asm.OpMem:
			markReg(op.Mem.Base)
			if op.Mem.Index != "" {
				markReg(op.Mem.Index)
			}
		case asm.OpRegList:
			for _, r := range op.RegList {
				markReg(r)
			}
		}
	}

	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			c.markFPEnvironmentAccess(ins)
			for _, op := range ins.Args {
				markOp(op)
			}
			if ins.Op == asm.OpWORD && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" {
				if decoded, ok := DecodeRawWord(uint32(ins.Args[0].Imm)); ok {
					c.markFPEnvironmentAccess(decoded)
					for _, op := range decoded.Args {
						markOp(op)
					}
				}
			}
		}
	}
	// Ensure arg regs exist.
	if len(c.sig.ArgRegs) > 0 {
		for i := 0; i < len(c.sig.Args) && i < len(c.sig.ArgRegs); i++ {
			markReg(c.sig.ArgRegs[i])
		}
	} else {
		// Go internal ABI on arm64 uses up to 16 integer argument registers.
		// For aggregate args like {ptr,len,cap} we need registers for each word,
		// since ABIInternal asm expects those words in consecutive registers.
		n := 0
		for _, ty := range c.sig.Args {
			if fields, ok := asm.ParseLiteralStructFields(ty); ok && asm.LiteralFieldsAllScalar(fields) {
				n += len(fields)
			} else {
				n++
			}
		}
		for i := 0; i < n && i < 16; i++ {
			markReg(asm.Reg(fmt.Sprintf("R%d", i)))
		}
	}
	// Ensure return reg exists.
	markReg(asm.Reg("R0"))
	// Keep lowering permissive for hand-written stubs that reference ad-hoc
	// registers via macros/aliases not captured in signatures.
	for i := 0; i <= 31; i++ {
		markReg(asm.Reg(fmt.Sprintf("R%d", i)))
	}
	markReg(asm.SP)
}

func (c *arm64Ctx) hasOutgoingSPArgs() bool {
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			for _, arg := range ins.Args {
				if arg.Kind == asm.OpMem && (arg.Mem.Base == asm.SP || arg.Mem.Base == "RSP") && arg.Mem.LocalName == "" && arg.Mem.Off >= 8 {
					return true
				}
			}
		}
	}
	return false
}

func (c *arm64Ctx) emitEntryAllocasAndArgInit() error {
	c.scanUsedRegs()
	regs := make([]string, 0, len(c.usedRegs))
	for r := range c.usedRegs {
		regs = append(regs, string(r))
	}
	sort.Strings(regs)

	c.initBlockLabels()
	c.b.WriteString(c.blockLabel(0) + ":\n")
	for _, rs := range regs {
		r := asm.Reg(rs)
		name := c.slotName(r)
		c.regSlot[r] = name
		fmt.Fprintf(c.b, "  %s = alloca i64\n", name)
		fmt.Fprintf(c.b, "  store i64 0, ptr %s\n", name)
	}
	if c.stack.Size != 0 {
		// Windows ARM64 unwind records cannot encode a static frame of
		// 256 MiB. Use a variable allocation for the largest Go reflectcall
		// tiers so the backend probes the stack and unwinds through FP.
		// Keep the extent opaque to -O2, including for retargetable IR.
		if c.stack.Size >= 128<<20 {
			c.b.WriteString("  %stack_extent = alloca i64\n")
			fmt.Fprintf(c.b, "  store i64 %d, ptr %%stack_extent\n", c.stack.Size)
			c.b.WriteString("  %stack_bytes = load volatile i64, ptr %stack_extent\n")
			c.b.WriteString("  %local_stack = alloca i8, i64 %stack_bytes, align 16\n")
		} else {
			fmt.Fprintf(c.b, "  %%local_stack = alloca [%d x i8], align 16\n", c.stack.Size)
		}
		base := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds i8, ptr %%local_stack, i64 %d\n", base, c.stack.Bias)
		addr := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = ptrtoint ptr %%%s to i64\n", addr, base)
		fmt.Fprintf(c.b, "  store i64 %%%s, ptr %s\n", addr, c.regSlot[asm.SP])
	}

	emitVecAllocas := func(used map[int]bool, dst map[int]string, prefix, ty string) {
		idxs := make([]int, 0, len(used))
		for i := range used {
			idxs = append(idxs, i)
		}
		sort.Ints(idxs)
		for _, i := range idxs {
			name := fmt.Sprintf("%%%s%d", prefix, i)
			dst[i] = name
			fmt.Fprintf(c.b, "  %s = alloca %s\n  store %s zeroinitializer, ptr %s\n", name, ty, ty, name)
		}
	}
	emitVecAllocas(c.usedVRegs, c.vRegSlot, "v", "<16 x i8>")
	// Scalable SVE vector registers: keep strictly inside the SVE helper when outlining.
	emitScalableAllocas := c.regionPlan == nil || c.hasOuterFeatures("+sve")
	if emitScalableAllocas {
		emitVecAllocas(c.usedZRegs, c.zRegSlot, "z", "<vscale x 16 x i8>")
		emitVecAllocas(c.usedPRegs, c.pRegSlot, "p", "<vscale x 16 x i1>")
	}
	c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot = "%flags_n", "%flags_z", "%flags_c", "%flags_v"
	for _, slot := range []string{c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot} {
		fmt.Fprintf(c.b, "  %s = alloca i1\n  store i1 false, ptr %s\n", slot, slot)
	}

	// When an FP slot address is observable, allocated offsets must match Go,
	// including padding between arguments and results.
	for _, block := range c.blocks {
		n, err := c.sig.Frame.AddressedSize(block.instrs, 8)
		if err != nil {
			return err
		}
		if n == 0 && c.fpFrameBytes == 0 && c.sig.Frame.MovesToParameter(block.instrs, 8) {
			n, err = c.sig.Frame.StorageSize(8)
			if err != nil {
				return err
			}
		}
		if n != 0 {
			c.fpFrameBytes = n
		}
	}
	if c.stack.FPBytes != 0 {
		c.fpFrameBytes = c.stack.FPBytes
	}
	if c.fpFrameBytes != 0 {
		if c.stack.FPBytes != 0 {
			fmt.Fprintf(c.b, "  %%fp_frame = getelementptr inbounds i8, ptr %%local_stack, i64 %d\n", c.stack.Bias+c.stack.FPBase)
		} else {
			fmt.Fprintf(c.b, "  %%fp_frame = alloca i8, i64 %d, align 16\n", c.fpFrameBytes)
		}
		for _, s := range c.sig.Frame.Params {
			if s.Index < 0 || s.Index >= len(c.sig.Args) {
				return fmt.Errorf("arm64: invalid FP parameter index %d", s.Index)
			}
			value := fmt.Sprintf("%%arg%d", s.Index)
			if path := s.ExtractIndices(); path != "" {
				t := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = extractvalue %s %s, %s\n", t, c.sig.Args[s.Index], value, path)
				value = "%" + t
			}
			ptr := c.framePtr(s.Offset)
			fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", s.Type, value, ptr)
		}
	}

	// Frame result slots: allocate addressable storage so patterns like
	// `$ret+off(FP)` and `MOVD x, ret+off(FP)` can work.
	for _, r := range c.fpResults {
		name := fmt.Sprintf("%%fp_ret_%d", r.Index)
		c.fpResAllocaIdx[r.Index] = name
		c.fpResAllocaOff[r.Offset] = name
		if c.fpFrameBytes != 0 {
			// Indirect writes based on a parameter can also reach this result.
			c.fpResAddrTaken[r.Index] = true
			fmt.Fprintf(c.b, "  %s = getelementptr i8, ptr %%fp_frame, i64 %d\n", name, r.Offset)
		} else {
			fmt.Fprintf(c.b, "  %s = alloca %s\n", name, r.Type)
		}
		fmt.Fprintf(c.b, "  store %s %s, ptr %s\n", r.Type, asm.LLVMZeroValue(r.Type), name)
	}

	if c.regionPlan != nil && len(c.regionPlan.helpers) > 0 {
		c.scanFPResultWrites()
		if c.regionPlanNeedsRetSlot() {
			c.retSlot = "%__arm64_ret"
			fmt.Fprintf(c.b, "  %s = alloca %s\n", c.retSlot, c.sig.Ret)
			fmt.Fprintf(c.b, "  store %s %s, ptr %s\n", c.sig.Ret, asm.LLVMZeroValue(c.sig.Ret), c.retSlot)
		}
		c.populateRegionStateSlots()
	}

	// Map args -> regs (best-effort for ABIInternal-style asm, and for helper<> reg assignments).
	if len(c.sig.ArgRegs) > 0 {
		for i := 0; i < len(c.sig.Args) && i < len(c.sig.ArgRegs); i++ {
			v, ok, err := arm64ValueAsI64(c, c.sig.Args[i], fmt.Sprintf("%%arg%d", i))
			if err != nil {
				return err
			}
			if ok {
				if err := c.storeReg(c.sig.ArgRegs[i], v); err != nil {
					return err
				}
			}
		}
		return nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	storeArg := func(regIdx int, ty asm.LLVMType, val string) error {
		slot, ok := c.regSlot[asm.Reg(fmt.Sprintf("R%d", regIdx))]
		if !ok {
			return nil
		}
		v, ok, err := arm64ValueAsI64(c, ty, val)
		if err != nil || !ok {
			return err
		}
		em.Store("i64", v, slot)
		return nil
	}
	regIdx := 0
	for ai := 0; ai < len(c.sig.Args) && regIdx < 16; ai++ {
		arg, argTy := fmt.Sprintf("%%arg%d", ai), c.sig.Args[ai]
		if fields, ok := asm.ParseLiteralStructFields(argTy); ok && asm.LiteralFieldsAllScalar(fields) {
			for fi, fTy := range fields {
				if regIdx >= 16 {
					break
				}
				if err := storeArg(regIdx, fTy, em.ExtractValue(string(argTy), arg, fi)); err != nil {
					return err
				}
				regIdx++
			}
			continue
		}
		if err := storeArg(regIdx, argTy, arg); err != nil {
			return err
		}
		regIdx++
	}
	return nil
}

func arm64ValueAsI64(c *arm64Ctx, ty asm.LLVMType, v string) (out string, ok bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch ty {
	case asm.Ptr:
		return em.PtrToInt(v, "i64"), true, nil
	case asm.I1, asm.I8, asm.I16, asm.I32:
		return em.ZExt(string(ty), v, "i64"), true, nil
	case asm.I64:
		return v, true, nil
	case asm.LLVMType("double"):
		return em.Bitcast("double", v, "i64"), true, nil
	case asm.LLVMType("float"):
		return em.ZExt("i32", em.Bitcast("float", v, "i32"), "i64"), true, nil
	default:
		return "", false, nil
	}
}

func (c *arm64Ctx) loadReg(r asm.Reg) (string, error) {
	if r == asm.ZR {
		return "0", nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if _, ok := arm64ParseFReg(r); ok {
		v, err := c.loadVReg(r)
		if err != nil {
			return "", err
		}
		return em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", v, "<2 x i64>"), "i64", "0"), nil
	}
	if r == "RSP" {
		r = asm.SP
	}
	slot, ok := c.regSlot[r]
	if !ok {
		return "", fmt.Errorf("arm64: unknown reg %s", r)
	}
	return em.Load("i64", slot), nil
}

func (c *arm64Ctx) ptrFromSB(sym string) (ptr string, err error) {
	base, off, ok := asm.ParseSBRef(sym)
	if !ok {
		return "", fmt.Errorf("invalid (SB) sym ref: %q", sym)
	}
	p := asm.LLVMGlobal(c.resolve(asm.SBDataSymbol(strings.TrimPrefix(base, "$"))))
	if off == 0 {
		return p, nil
	}
	return asm.NewIREmitter(c.b, c.newTmp).GEP("i8", p, "i64", fmt.Sprintf("%d", off)), nil
}

func (c *arm64Ctx) storeReg(r asm.Reg, v string) error {
	if r == asm.ZR {
		return nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if _, ok := arm64ParseFReg(r); ok {
		lanes := em.InsertElem("<2 x i64>", "zeroinitializer", "i64", v, "i64", "0")
		return c.storeVReg(r, em.Bitcast("<2 x i64>", lanes, "<16 x i8>"))
	}
	if r == "RSP" {
		r = asm.SP
	}
	slot, ok := c.regSlot[r]
	if !ok {
		return fmt.Errorf("arm64: unknown reg %s", r)
	}
	em.Store("i64", v, slot)
	return nil
}

func (c *arm64Ctx) resolveVRegSlot(r asm.Reg) (int, string, error) {
	idx, ok := arm64ParseVReg(r)
	if !ok {
		idx, ok = arm64ParseFReg(r)
	}
	if !ok {
		return 0, "", fmt.Errorf("arm64: not a vector register %s", r)
	}
	slot, ok := c.vRegSlot[idx]
	if !ok {
		return 0, "", fmt.Errorf("arm64: unknown vreg %s", r)
	}
	return idx, slot, nil
}

func (c *arm64Ctx) loadVReg(r asm.Reg) (string, error) {
	_, slot, err := c.resolveVRegSlot(r)
	if err != nil {
		return "", err
	}
	return asm.NewIREmitter(c.b, c.newTmp).Load("<16 x i8>", slot), nil
}

func (c *arm64Ctx) storeVReg(r asm.Reg, v string) error {
	idx, slot, err := c.resolveVRegSlot(r)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("<16 x i8>", v, slot)
	if zSlot := c.zRegSlot[idx]; zSlot != "" {
		ins := em.Call("<vscale x 16 x i8>", "@llvm.vector.insert.nxv16i8.v16i8", fmt.Sprintf("<vscale x 16 x i8> zeroinitializer, <16 x i8> %s, i64 0", v))
		em.Store("<vscale x 16 x i8>", ins, zSlot)
	}
	return nil
}
