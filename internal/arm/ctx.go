package arm

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"github.com/xgo-dev/plan9asm/internal/exclusive"
	"sort"
	"strings"
)

type armCtx struct {
	exclusive     []exclusive.Region
	exclusiveExit string
	b             *strings.Builder
	sig           asm.FuncSig
	resolve       func(string) string
	sigs          map[string]asm.FuncSig
	annotate      bool

	tmp int

	blocks      []armBlock
	blockLabels *asm.BlockLabelTable

	stack     asm.ARMStackFrame
	usedRegs  map[asm.Reg]bool
	regSlot   map[asm.Reg]string
	usedFRegs map[asm.Reg]bool
	fRegSlot  map[asm.Reg]string

	flagsNSlot     string
	flagsZSlot     string
	flagsCSlot     string
	flagsVSlot     string
	flagsDef       armFlagMask
	flagsTouched   armFlagMask
	needsEntryCPSR bool
	nativeA32      bool
	linuxA32       bool
	kuserCAS       map[string]bool

	curPreInc bool
	curSubOff bool

	fpParams       map[int64]asm.FrameSlot
	fpFrameBytes   int64
	fpParamAlloca  map[int64]string
	fpResults      []asm.FrameSlot
	fpResAllocaOff map[int64]string
	fpResAllocaIdx map[int]string
	fpResWritten   map[int]bool
	fpResAddrTaken map[int]bool
}

func newARMCtx(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, annotate bool) *armCtx {
	c := &armCtx{
		b:              b,
		sig:            sig,
		resolve:        resolve,
		sigs:           sigs,
		annotate:       annotate,
		blocks:         armSplitBlocks(fn),
		usedRegs:       map[asm.Reg]bool{},
		regSlot:        map[asm.Reg]string{},
		usedFRegs:      map[asm.Reg]bool{},
		fRegSlot:       map[asm.Reg]string{},
		fpParams:       map[int64]asm.FrameSlot{},
		fpParamAlloca:  map[int64]string{},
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

func (c *armCtx) emitSourceComment(ins asm.Instr) {
	if !c.annotate {
		return
	}
	asm.EmitIRSourceComment(c.b, ins.Raw)
}

func (c *armCtx) newTmp() string {
	c.tmp++
	return fmt.Sprintf("t%d", c.tmp)
}

func (c *armCtx) slotName(r asm.Reg) string {
	return "%" + armLLVMBlockName("reg_"+string(r))
}

func (c *armCtx) scanUsedRegs() {
	isFReg := func(r asm.Reg) bool {
		return strings.HasPrefix(string(r), "F")
	}
	markReg := func(r asm.Reg) {
		if r == "" {
			return
		}
		if r == asm.SP {
			r = "R13"
		}
		if isFReg(r) {
			c.usedFRegs[r] = true
		} else {
			c.usedRegs[r] = true
		}
	}
	markOp := func(op asm.Operand) {
		switch op.Kind {
		case asm.OpReg, asm.OpRegShift:
			markReg(op.Reg)
			markReg(op.ShiftReg)
		case asm.OpMem:
			markReg(op.Mem.Base)
			markReg(op.Mem.Index)
		case asm.OpRegList:
			for _, r := range op.RegList {
				markReg(r)
			}
		}
	}
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			for _, op := range ins.Args {
				markOp(op)
			}
		}
	}
	if len(c.sig.ArgRegs) > 0 {
		for i := 0; i < len(c.sig.Args) && i < len(c.sig.ArgRegs); i++ {
			markReg(c.sig.ArgRegs[i])
		}
	} else {
		for i := 0; i < len(c.sig.Args) && i < 4; i++ {
			markReg(asm.Reg(fmt.Sprintf("R%d", i)))
		}
	}
	for i := 0; i <= 15; i++ {
		markReg(asm.Reg(fmt.Sprintf("R%d", i)))
	}
	markReg(asm.SP)
}

func (c *armCtx) emitEntryAllocasAndArgInit() error {
	c.scanUsedRegs()
	regs := make([]string, 0, len(c.usedRegs))
	for r := range c.usedRegs {
		regs = append(regs, string(r))
	}
	sort.Strings(regs)

	em := c.em()
	c.initBlockLabels()
	c.b.WriteString(c.blockLabel(0) + ":\n")
	for _, rs := range regs {
		r := asm.Reg(rs)
		slot := c.slotName(r)
		c.regSlot[r] = slot
		fmt.Fprintf(c.b, "  %s = alloca i32\n", slot)
		em.Store("i32", "0", slot)
	}
	c.regSlot[asm.SP] = c.regSlot["R13"]
	if c.stack.Size != 0 {
		fmt.Fprintf(c.b, "  %%local_stack = alloca [%d x i8], align 16\n", c.stack.Size)
		base := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds i8, ptr %%local_stack, i32 %d\n", base, c.stack.Bias)
		em.Store("i32", em.PtrToInt("%"+base, "i32"), c.regSlot[asm.SP])
	}
	fregs := make([]string, 0, len(c.usedFRegs))
	for r := range c.usedFRegs {
		fregs = append(fregs, string(r))
	}
	sort.Strings(fregs)
	for _, rs := range fregs {
		r := asm.Reg(rs)
		slot := "%" + armLLVMBlockName("freg_"+string(r))
		c.fRegSlot[r] = slot
		fmt.Fprintf(c.b, "  %s = alloca i64\n", slot)
		em.Store("i64", "0", slot)
	}

	c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot = "%flags_n", "%flags_z", "%flags_c", "%flags_v"
	for _, slot := range []string{c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot} {
		fmt.Fprintf(c.b, "  %s = alloca i1\n", slot)
		em.Store("i1", "false", slot)
	}

	for _, block := range c.blocks {
		n, err := c.sig.Frame.AddressedSize(block.instrs, 4)
		if err != nil {
			return err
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
			fmt.Fprintf(c.b, "  %%fp_frame = getelementptr inbounds i8, ptr %%local_stack, i32 %d\n", c.stack.Bias+c.stack.FPBase)
		} else {
			fmt.Fprintf(c.b, "  %%fp_frame = alloca i8, i32 %d, align 8\n", c.fpFrameBytes)
		}
	}
	for _, p := range c.sig.Frame.Params {
		if p.Index < 0 || p.Index >= len(c.sig.Args) {
			return fmt.Errorf("arm: FP param slot +%d(FP) invalid arg index %d", p.Offset, p.Index)
		}
		value := fmt.Sprintf("%%arg%d", p.Index)
		if path := p.ExtractIndices(); path != "" {
			extracted := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractvalue %s %s, %s\n", extracted, c.sig.Args[p.Index], value, path)
			value = "%" + extracted
		}
		name := fmt.Sprintf("%%fp_arg_%d", p.Offset)
		c.fpParamAlloca[p.Offset] = name
		if c.fpFrameBytes != 0 {
			fmt.Fprintf(c.b, "  %s = getelementptr i8, ptr %%fp_frame, i32 %d\n", name, p.Offset)
		} else {
			fmt.Fprintf(c.b, "  %s = alloca %s\n", name, p.Type)
		}
		em.StoreAlign(string(p.Type), value, name, 1)
	}

	for _, r := range c.fpResults {
		name := fmt.Sprintf("%%fp_ret_%d", r.Index)
		c.fpResAllocaIdx[r.Index] = name
		c.fpResAllocaOff[r.Offset] = name
		if c.fpFrameBytes != 0 {
			c.fpResAddrTaken[r.Index] = true
			fmt.Fprintf(c.b, "  %s = getelementptr i8, ptr %%fp_frame, i32 %d\n", name, r.Offset)
		} else {
			fmt.Fprintf(c.b, "  %s = alloca %s\n", name, r.Type)
		}
		em.StoreAlign(string(r.Type), asm.LLVMZeroValue(r.Type), name, 1)
	}

	for i := 0; i < len(c.sig.Args) && i < len(c.sig.ArgRegs); i++ {
		slot, ok := c.regSlot[c.sig.ArgRegs[i]]
		if !ok {
			continue
		}
		v, ok, err := armValueAsI32(c, c.sig.Args[i], fmt.Sprintf("%%arg%d", i))
		if err != nil {
			return err
		}
		if ok {
			em.Store("i32", v, slot)
		}
	}
	return nil
}

func armValueAsI32(c *armCtx, ty asm.LLVMType, v string) (string, bool, error) {
	em := c.em()
	switch ty {
	case asm.Ptr:
		return em.PtrToInt(v, "i32"), true, nil
	case asm.I1, asm.I8, asm.I16:
		return em.ZExt(string(ty), v, "i32"), true, nil
	case asm.I32:
		return v, true, nil
	case asm.I64:
		return em.Trunc("i64", v, "i32"), true, nil
	default:
		return "", false, nil
	}
}

func (c *armCtx) loadReg(r asm.Reg) (string, error) {
	slot, ok := c.regSlot[r]
	if !ok {
		return "", fmt.Errorf("arm: unknown reg %s", r)
	}
	return c.em().Load("i32", slot), nil
}

func (c *armCtx) storeReg(r asm.Reg, v string) error {
	slot, ok := c.regSlot[r]
	if !ok {
		return fmt.Errorf("arm: unknown reg %s", r)
	}
	c.em().Store("i32", v, slot)
	return nil
}

func (c *armCtx) loadFReg(r asm.Reg) (string, error) {
	slot, ok := c.fRegSlot[r]
	if !ok {
		return "", fmt.Errorf("arm: unknown freg %s", r)
	}
	return c.em().Load("i64", slot), nil
}

func (c *armCtx) storeFReg(r asm.Reg, v string) error {
	slot, ok := c.fRegSlot[r]
	if !ok {
		return fmt.Errorf("arm: unknown freg %s", r)
	}
	c.em().Store("i64", v, slot)
	return nil
}

func (c *armCtx) ptrFromSB(sym string) (string, error) {
	base, off, ok := asm.ParseSBRef(sym)
	if !ok {
		return "", fmt.Errorf("invalid (SB) sym ref: %q", sym)
	}
	p := asm.LLVMGlobal(c.resolve(asm.SBDataSymbol(strings.TrimPrefix(base, "$"))))
	if off == 0 {
		return p, nil
	}
	return c.em().GEP("i8", p, "i32", fmt.Sprintf("%d", off)), nil
}
