package x86

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"sort"
	"strconv"
	"strings"
)

// amd64Ctx is the shared x86 lowering context for GOARCH=amd64 and GOARCH=386.
type amd64Ctx struct {
	b   *strings.Builder
	sig asm.FuncSig
	// goarch distinguishes the 32-bit x86 rules from amd64 while sharing the
	// common x86 lowering implementation.
	goarch       string
	targetTriple string

	resolve         func(string) string
	sigs            map[string]asm.FuncSig
	volatileGlobals map[string]bool
	annotate        bool

	tmp int

	blocks      []amd64Block
	blockLabels *asm.BlockLabelTable
	// Mapping between linear instruction index and block index. Used to
	// resolve n(PC) branches which are instruction-relative.
	blockBase  []int
	blockByIdx map[int]int

	usedRegs map[asm.Reg]bool
	regSlot  map[asm.Reg]string // gp reg -> alloca name

	zeroUpperVector bool // VEX/EVEX writes clear the upper register bits
	usedXRegs       map[int]bool
	xRegSlot        map[int]string // xmm reg index -> alloca name (<16 x i8>)

	usedYRegs map[int]bool
	yRegSlot  map[int]string // ymm reg index -> alloca name (<32 x i8>)

	usedZRegs map[int]bool
	zRegSlot  map[int]string // zmm reg index -> alloca name (<64 x i8>)

	usedKRegs            map[int]bool
	kRegSlot             map[int]string // avx512 mask reg index -> alloca name (i64)
	usedX87              bool
	fxSpill              bool
	fxSpillXCR0          string
	fxSavedCWInitialized bool
	usesX87Convert       bool
	x87TagSlot           string    // physical x87 non-empty tags, allocated for FXAM
	x87PhysSlot          string    // shared physical x87/MMX register file [8 x { i64, i16 }]
	x87ValueScratch      [3]string // hardware x87 binary80 scratch slots
	x87ScalarScratch     string    // hardware x87 64-bit scalar transfer slot
	x87NativeStatus      string    // hardware x87 status word capture slot
	x87ControlSlot       string
	x87StatusSlot        string // condition-code status populated by FTST/FRNDINT for FSTSW
	x87IntegerSlot       string // kept for scratch compatibility
	x87CWInitialized     bool   // tracks explicit control-word initialization in software mode
	x87CWInitInBlock     []bool // CFG-exact software CW init state at entry to each block
	x87Mode              asm.X87Mode

	flagsZSlot         string
	flagsSltSlot       string // Sign Flag (SF) — bit 7 of RFLAGS (kept %flags_slt slot name for test compatibility)
	flagsCFSlot        string // Carry Flag (CF) — bit 0 of RFLAGS
	flagsOFSlot        string // Overflow Flag (OF) — bit 11 of RFLAGS
	flagsPFSlot        string // Parity Flag (PF) — bit 2 of RFLAGS
	flagsAFSlot        string // Auxiliary Carry Flag (AF) — bit 4 of RFLAGS
	flagsIDSlot        string // CPUID availability bit preserved by PUSHFL/POPFL/PUSHFQ/POPFQ
	flagsWritten       bool
	strictAllocas      bool   // fail closed if lowering touches a register not allocated by scanUsedRegs
	allowSPWrite       bool   // current instruction has an explicitly modeled 386 SP destination
	directionSlot      string // x86 DF, used by MOVS/STOS/SCAS instructions
	repeatPrefix       string // pending REP/REPN prefix for the following instruction
	lockPrefix         bool   // pending LOCK prefix for the following RMW instruction
	vstackSlot         string // [64 x i64] virtual stack for PUSHQ/POPQ
	vspSlot            string // i64 virtual stack pointer (next free slot)
	stackFrame         x86StackFrame
	classicStackOffset int64
	localStackSlot     string // byte-addressable backing storage for x86 SP references
	classicFrame       string // contiguous classic Go ABI frame used by 386 FP addressing
	classicSize        int64
	classicBias        int64

	fpParams       map[int64]asm.FrameSlot // off(FP) -> slot
	fpResults      []asm.FrameSlot
	fpResAllocaOff map[int64]string // off(FP) -> alloca
	fpResAllocaIdx map[int]string   // result index -> alloca
	fpResWritten   map[int]bool     // result index -> whether written via +off(FP)
	fpResAddrTaken map[int]bool     // result index -> address of fp_ret_* escaped

	outerFeatures               map[string]bool
	featureOutliningInitialized bool
	featureAttrRef              func(string) string
	usedSymbols                 map[string]bool
	needsFeatScratch            bool
	featHelpers                 map[string]string
	helperDefs                  strings.Builder
}

func newAMD64Ctx(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, annotate bool) *amd64Ctx {
	return newX86Ctx(b, fn, sig, resolve, sigs, "amd64", "", annotate)
}

func newX86Ctx(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, goarch, targetTriple string, annotate bool) *amd64Ctx {
	c := &amd64Ctx{
		b:              b,
		sig:            sig,
		goarch:         goarch,
		targetTriple:   targetTriple,
		resolve:        resolve,
		sigs:           sigs,
		annotate:       annotate,
		blocks:         amd64SplitBlocks(fn),
		stackFrame:     layoutX86Stack(fn, sig.Frame, goarch),
		usedRegs:       map[asm.Reg]bool{},
		regSlot:        map[asm.Reg]string{},
		usedXRegs:      map[int]bool{},
		xRegSlot:       map[int]string{},
		usedYRegs:      map[int]bool{},
		yRegSlot:       map[int]string{},
		usedZRegs:      map[int]bool{},
		zRegSlot:       map[int]string{},
		usedKRegs:      map[int]bool{},
		kRegSlot:       map[int]string{},
		fpParams:       map[int64]asm.FrameSlot{},
		fpResAllocaOff: map[int64]string{},
		fpResAllocaIdx: map[int]string{},
		fpResWritten:   map[int]bool{},
		fpResAddrTaken: map[int]bool{},
		blockByIdx:     map[int]int{},
	}
	for _, s := range sig.Frame.Params {
		c.fpParams[s.Offset] = s
	}
	c.fpResults = append([]asm.FrameSlot(nil), sig.Frame.Results...)
	base := 0
	for i, blk := range c.blocks {
		c.blockBase = append(c.blockBase, base)
		c.blockByIdx[base] = i
		base += len(blk.instrs)
	}
	return c
}

func (c *amd64Ctx) useHardwareX87() bool {
	return (c.goarch == "386" || c.goarch == "amd64") && c.x87Mode != asm.X87Software
}

func (c *amd64Ctx) isX86TargetTriple() bool {
	t := strings.ToLower(strings.TrimSpace(c.targetTriple))
	return strings.HasPrefix(t, "x86_64") ||
		strings.HasPrefix(t, "amd64") ||
		strings.HasPrefix(t, "i386") ||
		strings.HasPrefix(t, "i486") ||
		strings.HasPrefix(t, "i586") ||
		strings.HasPrefix(t, "i686")
}

func (c *amd64Ctx) emitSourceComment(ins asm.Instr) {
	if !c.annotate {
		return
	}
	asm.EmitIRSourceComment(c.b, ins.Raw)
}

func (c *amd64Ctx) newTmp() string {
	c.tmp++
	return fmt.Sprintf("t%d", c.tmp)
}

func (c *amd64Ctx) slotName(r asm.Reg) string {
	return "%" + asm.LLVMBlockName("reg_"+string(r))
}

func (c *amd64Ctx) xSlotName(i int) string {
	return fmt.Sprintf("%%x%d", i)
}

func amd64ParsePrefixedReg(r asm.Reg, prefix byte, maxIdx int) (int, bool) {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	if len(s) < 2 || s[0] != prefix {
		return 0, false
	}
	n, err := strconv.Atoi(s[1:])
	if err != nil || n < 0 || n > maxIdx {
		return 0, false
	}
	return n, true
}

func amd64ParseXReg(r asm.Reg) (int, bool)   { return amd64ParsePrefixedReg(r, 'X', 31) }
func amd64ParseYReg(r asm.Reg) (int, bool)   { return amd64ParsePrefixedReg(r, 'Y', 31) }
func amd64ParseZReg(r asm.Reg) (int, bool)   { return amd64ParsePrefixedReg(r, 'Z', 31) }
func amd64ParseKReg(r asm.Reg) (int, bool)   { return amd64ParsePrefixedReg(r, 'K', 7) }
func amd64ParseX87Reg(r asm.Reg) (int, bool) { return amd64ParsePrefixedReg(r, 'F', 7) }

var x86ImplicitRegBits = []struct {
	bit asm.RegMask
	reg asm.Reg
}{
	{asm.ImplicitAX, asm.AX},
	{asm.ImplicitBX, asm.BX},
	{asm.ImplicitCX, asm.CX},
	{asm.ImplicitDX, asm.DX},
	{asm.ImplicitSI, asm.SI},
	{asm.ImplicitDI, asm.DI},
	{asm.ImplicitSP, asm.SP},
}

var x86ExtraImplicitRegs = map[string][]asm.Reg{
	"CMPXCHG8B":   {asm.AX, asm.BX, asm.CX, asm.DX},
	"CMPXCHG16B":  {asm.AX, asm.BX, asm.CX, asm.DX},
	"LODSB":       {asm.AX, asm.SI},
	"LODSW":       {asm.AX, asm.SI},
	"LODSL":       {asm.AX, asm.SI},
	"LODSQ":       {asm.AX, asm.SI},
	"STOSB":       {asm.AX, asm.DI},
	"STOSW":       {asm.AX, asm.DI},
	"STOSL":       {asm.AX, asm.DI},
	"STOSQ":       {asm.AX, asm.DI},
	"SCASB":       {asm.AX, asm.DI},
	"SCASW":       {asm.AX, asm.DI},
	"SCASL":       {asm.AX, asm.DI},
	"SCASQ":       {asm.AX, asm.DI},
	"MOVSB":       {asm.SI, asm.DI},
	"MOVSW":       {asm.SI, asm.DI},
	"MOVSL":       {asm.SI, asm.DI},
	"MOVSQ":       {asm.SI, asm.DI},
	"CMPSB":       {asm.SI, asm.DI},
	"CMPSW":       {asm.SI, asm.DI},
	"CMPSL":       {asm.SI, asm.DI},
	"CMPSQ":       {asm.SI, asm.DI},
	"REP":         {asm.CX},
	"REPN":        {asm.CX},
	"LEAVEW":      {asm.BP, asm.SP},
	"LEAVEL":      {asm.BP, asm.SP},
	"LEAVEQ":      {asm.BP, asm.SP},
	"SYSCALL":     {asm.AX, asm.DI, asm.SI, asm.DX, asm.Reg("R10"), asm.Reg("R8"), asm.Reg("R9"), asm.CX, asm.Reg("R11"), asm.SP},
	"PUSHAL":      x86RegisterSaveOrder[:],
	"POPAL":       x86RegisterSaveOrder[:],
	"PUSHAW":      x86RegisterSaveOrder[:],
	"POPAW":       x86RegisterSaveOrder[:],
	"MASKMOVQ":    {asm.DI},
	"MASKMOVOU":   {asm.DI},
	"VMASKMOVDQU": {asm.DI},
}

func (c *amd64Ctx) isKnownBlock(name string) bool {
	for _, blk := range c.blocks {
		if blk.name == name {
			return true
		}
	}
	return false
}

func (c *amd64Ctx) isIndirectCallOrJump(op string, ins asm.Instr) bool {
	if len(ins.Args) != 1 {
		return false
	}
	arg := ins.Args[0]
	switch op {
	case "CALL":
		switch arg.Kind {
		case asm.OpReg, asm.OpMem:
			return true
		case asm.OpSym:
			s := strings.TrimSpace(arg.Sym)
			if strings.HasPrefix(s, "*") {
				return true
			}
			if base, off, ok := asm.ParseSBRef(s); ok && base != "" && off != 0 {
				return true
			}
		}
	case "JMP":
		switch arg.Kind {
		case asm.OpReg:
			return !c.isKnownBlock(string(arg.Reg))
		case asm.OpMem:
			return !strings.EqualFold(string(arg.Mem.Base), "PC")
		case asm.OpImm:
			return true
		case asm.OpSym:
			return strings.HasPrefix(strings.TrimSpace(arg.Sym), "*")
		}
	}
	return false
}

func (c *amd64Ctx) scanUsedRegs() {
	markReg := func(r asm.Reg) {
		if r == "" {
			return
		}
		if idx, ok := amd64ParseXReg(r); ok {
			c.usedXRegs[idx] = true
			return
		}
		if idx, ok := amd64ParseYReg(r); ok {
			c.usedYRegs[idx] = true
			return
		}
		if idx, ok := amd64ParseZReg(r); ok {
			c.usedZRegs[idx] = true
			return
		}
		if idx, ok := amd64ParseKReg(r); ok {
			c.usedKRegs[idx] = true
			return
		}
		if _, ok := amd64ParseX87Reg(r); ok && (c.goarch == "386" || c.goarch == "amd64") {
			c.usedX87 = true
			return
		}
		if base, _, ok := amd64ByteAlias(r); ok {
			c.usedRegs[base] = true
			return
		}
		c.usedRegs[r] = true
	}
	markOp := func(op asm.Operand) {
		switch op.Kind {
		case asm.OpReg:
			markReg(op.Reg)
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
			op := strings.ToUpper(string(ins.Op))
			if spec, ok := OpTable.Lookup(asm.Op(op)); ok && spec.Implicit != asm.ImplicitNone {
				for _, p := range x86ImplicitRegBits {
					if spec.Implicit&p.bit != 0 {
						markReg(p.reg)
					}
				}
			}
			for _, r := range x86ExtraImplicitRegs[op] {
				markReg(r)
			}
			baseOp := op
			if dot := strings.IndexByte(baseOp, '.'); dot >= 0 {
				baseOp = baseOp[:dot]
			}
			switch baseOp {
			case "V4FMADDPS", "V4FMADDSS", "V4FNMADDPS", "V4FNMADDSS", "VP4DPWSSD", "VP4DPWSSDS":
				args, _, _ := x86StripEVEXMask(ins.Args)
				if len(args) >= 2 {
					for _, r := range x86Expand4RegGroup(args[1]) {
						markReg(r)
					}
				}
			}
			if len(ins.Args) == 1 && (op == "IMULW" || op == "IMULL" || op == "IMULQ") {
				markReg(asm.DX)
			}
			if (op == "CALL" || op == "JMP") && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpSym {
				s := strings.TrimSpace(ins.Args[0].Sym)
				if strings.HasPrefix(s, "*") {
					inner := strings.TrimSpace(strings.TrimPrefix(s, "*"))
					if !strings.HasSuffix(inner, "(SB)") {
						markReg(asm.Reg(strings.ToUpper(inner)))
					}
				} else if op == "CALL" && strings.HasSuffix(s, "(SB)") {
					if csig, ok := c.sigs[c.resolve(strings.TrimSuffix(s, "(SB)"))]; ok {
						if fields, ok := asm.ParseLiteralStructFields(csig.Ret); ok && asm.LiteralFieldsAllScalar(fields) {
							for i := 0; i < len(fields) && i < len(x86GoABIRegs); i++ {
								markReg(x86GoABIRegs[i])
							}
						}
					}
				}
			}
			if explicit, mask, ok := x86PackedString(asm.Op(op)); ok {
				if explicit {
					markReg(asm.DX)
				}
				if mask {
					markReg(asm.Reg("X0"))
				} else {
					markReg(asm.CX)
				}
			}
			if (c.goarch == "386" || c.goarch == "amd64") && isX87Op(asm.Op(op)) {
				c.usedX87 = true
				if op == "FXAM" {
					c.x87TagSlot = "%x87_tags"
				}
				if op == "FMOVVP" {
					c.usesX87Convert = true
				}
			}
			if c.goarch == "386" {
				if c.isIndirectCallOrJump(op, ins) {
					markReg(asm.SP)
					markReg(asm.AX)
				}
				switch op {
				case "PUSHL", "POPL", "PUSHFL", "POPFL", "PUSHAL", "POPAL", "PUSHAW", "POPAW",
					"PUSHW", "POPW", "PUSHFW", "POPFW", "LEAVEL", "LEAVEW", "ADJSP":
					markReg(asm.SP)
				case "INT":
					for _, r := range []asm.Reg{asm.AX, asm.BX, asm.CX, asm.DX, asm.SI, asm.DI, asm.BP} {
						markReg(r)
					}
				}
			} else {
				switch op {
				case "PUSHQ", "POPQ", "PUSHFQ", "POPFQ",
					"PUSHW", "POPW", "PUSHFW", "POPFW",
					"LEAVEQ", "LEAVEL", "LEAVEW", "ADJSP":
					markReg(asm.SP)
				}
			}
			for _, arg := range ins.Args {
				markOp(arg)
			}
		}
	}

	// Ensure a few common regs exist even if only used implicitly by helpers.
	markReg(asm.AX)

	// Ensure arg regs exist for ABIInternal-style stdlib asm. This matters for:
	//   - functions like runtime·cmpstring<ABIInternal> that tail-call helpers
	//     without touching all argument regs (e.g. BX), and
	//   - helpers that expect words of an aggregate arg (slice/string) in
	//     consecutive registers.
	if len(c.sig.ArgRegs) > 0 {
		for i := 0; i < len(c.sig.Args) && i < len(c.sig.ArgRegs); i++ {
			markReg(c.sig.ArgRegs[i])
		}
		return
	}
	goABI := []asm.Reg{asm.AX, asm.BX, asm.CX, asm.DI, asm.SI, asm.Reg("R8"), asm.Reg("R9"), asm.Reg("R10"), asm.Reg("R11")}
	n := 0
	for _, ty := range c.sig.Args {
		if fields, ok := asm.ParseLiteralStructFields(ty); ok && asm.LiteralFieldsAllScalar(fields) {
			n += len(fields)
		} else {
			n++
		}
	}
	for i := 0; i < n && i < len(goABI); i++ {
		markReg(goABI[i])
	}
}

func (c *amd64Ctx) usesStringOrDir() bool {
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			switch strings.ToUpper(string(ins.Op)) {
			case "CLD", "STD", "REP", "REPN",
				"PUSHFQ", "POPFQ", "PUSHFW", "POPFW",
				"MOVSB", "MOVSW", "MOVSL", "MOVSQ",
				"STOSB", "STOSW", "STOSL", "STOSQ",
				"SCASB", "SCASW", "SCASL", "SCASQ",
				"CMPSB", "CMPSW", "CMPSL", "CMPSQ",
				"LODSB", "LODSW", "LODSL", "LODSQ":
				return true
			}
		}
	}
	return false
}

func (c *amd64Ctx) emitEntryAllocas() error {
	c.scanUsedRegs()
	if c.fxSpill {
		c.usedX87 = true
		c.x87TagSlot = "%x87_tags"
	}

	regs := make([]string, 0, len(c.usedRegs))
	for r := range c.usedRegs {
		regs = append(regs, string(r))
	}
	sort.Strings(regs)

	c.initBlockLabels()
	c.b.WriteString(c.blockLabel(0) + ":\n")
	for _, rs := range regs {
		r := asm.Reg(rs)
		if c.usedX87 && isAMD64MReg(r) {
			// When x87 is active, M0..M7 physically alias the low 64-bit mantissas
			// of R0..R7 in c.x87PhysSlot rather than separate integer slots.
			continue
		}
		name := c.slotName(r)
		c.regSlot[r] = name
		fmt.Fprintf(c.b, "  %s = alloca i64\n", name)
		fmt.Fprintf(c.b, "  store i64 0, ptr %s\n", name)
	}
	if spSlot, ok := c.regSlot[asm.SP]; ok && (c.goarch == "386" || c.stackFrame.shared || c.hasSPMem()) {
		minOff, maxOff := c.stackOffsetRange()
		movement, err := c.stackMovementBudget()
		if err != nil {
			return err
		}
		minOff -= movement
		maxOff += movement
		const guard = int64(64)
		bias := guard - minOff
		if c.stackFrame.shared {
			// classicFrameRange reserves additional room for a 386 operand.
			end := c.stackFrame.fpBase + c.stackFrame.fpBytes + 16
			if end > maxOff {
				maxOff = end
			}
			c.classicStackOffset = bias + c.stackFrame.fpBase
		}
		size := bias + maxOff + guard
		if size < 256 {
			size = 256
		}
		c.localStackSlot = "%local_stack"
		fmt.Fprintf(c.b, "  %s = alloca [%d x i8], align 16\n", c.localStackSlot, size)
		if size <= 4096 {
			fmt.Fprintf(c.b, "  store [%d x i8] zeroinitializer, ptr %s\n", size, c.localStackSlot)
		} else {
			fmt.Fprintf(c.b, "  call void @llvm.memset.p0.i64(ptr %s, i8 0, i64 %d, i1 false)\n", c.localStackSlot, size)
		}
		base := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds [%d x i8], ptr %s, i32 0, i64 %d\n", base, size, c.localStackSlot, bias)
		addr := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = ptrtoint ptr %%%s to i64\n", addr, base)
		fmt.Fprintf(c.b, "  store i64 %%%s, ptr %s\n", addr, spSlot)
	}

	// XMM, YMM and ZMM are overlapping views of the same physical register.
	// Allocate the widest view used by the function and share its low bytes.
	widths := make(map[int]int)
	for i := range c.usedXRegs {
		widths[i] = 16
	}
	for i := range c.usedYRegs {
		widths[i] = 32
	}
	for i := range c.usedZRegs {
		widths[i] = 64
	}
	indices := make([]int, 0, len(widths))
	for i := range widths {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	for _, i := range indices {
		width := widths[i]
		name := c.xSlotName(i)
		if width == 32 {
			name = fmt.Sprintf("%%y%d", i)
		}
		if width == 64 {
			name = fmt.Sprintf("%%z%d", i)
		}
		c.xRegSlot[i] = name
		if width >= 32 {
			c.yRegSlot[i] = name
		}
		if width == 64 {
			c.zRegSlot[i] = name
		}
		fmt.Fprintf(c.b, "  %s = alloca <%d x i8>\n", name, width)
		fmt.Fprintf(c.b, "  store <%d x i8> zeroinitializer, ptr %s\n", width, name)
	}

	kIdx := make([]int, 0, len(c.usedKRegs))
	for i := range c.usedKRegs {
		kIdx = append(kIdx, i)
	}
	sort.Ints(kIdx)
	for _, i := range kIdx {
		name := fmt.Sprintf("%%k%d", i)
		c.kRegSlot[i] = name
		fmt.Fprintf(c.b, "  %s = alloca i64\n", name)
		fmt.Fprintf(c.b, "  store i64 0, ptr %s\n", name)
	}
	if c.needsFeatScratch {
		c.b.WriteString("  %x86_feat_arg0 = alloca [64 x i8]\n")
		c.b.WriteString("  %x86_feat_arg1 = alloca [64 x i8]\n")
		c.b.WriteString("  %x86_feat_arg2 = alloca [64 x i8]\n")
		c.b.WriteString("  %x86_feat_res = alloca [64 x i8]\n")
	}
	if c.usedX87 {
		if c.x87TagSlot != "" {
			fmt.Fprintf(c.b, "  %s = alloca i8\n", c.x87TagSlot)
			c.resetX87Tags(0)
		}
		c.x87PhysSlot = "%x87_phys"
		fmt.Fprintf(c.b, "  %s = alloca [8 x %s]\n", c.x87PhysSlot, x87ValueType)
		fmt.Fprintf(c.b, "  store [8 x %s] zeroinitializer, ptr %s\n", x87ValueType, c.x87PhysSlot)
		c.x87ControlSlot = "%x87_control"
		c.x87StatusSlot = "%x87_status"
		fmt.Fprintf(c.b, "  %s = alloca i16\n", c.x87ControlSlot)
		fmt.Fprintf(c.b, "  store i16 895, ptr %s\n", c.x87ControlSlot) // 0x037f
		fmt.Fprintf(c.b, "  %s = alloca i16\n", c.x87StatusSlot)
		fmt.Fprintf(c.b, "  store i16 0, ptr %s\n", c.x87StatusSlot)
		if c.useHardwareX87() {
			for i := range c.x87ValueScratch {
				name := fmt.Sprintf("%%x87_hw_v%d", i)
				c.x87ValueScratch[i] = name
				fmt.Fprintf(c.b, "  %s = alloca %s\n", name, x87ValueType)
			}
			c.x87ScalarScratch = "%x87_hw_scalar"
			c.x87NativeStatus = "%x87_hw_status"
			fmt.Fprintf(c.b, "  %s = alloca i64\n", c.x87ScalarScratch)
			fmt.Fprintf(c.b, "  %s = alloca i16\n", c.x87NativeStatus)
		}
	}

	c.flagsZSlot, c.flagsSltSlot, c.flagsCFSlot, c.flagsOFSlot, c.flagsPFSlot, c.flagsAFSlot =
		"%flags_z", "%flags_slt", "%flags_cf", "%flags_of", "%flags_pf", "%flags_af"
	if c.goarch == "386" {
		c.directionSlot = "%direction_backward"
		c.flagsIDSlot = "%flags_id"
	} else if c.usesStringOrDir() {
		c.directionSlot = "%direction_backward"
	}
	for _, slot := range []string{c.flagsZSlot, c.flagsSltSlot, c.flagsCFSlot, c.flagsOFSlot, c.flagsPFSlot, c.flagsAFSlot, c.flagsIDSlot, c.directionSlot} {
		if slot != "" {
			fmt.Fprintf(c.b, "  %s = alloca i1\n  store i1 false, ptr %s\n", slot, slot)
		}
	}

	// Virtual stack for stack-manipulation instructions used by some stdlib asm
	// stubs (e.g. syscall rawVfork paths using POPQ/PUSHQ around SYSCALL).
	// We do not model host stack memory directly; this local stack keeps
	// lowering deterministic and avoids invalid memory accesses in IR.
	c.vstackSlot = "%virt_stack"
	c.vspSlot = "%virt_sp"
	fmt.Fprintf(c.b, "  %s = alloca [64 x i64]\n", c.vstackSlot)
	fmt.Fprintf(c.b, "  store [64 x i64] zeroinitializer, ptr %s\n", c.vstackSlot)
	fmt.Fprintf(c.b, "  %s = alloca i64\n", c.vspSlot)
	// Seed one synthetic return-address slot so an initial POPQ yields 0 and
	// subsequent PUSHQ can round-trip through the virtual stack.
	fmt.Fprintf(c.b, "  store i64 1, ptr %s\n", c.vspSlot)

	addressed := c.takesFPAddress()
	mutableFrame := false
	for _, block := range c.blocks {
		if c.sig.Frame.MovesToParameter(block.instrs, 8) || c.hasFrameRMW(block.instrs) {
			mutableFrame = true
			break
		}
	}
	if c.goarch == "386" || addressed || mutableFrame || c.stackFrame.shared {
		if addressed || c.stackFrame.shared {
			// An address based on any frame slot can reach a later result slot.
			for _, slot := range c.fpResults {
				c.fpResAddrTaken[slot.Index] = true
			}
		}
		if err := c.emitClassicFrame(); err != nil {
			return err
		}
	} else {
		for _, r := range c.fpResults {
			name := fmt.Sprintf("%%fp_ret_%d", r.Index)
			c.fpResAllocaIdx[r.Index] = name
			c.fpResAllocaOff[r.Offset] = name
			fmt.Fprintf(c.b, "  %s = alloca %s\n", name, r.Type)
			fmt.Fprintf(c.b, "  store %s %s, ptr %s\n", r.Type, asm.LLVMZeroValue(r.Type), name)
		}
	}

	// Map LLVM args -> simulated registers for ABIInternal-ish entrypoints and
	// for helper<> bodies with explicit ArgRegs.
	seedArgReg := func(r asm.Reg, ty asm.LLVMType, val string) error {
		slot, ok := c.regSlot[r]
		if !ok {
			return nil
		}
		v, ok, err := amd64ValueAsI64(c, ty, val)
		if err != nil || !ok {
			return err
		}
		fmt.Fprintf(c.b, "  store i64 %s, ptr %s\n", v, slot)
		return nil
	}
	if len(c.sig.ArgRegs) > 0 {
		for i := 0; i < len(c.sig.Args) && i < len(c.sig.ArgRegs); i++ {
			if err := seedArgReg(c.sig.ArgRegs[i], c.sig.Args[i], fmt.Sprintf("%%arg%d", i)); err != nil {
				return err
			}
		}
		c.strictAllocas = true
		return nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	regIdx := 0
	for ai := 0; ai < len(c.sig.Args) && regIdx < len(x86GoABIRegs); ai++ {
		arg, argTy := fmt.Sprintf("%%arg%d", ai), c.sig.Args[ai]
		if fields, ok := asm.ParseLiteralStructFields(argTy); ok && asm.LiteralFieldsAllScalar(fields) {
			for fi, fTy := range fields {
				if regIdx >= len(x86GoABIRegs) {
					break
				}
				r := x86GoABIRegs[regIdx]
				regIdx++
				if _, ok := c.regSlot[r]; !ok {
					continue
				}
				if err := seedArgReg(r, fTy, em.ExtractValue(string(argTy), arg, fi)); err != nil {
					return err
				}
			}
			continue
		}
		r := x86GoABIRegs[regIdx]
		regIdx++
		if err := seedArgReg(r, argTy, arg); err != nil {
			return err
		}
	}
	c.strictAllocas = true
	return nil
}

// Parameter updates and memory XCHG need byte-addressable frame storage.
func (c *amd64Ctx) hasFrameRMW(instrs []asm.Instr) bool {
	for _, ins := range instrs {
		switch ins.Op {
		case "XCHGB", "XCHGW", "XCHGL", "XCHGQ":
			for _, arg := range ins.Args {
				if arg.Kind == asm.OpFP {
					return true
				}
			}
		}
		if len(ins.Args) == 0 {
			continue
		}
		dst := ins.Args[len(ins.Args)-1]
		if dst.Kind != asm.OpFP {
			continue
		}
		spec, ok := OpTable.Lookup(ins.Op)
		if !ok || spec.Effect != asm.EffectReadWrite {
			continue
		}
		for _, slot := range c.sig.Frame.Params {
			if slot.Contains(dst.FPOffset, 1, x86ABI0SlotBytes(asm.Ptr, c.goarch)) {
				return true
			}
		}
	}
	return false
}

func x86FrameTypeSize(ty asm.LLVMType) int64 {
	switch ty {
	case asm.I1, asm.I8:
		return 1
	case asm.I16:
		return 2
	case asm.I32, asm.Ptr, asm.LLVMType("float"):
		return 4
	case asm.I64, asm.LLVMType("double"):
		return 8
	default:
		// FrameLayout normally contains scalar parts. Keep enough room for an
		// unexpected aggregate so address formation remains within the alloca.
		return 16
	}
}

func (c *amd64Ctx) classicFrameRange() (minOff, maxOff int64, used bool) {
	add := func(off, size int64) {
		if !used || off < minOff {
			minOff = off
		}
		if end := off + size; !used || end > maxOff {
			maxOff = end
		}
		used = true
	}
	for _, slot := range c.sig.Frame.Params {
		add(slot.Offset, x86FrameTypeSize(slot.Type))
	}
	for _, slot := range c.fpResults {
		add(slot.Offset, x86FrameTypeSize(slot.Type))
	}
	for _, block := range c.blocks {
		for _, ins := range block.instrs {
			for _, arg := range ins.Args {
				if arg.Kind == asm.OpFP || arg.Kind == asm.OpFPAddr {
					add(arg.FPOffset, 16)
				}
			}
		}
	}
	return minOff, maxOff, used
}

func (c *amd64Ctx) classicFramePtr(off int64) string {
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds [%d x i8], ptr %s, i32 0, i64 %d\n", t, c.classicSize, c.classicFrame, c.classicBias+off)
	return "%" + t
}

func (c *amd64Ctx) takesFPAddress() bool {
	for _, block := range c.blocks {
		for _, ins := range block.instrs {
			for i, arg := range ins.Args {
				if arg.Kind == asm.OpFPAddr || (arg.Kind == asm.OpFP && i == 0 && (ins.Op == "LEAQ" || ins.Op == "LEAL")) {
					return true
				}
			}
		}
	}
	return false
}

func (c *amd64Ctx) emitClassicFrame() error {
	var minOff, maxOff int64
	var used bool
	if c.goarch == "386" {
		minOff, maxOff, used = c.classicFrameRange()
	} else {
		var err error
		minOff = 0
		maxOff, err = c.sig.Frame.StorageSize(8)
		if err != nil {
			return err
		}
		used = maxOff > 0
	}
	if !used {
		return nil
	}
	c.classicBias = -minOff
	c.classicSize = maxOff - minOff
	c.classicFrame = "%classic_frame"
	if c.stackFrame.shared && c.localStackSlot != "" {
		fmt.Fprintf(c.b, "  %s = getelementptr i8, ptr %s, i64 %d\n", c.classicFrame, c.localStackSlot, c.classicStackOffset+minOff)
	} else {
		fmt.Fprintf(c.b, "  %s = alloca [%d x i8], align 16\n", c.classicFrame, c.classicSize)
	}

	for _, slot := range c.sig.Frame.Params {
		if slot.Index < 0 || slot.Index >= len(c.sig.Args) {
			return fmt.Errorf("FP frame slot: invalid arg index %d at +%d(FP)", slot.Index, slot.Offset)
		}
		value := c.extractFrameSlotArg(c.sig.Args[slot.Index], fmt.Sprintf("%%arg%d", slot.Index), slot)
		fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", slot.Type, value, c.classicFramePtr(slot.Offset))
	}
	for _, slot := range c.fpResults {
		ptr := c.classicFramePtr(slot.Offset)
		c.fpResAllocaIdx[slot.Index] = ptr
		c.fpResAllocaOff[slot.Offset] = ptr
		fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", slot.Type, asm.LLVMZeroValue(slot.Type), ptr)
	}
	return nil
}

func (c *amd64Ctx) stackOffsetRange() (minOff, maxOff int64) {
	for _, block := range c.blocks {
		for _, ins := range block.instrs {
			for _, arg := range ins.Args {
				if arg.Kind != asm.OpMem || arg.Mem.Base != asm.SP {
					continue
				}
				if arg.Mem.Off < minOff {
					minOff = arg.Mem.Off
				}
				// Reserve enough room for the largest scalar operation lowered here.
				width := int64(16)
				if c.fxSpill {
					width = avxSpillBytes + 63
				}
				if end := arg.Mem.Off + width; end > maxOff {
					maxOff = end
				}
			}
			if c.goarch == "386" && c.isIndirectCallOrJump(strings.ToUpper(string(ins.Op)), ins) {
				// SysV i386 indirect calls read 6 i32 stack arguments from 0(SP)..20(SP).
				if maxOff < 24 {
					maxOff = 24
				}
			}
			if strings.EqualFold(string(ins.Op), "CALL") && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpSym && c.resolve != nil && c.sigs != nil {
				raw := strings.TrimSpace(ins.Args[0].Sym)
				if strings.HasSuffix(raw, "(SB)") {
					callee := c.resolve(strings.TrimSuffix(raw, "(SB)"))
					if csig, ok := c.sigs[callee]; ok && len(csig.ArgRegs) == 0 {
						for _, slot := range csig.Frame.Params {
							if end := slot.Offset + x86ABI0SlotBytes(slot.Type, c.goarch); end > maxOff {
								maxOff = end
							}
						}
						for _, slot := range csig.Frame.Results {
							if end := slot.Offset + x86ABI0SlotBytes(slot.Type, c.goarch); end > maxOff {
								maxOff = end
							}
						}
					}
				}
			}
		}
	}
	return minOff, maxOff
}

const max386LocalStackMovement = int64(1 << 20)

func (c *amd64Ctx) stackMovementBudget() (int64, error) {
	// The local stack models bounded movement relative to its initial SP. Some
	// runtime routines explicitly rebase SP from a saved context; those writes
	// intentionally leave this local object and do not contribute to its size.
	var total int64
	add := func(delta int64, ins asm.Instr) error {
		if delta < 0 || delta > max386LocalStackMovement-total {
			return fmt.Errorf("386 local stack movement exceeds %d bytes at %q", max386LocalStackMovement, ins.Raw)
		}
		total += delta
		return nil
	}
	for _, block := range c.blocks {
		for _, ins := range block.instrs {
			switch strings.ToUpper(string(ins.Op)) {
			case "PUSHQ", "POPQ", "PUSHFQ", "POPFQ", "LEAVEQ":
				if err := add(8, ins); err != nil {
					return 0, err
				}
			case "PUSHW", "POPW", "PUSHFW", "POPFW", "LEAVEW":
				if err := add(2, ins); err != nil {
					return 0, err
				}
			case "PUSHL", "POPL", "PUSHFL", "POPFL", "LEAVEL":
				if err := add(4, ins); err != nil {
					return 0, err
				}
			case "PUSHAW", "POPAW":
				if err := add(16, ins); err != nil {
					return 0, err
				}
			case "PUSHAL", "POPAL":
				if err := add(32, ins); err != nil {
					return 0, err
				}
			case "ADJSP":
				if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm {
					if err := add(abs386StackAdjustment(int64(ins.Args[0].Imm)), ins); err != nil {
						return 0, err
					}
				}
			case "ADDL", "SUBL", "ADDQ", "SUBQ":
				if is386SPDestination(ins) && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpImm {
					if err := add(abs386StackAdjustment(int64(ins.Args[0].Imm)), ins); err != nil {
						return 0, err
					}
				}
			case "ANDL":
				if movement, ok := bounded386SPAndMovement(ins); ok {
					if err := add(movement, ins); err != nil {
						return 0, err
					}
				}
			case "LEAL", "LEAQ":
				if is386SPDestination(ins) && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpMem &&
					ins.Args[0].Mem.Base == asm.SP && ins.Args[0].Mem.Index == "" {
					if err := add(abs386StackAdjustment(ins.Args[0].Mem.Off), ins); err != nil {
						return 0, err
					}
				}
			}
		}
	}
	return total, nil
}

func abs386StackAdjustment(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func is386SPDestination(ins asm.Instr) bool {
	if len(ins.Args) == 0 {
		return false
	}
	dst := ins.Args[len(ins.Args)-1]
	return dst.Kind == asm.OpReg && dst.Reg == asm.SP
}

func bounded386SPAndMovement(ins asm.Instr) (int64, bool) {
	if !is386SPDestination(ins) || len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm {
		return 0, false
	}
	// ANDL alignment masks used by the Go runtime only clear low address bits.
	// The bitwise complement is the greatest possible downward adjustment.
	movement := int64(^uint32(ins.Args[0].Imm))
	return movement, movement <= max386LocalStackMovement
}

func models386SPWrite(ins asm.Instr) bool {
	if !is386SPDestination(ins) {
		return false
	}
	switch strings.ToUpper(string(ins.Op)) {
	case "MOVL", "ADDL", "SUBL", "LEAL", "POPL":
		// These are the direct SP forms used by the official 386 corpus. MOVL
		// and non-SP LEAL rebase to an explicitly supplied stack context;
		// arithmetic and SP-relative LEAL retain the current stack model.
		return true
	case "ANDL":
		_, ok := bounded386SPAndMovement(ins)
		return ok
	default:
		return false
	}
}

func (c *amd64Ctx) pushLocalStack(width int, ty, v string) error {
	sp, err := c.loadReg(asm.SP)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	next := em.Bin("sub", "i64", sp, fmt.Sprintf("%d", width))
	if err := c.storeRegUnchecked(asm.SP, next); err != nil {
		return err
	}
	em.StoreAlign(ty, v, c.ptrFromAddrI64(next), 1)
	return nil
}

func (c *amd64Ctx) popLocalStack(width int, ty string) (string, error) {
	sp, err := c.loadReg(asm.SP)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	v := em.LoadAlign(ty, c.ptrFromAddrI64(sp), 1)
	if err := c.storeRegUnchecked(asm.SP, em.Bin("add", "i64", sp, fmt.Sprintf("%d", width))); err != nil {
		return "", err
	}
	return v, nil
}

func (c *amd64Ctx) pushI64(v string) {
	if c.localStackSlot != "" && c.pushLocalStack(8, "i64", v) == nil {
		return
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	sp := em.Load("i64", c.vspSlot)
	full := em.ICmp("uge", "i64", sp, "64")
	idx := em.Select(full, "i64", "63", sp)
	ptr := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds [64 x i64], ptr %s, i32 0, i64 %s\n", ptr, c.vstackSlot, idx)
	em.Store("i64", v, "%"+ptr)
	em.Store("i64", em.Select(full, "i64", "64", em.Bin("add", "i64", sp, "1")), c.vspSlot)
}

func (c *amd64Ctx) popI64() string {
	if c.localStackSlot != "" {
		if v, err := c.popLocalStack(8, "i64"); err == nil {
			return v
		}
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	sp := em.Load("i64", c.vspSlot)
	idx := em.Select(em.ICmp("eq", "i64", sp, "0"), "i64", "0", em.Bin("sub", "i64", sp, "1"))
	em.Store("i64", idx, c.vspSlot)
	ptr := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds [64 x i64], ptr %s, i32 0, i64 %s\n", ptr, c.vstackSlot, idx)
	return em.Load("i64", "%"+ptr)
}

func (c *amd64Ctx) pushI16(v string) error  { return c.pushLocalStack(2, "i16", v) }
func (c *amd64Ctx) popI16() (string, error) { return c.popLocalStack(2, "i16") }
func (c *amd64Ctx) pushI32(v string) error  { return c.pushLocalStack(4, "i32", v) }
func (c *amd64Ctx) popI32() (string, error) { return c.popLocalStack(4, "i32") }

func amd64ValueAsI64(c *amd64Ctx, ty asm.LLVMType, v string) (out string, ok bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch ty {
	case asm.Ptr:
		return em.PtrToInt(v, "i64"), true, nil
	case asm.I1, asm.I8, asm.I16, asm.I32:
		return em.ZExt(string(ty), v, "i64"), true, nil
	case asm.I64:
		return v, true, nil
	default:
		return "", false, nil
	}
}

func amd64ByteAlias(rr asm.Reg) (base asm.Reg, shift uint, ok bool) {
	switch rr {
	case asm.AL:
		return asm.AX, 0, true
	case asm.AH:
		return asm.AX, 8, true
	case asm.BL:
		return asm.BX, 0, true
	case asm.BH:
		return asm.BX, 8, true
	case asm.CL:
		return asm.CX, 0, true
	case asm.CH:
		return asm.CX, 8, true
	case asm.DL:
		return asm.DX, 0, true
	case asm.DH:
		return asm.DX, 8, true
	case asm.Reg("SPB"):
		return asm.SP, 0, true
	case asm.Reg("BPB"):
		return asm.BP, 0, true
	case asm.Reg("SIB"):
		return asm.SI, 0, true
	case asm.Reg("DIB"):
		return asm.DI, 0, true
	default:
		s := string(rr)
		if len(s) >= 3 && s[0] == 'R' && s[len(s)-1] == 'B' {
			base := asm.Reg(s[:len(s)-1])
			if _, ok := amd64FullRegBase(base); ok {
				return base, 0, true
			}
		}
		return "", 0, false
	}
}

func amd64FullRegBase(r asm.Reg) (asm.Reg, bool) {
	if base, _, ok := amd64ByteAlias(r); ok {
		return base, true
	}
	if r == "" || r == asm.PC || r == asm.ZR {
		return "", false
	}
	if _, ok := amd64ParseXReg(r); ok {
		return "", false
	}
	if _, ok := amd64ParseYReg(r); ok {
		return "", false
	}
	if _, ok := amd64ParseZReg(r); ok {
		return "", false
	}
	if _, ok := amd64ParseKReg(r); ok {
		return "", false
	}
	return r, true
}

func amd64ByteRegBase(r asm.Reg) (base asm.Reg, shift uint, ok bool) {
	if base, shift, ok := amd64ByteAlias(r); ok {
		return base, shift, true
	}
	base, ok = amd64FullRegBase(r)
	if !ok {
		return "", 0, false
	}
	return base, 0, true
}

// loadRegOrZero reads an integer register when allocated in the function, or
// yields 0 when forwarding untouched ABI call/return registers.
func (c *amd64Ctx) loadRegOrZero(r asm.Reg) string {
	slot, ok := c.regSlot[r]
	if !ok {
		return "0"
	}
	return asm.NewIREmitter(c.b, c.newTmp).Load("i64", slot)
}

func (c *amd64Ctx) loadReg(r asm.Reg) (string, error) {
	if mIdx, ok := amd64ParseMReg(r); ok && c.usedX87 {
		c.resetX87TopForMMX()
		return c.x87IR("load i64, ptr %s", c.x87PhysMantissaPtr(mIdx)), nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if base, shift, ok := amd64ByteAlias(r); ok {
		v, err := c.loadReg(base)
		if err != nil {
			return "", err
		}
		if shift != 0 {
			v = em.Bin("lshr", "i64", v, fmt.Sprintf("%d", shift))
		}
		return em.Bin("and", "i64", v, "255"), nil
	}
	slot, ok := c.regSlot[r]
	if !ok {
		if c.strictAllocas {
			return "", fmt.Errorf("x86: read of unallocated register %s (missing from scanUsedRegs)", r)
		}
		return "0", nil
	}
	return em.Load("i64", slot), nil
}

func (c *amd64Ctx) storeReg(r asm.Reg, v string) error {
	if c.goarch == "386" && !c.allowSPWrite {
		if base, _, ok := amd64ByteAlias(r); r == asm.SP || (ok && base == asm.SP) {
			return fmt.Errorf("386 direct SP write is unsupported; use ADJSP or a modeled stack instruction")
		}
	}
	return c.storeRegUnchecked(r, v)
}

func (c *amd64Ctx) insertSubRegI64(cur, val string, mask int64, shift uint) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	cleared := em.Bin("and", "i64", cur, fmt.Sprintf("%d", ^(mask<<shift)))
	if shift != 0 {
		val = em.Bin("shl", "i64", val, fmt.Sprintf("%d", shift))
	}
	return em.Bin("or", "i64", cleared, val)
}

func (c *amd64Ctx) storeRegUnchecked(r asm.Reg, v string) error {
	if mIdx, ok := amd64ParseMReg(r); ok && c.usedX87 {
		c.resetX87TopForMMX()
		em := asm.NewIREmitter(c.b, c.newTmp)
		em.Store("i64", v, c.x87PhysMantissaPtr(mIdx))
		em.Store("i16", "-1", c.x87PhysSignExpPtr(mIdx))
		return nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if base, shift, ok := amd64ByteAlias(r); ok {
		cur, err := c.loadReg(base)
		if err != nil {
			return err
		}
		r = base
		v = c.insertSubRegI64(cur, em.Bin("and", "i64", v, "255"), 0xff, shift)
	}
	slot, ok := c.regSlot[r]
	if !ok {
		if c.strictAllocas {
			return fmt.Errorf("x86: write to unallocated register %s (missing from scanUsedRegs)", r)
		}
		return nil
	}
	em.Store("i64", v, slot)
	return nil
}

func (c *amd64Ctx) storeRegSized(r asm.Reg, ty asm.LLVMType, v string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch ty {
	case asm.I8:
		base, shift, ok := amd64ByteRegBase(r)
		if !ok {
			return fmt.Errorf("not a GP reg for i8 store: %s", r)
		}
		cur, err := c.loadReg(base)
		if err != nil {
			return err
		}
		return c.storeReg(base, c.insertSubRegI64(cur, em.ZExt("i8", v, "i64"), 0xff, shift))
	case asm.I16:
		base, ok := amd64FullRegBase(r)
		if !ok {
			return fmt.Errorf("not a GP reg for i16 store: %s", r)
		}
		cur, err := c.loadReg(base)
		if err != nil {
			return err
		}
		return c.storeReg(base, c.insertSubRegI64(cur, em.ZExt("i16", v, "i64"), 0xffff, 0))
	case asm.I32:
		base, ok := amd64FullRegBase(r)
		if !ok {
			return fmt.Errorf("not a GP reg for i32 store: %s", r)
		}
		return c.storeReg(base, em.ZExt("i32", v, "i64"))
	case asm.I64:
		if base, ok := amd64FullRegBase(r); ok {
			return c.storeReg(base, v)
		}
		return c.storeReg(r, v)
	default:
		return fmt.Errorf("unsupported sized reg store %s to %s", ty, r)
	}
}

// clearVectorUpper clears bytes above the written width while leaving the
// low view unchanged. Legacy SSE writes deliberately preserve those bytes.
func (c *amd64Ctx) clearVectorUpper(idx, lowBytes int) {
	slot, width := c.zRegSlot[idx], 64
	if slot == "" {
		slot, width = c.yRegSlot[idx], 32
	}
	if slot == "" || width <= lowBytes {
		return
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	upper := em.GEP("i8", slot, "i64", fmt.Sprintf("%d", lowBytes))
	em.StoreAlign(fmt.Sprintf("<%d x i8>", width-lowBytes), "zeroinitializer", upper, 1)
}

func (c *amd64Ctx) loadVecSlot(r asm.Reg, prefix byte, bytes int, slots map[int]string) (string, error) {
	idx, ok := amd64ParsePrefixedReg(r, prefix, 31)
	if !ok {
		return "", fmt.Errorf("not a %c reg: %s", prefix, r)
	}
	vecTy := fmt.Sprintf("<%d x i8>", bytes)
	slot, ok := slots[idx]
	if !ok {
		if c.strictAllocas {
			return "", fmt.Errorf("x86: read of unallocated %c register %s (missing from scanUsedRegs)", prefix, r)
		}
		return vecTy + " zeroinitializer", nil
	}
	return asm.NewIREmitter(c.b, c.newTmp).Load(vecTy, slot), nil
}

func (c *amd64Ctx) storeVecSlot(r asm.Reg, prefix byte, bytes int, slots map[int]string, v string) error {
	idx, ok := amd64ParsePrefixedReg(r, prefix, 31)
	if !ok {
		return fmt.Errorf("not a %c reg: %s", prefix, r)
	}
	slot, ok := slots[idx]
	if !ok {
		if c.strictAllocas {
			return fmt.Errorf("x86: write to unallocated %c register %s (missing from scanUsedRegs)", prefix, r)
		}
		return nil
	}
	if c.zeroUpperVector && bytes < 64 {
		c.clearVectorUpper(idx, bytes)
	}
	asm.NewIREmitter(c.b, c.newTmp).Store(fmt.Sprintf("<%d x i8>", bytes), v, slot)
	return nil
}

func (c *amd64Ctx) loadX(r asm.Reg) (string, error) {
	idx, ok := amd64ParseXReg(r)
	if !ok {
		return "", fmt.Errorf("not an X reg: %s", r)
	}
	slot, ok := c.xRegSlot[idx]
	if !ok {
		if c.strictAllocas {
			return "", fmt.Errorf("x86: read of unallocated X register %s (missing from scanUsedRegs)", r)
		}
		return "<16 x i8> zeroinitializer", nil
	}
	return asm.NewIREmitter(c.b, c.newTmp).Load("<16 x i8>", slot), nil
}

func (c *amd64Ctx) storeX(r asm.Reg, v string) error {
	if _, ok := amd64ParseXReg(r); !ok {
		return fmt.Errorf("not an X reg: %s", r)
	}
	return c.storeVecSlot(r, 'X', 16, c.xRegSlot, v)
}

func (c *amd64Ctx) loadY(r asm.Reg) (string, error) { return c.loadVecSlot(r, 'Y', 32, c.yRegSlot) }
func (c *amd64Ctx) storeY(r asm.Reg, v string) error {
	return c.storeVecSlot(r, 'Y', 32, c.yRegSlot, v)
}
func (c *amd64Ctx) loadZ(r asm.Reg) (string, error) { return c.loadVecSlot(r, 'Z', 64, c.zRegSlot) }
func (c *amd64Ctx) storeZ(r asm.Reg, v string) error {
	return c.storeVecSlot(r, 'Z', 64, c.zRegSlot, v)
}

func (c *amd64Ctx) loadK(r asm.Reg) (string, error) {
	idx, ok := amd64ParseKReg(r)
	if !ok {
		return "", fmt.Errorf("not a K reg: %s", r)
	}
	slot, ok := c.kRegSlot[idx]
	if !ok {
		if c.strictAllocas {
			return "", fmt.Errorf("x86: read of unallocated K register %s (missing from scanUsedRegs)", r)
		}
		return "0", nil
	}
	return asm.NewIREmitter(c.b, c.newTmp).Load("i64", slot), nil
}

func (c *amd64Ctx) storeK(r asm.Reg, v string) error {
	idx, ok := amd64ParseKReg(r)
	if !ok {
		return fmt.Errorf("not a K reg: %s", r)
	}
	slot, ok := c.kRegSlot[idx]
	if !ok {
		if c.strictAllocas {
			return fmt.Errorf("x86: write to unallocated K register %s (missing from scanUsedRegs)", r)
		}
		return nil
	}
	asm.NewIREmitter(c.b, c.newTmp).Store("i64", v, slot)
	return nil
}

func (c *amd64Ctx) setZFlagFromI64(v string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", em.ICmp("eq", "i64", v, "0"), c.flagsZSlot)
}

func (c *amd64Ctx) setZSFlagsFromI64(v string) { c.setZSPFlagsSized(asm.I64, v) }
func (c *amd64Ctx) setZSFlagsFromI32(v string) { c.setZSPFlagsSized(asm.I32, v) }
func (c *amd64Ctx) setCmpFlags(a, b string)    { c.setCmpFlagsSized(asm.I64, a, b) }
func (c *amd64Ctx) loadFlag(slot string) string {
	return asm.NewIREmitter(c.b, c.newTmp).Load("i1", slot)
}

func (c *amd64Ctx) fpParam(off int64) (slot asm.FrameSlot, ok bool) {
	s, ok := c.fpParams[off]
	if !ok {
		return asm.FrameSlot{}, false
	}
	return s, true
}

func (c *amd64Ctx) fpResultAlloca(off int64) (string, asm.LLVMType, bool) {
	s, ok := c.fpParams[off]
	_ = s
	name, ok := c.fpResAllocaOff[off]
	if !ok {
		return "", "", false
	}
	// Find the slot type.
	for _, r := range c.fpResults {
		if r.Offset == off {
			return name, r.Type, true
		}
	}
	return name, "", true
}

func (c *amd64Ctx) markFPResultAddrTaken(off int64) {
	for _, r := range c.fpResults {
		if r.Offset == off {
			c.fpResAddrTaken[r.Index] = true
			return
		}
	}
}

func (c *amd64Ctx) markFPResultRangeAddrTaken(off, width int64) {
	if width <= 0 {
		c.markFPResultAddrTaken(off)
		return
	}
	end := off + width
	for _, r := range c.fpResults {
		rSize := x86ABI0SlotBytes(r.Type, c.goarch)
		if rSize <= 0 {
			rSize = x86FrameTypeSize(r.Type)
		}
		if r.Offset < end && r.Offset+rSize > off {
			c.fpResAddrTaken[r.Index] = true
		}
	}
}

func (c *amd64Ctx) markFPResultWritten(off int64) {
	for _, r := range c.fpResults {
		if r.Offset == off {
			c.fpResWritten[r.Index] = true
			return
		}
	}
}

func (c *amd64Ctx) extractFrameSlotArg(aggTy asm.LLVMType, arg string, slot asm.FrameSlot) string {
	if path := slot.ExtractIndices(); path != "" {
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractvalue %s %s, %s\n", t, aggTy, arg, path)
		return "%" + t
	}
	return arg
}

func (c *amd64Ctx) evalFPToI64(off int64) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	slot, ok := c.fpParam(off)
	if !ok {
		if c.goarch == "386" {
			for baseOff, candidate := range c.fpParams {
				if off == baseOff+4 && isSplit64FrameType(candidate.Type) {
					full, err := c.evalFPToI64(baseOff)
					if err != nil {
						return "", err
					}
					return em.Bin("lshr", "i64", full, "32"), nil
				}
			}
		}
		if alloca, ty, rok := c.fpResultAlloca(off); rok && ty != "" {
			var v string
			if c.classicFrame != "" {
				v = em.LoadAlign(string(ty), alloca, 1)
			} else {
				v = em.Load(string(ty), alloca)
			}
			if out, ok, err := amd64ValueAsI64(c, ty, v); ok || err != nil {
				return out, err
			}
		}
		if c.goarch == "386" {
			for _, candidate := range c.fpResults {
				if off == candidate.Offset+4 && isSplit64FrameType(candidate.Type) {
					full, err := c.evalFPToI64(candidate.Offset)
					if err != nil {
						return "", err
					}
					return em.Bin("lshr", "i64", full, "32"), nil
				}
			}
		}
		return "", fmt.Errorf("%w: x86 FP offset %d has no bound argument or result slot", asm.ErrProbeNeedsContext, off)
	}
	idx := slot.Index
	if idx < 0 || idx >= len(c.sig.Args) {
		return "", fmt.Errorf("FP read slot: invalid arg index %d at +%d(FP)", idx, off)
	}
	arg, ty := fmt.Sprintf("%%arg%d", idx), slot.Type
	if c.classicFrame != "" {
		arg = em.LoadAlign(string(ty), c.classicFramePtr(off), 1)
	} else if len(slot.Fields) > 0 || slot.Field >= 0 {
		arg = c.extractFrameSlotArg(c.sig.Args[idx], arg, slot)
	}
	if out, ok, err := amd64ValueAsI64(c, ty, arg); ok || err != nil {
		return out, err
	}
	switch ty {
	case asm.LLVMType("double"):
		return em.Bitcast("double", arg, "i64"), nil
	case asm.LLVMType("float"):
		return em.ZExt("i32", em.Bitcast("float", arg, "i32"), "i64"), nil
	default:
		return "", fmt.Errorf("FP read unsupported type %q at +%d(FP)", ty, off)
	}
}

func (c *amd64Ctx) storeFPResult(off int64, ty asm.LLVMType, v string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	storeAlloca := func(t asm.LLVMType, val, dst string) {
		if c.classicFrame != "" {
			em.StoreAlign(string(t), val, dst, 1)
		} else {
			em.Store(string(t), val, dst)
		}
	}
	width, ptrBytes := x86ABI0SlotBytes(ty, c.goarch), x86ABI0SlotBytes(asm.Ptr, c.goarch)
	if slot, ok := asm.PartialFrameSlot(c.fpResults, off, width, ptrBytes); ok {
		ptr := c.fpResAllocaIdx[slot.Index]
		if off != slot.Offset {
			ptr = em.GEP("i8", ptr, "i64", fmt.Sprintf("%d", off-slot.Offset))
		}
		em.StoreAlign(string(ty), v, ptr, 1)
		c.fpResWritten[slot.Index] = true
		return nil
	}
	if c.classicFrame != "" {
		for _, param := range c.sig.Frame.Params {
			if param.Contains(off, width, ptrBytes) {
				em.StoreAlign(string(ty), v, c.classicFramePtr(off), 1)
				return nil
			}
		}
	}
	alloca, slotTy, ok := c.fpResultAlloca(off)
	if !ok {
		return fmt.Errorf("unsupported FP write slot: +%d(FP)", off)
	}
	if slotTy != "" && slotTy != ty {
		intBits := map[asm.LLVMType]int{asm.I1: 1, asm.I8: 8, asm.I16: 16, asm.I32: 32, asm.I64: 64}
		var cast string
		switch {
		case c.goarch == "386" && ty == asm.I32 && slotTy == asm.Ptr:
			cast = em.IntToPtr("i32", v)
		case intBits[ty] > 0 && intBits[slotTy] > 0:
			if intBits[ty] > intBits[slotTy] {
				cast = em.Trunc(string(ty), v, string(slotTy))
			} else {
				cast = em.ZExt(string(ty), v, string(slotTy))
			}
		case ty == asm.I64 && slotTy == asm.LLVMType("double"):
			cast = em.Bitcast("i64", v, "double")
		case ty == asm.LLVMType("double") && slotTy == asm.I64:
			cast = em.Bitcast("double", v, "i64")
		case ty == asm.I64 && slotTy == asm.Ptr:
			cast = em.IntToPtr("i64", v)
		case ty == asm.Ptr && slotTy == asm.I64:
			cast = em.PtrToInt(v, "i64")
		default:
			return fmt.Errorf("FP write type mismatch: have %s want %s at +%d(FP)", ty, slotTy, off)
		}
		storeAlloca(slotTy, cast, alloca)
		c.markFPResultWritten(off)
		return nil
	}
	storeAlloca(ty, v, alloca)
	c.markFPResultWritten(off)
	return nil
}

func isSplit64FrameType(typ asm.LLVMType) bool {
	return typ == asm.I64 || typ == asm.LLVMType("double")
}

func (c *amd64Ctx) loadFPResult(slot asm.FrameSlot) (string, error) {
	alloca, ok := c.fpResAllocaIdx[slot.Index]
	if !ok {
		return "", fmt.Errorf("missing fp result alloca for index %d", slot.Index)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if c.classicFrame != "" {
		return em.LoadAlign(string(slot.Type), alloca, 1), nil
	}
	return em.Load(string(slot.Type), alloca), nil
}

func isAMD64FloatRetTy(ty asm.LLVMType) bool {
	return ty == asm.LLVMType("float") || ty == asm.LLVMType("double")
}

func (c *amd64Ctx) retIntRegByOrd(i int) (asm.Reg, bool) {
	if i < 0 || i >= len(x86GoABIRegs) {
		return "", false
	}
	return x86GoABIRegs[i], true
}

func (c *amd64Ctx) loadRetIntRegTyped(ord int, ty asm.LLVMType) (string, error) {
	r, ok := c.retIntRegByOrd(ord)
	if !ok {
		return asm.LLVMZeroValue(ty), nil
	}
	if _, allocated := c.regSlot[r]; !allocated {
		return asm.LLVMZeroValue(ty), nil
	}
	v, err := c.loadReg(r)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch ty {
	case asm.I64:
		return v, nil
	case asm.I32, asm.I16, asm.I8, asm.I1:
		return em.Trunc("i64", v, string(ty)), nil
	case asm.Ptr:
		return em.IntToPtr("i64", v), nil
	case asm.LLVMType("double"):
		return em.Bitcast("i64", v, "double"), nil
	case asm.LLVMType("float"):
		return em.Bitcast("i32", em.Trunc("i64", v, "i32"), "float"), nil
	default:
		return "", fmt.Errorf("unsupported return cast to %s", ty)
	}
}

func (c *amd64Ctx) loadRetFloatRegTyped(ord int, ty asm.LLVMType) (string, error) {
	if ord < 0 || ord > 31 {
		return asm.LLVMZeroValue(ty), nil
	}
	if _, allocated := c.xRegSlot[ord]; !allocated {
		return asm.LLVMZeroValue(ty), nil
	}
	xv, err := c.loadX(asm.Reg(fmt.Sprintf("X%d", ord)))
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch ty {
	case asm.LLVMType("double"):
		return em.Bitcast("i64", em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", xv, "<2 x i64>"), "i32", "0"), "double"), nil
	case asm.LLVMType("float"):
		return em.Bitcast("i32", em.ExtractElem("<4 x i32>", em.Bitcast("<16 x i8>", xv, "<4 x i32>"), "i32", "0"), "float"), nil
	default:
		return "", fmt.Errorf("unsupported float return type %s", ty)
	}
}

func (c *amd64Ctx) retClassOrdinal(slot asm.FrameSlot) (isFloat bool, ord int) {
	isFloat = isAMD64FloatRetTy(slot.Type)
	for _, r := range c.fpResults {
		if r.Index == slot.Index {
			return isFloat, ord
		}
		if isAMD64FloatRetTy(r.Type) == isFloat {
			ord++
		}
	}
	return isFloat, ord
}

func (c *amd64Ctx) loadRetSlotFallback(slot asm.FrameSlot) (string, error) {
	isFloat, ord := c.retClassOrdinal(slot)
	if isFloat {
		return c.loadRetFloatRegTyped(ord, slot.Type)
	}
	return c.loadRetIntRegTyped(ord, slot.Type)
}

func (c *amd64Ctx) addrFromMem(mem asm.MemRef) (addrI64 string, err error) {
	if mem.Segment != "" {
		return "", fmt.Errorf("segment-relative memory requires a segment-aware pointer")
	}
	return c.addrFromPlainMem(mem)
}

func (c *amd64Ctx) addrFromPlainMem(mem asm.MemRef) (addrI64 string, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if mem.GoTLSOffset {
		addr := em.PtrToInt(em.Call("ptr", "@llvm.threadlocal.address.p0", "ptr @runtime.tlsg"), "i64")
		if mem.Base != "" {
			base, err := c.loadReg(mem.Base)
			if err != nil {
				return "", err
			}
			ti := em.PtrToInt(em.Call("ptr", "@llvm.thread.pointer", ""), "i64")
			addr = em.Bin("add", "i64", base, em.Bin("sub", "i64", addr, ti))
		}
		if mem.Off != 0 {
			addr = em.Bin("add", "i64", addr, fmt.Sprintf("%d", mem.Off))
		}
		return addr, nil
	}
	var cur string
	if mem.Sym != "" {
		base, err := c.ptrFromSB(mem.Sym)
		if err != nil {
			return "", err
		}
		cur = em.PtrToInt(base, "i64")
	} else if mem.Base != "" {
		if cur, err = c.loadReg(mem.Base); err != nil {
			return "", err
		}
	} else {
		cur = "0"
	}
	if mem.Index != "" {
		idx, err := c.loadReg(mem.Index)
		if err != nil {
			return "", err
		}
		scale := mem.Scale
		if scale == 0 {
			scale = 1
		}
		cur = em.Bin("add", "i64", cur, em.Bin("mul", "i64", idx, fmt.Sprintf("%d", scale)))
	}
	if mem.Off != 0 {
		cur = em.Bin("add", "i64", cur, fmt.Sprintf("%d", mem.Off))
	}
	return cur, nil
}

func (c *amd64Ctx) ptrFromMem(mem asm.MemRef) (ptr, ptrType string, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if !mem.GoTLSOffset && mem.Segment == "" && mem.Base == asm.SP && mem.Index == "" && c.localStackSlot != "" {
		spVal, err := c.loadReg(asm.SP)
		if err != nil {
			return "", "", err
		}
		p := c.ptrFromAddrI64(spVal)
		if mem.Off != 0 {
			p = em.GEP("i8", p, "i64", fmt.Sprintf("%d", mem.Off))
		}
		return p, "ptr", nil
	}
	addr, err := c.addrFromPlainMem(mem)
	if err != nil {
		return "", "", err
	}
	if mem.Segment == "" {
		return c.ptrFromAddrI64(addr), "ptr", nil
	}
	addressSpace := 0
	switch mem.Segment {
	case asm.GS:
		addressSpace = 256
	case asm.FS:
		addressSpace = 257
	default:
		return "", "", fmt.Errorf("unsupported x86 segment register %s", mem.Segment)
	}
	ptrType = fmt.Sprintf("ptr addrspace(%d)", addressSpace)
	return em.Cast("inttoptr", "i64", addr, ptrType), ptrType, nil
}

func (c *amd64Ctx) ptrFromAddrI64(addrI64 string) string {
	return asm.NewIREmitter(c.b, c.newTmp).IntToPtr("i64", addrI64)
}

func (c *amd64Ctx) ptrFromSB(sym string) (ptr string, err error) {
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
