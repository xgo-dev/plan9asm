package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

const (
	fxSpillBytes   = 512
	xsaveHeaderEnd = 576
	avxSpillBytes  = xsaveHeaderEnd + 16*16

	xstateX87 = 1 << 0
	xstateSSE = 1 << 1
	xstateAVX = 1 << 2
)

type fpSpillOp struct {
	save  bool
	wide  bool
	xsave bool
	mask  int64
}

func (f fpSpillOp) imageBytes() int {
	if !f.xsave {
		return fxSpillBytes
	}
	if f.mask&xstateAVX != 0 {
		return avxSpillBytes
	}
	return xsaveHeaderEnd
}

func legacySpillOp(op asm.Op) (fpSpillOp, bool) {
	switch op {
	case "FXSAVE":
		return fpSpillOp{save: true, mask: xstateX87 | xstateSSE}, true
	case "FXSAVE64":
		return fpSpillOp{save: true, wide: true, mask: xstateX87 | xstateSSE}, true
	case "FXRSTOR":
		return fpSpillOp{mask: xstateX87 | xstateSSE}, true
	case "FXRSTOR64":
		return fpSpillOp{wide: true, mask: xstateX87 | xstateSSE}, true
	case "XSAVE":
		return fpSpillOp{save: true, xsave: true}, true
	case "XSAVE64":
		return fpSpillOp{save: true, wide: true, xsave: true}, true
	case "XRSTOR":
		return fpSpillOp{xsave: true}, true
	case "XRSTOR64":
		return fpSpillOp{wide: true, xsave: true}, true
	}
	return fpSpillOp{}, false
}

// The private form loads the instruction mask immediately before each paired
// instruction. This is shared by validation, lowering, and the effect checker.
func fpSpillAt(instrs []asm.Instr, i int) (format fpSpillOp, ok bool) {
	format, ok = legacySpillOp(instrs[i].Op)
	if !ok || !format.xsave {
		return format, ok
	}
	format.mask = -1
	if i >= 2 && len(instrs[i-2].Args) == 2 {
		mask := instrs[i-2].Args[0].Imm
		if mask >= 0 && mask&^(xstateX87|xstateSSE|xstateAVX) == 0 &&
			fxSpillRegImm(instrs[i-2], "MOVL", mask, asm.AX) &&
			fxSpillRegImm(instrs[i-1], "MOVL", 0, asm.DX) {
			format.mask = mask
		}
	}
	return format, ok
}

func usesFXSpill(fn asm.Func) bool {
	for _, ins := range fn.Instrs {
		if _, ok := legacySpillOp(ins.Op); ok {
			return true
		}
	}
	return false
}

func fxSpillXMMCount(goarch string) int {
	if goarch == "386" {
		return 8
	}
	return 16
}

// validateFXSpills proves that no instruction can observe or modify the image
// except its matching restore. In particular, the x87 instruction/data-pointer
// fields in a hardware image have no virtual Plan 9 addresses to serialize.
func validateFXSpills(fn asm.Func, blocks []amd64Block, goarch, triple string) error {
	if !matchesX86Target(goarch, triple) {
		return fmt.Errorf("%w: FXSAVE/FXRSTOR requires a matching explicit x86 target", asm.ErrProbeNeedsContext)
	}
	suffix, word := "Q", 8
	if goarch == "386" {
		suffix, word = "L", 4
	}
	fail := func(ins asm.Instr, reason string) error {
		return fmt.Errorf("%w: %s: %s", asm.ErrProbeNeedsContext, ins.Raw, reason)
	}
	reserved := map[asm.Reg]bool{}
	allowed := make([]map[int]bool, len(blocks))
	for bi, block := range blocks {
		allowed[bi] = map[int]bool{}
		var active asm.Reg
		var activeFormat fpSpillOp
		controlInitialized := false
		for i, ins := range block.instrs {
			op := ins.Op
			format, fx := fpSpillAt(block.instrs, i)
			if !fx {
				if op == "FINIT" {
					controlInitialized = true
				}
				if active != "" && (op == "CALL" || op == "JMP" || op == asm.OpRET || isX86CondJumpOp(op)) {
					return fail(ins, "FXSAVE image cannot cross a call or control-flow edge")
				}
				continue
			}
			if format.wide && goarch != "amd64" {
				return fmt.Errorf("unsupported %s in 386 mode", op)
			}
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpMem {
				return fail(ins, "FXSAVE/FXRSTOR requires a private aligned memory image")
			}
			mem := ins.Args[0].Mem
			reg := mem.Base
			if !isX86TLSBaseReg(reg, goarch) || reg == asm.AX || mem.Off != 0 || mem.Index != "" ||
				mem.Sym != "" || mem.OffRaw != "" || mem.Segment != "" || mem.GoTLSOffset {
				return fail(ins, "FXSAVE/FXRSTOR requires the aligned local image register")
			}
			alignment, setup := 16, i
			if format.xsave {
				alignment, setup = 64, i-2
				if format.mask < 0 {
					return fail(ins, "XSAVE/XRSTOR requires literal EDX:EAX mask 0 through 7")
				}
				if reg == asm.DX {
					return fail(ins, "XSAVE image address overlaps EDX:EAX")
				}
			}
			if format.save {
				if format.mask&xstateX87 != 0 && !controlInitialized {
					return fail(ins, "save needs masked x87 exceptions established by FINIT in this block")
				}
				headerStart := setup
				if format.xsave {
					headerStart -= (xsaveHeaderEnd - fxSpillBytes) / word
					if headerStart < 3 {
						return fail(ins, "XSAVE needs a zeroed 64-byte header")
					}
					for j := headerStart; j < setup; j++ {
						offset := fxSpillBytes + (j-headerStart)*word
						store := block.instrs[j]
						if store.Op != asm.Op("MOV"+suffix) || len(store.Args) != 2 ||
							store.Args[0].Kind != asm.OpImm || store.Args[0].ImmRaw != "" ||
							store.Args[0].Imm != 0 || store.Args[1].Kind != asm.OpMem ||
							!fxSpillPlainMem(store.Args[1].Mem, reg, int64(offset)) {
							return fail(ins, "XSAVE needs a zeroed 64-byte header")
						}
					}
				}
				if active != "" || headerStart < 3 {
					return fail(ins, "save needs a non-nested private save/restore pair")
				}
				prefix := headerStart - 3
				lea, add, and := block.instrs[prefix], block.instrs[prefix+1], block.instrs[prefix+2]
				padding := int64(alignment - 1)
				if lea.Op != asm.Op("LEA"+suffix) || len(lea.Args) != 2 || lea.Args[0].Kind != asm.OpMem ||
					lea.Args[1].Kind != asm.OpReg || lea.Args[1].Reg != reg ||
					!fxSpillRegImm(add, asm.Op("ADD"+suffix), padding, reg) ||
					!fxSpillRegImm(and, asm.Op("AND"+suffix), -int64(alignment), reg) {
					return fail(ins, fmt.Sprintf("save needs LEA off(SP), reg followed by ADD $%d and AND $%d", padding, -alignment))
				}
				base := lea.Args[0].Mem
				length := int64(format.imageBytes()) + padding
				if !fxSpillPlainMem(base, asm.SP, base.Off) || base.Off < 0 || fn.FrameSize < length ||
					base.Off > fn.FrameSize-length {
					return fail(ins, "aligned image exceeds the private TEXT frame")
				}
				active, activeFormat = reg, format
				reserved[reg] = true
				for j := prefix; j <= i; j++ {
					allowed[bi][j] = true
				}
			} else {
				if active != reg || activeFormat.wide != format.wide || activeFormat.xsave != format.xsave {
					return fail(ins, "FXRSTOR/XRSTOR needs a matching FXSAVE/XSAVE in the same basic block")
				}
				if format.mask&^activeFormat.mask != 0 {
					return fail(ins, "XRSTOR requests components absent from the private XSAVE")
				}
				active = ""
				for j := setup; j <= i; j++ {
					allowed[bi][j] = true
				}
			}
		}
		if active != "" {
			return fmt.Errorf("%w: FXSAVE needs a matching FXRSTOR in the same basic block", asm.ErrProbeNeedsContext)
		}
	}

	// There is no second alias of the virtual SP in these functions, and the
	// aligned pointer is used solely by the proven spill sequences.
	for bi, block := range blocks {
		for i, ins := range block.instrs {
			if allowed[bi][i] {
				continue
			}
			op := ins.Op
			if ins.DecodedFromRaw || op == asm.OpBYTE || op == asm.OpWORD || op == asm.OpLONG || op == asm.OpQUAD ||
				strings.HasPrefix(string(op), "PUSH") || strings.HasPrefix(string(op), "POP") ||
				strings.HasPrefix(string(op), "LEAVE") || op == "ADJSP" || op == "CALL" || op == "INT" || op == "SYSCALL" ||
				op == "LOCK" || op == "REP" || op == "REPN" || op == "FLDCW" ||
				strings.HasPrefix(string(op), "SYS") || op == "IRET" || op == "IRETL" || op == "IRETQ" ||
				op == asm.OpRET && len(ins.Args) != 0 || op == "JMP" && !fxSpillLocalJump(ins) {
				return fail(ins, "cannot prove isolation of the FXSAVE frame")
			}
			uses := func(reg asm.Reg) bool {
				reg = canonicalGP(reg)
				return reg == asm.SP || reserved[reg]
			}
			for _, arg := range ins.Args {
				if fxSpillUsesReg(arg, uses) {
					return fail(ins, "cannot access the FXSAVE frame or its address directly")
				}
			}
			spec, _ := OpTable.Lookup(op)
			reads, writes := implicitRegByteEffects(op, spec, false, 0xff)
			for _, reg := range append(reads, writes...) {
				if uses(reg.reg) {
					return fail(ins, "instruction implicitly accesses the FXSAVE frame address")
				}
			}
		}
	}
	return nil
}

func fxSpillLocalJump(ins asm.Instr) bool {
	if len(ins.Args) != 1 {
		return false
	}
	op := ins.Args[0]
	switch op.Kind {
	case asm.OpLabel, asm.OpIdent:
		return true
	case asm.OpMem:
		return op.Mem.Base == asm.PC
	}
	return false
}

func fxSpillPlainMem(mem asm.MemRef, reg asm.Reg, offset int64) bool {
	return mem.Base == reg && mem.Off == offset && mem.Index == "" &&
		mem.Sym == "" && mem.OffRaw == "" && mem.Segment == "" && !mem.GoTLSOffset
}

func fxSpillRegImm(ins asm.Instr, op asm.Op, imm int64, reg asm.Reg) bool {
	return ins.Op == op && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpImm &&
		ins.Args[0].ImmRaw == "" && ins.Args[0].Imm == imm &&
		ins.Args[1].Kind == asm.OpReg && ins.Args[1].Reg == reg
}

func fxSpillUsesReg(arg asm.Operand, uses func(asm.Reg) bool) bool {
	switch arg.Kind {
	case asm.OpReg:
		return uses(arg.Reg)
	case asm.OpMem:
		return uses(arg.Mem.Base) || uses(arg.Mem.Index)
	case asm.OpSym:
		if mem, ok := asm.ParseMem(strings.TrimPrefix(arg.Sym, "$")); ok {
			return uses(mem.Base) || uses(mem.Index)
		}
	case asm.OpRegList:
		for _, reg := range arg.RegList {
			if uses(reg) {
				return true
			}
		}
	}
	return false
}

func (c *amd64Ctx) emitFXSpill(format fpSpillOp, ins asm.Instr) error {
	ptr, _, err := c.resolveMemPtr(ins.Args[0])
	if err != nil {
		return err
	}
	at := func(offset int) string {
		return c.x87IR("getelementptr i8, ptr %s, i32 %d", ptr, offset)
	}
	move := func(ty, slot string, offset int, enabled string) {
		from, to := slot, at(offset)
		if !format.save {
			from, to = to, from
		}
		value := c.x87IR("load %s, ptr %s, align 1", ty, from)
		if enabled != "" && !format.save {
			current := c.x87IR("load %s, ptr %s, align 1", ty, to)
			value = c.x87IR("select i1 %s, %s %s, %s %s", enabled, ty, value, ty, current)
		}
		fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", ty, value, to)
	}
	vectors := format.mask & (xstateSSE | xstateAVX)
	if format.save {
		// Execute the native save for CPU/OS checks and the live MXCSR. Only
		// the legacy region is used by hardware. The private AVX snapshot is
		// independent of the CPU's CPUID-dependent extended-state offsets.
		op := strings.ToLower(string(ins.Op)) + " ($0)"
		if format.xsave {
			nativeMask := format.mask & xstateX87
			if vectors != 0 {
				// XCR0 can enable AVX only together with SSE. Asking for
				// SSE stores MXCSR whenever the source requests either
				// enabled component.
				nativeMask |= xstateSSE
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, \"r,{ax},{dx},~{memory}\"(ptr %s, i32 %d, i32 0)\n", op, ptr, nativeMask)
			if vectors != 0 {
				xcr0 := c.x87IR(`call { i32, i32 } asm sideeffect "xgetbv", "={ax},={dx},{cx},~{memory}"(i32 0)`)
				c.fxSpillXCR0 = c.x87IR("extractvalue { i32, i32 } %s, 0", xcr0)
			}
		} else {
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, \"r,~{memory}\"(ptr %s)\n", op, ptr)
		}
	}
	if format.mask&xstateX87 != 0 {
		if format.save {
			if c.useHardwareX87() {
				c.storeHardwareX87ControlWord()
			}
			c.fxSavedCWInitialized = c.x87CWInitialized
		}
		// A component in its architectural init state already has the
		// values that XRSTOR would initialize. Keep the virtual component
		// regardless of the compiler's hardware XINUSE state.
		move("i16", c.x87ControlSlot, 0, "")
		move("i16", c.x87StatusSlot, 2, "")
		move("i8", c.x87TagSlot, 4, "")
		for i := 0; i < 8; i++ {
			move("i64", c.x87PhysMantissaPtr(i), 32+16*i, "")
			move("i16", c.x87PhysSignExpPtr(i), 40+16*i, "")
		}
		if !format.save {
			c.x87CWInitialized = c.fxSavedCWInitialized
			if c.useHardwareX87() {
				c.loadHardwareX87ControlWord()
			}
		}
	}
	for _, lanes := range []struct {
		bit, offset int
		slots       map[int]string
	}{
		{xstateSSE, 160, c.xRegSlot},
		{xstateAVX, xsaveHeaderEnd, c.yRegSlot},
	} {
		if vectors&int64(lanes.bit) == 0 {
			continue
		}
		enabled := ""
		if format.xsave && !format.save {
			bits := c.x87IR("and i32 %s, %d", c.fxSpillXCR0, lanes.bit)
			enabled = c.x87IR("icmp ne i32 %s, 0", bits)
		}
		for i := 0; i < fxSpillXMMCount(c.goarch); i++ {
			slot := lanes.slots[i]
			if slot == "" {
				continue
			}
			if lanes.bit == xstateAVX {
				slot = c.x87IR("getelementptr i8, ptr %s, i32 16", slot)
			}
			move("<16 x i8>", slot, lanes.offset+16*i, enabled)
		}
	}
	if !format.save && vectors != 0 {
		mxcsr := at(24)
		if format.xsave {
			bits := c.x87IR("and i32 %s, %d", c.fxSpillXCR0, vectors)
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s, ptr %s)\n",
				"testl $0, $0; jz 1f; ldmxcsr ($1); 1:", "r,r,~{memory},~{flags}", bits, mxcsr)
		} else {
			fmt.Fprintf(c.b, "  call void @llvm.x86.sse.ldmxcsr(ptr %s)\n", mxcsr)
		}
	}
	return nil
}

func (s *abi0State) restoreFXSpill(goarch string, format fpSpillOp) {
	saved := s.fxSaved
	s.fxSaved = nil
	if format.mask&xstateX87 != 0 {
		s.x87StackInit, s.x87StackMayOcc = saved.x87StackInit, saved.x87StackMayOcc
		s.x87StackDef, s.x87StackTaint = saved.x87StackDef, saved.x87StackTaint
		s.x87TrigRange, s.x87TopSynced = saved.x87TrigRange, saved.x87TopSynced
		s.x87SWBitDef, s.x87CWBitDef = saved.x87SWBitDef, saved.x87CWBitDef
		s.x87ByTop = nil
		if saved.x87ByTop != nil {
			partitions := *saved.x87ByTop
			s.x87ByTop = &partitions
		}
		s.syncMMXFromTopPartitions()
	}
	var restored uint64
	if format.mask&xstateSSE != 0 {
		restored |= 0xffff
	}
	if format.mask&xstateAVX != 0 {
		restored |= 0xffff0000
	}
	for i := 0; i < fxSpillXMMCount(goarch) && restored != 0; i++ {
		init, taint := saved.vecBytesInit[i], saved.vecBytesTaintedSP[i]
		if format.xsave {
			// XCR0 is a runtime input. The component may retain its
			// current value, so both definitions must hold.
			init &= s.vecBytesInit[i]
			taint |= s.vecBytesTaintedSP[i]
		}
		s.vecBytesInit[i] = s.vecBytesInit[i]&^restored | init&restored
		s.vecBytesTaintedSP[i] = s.vecBytesTaintedSP[i]&^restored | taint&restored
		bits, savedBits := s.vecByteBitDef[i], saved.vecByteBitDef[i]
		for b := 0; b < 32; b++ {
			if restored&(uint64(1)<<b) != 0 {
				if format.xsave {
					bits[b] &= savedBits[b]
				} else {
					bits[b] = savedBits[b]
				}
			}
		}
		s.vecByteBitDef[i] = bits
		s.vecFromRaw[i] = s.vecFromRaw[i] || saved.vecFromRaw[i]
	}
}
