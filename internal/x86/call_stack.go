package x86

import (
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

const win64ShadowSpace = 32

type stackCallLayout struct {
	firstArg int64
	wordSize int64
}

func (c *amd64Ctx) stackCallLayout() stackCallLayout {
	if c.goarch == "386" {
		return stackCallLayout{wordSize: 4}
	}
	if c.goarch == "amd64" && isWindowsTriple(c.targetTriple) {
		return stackCallLayout{firstArg: win64ShadowSpace, wordSize: 8}
	}
	return stackCallLayout{}
}

// Stack stores can initialize a word in several pieces. Track the written
// byte ranges relative to SP so a later adjustment moves the existing bytes
// without turning the newly reserved space into arguments.
type stackByteRange struct {
	start, end int64
}

type outgoingStack struct {
	written, possible []stackByteRange // sorted, disjoint, never changed in place
	unknown           bool             // an SP adjustment obscured the ranges
}

func sameStackRanges(a, b []stackByteRange) bool {
	if len(a) != len(b) {
		return false
	}
	for i, r := range a {
		if r != b[i] {
			return false
		}
	}
	return true
}

func (s outgoingStack) equal(other outgoingStack) bool {
	return s.unknown == other.unknown && sameStackRanges(s.written, other.written) && sameStackRanges(s.possible, other.possible)
}

func addStackRange(ranges []stackByteRange, span stackByteRange) []stackByteRange {
	out := make([]stackByteRange, 0, len(ranges)+1)
	for i, r := range ranges {
		switch {
		case r.end < span.start:
			out = append(out, r)
		case span.end < r.start:
			out = append(out, span)
			return append(out, ranges[i:]...)
		default:
			if r.start < span.start {
				span.start = r.start
			}
			if r.end > span.end {
				span.end = r.end
			}
		}
	}
	return append(out, span)
}

func (s outgoingStack) write(start, width int64) outgoingStack {
	if s.unknown || start < 0 || start > max386LocalStackMovement-width {
		return outgoingStack{unknown: true}
	}
	span := stackByteRange{start, start + width}
	return outgoingStack{written: addStackRange(s.written, span), possible: addStackRange(s.possible, span)}
}

func shiftStackRanges(ranges []stackByteRange, delta int64) []stackByteRange {
	var shifted []stackByteRange
	for _, r := range ranges {
		r.start += delta
		r.end += delta
		if r.end > 0 {
			if r.start < 0 {
				r.start = 0
			}
			shifted = append(shifted, r)
		}
	}
	return shifted
}

// A positive adjustment moves SP down. Popping or freeing bytes can remove
// part or all of a recorded argument.
func (s outgoingStack) move(delta int64) outgoingStack {
	if s.unknown || delta == 0 || len(s.possible) == 0 {
		return s
	}
	if delta > max386LocalStackMovement-s.possible[len(s.possible)-1].end || delta < -max386LocalStackMovement {
		return outgoingStack{unknown: true}
	}
	return outgoingStack{written: shiftStackRanges(s.written, delta), possible: shiftStackRanges(s.possible, delta)}
}

// Aligning SP can shift already written bytes by up to mask's low
// cleared bits. Keep the union and intersection of those positions.
func (s outgoingStack) align(mask uint64) outgoingStack {
	slop := ^mask
	if slop > uint64(max386LocalStackMovement) {
		return outgoingStack{unknown: true}
	}
	if s.unknown || slop == 0 || len(s.possible) == 0 {
		return s
	}
	shift := int64(slop)
	if s.possible[len(s.possible)-1].end > max386LocalStackMovement-shift {
		return outgoingStack{unknown: true}
	}
	var aligned outgoingStack
	for _, r := range s.possible {
		r.end += shift
		aligned.possible = addStackRange(aligned.possible, r)
	}
	for _, r := range s.written {
		r.start += shift
		if r.start < r.end {
			aligned.written = append(aligned.written, r)
		}
	}
	return aligned
}

// Keep the bytes written on every predecessor and the bytes any predecessor
// could have written. A later store can resolve ambiguity in the same slot.
func (s outgoingStack) merge(other outgoingStack) outgoingStack {
	if s.unknown || other.unknown {
		return outgoingStack{unknown: true}
	}
	merged := outgoingStack{possible: s.possible}
	for _, r := range other.possible {
		merged.possible = addStackRange(merged.possible, r)
	}
	for i, j := 0, 0; i < len(s.written) && j < len(other.written); {
		a, b := s.written[i], other.written[j]
		start, end := a.start, a.end
		if b.start > start {
			start = b.start
		}
		if b.end < end {
			end = b.end
		}
		if start < end {
			merged.written = append(merged.written, stackByteRange{start, end})
		}
		if a.end < b.end {
			i++
		} else {
			j++
		}
	}
	return merged
}

func stackArgumentPrefix(ranges []stackByteRange, first int64) (end int64, hasStores bool) {
	for _, r := range ranges {
		if r.end > first {
			if r.start > first {
				return first, true
			}
			return r.end, true
		}
	}
	return first, false
}

func (s outgoingStack) argumentWords(layout stackCallLayout) (int64, bool) {
	if s.unknown {
		return 0, false
	}
	end, _ := stackArgumentPrefix(s.written, layout.firstArg)
	possible, anyStores := stackArgumentPrefix(s.possible, layout.firstArg)
	if end != possible || (end == layout.firstArg && anyStores) {
		return 0, false
	}
	// Stack arguments form a contiguous prefix, even when distant local
	// stores follow them. Refuse to forward a partly written final word.
	bytes := end - layout.firstArg
	return bytes / layout.wordSize, bytes%layout.wordSize == 0
}

// findStackCallWords tracks staged arguments and reports uncertainty at
// indirect transfers reached with different outgoing stack layouts.
func (c *amd64Ctx) findStackCallWords(layout stackCallLayout) {
	c.stackCallWords = make(map[int]int64)
	fixedWords := c.runtimeStackCallWords(layout)
	states := make([]outgoingStack, len(c.blocks))
	visits := make([]int, len(c.blocks))
	visits[0] = 1
	queue := []int{0}
	enqueue := func(block int, state outgoingStack) {
		if block >= len(states) {
			return
		}
		switch {
		case visits[block] == 0:
			states[block] = state
		case states[block].unknown || states[block].equal(state):
			return
		default:
			merged := states[block].merge(state)
			if states[block].equal(merged) {
				return
			}
			// A loop that changes the staged layout can grow it without a
			// static bound. Do not enumerate the stack on every iteration.
			if visits[block] > len(c.blocks) {
				merged = outgoingStack{unknown: true}
			}
			states[block] = merged
		}
		visits[block]++
		queue = append(queue, block)
	}
	for len(queue) != 0 {
		bi := queue[0]
		queue = queue[1:]
		state := states[bi]
		fallsThrough := true
		for ii, ins := range c.blocks[bi].instrs {
			op := strings.ToUpper(string(ins.Op))
			if c.isIndirectControlTransfer(op, ins) {
				pc := c.blockBase[bi] + ii
				words, known := state.argumentWords(layout)
				if count, fixed := fixedWords[pc]; fixed {
					end, _ := stackArgumentPrefix(state.written, layout.firstArg)
					words, known = count, count == 0 || !state.unknown && end-layout.firstArg >= count*layout.wordSize
				}
				if !known {
					words = -1
				}
				c.stackCallWords[pc] = words
			}
			state = state.after(ins, op, layout)
			if (op == "JMP" || isX86CondJumpOp(asm.Op(op))) && len(ins.Args) == 1 {
				if next, local := c.localBranchBlock(bi, ii, ins.Args[0]); local {
					enqueue(next, state)
				}
			}
			if op == "JMP" || op == "RET" || op == "UD2" || op == "HLT" || op == "UNDEF" {
				fallsThrough = false
				break
			}
		}
		if fallsThrough {
			enqueue(bi+1, state)
		}
	}
}

// Known Go runtime bridge signatures disambiguate saved stack registers
// from outgoing arguments in older assembly sources.
func (c *amd64Ctx) runtimeStackCallWords(layout stackCallLayout) map[int]int64 {
	if pc := c.legacyThreadCreateCall(); pc >= 0 {
		if c.goarch == "386" {
			return map[int]int64{pc: 2}
		}
		return map[int]int64{pc: 0}
	}
	if layout.firstArg != win64ShadowSpace || !strings.HasPrefix(c.sig.Name, "runtime.") {
		return nil
	}
	calls := make(map[int]int64)
	for bi, block := range c.blocks {
		for ii := 1; ii < len(block.instrs); ii++ {
			ins, prev := block.instrs[ii], block.instrs[ii-1]
			if ins.Op != "CALL" || len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg || ins.Args[0].Reg != asm.AX ||
				prev.Op != "MOVQ" || len(prev.Args) != 2 || prev.Args[1].Kind != asm.OpReg {
				continue
			}
			src, dst := prev.Args[0], prev.Args[1]
			pc := c.blockBase[bi] + ii
			// Old asmcgocall(fn, arg) passes just arg in CX and keeps
			// saved SP or g beyond the home area.
			if c.sig.Name == "runtime.asmcgocall" && dst.Reg == asm.CX && src.Kind == asm.OpReg && src.Reg == asm.BX {
				calls[pc] = 0
			}
			if dst.Reg != asm.AX || src.Kind != asm.OpSym {
				continue
			}
			// These imports have fixed signatures. Their callers also
			// save local values beyond the home area.
			switch src.Sym {
			case "runtime·_NtWaitForSingleObject(SB)", "runtime·_SwitchToThread(SB)", "runtime·_TlsAlloc(SB)":
				calls[pc] = 0
			case "runtime·_SetWaitableTimer(SB)":
				calls[pc] = 2
			}
		}
	}
	return calls
}

// Older Go constructors align a stack that still holds saved registers.
// _cgo_sys_thread_create(void (*fn)(void *), void *arg) takes two stack
// words on 386 and passes both arguments in registers on amd64.
func (c *amd64Ctx) legacyThreadCreateCall() int {
	loadOp := asm.Op("MOVL")
	if c.goarch == "amd64" {
		loadOp = "MOVQ"
	}
	windowsConstructor := c.goarch == "amd64" && c.sig.Name == "_rt0_amd64_windows_lib"
	if c.sig.Name != "_rt0_"+c.goarch+"_lib" && !windowsConstructor {
		return -1
	}
	hasTarget := false
	call := -1
	for bi, block := range c.blocks {
		for ii, ins := range block.instrs {
			if !hasTarget && ins.Op == loadOp && len(ins.Args) == 2 {
				src, dst := ins.Args[0], ins.Args[1]
				hasTarget = src.Kind == asm.OpSym && src.Sym == "_cgo_sys_thread_create(SB)" && dst.Kind == asm.OpReg && dst.Reg == asm.AX
			}
			if ins.Op == "CALL" && c.isIndirectControlTransfer("CALL", ins) {
				if call >= 0 || !hasTarget || ins.Args[0].Kind != asm.OpReg || ins.Args[0].Reg != asm.AX {
					return -1
				}
				call = c.blockBase[bi] + ii
			}
		}
	}
	return call
}

func outgoingMoveWidth(op string) int64 {
	switch op {
	case "MOVB":
		return 1
	case "MOVW":
		return 2
	case "MOVL":
		return 4
	case "MOVQ":
		return 8
	}
	return 0
}

func (s outgoingStack) after(ins asm.Instr, op string, layout stackCallLayout) outgoingStack {
	if width := outgoingMoveWidth(op); width != 0 && len(ins.Args) == 2 {
		dst := ins.Args[1]
		if dst.Kind == asm.OpMem && dst.Mem.Base == asm.SP {
			mem := dst.Mem
			if mem.Index != "" || mem.OffRaw != "" || mem.Segment != "" {
				return outgoingStack{unknown: true}
			}
			if mem.Off >= 0 {
				return s.write(mem.Off, width)
			}
		}
	}
	var push, pop int64
	switch op {
	case "PUSHW", "PUSHFW":
		push = 2
	case "PUSHL", "PUSHFL":
		push = 4
	case "PUSHQ", "PUSHFQ":
		push = 8
	case "PUSHAW":
		push = 16
	case "PUSHAL":
		push = 32
	case "POPW", "POPFW":
		pop = 2
	case "POPL", "POPFL":
		pop = 4
	case "POPQ", "POPFQ":
		pop = 8
	case "POPAW":
		pop = 16
	case "POPAL":
		pop = 32
	case "LEAVEL", "LEAVEQ", "LEAVEW":
		return outgoingStack{}
	case "ADJSP":
		if layout.wordSize != 4 {
			return s
		}
		if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" {
			return s.move(ins.Args[0].Imm)
		}
		return outgoingStack{unknown: true}
	}
	if push != 0 {
		return s.move(push).write(0, push)
	}
	if !is386SPDestination(ins) {
		return s.move(-pop)
	}
	if pop != 0 {
		return outgoingStack{unknown: true}
	}
	if len(ins.Args) != 2 {
		return s
	}
	src := ins.Args[0]
	switch op {
	case "MOVL", "MOVQ":
		if src.Kind == asm.OpReg && src.Reg == asm.SP {
			return s
		}
		return outgoingStack{}
	case "LEAL", "LEAQ":
		if src.Kind == asm.OpMem {
			mem := src.Mem
			if mem.Base != asm.SP && mem.Index != asm.SP {
				return outgoingStack{}
			}
			if mem.Base == asm.SP && mem.Index == "" && mem.OffRaw == "" {
				return s.move(-mem.Off)
			}
		}
	case "ANDL", "ANDQ":
		if src.Kind == asm.OpImm && src.ImmRaw == "" {
			mask := src.Imm
			if op == "ANDL" {
				mask = int64(int32(mask))
			}
			return s.align(uint64(mask))
		}
	case "SUBL", "SUBQ", "ADDL", "ADDQ":
		if src.Kind == asm.OpImm && src.ImmRaw == "" {
			delta := src.Imm
			if op == "ADDL" || op == "ADDQ" {
				delta = -delta
			}
			return s.move(delta)
		}
	default:
		return s
	}
	return outgoingStack{unknown: true}
}
