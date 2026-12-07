package asm

import (
	"fmt"
	"math"
	"strings"
)

// ARMStackFrame describes the storage shared by pseudo-SP locals and the
// hardware stack register. Go measures named locals from the top of the frame
// (including saved LR), before arm64 frame-pointer alignment padding.
type ARMStackFrame struct {
	LocalBase int64
	FPBase    int64 // physical SP displacement of the first ABI0 parameter
	FPBytes   int64 // nonzero when SP and FP operands can observe the same storage
	Bias      int64
	Size      int64
}

func (f ARMStackFrame) Displacement(m MemRef) int64 {
	if m.LocalName != "" && m.Base == SP {
		return f.LocalBase + m.Off
	}
	return m.Off
}

func ARMStackOperand(a Operand, hardwareSP Reg) (MemRef, bool) {
	switch a.Kind {
	case OpMem:
		return a.Mem, a.Mem.Base == SP || a.Mem.Base == hardwareSP
	case OpReg, OpRegShift:
		return MemRef{}, a.Reg == SP || a.Reg == hardwareSP
	case OpSym:
		if strings.HasPrefix(a.Sym, "$") {
			mem, ok := ParseMem(strings.TrimPrefix(a.Sym, "$"))
			return mem, ok && (mem.Base == SP || mem.Base == hardwareSP)
		}
	case OpRegList:
		for _, reg := range a.RegList {
			if reg == SP || reg == hardwareSP {
				return MemRef{}, true
			}
		}
	}
	return MemRef{}, false
}

// TextHasFlag recognizes a symbolic or preprocessed numeric TEXT flag.
func TextHasFlag(ins Instr, name string, bit uint64) bool {
	parts := strings.Split(ins.Raw, ",")
	if len(parts) != 3 {
		return false
	}
	flags := strings.TrimSpace(parts[1])
	if mask, ok := ParseImmExpr(flags); ok {
		return mask&bit != 0
	}
	for _, flag := range strings.Split(flags, "|") {
		if strings.TrimSpace(flag) == name {
			return true
		}
	}
	return false
}

func LayoutARMStack(fn Func, frame FrameLayout, hardwareSP Reg, word int64) (ARMStackFrame, error) {
	var layout ARMStackFrame
	hasCall, noFrame := false, fn.FrameSize == -word
	for _, ins := range fn.Instrs {
		op, _, _ := strings.Cut(string(ins.Op), ".")
		switch op {
		case "TEXT":
			noFrame = noFrame || TextHasFlag(ins, "NOFRAME", 512)
		case "BL", "CALL":
			hasCall = true
		case "BX", "DIV", "DIVU", "MOD", "MODU", "DUFFCOPY", "DUFFZERO":
			hasCall = hasCall || word == 4
		}
	}
	if !noFrame && (fn.FrameSize > 0 || hasCall) {
		layout.LocalBase = fn.FrameSize + word
	}
	// Go arm64 adds space for the saved frame pointer at the top of a
	// nonempty frame. Named locals exclude that padding, but FP includes it.
	layout.FPBase = layout.LocalBase + word
	if word == 8 && layout.LocalBase > 0 {
		layout.FPBase += 16 - layout.LocalBase%16
	}
	min, max := int64(0), layout.LocalBase
	exposesFrame := false
	used := false
	for _, ins := range fn.Instrs {
		for _, a := range ins.Args {
			exposesFrame = exposesFrame || a.Kind == OpFPAddr
			m, ok := ARMStackOperand(a, hardwareSP)
			if !ok {
				continue
			}
			used = true
			// A copied stack pointer, address expression or indexed reference can
			// reach the caller area even with a small immediate displacement.
			exposesFrame = exposesFrame || a.Kind != OpMem || m.Index != ""
			if fn.FrameSize > math.MaxInt32-word || m.Off < math.MinInt32 || m.Off > math.MaxInt32 {
				return layout, fmt.Errorf("%w: ARM stack displacement outside Go frame range", ErrProbeNeedsContext)
			}
			off := layout.Displacement(m)
			if off < min {
				min = off
			}
			if off > max {
				max = off
			}
		}
	}
	if used {
		if exposesFrame || max >= layout.FPBase {
			n, err := frame.StorageSize(word)
			if err != nil {
				return layout, err
			}
			if n > math.MaxInt32-layout.FPBase {
				return layout, fmt.Errorf("%w: ARM argument frame too large", ErrProbeNeedsContext)
			}
			layout.FPBytes = n
			if end := layout.FPBase + n; end > max {
				max = end
			}
		}
		// Leave room for paired and register-list accesses. Keep SP aligned
		// even when the lowest byte referenced has an odd displacement.
		layout.Bias = (64 - min + 15) &^ 15
		layout.Size = layout.Bias + max + 64
		if layout.Size < 256 {
			layout.Size = 256
		}
		if layout.Size > math.MaxInt32 {
			return layout, fmt.Errorf("%w: ARM stack frame too large", ErrProbeNeedsContext)
		}
	}
	return layout, nil
}

// ValidateARMFrameReads checks direct scalar result loads against the bytes
// definitely stored on every path. An indirect store counts only when its
// address is an exact frame address computed in the same basic block.
func ValidateARMFrameReads(arch Arch, results []FrameSlot, n int, block func(int) []Instr, successors func() [][]int) error {
	word := int64(4)
	if arch == ArchARM64 {
		word = 8
	}
	var edges [][]int
	for _, slot := range results {
		reads := false
		for i := 0; i < n && !reads; i++ {
			for _, ins := range block(i) {
				op, _, _ := strings.Cut(string(ins.Op), ".")
				width := IntegerMoveBytes(arch, Op(op))
				if width <= word && len(ins.Args) == 2 && ins.Args[0].Kind == OpFP && slot.Contains(ins.Args[0].FPOffset, width, word) {
					reads = true
					break
				}
			}
		}
		if !reads {
			continue
		}
		if edges == nil {
			edges = successors()
		}
		seen, missing := make([]bool, n), make([]uint8, n)
		seen[0], missing[0] = true, 0xff
		queue := []int{0}
		for len(queue) != 0 {
			i := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			out := missing[i]
			addresses := map[Reg]int64{}
			for _, ins := range block(i) {
				base, suffix, _ := strings.Cut(string(ins.Op), ".")
				width := IntegerMoveBytes(arch, Op(base))
				if width == 0 || width > word || len(ins.Args) != 2 {
					addresses = nil
					continue
				}
				src, dst := ins.Args[0], ins.Args[1]
				if src.Kind == OpFP && slot.Contains(src.FPOffset, width, word) {
					mask := uint8((1<<width)-1) << uint(src.FPOffset-slot.Offset)
					if out&mask != 0 {
						return fmt.Errorf("%w: read of unwritten result bytes at %s", ErrProbeNeedsContext, src.String())
					}
				}
				if suffix != "" && suffix != "AL" {
					// Predication or address writeback can invalidate a binding.
					addresses = nil
					continue
				}
				off, isFrame := dst.FPOffset, dst.Kind == OpFP
				if dst.Kind == OpMem && dst.Mem.Index == "" && dst.Mem.Sym == "" && dst.Mem.OffRaw == "" {
					off, isFrame = addresses[dst.Mem.Base]
					off += dst.Mem.Off
				}
				if isFrame && slot.Contains(off, width, word) {
					out &^= uint8((1<<width)-1) << uint(off-slot.Offset)
				}
				if dst.Kind == OpReg {
					addr, known := addresses[src.Reg]
					if src.Kind == OpFPAddr {
						addr, known = src.FPOffset, true
					} else if src.Kind != OpReg {
						known = false
					}
					delete(addresses, dst.Reg)
					if width == word && known {
						if addresses == nil {
							addresses = map[Reg]int64{}
						}
						addresses[dst.Reg] = addr
					}
				}
			}
			for _, next := range edges[i] {
				if !seen[next] || out&^missing[next] != 0 {
					seen[next] = true
					missing[next] |= out
					queue = append(queue, next)
				}
			}
		}
	}
	return nil
}
