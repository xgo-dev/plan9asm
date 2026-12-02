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

func LayoutARMStack(fn Func, frame FrameLayout, hardwareSP Reg, word int64) (ARMStackFrame, error) {
	var layout ARMStackFrame
	hasCall, noFrame := false, fn.FrameSize == -word
	for _, ins := range fn.Instrs {
		op, _, _ := strings.Cut(string(ins.Op), ".")
		switch op {
		case "TEXT":
			parts := strings.Split(ins.Raw, ",")
			if len(parts) == 3 {
				flags := strings.TrimSpace(parts[1])
				mask, ok := ParseImmExpr(flags)
				noFrame = noFrame || (ok && mask&512 != 0)
				for _, flag := range strings.Split(flags, "|") {
					noFrame = noFrame || strings.TrimSpace(flag) == "NOFRAME"
				}
			}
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
	usesFPAddr := false
	used := false
	for _, ins := range fn.Instrs {
		for _, a := range ins.Args {
			usesFPAddr = usesFPAddr || a.Kind == OpFPAddr
			m, ok := ARMStackOperand(a, hardwareSP)
			if !ok {
				continue
			}
			used = true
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
		if usesFPAddr || max >= layout.FPBase {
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
