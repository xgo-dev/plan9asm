package x86

import (
	"fmt"
	"math"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// Incoming FP bytes follow the Go locals, saved BP (when present on amd64)
// and the caller PC. Keep these offsets relative to SP just after the prologue.
type x86StackFrame struct {
	locals, fpBase, fpBytes int64
	shared                  bool
}

func layoutX86Stack(fn asm.Func, frame asm.FrameLayout, goarch string) x86StackFrame {
	word := int64(8)
	if goarch == "386" {
		word = 4
	}
	f := x86StackFrame{locals: fn.FrameSize}
	if f.locals < 0 {
		f.locals = 0
	}
	noFrame, hasCall := fn.FrameSize < 0 || fn.OmitAMD64FramePointer, false
	for _, ins := range fn.Instrs {
		switch ins.Op {
		case asm.OpTEXT:
			noFrame = noFrame || asm.TextHasFlag(ins, "NOFRAME", 512)
		case "CALL", "DUFFCOPY", "DUFFZERO":
			hasCall = true
		}
	}
	f.fpBase = f.locals + word
	if word == 8 && !noFrame && (hasCall || f.locals != 0) {
		f.fpBase += word
	}
	for _, slots := range [][]asm.FrameSlot{frame.Params, frame.Results} {
		for _, slot := range slots {
			end := slot.Offset + x86ABI0SlotBytes(slot.Type, goarch)
			if end > f.fpBytes {
				f.fpBytes = end
			}
		}
	}
	for _, ins := range fn.Instrs {
		for i, a := range ins.Args {
			capturesSP := i == 0 && a.Kind == asm.OpReg && canonicalGP(a.Reg) == asm.SP
			if a.Kind == asm.OpMem && a.Mem.Base == asm.SP && a.Mem.Segment == "" && !a.Mem.GoTLSOffset {
				address := i == 0 && (ins.Op == "LEAQ" || ins.Op == "LEAL") &&
					len(ins.Args) == 2 && ins.Args[1].Kind == asm.OpReg && ins.Args[1].Reg != asm.SP
				capturesSP = address || (fn.ArgSize > 0 || f.locals > 0) && a.Mem.Off >= f.fpBase && a.Mem.Off-f.fpBase < f.fpBytes
			}
			if capturesSP {
				// validateFXSpills proves the spill cursor is confined to the
				// private local image and that no other SP aliases exist.
				f.shared = !usesFXSpill(fn)
				return f
			}
		}
	}
	return f
}

// Resolve a proven SP-derived access into the same byte domain as a direct
// stack or FP operand. Saved control words and out-of-frame bytes have no
// addressable ABI0 slot.
func (f x86StackFrame) operand(off, sp, width int64) (asm.Operand, error) {
	if width <= 0 || off < math.MinInt32 || off > math.MaxInt32 {
		return asm.Operand{}, fmt.Errorf("%w: unproven physical stack access", asm.ErrProbeNeedsContext)
	}
	if off >= f.fpBase && off-f.fpBase <= f.fpBytes-width {
		return asm.Operand{Kind: asm.OpFP, FPOffset: off - f.fpBase}, nil
	}
	if off >= sp && off <= f.locals-width {
		return asm.Operand{Kind: asm.OpMem, Mem: asm.MemRef{Base: asm.SP, Off: off - sp}}, nil
	}
	return asm.Operand{}, fmt.Errorf("%w: access outside Go stack slots at SP displacement %d (width %d)", asm.ErrProbeNeedsContext, off, width)
}
