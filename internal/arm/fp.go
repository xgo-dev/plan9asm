package arm

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *armCtx) fpResultSlotByOffset(off int64) (asm.FrameSlot, bool) {
	for _, s := range c.fpResults {
		if s.Offset == off {
			return s, true
		}
	}
	return asm.FrameSlot{}, false
}

func (c *armCtx) markFPResultWritten(off int64) {
	if s, ok := c.fpResultSlotByOffset(off); ok {
		c.fpResWritten[s.Index] = true
	}
}

func (c *armCtx) markFPResultAddrTaken(off int64) {
	if s, ok := c.fpResultSlotByOffset(off); ok {
		c.fpResAddrTaken[s.Index] = true
	}
}

// A byte, halfword, or word written inside a wider value leaves all other bytes intact.
func (c *armCtx) storeFPMove(off int64, bits int, value string) error {
	slot, ok := asm.PartialFrameSlot(c.sig.Frame.Params, off, int64(bits/8), 4)
	ptr := c.fpParamAlloca[slot.Offset]
	if !ok {
		slot, ok = asm.PartialFrameSlot(c.fpResults, off, int64(bits/8), 4)
		if !ok {
			if param, found := c.fpParams[off]; found {
				return c.storeFPScalar32(param.Type, c.fpParamAlloca[off], value)
			}
			result, found := c.fpResultSlotByOffset(off)
			if !found {
				return fmt.Errorf("arm: unsupported FP result slot +%d(FP)", off)
			}
			if err := c.storeFPScalar32(result.Type, c.fpResAllocaIdx[result.Index], value); err != nil {
				return err
			}
			c.fpResWritten[result.Index] = true
			return nil
		}
		ptr = c.fpResAllocaIdx[slot.Index]
		c.fpResWritten[slot.Index] = true
	}
	if off != slot.Offset {
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = getelementptr i8, ptr %s, i32 %d\n", t, ptr, off-slot.Offset)
		ptr = "%" + t
	}
	if bits < 32 {
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = trunc i32 %s to i%d\n", t, value, bits)
		value = "%" + t
	}
	fmt.Fprintf(c.b, "  store i%d %s, ptr %s, align 1\n", bits, value, ptr)
	return nil
}

func (c *armCtx) storeFPScalar32(typ asm.LLVMType, slot, v32 string) error {
	switch typ {
	case asm.I32:
		fmt.Fprintf(c.b, "  store i32 %s, ptr %s, align 1\n", v32, slot)
	case asm.LLVMType("float"):
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast i32 %s to float\n", t, v32)
		fmt.Fprintf(c.b, "  store float %%%s, ptr %s, align 1\n", t, slot)
	case asm.I16, asm.I8, asm.I1:
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = trunc i32 %s to %s\n", t, v32, typ)
		fmt.Fprintf(c.b, "  store %s %%%s, ptr %s, align 1\n", typ, t, slot)
	case asm.Ptr:
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = inttoptr i32 %s to ptr\n", t, v32)
		fmt.Fprintf(c.b, "  store ptr %%%s, ptr %s, align 1\n", t, slot)
	case asm.I64:
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = zext i32 %s to i64\n", t, v32)
		fmt.Fprintf(c.b, "  store i64 %%%s, ptr %s, align 1\n", t, slot)
	default:
		return fmt.Errorf("unsupported type %q", typ)
	}
	return nil
}

func (c *armCtx) storeFP64(off int64, v64 string) error {
	storeOne := func(typ asm.LLVMType, slot string) error {
		switch typ {
		case asm.I64:
			fmt.Fprintf(c.b, "  store i64 %s, ptr %s, align 1\n", v64, slot)
		case asm.LLVMType("double"):
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = bitcast i64 %s to double\n", t, v64)
			fmt.Fprintf(c.b, "  store double %%%s, ptr %s, align 1\n", t, slot)
		default:
			return fmt.Errorf("unsupported 64-bit FP slot type %q", typ)
		}
		return nil
	}
	if meta, ok := c.fpParams[off]; ok {
		return storeOne(meta.Type, c.fpParamAlloca[off])
	}
	slot, ok := c.fpResAllocaOff[off]
	if !ok {
		return fmt.Errorf("arm: unsupported FP result slot +%d(FP)", off)
	}
	meta, _ := c.fpResultSlotByOffset(off)
	if err := storeOne(meta.Type, slot); err != nil {
		return err
	}
	c.markFPResultWritten(off)
	return nil
}

func (c *armCtx) loadFPResult(slot asm.FrameSlot) (string, error) {
	p, ok := c.fpResAllocaIdx[slot.Index]
	if !ok {
		return "", fmt.Errorf("arm: missing FP result alloca for index %d", slot.Index)
	}
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = load %s, ptr %s, align 1\n", t, slot.Type, p)
	return "%" + t, nil
}

func (c *armCtx) loadRetSlotFallback(slot asm.FrameSlot) (string, error) {
	v32, err := c.loadReg(asm.Reg("R0"))
	if err != nil {
		return "", err
	}
	switch slot.Type {
	case asm.I32:
		return v32, nil
	case asm.I16, asm.I8, asm.I1:
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = trunc i32 %s to %s\n", t, v32, slot.Type)
		return "%" + t, nil
	case asm.Ptr:
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = inttoptr i32 %s to ptr\n", t, v32)
		return "%" + t, nil
	case asm.I64:
		vHi, err := c.loadReg("R1")
		if err != nil {
			return "", err
		}
		lo, hi, shifted, joined := c.newTmp(), c.newTmp(), c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = zext i32 %s to i64\n", lo, v32)
		fmt.Fprintf(c.b, "  %%%s = zext i32 %s to i64\n", hi, vHi)
		fmt.Fprintf(c.b, "  %%%s = shl i64 %%%s, 32\n", shifted, hi)
		fmt.Fprintf(c.b, "  %%%s = or i64 %%%s, %%%s\n", joined, lo, shifted)
		return "%" + joined, nil
	default:
		return "", fmt.Errorf("arm: unsupported fallback return type %q", slot.Type)
	}
}

func (c *armCtx) evalFrameMove32(src asm.Operand, bits int) (string, error) {
	if src.Kind == asm.OpFP {
		if bits == 32 {
			if _, ok := c.fpParams[src.FPOffset]; ok {
				return c.evalFPValue32(src)
			}
			if slot, ok := c.fpParams[src.FPOffset-4]; ok && slot.Type == asm.I64 {
				return c.evalFPValue32(src)
			}
		}
		for _, slots := range [][]asm.FrameSlot{c.fpResults, c.sig.Frame.Params} {
			for _, slot := range slots {
				if !slot.Contains(src.FPOffset, int64(bits/8), 4) {
					continue
				}
				ptr := c.fpParamAlloca[slot.Offset]
				if ptr == "" {
					ptr = c.fpResAllocaIdx[slot.Index]
				}
				if delta := src.FPOffset - slot.Offset; delta != 0 {
					p := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = getelementptr i8, ptr %s, i32 %d\n", p, ptr, delta)
					ptr = "%" + p
				}
				v := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load i%d, ptr %s, align 1\n", v, bits, ptr)
				if bits < 32 {
					z := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = zext i%d %%%s to i32\n", z, bits, v)
					v = z
				}
				return "%" + v, nil
			}
		}
	}
	return c.eval32(src, false)
}
