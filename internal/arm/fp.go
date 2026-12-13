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
	em := c.em()
	if off != slot.Offset {
		ptr = em.GEP("i8", ptr, "i32", fmt.Sprintf("%d", off-slot.Offset))
	}
	ty := fmt.Sprintf("i%d", bits)
	if bits < 32 {
		value = em.Trunc("i32", value, ty)
	}
	em.StoreAlign(ty, value, ptr, 1)
	return nil
}

func (c *armCtx) storeFPScalar32(typ asm.LLVMType, slot, v32 string) error {
	em := c.em()
	switch typ {
	case asm.I32:
		em.StoreAlign("i32", v32, slot, 1)
	case asm.LLVMType("float"):
		em.StoreAlign("float", em.Bitcast("i32", v32, "float"), slot, 1)
	case asm.I16, asm.I8, asm.I1:
		em.StoreAlign(string(typ), em.Trunc("i32", v32, string(typ)), slot, 1)
	case asm.Ptr:
		em.StoreAlign("ptr", em.IntToPtr("i32", v32), slot, 1)
	case asm.I64:
		em.StoreAlign("i64", em.ZExt("i32", v32, "i64"), slot, 1)
	default:
		return fmt.Errorf("unsupported type %q", typ)
	}
	return nil
}

func (c *armCtx) storeFP64(off int64, v64 string) error {
	em := c.em()
	storeOne := func(typ asm.LLVMType, slot string) error {
		switch typ {
		case asm.I64:
			em.StoreAlign("i64", v64, slot, 1)
		case asm.LLVMType("double"):
			em.StoreAlign("double", em.Bitcast("i64", v64, "double"), slot, 1)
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
	return c.em().LoadAlign(string(slot.Type), p, 1), nil
}

func (c *armCtx) packI32Pair(lo32, hi32 string) string {
	em := c.em()
	return em.Bin("or", "i64", em.ZExt("i32", lo32, "i64"), em.Bin("shl", "i64", em.ZExt("i32", hi32, "i64"), "32"))
}

func (c *armCtx) loadRetSlotFallback(slot asm.FrameSlot) (string, error) {
	v32, err := c.loadReg("R0")
	if err != nil {
		return "", err
	}
	em := c.em()
	switch slot.Type {
	case asm.I32:
		return v32, nil
	case asm.I16, asm.I8, asm.I1:
		return em.Trunc("i32", v32, string(slot.Type)), nil
	case asm.Ptr:
		return em.IntToPtr("i32", v32), nil
	case asm.I64:
		vHi, err := c.loadReg("R1")
		if err != nil {
			return "", err
		}
		return c.packI32Pair(v32, vHi), nil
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
		em, ty := c.em(), fmt.Sprintf("i%d", bits)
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
					ptr = em.GEP("i8", ptr, "i32", fmt.Sprintf("%d", delta))
				}
				v := em.LoadAlign(ty, ptr, 1)
				if bits < 32 {
					v = em.ZExt(ty, v, "i32")
				}
				return v, nil
			}
		}
	}
	return c.eval32(src, false)
}
