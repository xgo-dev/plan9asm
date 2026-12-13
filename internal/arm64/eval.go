package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) imm64(n int64) string { return strconv.FormatInt(n, 10) }

// addrI64 computes an i64 address from a MemRef.
// If postInc is true, mem.Off is treated as post-increment (address displacement is 0).
func (c *arm64Ctx) addrI64(mem asm.MemRef, postInc bool) (addr string, base asm.Reg, inc int64, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	base = mem.Base
	sum, err := c.loadReg(base)
	if err != nil {
		return "", "", 0, err
	}
	off := c.stack.Displacement(mem)
	if postInc {
		inc, off = off, 0
	}
	if mem.Index != "" {
		idxVal, err := c.loadReg(mem.Index)
		if err != nil {
			return "", "", 0, err
		}
		if mem.IndexExt != "" {
			if idxVal, err = c.extendReg64(idxVal, mem.IndexExt); err != nil {
				return "", "", 0, err
			}
		}
		if mem.Scale != 0 && mem.Scale != 1 {
			idxVal = em.Bin("mul", "i64", idxVal, c.imm64(mem.Scale))
		}
		sum = em.Bin("add", "i64", sum, idxVal)
	}
	if off != 0 {
		sum = em.Bin("add", "i64", sum, c.imm64(off))
	}
	if c.curPreInc && !postInc && base != "" && off != 0 {
		if err := c.storeReg(base, sum); err != nil {
			return "", "", 0, err
		}
	}
	return sum, base, inc, nil
}

func (c *arm64Ctx) updatePostInc(base asm.Reg, inc int64) error {
	if inc == 0 {
		return nil
	}
	baseVal, err := c.loadReg(base)
	if err != nil {
		return err
	}
	return c.storeReg(base, asm.NewIREmitter(c.b, c.newTmp).Bin("add", "i64", baseVal, c.imm64(inc)))
}

func (c *arm64Ctx) loadMem(mem asm.MemRef, bits int, postInc bool) (string, error) {
	if err := validateARM64MemoryIndex(mem, bits); err != nil {
		return "", err
	}
	if bits != 64 && bits != 32 && bits != 16 && bits != 8 {
		return "", fmt.Errorf("arm64: unsupported load bits %d", bits)
	}
	addr, base, inc, err := c.addrI64(mem, postInc)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty := fmt.Sprintf("i%d", bits)
	val := em.Load(ty, em.IntToPtr("i64", addr))
	if bits < 64 {
		val = em.ZExt(ty, val, "i64")
	}
	if err := c.updatePostInc(base, inc); err != nil {
		return "", err
	}
	return val, nil
}

func (c *arm64Ctx) storeMem(mem asm.MemRef, bits int, postInc bool, v64 string) error {
	if err := validateARM64MemoryIndex(mem, bits); err != nil {
		return err
	}
	if bits != 64 && bits != 32 && bits != 16 && bits != 8 && bits != 1 {
		return fmt.Errorf("arm64: unsupported store bits %d", bits)
	}
	addr, base, inc, err := c.addrI64(mem, postInc)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ptr := em.IntToPtr("i64", addr)
	ty, val := fmt.Sprintf("i%d", bits), v64
	if bits < 64 {
		val = em.Trunc("i64", v64, ty)
	}
	em.Store(ty, val, ptr)
	return c.updatePostInc(base, inc)
}

func validateARM64MemoryIndex(mem asm.MemRef, bits int) error {
	if mem.Index == "" {
		return nil
	}
	scale := mem.Scale
	if scale == 0 {
		scale = 1
	}
	if scale != 1 && scale != int64(bits/8) {
		return fmt.Errorf("arm64: invalid %d-bit indexed-memory scale %d", bits, scale)
	}
	return nil
}

func (c *arm64Ctx) applyShiftOp(v, ty string, bits int, op asm.ShiftOp, amt int64) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	amtStr := fmt.Sprintf("%d", amt)
	switch op {
	case asm.ShiftLeft:
		return em.Bin("shl", ty, v, amtStr), nil
	case asm.ShiftRight:
		return em.Bin("lshr", ty, v, amtStr), nil
	case asm.ShiftArith:
		return em.Bin("ashr", ty, v, amtStr), nil
	case asm.ShiftRotate:
		return c.rotateInt(v, ty, bits, amtStr), nil
	default:
		return "", fmt.Errorf("arm64: unsupported shift op %q", op)
	}
}

func (c *arm64Ctx) eval64(op asm.Operand, postInc bool) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op.Kind {
	case asm.OpTLSOffset:
		return asm.EmitTLSOffset(c.b, c.newTmp, op.Sym, 64), nil
	case asm.OpImm:
		return c.imm64(op.Imm), nil
	case asm.OpReg:
		return c.loadReg(op.Reg)
	case asm.OpRegExtend:
		v, err := c.loadReg(op.Reg)
		if err != nil {
			return "", err
		}
		if v, err = c.extendReg64(v, op.Ext); err != nil || op.ShiftOp == "" || op.ShiftAmount == 0 {
			return v, err
		}
		if op.ShiftOp != asm.ShiftLeft || op.ShiftAmount < 0 || op.ShiftAmount > 4 {
			return "", fmt.Errorf("arm64: invalid extended-register shift: %s", op)
		}
		return em.Bin("shl", "i64", v, fmt.Sprintf("%d", op.ShiftAmount)), nil
	case asm.OpRegShift:
		v, err := c.loadReg(op.Reg)
		if err != nil {
			return "", err
		}
		if op.ShiftReg != "" {
			return "", fmt.Errorf("arm64: register-based shifts not supported: %s", op)
		}
		if op.ShiftAmount < 0 || op.ShiftAmount > 63 {
			return "", fmt.Errorf("arm64: shift out of range: %s", op)
		}
		return c.applyShiftOp(v, "i64", 64, op.ShiftOp, op.ShiftAmount)
	case asm.OpFP:
		return c.evalFPValue64(op)
	case asm.OpFPAddr:
		return c.evalFPAddr64(op)
	case asm.OpMem:
		return c.loadMem(op.Mem, 64, postInc)
	case asm.OpSym:
		sym := strings.TrimSpace(op.Sym)
		addrOnly := strings.HasPrefix(sym, "$")
		if addrOnly {
			sym = strings.TrimSpace(strings.TrimPrefix(sym, "$"))
		}
		if mem, ok := asm.ParseMem(sym); ok {
			addr, _, _, err := c.addrI64(mem, false)
			return addr, err
		}
		if !strings.Contains(sym, "(SB)") && !strings.Contains(sym, "·") && !strings.Contains(sym, "/") && !strings.Contains(sym, ".") {
			return "0", nil
		}
		p, err := c.ptrFromSB(sym)
		if err != nil {
			return "", err
		}
		if addrOnly {
			return em.PtrToInt(p, "i64"), nil
		}
		return em.LoadAlign("i64", p, 1), nil
	case asm.OpIdent:
		return "0", nil
	default:
		return "", fmt.Errorf("arm64: unsupported operand for i64: %s", op.String())
	}
}

func (c *arm64Ctx) eval32(op asm.Operand) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op.Kind {
	case asm.OpImm:
		return strconv.FormatUint(uint64(uint32(op.Imm)), 10), nil
	case asm.OpReg:
		v, err := c.loadReg(op.Reg)
		if err != nil {
			return "", err
		}
		return em.Trunc("i64", v, "i32"), nil
	case asm.OpRegExtend:
		v, err := c.loadReg(op.Reg)
		if err != nil {
			return "", err
		}
		var fromType, extend string
		switch op.Ext {
		case asm.ExtendUXTB:
			fromType, extend = "i8", "zext"
		case asm.ExtendUXTH:
			fromType, extend = "i16", "zext"
		case asm.ExtendUXTW, asm.ExtendUXTX, asm.ExtendSXTW, asm.ExtendSXTX:
			fromType = "i32"
		case asm.ExtendSXTB:
			fromType, extend = "i8", "sext"
		case asm.ExtendSXTH:
			fromType, extend = "i16", "sext"
		default:
			return "", fmt.Errorf("arm64: unsupported register extension %q", op.Ext)
		}
		value := em.Trunc("i64", v, fromType)
		if extend != "" {
			value = em.Cast(extend, fromType, value, "i32")
		}
		if op.ShiftOp != "" && op.ShiftAmount != 0 {
			if op.ShiftOp != asm.ShiftLeft || op.ShiftAmount < 0 || op.ShiftAmount > 4 {
				return "", fmt.Errorf("arm64: invalid extended-register shift: %s", op)
			}
			value = em.Bin("shl", "i32", value, fmt.Sprintf("%d", op.ShiftAmount))
		}
		return value, nil
	case asm.OpRegShift:
		if op.ShiftReg != "" || op.ShiftAmount < 0 || op.ShiftAmount > 31 {
			return "", fmt.Errorf("arm64: invalid 32-bit shift: %s", op)
		}
		v, err := c.loadReg(op.Reg)
		if err != nil {
			return "", err
		}
		return c.applyShiftOp(em.Trunc("i64", v, "i32"), "i32", 32, op.ShiftOp, op.ShiftAmount)
	default:
		return "", fmt.Errorf("arm64: unsupported operand for i32: %s", op.String())
	}
}

func (c *arm64Ctx) rotateInt(value, typeName string, bits int, shift string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	masked := em.Bin("and", typeName, em.Bin("sub", typeName, fmt.Sprintf("%d", bits), shift), fmt.Sprintf("%d", bits-1))
	return em.Bin("or", typeName, em.Bin("lshr", typeName, value, shift), em.Bin("shl", typeName, value, masked))
}

func (c *arm64Ctx) extendReg64(v string, ext asm.ExtendOp) (string, error) {
	if ext == asm.ExtendUXTX || ext == asm.ExtendSXTX {
		return v, nil
	}
	spec := map[asm.ExtendOp][2]string{
		asm.ExtendUXTB: {"i8", "zext"}, asm.ExtendUXTH: {"i16", "zext"}, asm.ExtendUXTW: {"i32", "zext"},
		asm.ExtendSXTB: {"i8", "sext"}, asm.ExtendSXTH: {"i16", "sext"}, asm.ExtendSXTW: {"i32", "sext"},
	}[ext]
	if spec[0] == "" {
		return "", fmt.Errorf("arm64: unsupported register extension %q", ext)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.Cast(spec[1], spec[0], em.Trunc("i64", v, spec[0]), "i64"), nil
}

func (c *arm64Ctx) evalFPValue64(op asm.Operand) (string, error) {
	slot, ok := c.fpParams[op.FPOffset]
	if !ok {
		return "", fmt.Errorf("%w: arm64: unsupported FP param slot: %s", asm.ErrProbeNeedsContext, op.String())
	}
	idx := slot.Index
	if idx < 0 || idx >= len(c.sig.Args) {
		return "", fmt.Errorf("arm64: FP slot %s invalid arg index %d", op.String(), idx)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	arg, ty := fmt.Sprintf("%%arg%d", idx), slot.Type
	if c.fpFrameBytes != 0 {
		arg = em.LoadAlign(string(ty), c.framePtr(op.FPOffset), 1)
	} else if path := slot.ExtractIndices(); path != "" {
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractvalue %s %s, %s\n", t, c.sig.Args[idx], arg, path)
		arg = "%" + t
	}
	if out, ok, err := arm64ValueAsI64(c, ty, arg); ok || err != nil {
		return out, err
	}
	return "", fmt.Errorf("arm64: FP slot %s unsupported arg type %q", op.String(), ty)
}

func (c *arm64Ctx) framePtr(off int64) string {
	return asm.NewIREmitter(c.b, c.newTmp).GEP("i8", "%fp_frame", "i64", fmt.Sprintf("%d", off))
}

func (c *arm64Ctx) evalFPAddr64(op asm.Operand) (string, error) {
	p, ok := c.fpResAllocaOff[op.FPOffset]
	if !ok && op.FPOffset >= 0 && op.FPOffset < c.fpFrameBytes {
		p, ok = c.framePtr(op.FPOffset), true
	}
	if !ok {
		return "", fmt.Errorf("%w: unbound arm64 FP address %s", asm.ErrProbeNeedsContext, op.String())
	}
	c.markFPResultAddrTaken(op.FPOffset)
	return asm.NewIREmitter(c.b, c.newTmp).PtrToInt(p, "i64"), nil
}
