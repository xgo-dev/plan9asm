package arm

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *armCtx) imm32(n int64) string { return strconv.FormatInt(n, 10) }

func (c *armCtx) addrI32(mem asm.MemRef, postInc bool) (addr string, base asm.Reg, inc int64, err error) {
	base = mem.Base
	sum, err := c.loadReg(base)
	if err != nil {
		return "", "", 0, err
	}
	off := c.stack.Displacement(mem)
	if c.curSubOff && off > 0 {
		off = -off
	}
	if postInc {
		inc, off = off, 0
	}
	em := c.em()
	if mem.Index != "" {
		idxVal, err := c.loadReg(mem.Index)
		if err != nil {
			return "", "", 0, err
		}
		if mem.Scale != 0 && mem.Scale != 1 {
			idxVal = em.Bin("mul", "i32", idxVal, c.imm32(mem.Scale))
		}
		sum = em.Bin("add", "i32", sum, idxVal)
	}
	if off != 0 {
		sum = em.Bin("add", "i32", sum, c.imm32(off))
	}
	if c.curPreInc && !postInc && base != "" && off != 0 {
		if err := c.storeReg(base, sum); err != nil {
			return "", "", 0, err
		}
	}
	return sum, base, inc, nil
}

func (c *armCtx) updatePostInc(base asm.Reg, inc int64) error {
	if inc == 0 {
		return nil
	}
	baseVal, err := c.loadReg(base)
	if err != nil {
		return err
	}
	return c.storeReg(base, c.em().Bin("add", "i32", baseVal, c.imm32(inc)))
}

func (c *armCtx) loadMem(mem asm.MemRef, bits int, postInc bool, signed bool) (string, error) {
	if bits != 8 && bits != 16 && bits != 32 && bits != 64 {
		return "", fmt.Errorf("arm: unsupported load bits %d", bits)
	}
	addr, base, inc, err := c.addrI32(mem, postInc)
	if err != nil {
		return "", err
	}
	em, ty := c.em(), fmt.Sprintf("i%d", bits)
	out := em.Load(ty, em.IntToPtr("i32", addr))
	if bits < 32 {
		ext := "zext"
		if signed {
			ext = "sext"
		}
		out = em.Cast(ext, ty, out, "i32")
	}
	if err := c.updatePostInc(base, inc); err != nil {
		return "", err
	}
	return out, nil
}

func (c *armCtx) storeMem(mem asm.MemRef, bits int, postInc bool, v32 string) error {
	if bits != 8 && bits != 16 && bits != 32 && bits != 64 {
		return fmt.Errorf("arm: unsupported store bits %d", bits)
	}
	addr, base, inc, err := c.addrI32(mem, postInc)
	if err != nil {
		return err
	}
	em, ty := c.em(), fmt.Sprintf("i%d", bits)
	val := v32
	if bits < 32 {
		val = em.Trunc("i32", v32, ty)
	}
	em.Store(ty, val, em.IntToPtr("i32", addr))
	return c.updatePostInc(base, inc)
}

func (c *armCtx) eval32(op asm.Operand, postInc bool) (string, error) {
	em := c.em()
	switch op.Kind {
	case asm.OpTLSOffset:
		return asm.EmitTLSOffset(c.b, c.newTmp, op.Sym, 32), nil
	case asm.OpImm:
		if op.ImmRaw != "" {
			return "", fmt.Errorf("arm: unresolved symbolic immediate %q", op.ImmRaw)
		}
		return c.imm32(op.Imm), nil
	case asm.OpReg:
		return c.loadReg(op.Reg)
	case asm.OpRegShift:
		return c.evalShift(op)
	case asm.OpFP:
		return c.evalFPValue32(op)
	case asm.OpFPAddr:
		return c.evalFPAddr32(op)
	case asm.OpMem:
		return c.loadMem(op.Mem, 32, postInc, false)
	case asm.OpSym:
		sym := strings.TrimSpace(op.Sym)
		addrOnly := strings.HasPrefix(sym, "$")
		if addrOnly {
			sym = strings.TrimSpace(strings.TrimPrefix(sym, "$"))
		}
		if mem, ok := asm.ParseMem(sym); ok {
			addr, _, _, err := c.addrI32(mem, false)
			return addr, err
		}
		p, err := c.ptrFromSB(sym)
		if err != nil {
			return "", err
		}
		if addrOnly {
			return em.PtrToInt(p, "i32"), nil
		}
		return em.LoadAlign("i32", p, 1), nil
	case asm.OpIdent:
		switch strings.ToUpper(op.Ident) {
		case "CPSR":
			return c.readCPSR()
		case "FPCR", "FPSR":
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = call i32 asm sideeffect %q, %q()\n", t, "vmrs $0, fpscr", "=r,~{memory}")
			return "%" + t, nil
		}
		return "0", nil
	default:
		return "", fmt.Errorf("arm: unsupported operand for i32: %s", op.String())
	}
}

func armImmRot(v uint32) (rot int, ok bool) {
	for i := 0; i < 16; i++ {
		if v&^0xff == 0 {
			return i, true
		}
		v = v<<2 | v>>30
	}
	return 0, false
}

func armImmLogicalCarry(op string, imm int64) (string, bool) {
	check := func(v uint32) (string, bool, bool) {
		rot, ok := armImmRot(v)
		if !ok {
			return "", false, false
		}
		if rot == 0 {
			return "", false, true
		}
		if (v & (1 << 31)) != 0 {
			return "true", true, true
		}
		return "false", true, true
	}
	u := uint32(imm)
	if cf, ok, matched := check(u); matched {
		return cf, ok
	}
	if op == "AND" {
		cf, ok, _ := check(^u)
		return cf, ok
	}
	return "", false
}

func (c *armCtx) evalShift(op asm.Operand) (string, error) {
	out, _, err := c.evalShiftWithCarry(op, false)
	return out, err
}

func (c *armCtx) evalShiftWithCarry(op asm.Operand, wantCarry bool) (string, string, error) {
	base, err := c.loadReg(op.Reg)
	if err != nil {
		return "", "", err
	}
	sh := c.imm32(op.ShiftAmount)
	if op.ShiftReg != "" {
		if sh, err = c.loadReg(op.ShiftReg); err != nil {
			return "", "", err
		}
	}
	return c.evalARMShift(op.ShiftOp, base, sh, wantCarry)
}

func (c *armCtx) evalARMShift(shiftOp asm.ShiftOp, src, amt string, wantCarry bool) (string, string, error) {
	em := c.em()
	amt8 := em.Bin("and", "i32", amt, "255")
	isZero := em.ICmp("eq", "i32", amt8, "0")
	var out, carryOut string
	switch shiftOp {
	case asm.ShiftLeft, asm.ShiftRight, asm.ShiftArith:
		llvmOp := map[asm.ShiftOp]string{asm.ShiftLeft: "shl", asm.ShiftRight: "lshr", asm.ShiftArith: "ashr"}[shiftOp]
		big := em.ICmp("uge", "i32", amt8, "32")
		shifted := em.Bin(llvmOp, "i32", src, em.Select(big, "i32", "31", amt8))
		bigVal := "0"
		if shiftOp == asm.ShiftArith {
			bigVal = em.Bin("ashr", "i32", src, "31")
		}
		out = em.Select(big, "i32", bigVal, shifted)
		if wantCarry {
			oldC := em.Load("i1", c.flagsCSlot)
			oob := em.Bin("or", "i1", isZero, big)
			var rawPos string
			if shiftOp == asm.ShiftLeft {
				rawPos = em.Bin("sub", "i32", "32", amt8)
			} else {
				rawPos = em.Bin("sub", "i32", amt8, "1")
			}
			cInRange := em.Trunc("i32", em.Bin("lshr", "i32", src, em.Select(oob, "i32", "0", rawPos)), "i1")
			var cBig string
			switch shiftOp {
			case asm.ShiftLeft:
				cBig = em.Select(em.ICmp("eq", "i32", amt8, "32"), "i1", em.Trunc("i32", src, "i1"), "false")
			case asm.ShiftRight:
				cBig = em.Select(em.ICmp("eq", "i32", amt8, "32"), "i1", em.ICmp("slt", "i32", src, "0"), "false")
			case asm.ShiftArith:
				cBig = em.ICmp("slt", "i32", src, "0")
			}
			carryOut = em.Select(isZero, "i1", oldC, em.Select(big, "i1", cBig, cInRange))
		}
	case asm.ShiftRotate:
		out = em.Call("i32", "@llvm.fshr.i32", fmt.Sprintf("i32 %s, i32 %s, i32 %s", src, src, amt8))
		if wantCarry {
			carryOut = em.Select(isZero, "i1", em.Load("i1", c.flagsCSlot), em.ICmp("slt", "i32", out, "0"))
		}
	default:
		return "", "", fmt.Errorf("arm: unsupported shift op %q", shiftOp)
	}
	return out, carryOut, nil
}

func (c *armCtx) evalFPValue32(op asm.Operand) (string, error) {
	em := c.em()
	slot, ok := c.fpParams[op.FPOffset]
	if !ok {
		for base, candidate := range c.fpParams {
			if candidate.Type == asm.I64 && op.FPOffset == base+4 {
				p := c.fpParamAlloca[base]
				if p == "" {
					return "", fmt.Errorf("arm: missing FP param alloca for +%d(FP)", base)
				}
				return em.Trunc("i64", em.Bin("lshr", "i64", em.LoadAlign("i64", p, 1), "32"), "i32"), nil
			}
		}
		return "", fmt.Errorf("arm: unsupported FP param slot: %s", op.String())
	}
	if slot.Index < 0 || slot.Index >= len(c.sig.Args) {
		return "", fmt.Errorf("arm: FP slot %s invalid arg index %d", op.String(), slot.Index)
	}
	arg := fmt.Sprintf("%%arg%d", slot.Index)
	if p := c.fpParamAlloca[op.FPOffset]; p != "" {
		arg = em.LoadAlign(string(slot.Type), p, 1)
	} else if slot.Field >= 0 {
		arg = em.ExtractValue(string(c.sig.Args[slot.Index]), arg, slot.Field)
	}
	switch slot.Type {
	case asm.Ptr:
		return em.PtrToInt(arg, "i32"), nil
	case asm.I1, asm.I8, asm.I16:
		return em.ZExt(string(slot.Type), arg, "i32"), nil
	case asm.I32:
		return arg, nil
	case "float":
		return em.Bitcast("float", arg, "i32"), nil
	case asm.I64:
		return em.Trunc("i64", arg, "i32"), nil
	default:
		return "", fmt.Errorf("arm: unsupported FP slot type %q", slot.Type)
	}
}

func (c *armCtx) evalFPValue64(op asm.Operand) (string, error) {
	slot, ok := c.fpParams[op.FPOffset]
	if !ok {
		return "", fmt.Errorf("arm: unsupported 64-bit FP slot: %s", op.String())
	}
	p := c.fpParamAlloca[op.FPOffset]
	if p == "" {
		return "", fmt.Errorf("arm: missing FP param alloca for +%d(FP)", op.FPOffset)
	}
	em := c.em()
	ld := em.LoadAlign(string(slot.Type), p, 1)
	switch slot.Type {
	case asm.I64:
		return ld, nil
	case "double":
		return em.Bitcast("double", ld, "i64"), nil
	default:
		return "", fmt.Errorf("arm: unsupported 64-bit FP slot type %q", slot.Type)
	}
}

func (c *armCtx) evalFPAddr32(op asm.Operand) (string, error) {
	em := c.em()
	if slot, ok := c.fpResAllocaOff[op.FPOffset]; ok {
		c.markFPResultAddrTaken(op.FPOffset)
		return em.PtrToInt(slot, "i32"), nil
	}
	if op.FPOffset >= 0 && op.FPOffset < c.fpFrameBytes {
		return em.PtrToInt(em.GEP("i8", "%fp_frame", "i32", strconv.FormatInt(op.FPOffset, 10)), "i32"), nil
	}
	return "", fmt.Errorf("%w: arm: unbound FP address %s", asm.ErrProbeNeedsContext, op.String())
}
