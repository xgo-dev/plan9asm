package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerData(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "MOVKW":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 MOVKW expects $imm16[<<16], dstReg: %q", ins.Raw)
		}
		if ins.Args[0].Imm < 0 || uint64(ins.Args[0].Imm) > uint64(^uint32(0)) {
			return true, false, fmt.Errorf("arm64 MOVKW immediate is outside 32 bits: %q", ins.Raw)
		}
		imm := uint32(ins.Args[0].Imm)
		var keepMask uint32
		switch {
		case imm <= 0xffff:
			keepMask = 0xffff0000
		case imm&0xffff == 0:
			keepMask = 0x0000ffff
		default:
			return true, false, fmt.Errorf("arm64 MOVKW immediate is not an imm16 or imm16<<16: %q", ins.Raw)
		}
		old, err := c.loadReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		kept := em.Bin("and", "i32", em.Trunc("i64", old, "i32"), fmt.Sprintf("%d", keepMask))
		merged := em.Bin("or", "i32", kept, fmt.Sprintf("%d", imm))
		return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt("i32", merged, "i64"))

	case "MOVD":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 MOVD expects 2 operands: %q", ins.Raw)
		}
		src, dst := ins.Args[0], ins.Args[1]
		v, err := c.evalFrameMove(src, 64, postInc)
		if err != nil {
			return true, false, err
		}
		switch dst.Kind {
		case asm.OpReg:
			return true, false, c.storeReg(dst.Reg, v)
		case asm.OpMem:
			return true, false, c.storeMem(dst.Mem, 64, postInc, v)
		case asm.OpFP:
			return true, false, c.storeFPResult64(dst.FPOffset, v)
		case asm.OpSym:
			p, err := c.ptrFromSB(dst.Sym)
			if err != nil {
				return true, false, err
			}
			em.StoreAlign("i64", v, p, 1)
			return true, false, nil
		default:
			return true, false, nil
		}

	case "MOVB", "MOVBU", "MOVH", "MOVHU", "MOVW", "MOVWU":
		bits := 8
		if op == "MOVH" || op == "MOVHU" {
			bits = 16
		} else if op == "MOVW" || op == "MOVWU" {
			bits = 32
		}
		return true, false, c.lowerNarrowMove(op, ins, bits, op == "MOVB" || op == "MOVH" || op == "MOVW", postInc)

	case "LDP", "LDPW":
		return true, false, c.lowerPairLoad(op, op == "LDPW", postInc, ins)

	case "STP", "STPW":
		return true, false, c.lowerPairStore(op, op == "STPW", postInc, ins)
	}
	return false, false, nil
}

func (c *arm64Ctx) lowerPairLoad(op asm.Op, is32, postInc bool, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpRegList || len(ins.Args[1].RegList) != 2 {
		return fmt.Errorf("arm64 %s expects src, (reg,reg): %q", op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty, stride := "i64", int64(8)
	if is32 {
		ty, stride = "i32", 4
	}
	loadElem := func(ptr string) string {
		v := em.Load(ty, ptr)
		if is32 {
			return em.ZExt("i32", v, "i64")
		}
		return v
	}
	r0, r1 := ins.Args[1].RegList[0], ins.Args[1].RegList[1]
	switch ins.Args[0].Kind {
	case asm.OpMem:
		addr, base, inc, err := c.addrI64(ins.Args[0].Mem, postInc)
		if err != nil {
			return err
		}
		v0 := loadElem(em.IntToPtr("i64", addr))
		v1 := loadElem(em.IntToPtr("i64", em.Bin("add", "i64", addr, fmt.Sprintf("%d", stride))))
		if err := c.storeReg(r0, v0); err != nil {
			return err
		}
		if err := c.storeReg(r1, v1); err != nil {
			return err
		}
		return c.updatePostInc(base, inc)
	case asm.OpSym:
		p, err := c.ptrFromSB(ins.Args[0].Sym)
		if err != nil {
			return err
		}
		v0 := loadElem(p)
		v1 := loadElem(em.GEP("i8", p, "i64", fmt.Sprintf("%d", stride)))
		if err := c.storeReg(r0, v0); err != nil {
			return err
		}
		return c.storeReg(r1, v1)
	case asm.OpFP:
		v0, err := c.eval64(ins.Args[0], false)
		if err != nil {
			return err
		}
		var loVal, hiVal string
		if !is32 {
			loVal, hiVal = v0, "0"
			if _, ok := c.fpParams[ins.Args[0].FPOffset+8]; ok {
				if hiVal, err = c.eval64(asm.Operand{Kind: asm.OpFP, FPOffset: ins.Args[0].FPOffset + 8}, false); err != nil {
					return err
				}
			}
		} else {
			loVal = em.ZExt("i32", em.Trunc("i64", v0, "i32"), "i64")
			if _, ok := c.fpParams[ins.Args[0].FPOffset+4]; ok {
				v1, err := c.eval64(asm.Operand{Kind: asm.OpFP, FPOffset: ins.Args[0].FPOffset + 4}, false)
				if err != nil {
					return err
				}
				hiVal = em.ZExt("i32", em.Trunc("i64", v1, "i32"), "i64")
			} else {
				hiVal = em.Bin("lshr", "i64", v0, "32")
			}
		}
		if err := c.storeReg(r0, loVal); err != nil {
			return err
		}
		return c.storeReg(r1, hiVal)
	default:
		return fmt.Errorf("arm64 %s unsupported src: %q", op, ins.Raw)
	}
}

func (c *arm64Ctx) lowerPairStore(op asm.Op, is32, postInc bool, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpRegList || len(ins.Args[0].RegList) != 2 {
		return fmt.Errorf("arm64 %s expects (reg,reg), mem/sym: %q", op, ins.Raw)
	}
	v0, err := c.loadReg(ins.Args[0].RegList[0])
	if err != nil {
		return err
	}
	v1, err := c.loadReg(ins.Args[0].RegList[1])
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty, stride := "i64", int64(8)
	if is32 {
		ty, stride = "i32", 4
	}
	storeElem := func(v, ptr string) {
		if is32 {
			v = em.Trunc("i64", v, "i32")
		}
		em.Store(ty, v, ptr)
	}
	switch ins.Args[1].Kind {
	case asm.OpSym:
		p, err := c.ptrFromSB(ins.Args[1].Sym)
		if err != nil {
			return err
		}
		storeElem(v0, p)
		storeElem(v1, em.GEP("i8", p, "i64", fmt.Sprintf("%d", stride)))
		return nil
	case asm.OpFP:
		if !is32 {
			if err := c.storeFPResult64(ins.Args[1].FPOffset, v0); err != nil {
				return err
			}
			if _, ok := c.fpResAllocaOff[ins.Args[1].FPOffset+8]; ok {
				return c.storeFPResult64(ins.Args[1].FPOffset+8, v1)
			}
			return nil
		}
		if _, hasHi := c.fpResAllocaOff[ins.Args[1].FPOffset+4]; hasHi {
			if err := c.storeFPResult64(ins.Args[1].FPOffset, v0); err != nil {
				return err
			}
			return c.storeFPResult64(ins.Args[1].FPOffset+4, v1)
		}
		pack := em.Bin("or", "i64", em.Bin("and", "i64", v0, "4294967295"), em.Bin("shl", "i64", v1, "32"))
		return c.storeFPResult64(ins.Args[1].FPOffset, pack)
	case asm.OpMem:
		addr, base, inc, err := c.addrI64(ins.Args[1].Mem, postInc)
		if err != nil {
			return err
		}
		storeElem(v0, em.IntToPtr("i64", addr))
		storeElem(v1, em.IntToPtr("i64", em.Bin("add", "i64", addr, fmt.Sprintf("%d", stride))))
		return c.updatePostInc(base, inc)
	default:
		return fmt.Errorf("arm64 %s expects (reg,reg), mem/sym: %q", op, ins.Raw)
	}
}

func (c *arm64Ctx) lowerNarrowMove(op asm.Op, ins asm.Instr, bits int, signed, postInc bool) error {
	if len(ins.Args) != 2 {
		return fmt.Errorf("arm64 %s expects 2 operands: %q", op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	src, dst := ins.Args[0], ins.Args[1]
	ty := fmt.Sprintf("i%d", bits)
	var value string
	var err error
	switch src.Kind {
	case asm.OpMem:
		value, err = c.loadMem(src.Mem, bits, postInc)
	case asm.OpSym:
		if strings.HasPrefix(strings.TrimSpace(src.Sym), "$") {
			if op != "MOVWU" || dst.Kind != asm.OpReg {
				return fmt.Errorf("arm64 %s does not accept an address source: %q", op, ins.Raw)
			}
			address, err := c.eval64(src, false)
			if err != nil {
				return err
			}
			return c.storeReg(dst.Reg, address)
		}
		ptr, perr := c.ptrFromSB(src.Sym)
		if perr != nil {
			return perr
		}
		value = em.ZExt(ty, em.Load(ty, ptr), "i64")
	default:
		value, err = c.evalFrameMove(src, bits, false)
	}
	if err != nil {
		return err
	}

	switch dst.Kind {
	case asm.OpReg:
		return c.storeReg(dst.Reg, c.arm64ExtendNarrow(value, bits, signed && src.Kind != asm.OpImm))
	case asm.OpMem:
		return c.storeMem(dst.Mem, bits, postInc, value)
	case asm.OpSym:
		ptr, err := c.ptrFromSB(dst.Sym)
		if err != nil {
			return err
		}
		em.Store(ty, em.Trunc("i64", value, ty), ptr)
		return nil
	case asm.OpFP:
		return c.storeFPNarrow(dst.FPOffset, bits, value)
	default:
		return fmt.Errorf("arm64 %s unsupported destination: %q", op, ins.Raw)
	}
}

func (c *arm64Ctx) arm64ExtendNarrow(value string, bits int, signed bool) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty, extOp := fmt.Sprintf("i%d", bits), "zext"
	if signed {
		extOp = "sext"
	}
	return em.Cast(extOp, ty, em.Trunc("i64", value, ty), "i64")
}
