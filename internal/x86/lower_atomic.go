package x86

import (
	"fmt"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func x86WidthSuffix(s string) (ty asm.LLVMType, align int, bits int, ok bool) {
	if len(s) == 0 {
		return "", 0, 0, false
	}
	switch s[len(s)-1] {
	case 'B':
		return asm.I8, 1, 8, true
	case 'W':
		return asm.I16, 2, 16, true
	case 'L':
		return asm.I32, 4, 32, true
	case 'Q':
		return asm.I64, 8, 64, true
	default:
		return "", 0, 0, false
	}
}

func (c *amd64Ctx) lowerAtomic(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "LOCK":
		// LOCK is a prefix in Plan 9 syntax; record it so the following memory
		// RMW instruction emits atomic LLVM IR (atomicrmw / cmpxchg).
		c.lockPrefix = true
		return true, false, nil

	case "CMPXCHG8B", "CMPXCHG16B":
		if len(ins.Args) != 1 || !isX86MemOp(ins.Args[0]) {
			return true, false, fmt.Errorf("amd64 %s expects mem: %q", op, ins.Raw)
		}
		halfTy, fullTy, shift, align := asm.I32, "i64", "32", 8
		if op == "CMPXCHG16B" {
			halfTy, fullTy, shift, align = asm.I64, "i128", "64", 16
		}
		loadHalf := func(r asm.Reg) (string, error) {
			if halfTy == asm.I64 {
				return c.loadReg(r)
			}
			return c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: r}, halfTy)
		}
		ax, err := loadHalf(asm.AX)
		if err != nil {
			return true, false, err
		}
		dx, err := loadHalf(asm.DX)
		if err != nil {
			return true, false, err
		}
		bx, err := loadHalf(asm.BX)
		if err != nil {
			return true, false, err
		}
		cx, err := loadHalf(asm.CX)
		if err != nil {
			return true, false, err
		}
		pack := func(lo, hi string) string {
			return em.Bin("or", fullTy,
				em.Bin("shl", fullTy, em.ZExt(string(halfTy), hi, fullTy), shift),
				em.ZExt(string(halfTy), lo, fullTy))
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[0])
		if err != nil {
			if op == "CMPXCHG8B" {
				ptr2, ptrType, rerr := c.resolveMemPtr(ins.Args[0])
				if rerr != nil {
					return true, false, rerr
				}
				if ptrType != "ptr" {
					return true, false, fmt.Errorf("amd64 CMPXCHG8B does not support segment-relative memory: %q", ins.Raw)
				}
				ptr = ptr2
			} else {
				return true, false, err
			}
		}
		res := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = cmpxchg ptr %s, %s %s, %s %s seq_cst seq_cst, align %d\n", res, ptr, fullTy, pack(ax, dx), fullTy, pack(bx, cx), align)
		aggTy := fmt.Sprintf("{ %s, i1 }", fullTy)
		old := em.ExtractValue(aggTy, "%"+res, 0)
		success := em.ExtractValue(aggTy, "%"+res, 1)
		oldLo := em.Trunc(fullTy, old, string(halfTy))
		oldHi := em.Trunc(fullTy, em.Bin("lshr", fullTy, old, shift), string(halfTy))
		storeHalf := func(r asm.Reg, v string) error {
			if halfTy == asm.I64 {
				return c.storeReg(r, v)
			}
			return c.storeRegSized(r, halfTy, v)
		}
		if err := storeHalf(asm.AX, oldLo); err != nil {
			return true, false, err
		}
		if err := storeHalf(asm.DX, oldHi); err != nil {
			return true, false, err
		}
		em.Store("i1", success, c.flagsZSlot)
		return true, false, nil

	case "CMPXCHGB", "CMPXCHGW", "CMPXCHGL", "CMPXCHGQ":
		if len(ins.Args) != 2 || (!isX86MemOp(ins.Args[1]) && ins.Args[1].Kind != asm.OpReg && ins.Args[1].Kind != asm.OpFP) {
			return true, false, fmt.Errorf("amd64 %s expects src, mem/reg: %q", op, ins.Raw)
		}
		ty, align, _, _ := x86WidthSuffix(string(op))
		exp, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.AX}, ty)
		if err != nil {
			return true, false, err
		}
		newv, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return true, false, err
		}
		if ins.Args[1].Kind == asm.OpReg {
			cur, err := c.evalIntSized(ins.Args[1], ty)
			if err != nil {
				return true, false, err
			}
			eq := em.ICmp("eq", string(ty), cur, exp)
			if err := c.storeRegSized(ins.Args[1].Reg, ty, em.Select(eq, string(ty), newv, cur)); err != nil {
				return true, false, err
			}
			if err := c.storeRegSized(asm.AX, ty, em.Select(eq, string(ty), exp, cur)); err != nil {
				return true, false, err
			}
			c.setCmpFlagsSized(ty, exp, cur)
			return true, false, nil
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		cx := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = cmpxchg ptr %s, %s %s, %s %s seq_cst seq_cst, align %d\n", cx, ptr, ty, exp, ty, newv, align)
		old := em.ExtractValue(fmt.Sprintf("{%s, i1}", ty), "%"+cx, 0)
		if err := c.storeRegSized(asm.AX, ty, old); err != nil {
			return true, false, err
		}
		c.setCmpFlagsSized(ty, exp, old)
		return true, false, nil

	case "XADDB", "XADDW", "XADDL", "XADDQ":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || (!isX86MemOp(ins.Args[1]) && ins.Args[1].Kind != asm.OpReg && ins.Args[1].Kind != asm.OpFP) {
			return true, false, fmt.Errorf("amd64 %s expects srcReg, mem/reg: %q", op, ins.Raw)
		}
		srcReg := ins.Args[0]
		ty, _, _, _ := x86WidthSuffix(string(op))
		src, err := c.evalIntSized(srcReg, ty)
		if err != nil {
			return true, false, err
		}
		if ins.Args[1].Kind == asm.OpReg {
			dst, err := c.evalIntSized(ins.Args[1], ty)
			if err != nil {
				return true, false, err
			}
			sum := em.Bin("add", string(ty), dst, src)
			if err := c.storeRegSized(srcReg.Reg, ty, dst); err != nil {
				return true, false, err
			}
			if err := c.storeRegSized(ins.Args[1].Reg, ty, sum); err != nil {
				return true, false, err
			}
			c.setAddFlagsSized(ty, dst, src, sum)
			return true, false, nil
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw add ptr %s, %s %s seq_cst\n", old, ptr, ty, src)
		if err := c.storeRegSized(srcReg.Reg, ty, "%"+old); err != nil {
			return true, false, err
		}
		c.setAddFlagsSized(ty, "%"+old, src, em.Bin("add", string(ty), "%"+old, src))
		return true, false, nil

	case "XCHGB", "XCHGW", "XCHGL", "XCHGQ":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("amd64 %s expects srcReg, dst: %q", op, ins.Raw)
		}
		srcReg, dstArg := ins.Args[0], ins.Args[1]
		if (srcReg.Kind == asm.OpMem || srcReg.Kind == asm.OpSym || srcReg.Kind == asm.OpFP) && dstArg.Kind == asm.OpReg {
			srcReg, dstArg = dstArg, srcReg
		}
		if srcReg.Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects register src: %q", op, ins.Raw)
		}
		ty, _, _, _ := x86WidthSuffix(string(op))
		if dstArg.Kind == asm.OpReg {
			srcT, err := c.evalIntSized(srcReg, ty)
			if err != nil {
				return true, false, err
			}
			dstT, err := c.evalIntSized(dstArg, ty)
			if err != nil {
				return true, false, err
			}
			if err := c.storeRegSized(srcReg.Reg, ty, dstT); err != nil {
				return true, false, err
			}
			return true, false, c.storeRegSized(dstArg.Reg, ty, srcT)
		}
		if dstArg.Kind != asm.OpMem && dstArg.Kind != asm.OpSym && dstArg.Kind != asm.OpFP {
			return true, false, fmt.Errorf("amd64 %s expects srcReg, mem/reg: %q", op, ins.Raw)
		}
		src, err := c.evalIntSized(srcReg, ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.exchangePtr(dstArg, x86ABI0SlotBytes(ty, c.goarch))
		if err != nil {
			return true, false, err
		}
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw xchg ptr %s, %s %s seq_cst\n", old, ptr, ty, src)
		return true, false, c.storeRegSized(srcReg.Reg, ty, "%"+old)

	case "ORB", "ANDB", "ORW", "ANDW", "ORL", "ANDL", "ORQ", "ANDQ":
		if len(ins.Args) != 2 || (!isX86MemOp(ins.Args[1]) && ins.Args[1].Kind != asm.OpFP) {
			return false, false, nil
		}
		ty, _, _, _ := x86WidthSuffix(string(op))
		src64, err := c.evalI64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		src, err := c.amd64AtomicTruncFromI64(src64, ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		rmw := "or"
		if string(op)[0] == 'A' {
			rmw = "and"
		}
		tmp := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw %s ptr %s, %s %s seq_cst\n", tmp, rmw, ptr, ty, src)
		// atomicrmw returns the old value, while x86 logical instructions set
		// flags from the new value. LOCK does not alter that flag behavior.
		c.setLogicFlagsSized(ty, em.Bin(rmw, string(ty), "%"+tmp, src))
		return true, false, nil
	}
	return false, false, nil
}

// An implicit-lock XCHG on an FP operand must access the live bytes of the
// frame. LLVM's naturally aligned atomicrmw lowers to native memory XCHG.
func (c *amd64Ctx) exchangePtr(op asm.Operand, width int64) (string, error) {
	if op.Kind != asm.OpFP {
		return c.amd64AtomicPtrFromOp(op)
	}
	base := c.classicBias
	if c.stackFrame.shared {
		base = c.classicStackOffset
	}
	if (base+op.FPOffset)%width != 0 {
		return "", fmt.Errorf("%w: unaligned XCHG at %v", asm.ErrProbeNeedsContext, op)
	}
	if c.classicFrame != "" {
		ptrBytes := x86ABI0SlotBytes(asm.Ptr, c.goarch)
		for _, slots := range [][]asm.FrameSlot{c.sig.Frame.Params, c.fpResults} {
			for _, slot := range slots {
				if slot.Contains(op.FPOffset, width, ptrBytes) {
					c.markFPResultRangeAddrTaken(op.FPOffset, width)
					return c.classicFramePtr(op.FPOffset), nil
				}
			}
		}
	}
	return "", fmt.Errorf("%w: unbound XCHG frame access at %v", asm.ErrProbeNeedsContext, op)
}

func (c *amd64Ctx) amd64AtomicPtrFromOp(op asm.Operand) (string, error) {
	if op.Kind == asm.OpFP {
		alloca, _, ok := c.fpResultAlloca(op.FPOffset)
		if !ok {
			return "", fmt.Errorf("amd64 atomic operation unsupported FP slot +%d(FP)", op.FPOffset)
		}
		c.markFPResultWritten(op.FPOffset)
		return alloca, nil
	}
	ptr, ptrType, err := c.resolveMemPtr(op)
	if err != nil {
		return "", err
	}
	if ptrType != "ptr" {
		return "", fmt.Errorf("amd64 atomic operation does not support segment-relative memory")
	}
	return ptr, nil
}

// lowerLockedRMW emits genuine atomic LLVM IR (atomicrmw / cmpxchg seq_cst)
// for lockable x86 memory RMW instructions preceded by LOCK.
func (c *amd64Ctx) lowerLockedRMW(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	s := string(op)
	if len(s) < 4 {
		return false, false, nil
	}
	ty, align, bits, okW := x86WidthSuffix(s)
	if !okW {
		return false, false, nil
	}
	stem := s[:len(s)-1]
	em := asm.NewIREmitter(c.b, c.newTmp)

	switch stem {
	case "ADD", "SUB", "XOR":
		if len(ins.Args) != 2 || (!isX86MemOp(ins.Args[1]) && ins.Args[1].Kind != asm.OpFP) {
			return false, false, nil
		}
		rhs, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		rmw := map[string]string{"ADD": "add", "SUB": "sub", "XOR": "xor"}[stem]
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw %s ptr %s, %s %s seq_cst\n", old, rmw, ptr, ty, rhs)
		out := em.Bin(rmw, string(ty), "%"+old, rhs)
		switch stem {
		case "ADD":
			c.setAddFlagsSized(ty, "%"+old, rhs, out)
		case "SUB":
			c.setSubFlagsSized(ty, "%"+old, rhs, out)
		default:
			c.setLogicFlagsSized(ty, out)
		}
		return true, false, nil

	case "INC", "DEC":
		if len(ins.Args) != 1 || (!isX86MemOp(ins.Args[0]) && ins.Args[0].Kind != asm.OpFP) {
			return false, false, nil
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		rmw := "add"
		if stem == "DEC" {
			rmw = "sub"
		}
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw %s ptr %s, %s 1 seq_cst\n", old, rmw, ptr, ty)
		c.setIncDecFlagsSized(ty, "%"+old, em.Bin(rmw, string(ty), "%"+old, "1"), stem == "DEC")
		return true, false, nil

	case "BTS", "BTR", "BTC":
		if bits == 8 || len(ins.Args) != 2 || (!isX86MemOp(ins.Args[1]) && ins.Args[1].Kind != asm.OpFP) {
			return false, false, nil
		}
		idx, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		ptr, err = c.bitStringPtr(ins.Args[1], ins.Args[0], ty, uint16(bits), idx, ptr, "ptr")
		if err != nil {
			return true, false, err
		}
		bit := em.Bin("shl", string(ty), "1", em.Bin("and", string(ty), idx, fmt.Sprintf("%d", bits-1)))
		arg, rmw := bit, "or"
		if stem == "BTR" {
			rmw, arg = "and", em.Bin("xor", string(ty), bit, "-1")
		} else if stem == "BTC" {
			rmw = "xor"
		}
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw %s ptr %s, %s %s seq_cst\n", old, rmw, ptr, ty, arg)
		em.Store("i1", em.ICmp("ne", string(ty), em.Bin("and", string(ty), "%"+old, bit), "0"), c.flagsCFSlot)
		return true, false, nil

	case "NEG", "NOT", "ADC", "SBB":
		isUnary := stem == "NEG" || stem == "NOT"
		dstIdx := 1
		if isUnary {
			dstIdx = 0
		}
		if len(ins.Args) != dstIdx+1 || (!isX86MemOp(ins.Args[dstIdx]) && ins.Args[dstIdx].Kind != asm.OpFP) {
			return false, false, nil
		}
		var rhs string
		if !isUnary {
			if rhs, err = c.evalIntSized(ins.Args[0], ty); err != nil {
				return true, false, err
			}
		}
		ptr, err := c.amd64AtomicPtrFromOp(ins.Args[dstIdx])
		if err != nil {
			return true, false, err
		}
		var carryVal, carryFlag string
		if stem == "ADC" || stem == "SBB" {
			carryFlag = c.loadFlag(c.flagsCFSlot)
			carryVal = em.ZExt("i1", carryFlag, string(ty))
		}
		loopLbl, doneLbl := "lock_cas_"+c.newTmp(), "lock_done_"+c.newTmp()
		fmt.Fprintf(c.b, "  br label %%%s\n%s:\n", loopLbl, loopLbl)
		cur := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load atomic %s, ptr %s seq_cst, align %d\n", cur, ty, ptr, align)
		var next string
		switch stem {
		case "NEG":
			next = em.Bin("sub", string(ty), "0", "%"+cur)
		case "NOT":
			next = em.Bin("xor", string(ty), "%"+cur, "-1")
		case "ADC":
			next = em.Bin("add", string(ty), em.Bin("add", string(ty), "%"+cur, rhs), carryVal)
		case "SBB":
			next = em.Bin("sub", string(ty), em.Bin("sub", string(ty), "%"+cur, rhs), carryVal)
		}
		cx := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = cmpxchg ptr %s, %s %%%s, %s %s seq_cst seq_cst, align %d\n", cx, ptr, ty, cur, ty, next, align)
		okv := em.ExtractValue(fmt.Sprintf("{ %s, i1 }", ty), "%"+cx, 1)
		// loopLbl is the sole predecessor of doneLbl, so %cur/%next dominate doneLbl directly.
		fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", okv, doneLbl, loopLbl, doneLbl)
		switch stem {
		case "NEG":
			c.setNegFlagsSized(ty, "%"+cur, next)
		case "ADC":
			c.setAddCarryFlagsSized(ty, "%"+cur, rhs, carryFlag, next)
		case "SBB":
			c.setSubBorrowFlagsSized(ty, "%"+cur, rhs, carryFlag, next)
		}
		return true, false, nil
	}
	return false, false, nil
}

func (c *amd64Ctx) amd64AtomicPtrFromMem(mem asm.MemRef) (string, error) {
	ptr, ptrType, err := c.ptrFromMem(mem)
	if err != nil {
		return "", err
	}
	if ptrType != "ptr" {
		return "", fmt.Errorf("amd64 atomic operation does not support segment-relative memory")
	}
	return ptr, nil
}

func (c *amd64Ctx) amd64AtomicTruncFromI64(v64 string, ty asm.LLVMType) (string, error) {
	switch ty {
	case asm.I64:
		return v64, nil
	case asm.I32, asm.I16, asm.I8, asm.I1:
		return asm.NewIREmitter(c.b, c.newTmp).Trunc("i64", v64, string(ty)), nil
	default:
		return "", fmt.Errorf("amd64: unsupported trunc target %s", ty)
	}
}

func (c *amd64Ctx) amd64AtomicExtendToI64(v string, ty asm.LLVMType) (string, error) {
	switch ty {
	case asm.I64:
		return v, nil
	case asm.I32, asm.I16, asm.I8, asm.I1:
		return asm.NewIREmitter(c.b, c.newTmp).ZExt(string(ty), v, "i64"), nil
	default:
		return "", fmt.Errorf("amd64: unsupported extend source %s", ty)
	}
}
