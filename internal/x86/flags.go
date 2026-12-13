package x86

import (
	"fmt"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func x86MinSignedLiteral(ty asm.LLVMType) string {
	switch ty {
	case asm.I8:
		return "-128"
	case asm.I16:
		return "-32768"
	case asm.I32:
		return "-2147483648"
	default:
		return "-9223372036854775808"
	}
}

func x86WideIntType(ty asm.LLVMType) (wideTy asm.LLVMType, maxUnsigned string) {
	switch ty {
	case asm.I8:
		return asm.I16, "255"
	case asm.I16:
		return asm.I32, "65535"
	case asm.I32:
		return asm.I64, "4294967295"
	default:
		return asm.LLVMType("i128"), "18446744073709551615"
	}
}

type x86FlagUpdate struct {
	slot string
	val  string
}

func (c *amd64Ctx) commitConditionalFlags(immCount int64, isZero string, updates ...x86FlagUpdate) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	for _, u := range updates {
		v := u.val
		if immCount < 0 {
			v = em.Select(isZero, "i1", c.loadFlag(u.slot), u.val)
		}
		em.Store("i1", v, u.slot)
	}
}

// computeParityFlag computes the architectural x86 Parity Flag (PF):
// 1 iff the low 8 bits of val contain an even number of set bits.
func (c *amd64Ctx) computeParityFlag(ty asm.LLVMType, val string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	b := val
	if ty != asm.I8 {
		b = em.Trunc(string(ty), val, "i8")
	}
	b = em.Bin("xor", "i8", b, em.Bin("lshr", "i8", b, "4"))
	b = em.Bin("xor", "i8", b, em.Bin("lshr", "i8", b, "2"))
	b = em.Bin("xor", "i8", b, em.Bin("lshr", "i8", b, "1"))
	return em.ICmp("eq", "i8", em.Bin("and", "i8", b, "1"), "0")
}

// setZSPFlagsSized updates ZF, SF, and PF from an integer result of type ty.
func (c *amd64Ctx) setZSPFlagsSized(ty asm.LLVMType, val string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", em.ICmp("eq", string(ty), val, "0"), c.flagsZSlot)
	em.Store("i1", em.ICmp("slt", string(ty), val, "0"), c.flagsSltSlot)
	em.Store("i1", c.computeParityFlag(ty, val), c.flagsPFSlot)
}

// setLogicFlagsSized sets flags for AND/OR/XOR/TEST: CF=0, OF=0, ZF/SF/PF from res.
func (c *amd64Ctx) setLogicFlagsSized(ty asm.LLVMType, res string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", "false", c.flagsCFSlot)
	em.Store("i1", "false", c.flagsOFSlot)
	c.setZSPFlagsSized(ty, res)
}

// setAuxCarryFlagSized computes and stores the architectural x86 Auxiliary
// Carry Flag (AF, bit 4 of RFLAGS): carry/borrow between bit 3 and bit 4.
func (c *amd64Ctx) setAuxCarryFlagSized(ty asm.LLVMType, a, b, res string) {
	if c.flagsAFSlot == "" {
		return
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	x := em.Bin("xor", string(ty), em.Bin("xor", string(ty), a, b), res)
	em.Store("i1", em.ICmp("ne", string(ty), em.Bin("and", string(ty), x, "16"), "0"), c.flagsAFSlot)
}

func (c *amd64Ctx) clearAuxCarryFlag() {
	if c.flagsAFSlot != "" {
		asm.NewIREmitter(c.b, c.newTmp).Store("i1", "false", c.flagsAFSlot)
	}
}

// setAddFlagsSized sets architectural CF, OF, AF, ZF, SF, PF for res = dst + src.
func (c *amd64Ctx) setAddFlagsSized(ty asm.LLVMType, dst, src, res string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", em.ICmp("ult", string(ty), res, dst), c.flagsCFSlot)
	sameSign := em.Bin("xor", string(ty), em.Bin("xor", string(ty), dst, src), "-1")
	ovAnd := em.Bin("and", string(ty), sameSign, em.Bin("xor", string(ty), dst, res))
	em.Store("i1", em.ICmp("slt", string(ty), ovAnd, "0"), c.flagsOFSlot)
	c.setAuxCarryFlagSized(ty, dst, src, res)
	c.setZSPFlagsSized(ty, res)
}

// setSubFlagsSized sets architectural CF, OF, AF, ZF, SF, PF for diff = a - b.
func (c *amd64Ctx) setSubFlagsSized(ty asm.LLVMType, a, b, diff string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", em.ICmp("ult", string(ty), a, b), c.flagsCFSlot)
	ovAnd := em.Bin("and", string(ty), em.Bin("xor", string(ty), a, b), em.Bin("xor", string(ty), a, diff))
	em.Store("i1", em.ICmp("slt", string(ty), ovAnd, "0"), c.flagsOFSlot)
	c.setAuxCarryFlagSized(ty, a, b, diff)
	c.setZSPFlagsSized(ty, diff)
}

func (c *amd64Ctx) setCarryOpFlagsSized(ty asm.LLVMType, dst, src, carryIn, res string, isSub bool) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	wTy, maxU := x86WideIntType(ty)
	du, su, cu := em.ZExt(string(ty), dst, string(wTy)), em.ZExt(string(ty), src, string(wTy)), em.ZExt("i1", carryIn, string(wTy))
	var cf string
	op := "add"
	if isSub {
		op = "sub"
		cf = em.ICmp("ult", string(wTy), du, em.Bin("add", string(wTy), su, cu))
	} else {
		cf = em.ICmp("ugt", string(wTy), em.Bin("add", string(wTy), em.Bin("add", string(wTy), du, su), cu), maxU)
	}
	em.Store("i1", cf, c.flagsCFSlot)
	s2 := em.Bin(op, string(wTy), em.Bin(op, string(wTy), em.SExt(string(ty), dst, string(wTy)), em.SExt(string(ty), src, string(wTy))), cu)
	em.Store("i1", em.ICmp("ne", string(wTy), em.SExt(string(ty), res, string(wTy)), s2), c.flagsOFSlot)
	c.setAuxCarryFlagSized(ty, dst, src, res)
	c.setZSPFlagsSized(ty, res)
}

// setAddCarryFlagsSized sets architectural CF, OF, AF, ZF, SF, PF for res = dst + src + carryIn.
func (c *amd64Ctx) setAddCarryFlagsSized(ty asm.LLVMType, dst, src, carryIn, res string) {
	c.setCarryOpFlagsSized(ty, dst, src, carryIn, res, false)
}

// setSubBorrowFlagsSized sets architectural CF, OF, AF, ZF, SF, PF for res = dst - src - borrowIn.
func (c *amd64Ctx) setSubBorrowFlagsSized(ty asm.LLVMType, dst, src, borrowIn, res string) {
	c.setCarryOpFlagsSized(ty, dst, src, borrowIn, res, true)
}

// setIncDecFlagsSized sets architectural OF, AF, ZF, SF, PF for INC/DEC (preserving CF).
func (c *amd64Ctx) setIncDecFlagsSized(ty asm.LLVMType, oldVal, res string, isDec bool) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	target := res
	if isDec {
		target = oldVal
	}
	em.Store("i1", em.ICmp("eq", string(ty), target, x86MinSignedLiteral(ty)), c.flagsOFSlot)
	c.setAuxCarryFlagSized(ty, oldVal, "1", res)
	c.setZSPFlagsSized(ty, res)
}

// setNegFlagsSized sets architectural CF, OF, AF, ZF, SF, PF for res = -oldVal.
func (c *amd64Ctx) setNegFlagsSized(ty asm.LLVMType, oldVal, res string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", em.ICmp("ne", string(ty), oldVal, "0"), c.flagsCFSlot)
	em.Store("i1", em.ICmp("eq", string(ty), oldVal, x86MinSignedLiteral(ty)), c.flagsOFSlot)
	c.setAuxCarryFlagSized(ty, "0", oldVal, res)
	c.setZSPFlagsSized(ty, res)
}

// setUnsignedMulFlags sets architectural CF = OF = (hi != 0) for MUL*.
func (c *amd64Ctx) setUnsignedMulFlags(ty asm.LLVMType, hi string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ov := em.ICmp("ne", string(ty), hi, "0")
	em.Store("i1", ov, c.flagsCFSlot)
	em.Store("i1", ov, c.flagsOFSlot)
}

// setSignedMulFlags sets architectural CF = OF = (sext(lo) != prod) for IMUL*.
func (c *amd64Ctx) setSignedMulFlags(ty, wideTy asm.LLVMType, lo, prod string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ov := em.ICmp("ne", string(wideTy), em.SExt(string(ty), lo, string(wideTy)), prod)
	em.Store("i1", ov, c.flagsCFSlot)
	em.Store("i1", ov, c.flagsOFSlot)
}

func (c *amd64Ctx) shiftOutCF(ty asm.LLVMType, width int, isLeft, isArithRight bool, oldVal, maskedCntI64 string, immCount int64) (isZero, newCF string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	safeCnt64 := fmt.Sprintf("%d", immCount)
	if immCount < 0 {
		isZero = em.ICmp("eq", "i64", maskedCntI64, "0")
		safeCnt64 = em.Select(isZero, "i64", "1", maskedCntI64)
	}
	wStr := fmt.Sprintf("%d", width)
	inRange := em.ICmp("ule", "i64", safeCnt64, wStr)
	clamped64 := em.Select(inRange, "i64", safeCnt64, wStr)
	var bitPos string
	if isLeft {
		bitPos = em.Bin("sub", "i64", wStr, clamped64)
	} else {
		bitPos = em.Bin("sub", "i64", clamped64, "1")
	}
	if ty != asm.I64 {
		bitPos = em.Trunc("i64", bitPos, string(ty))
	}
	cfRaw := em.ICmp("ne", string(ty), em.Bin("and", string(ty), em.Bin("lshr", string(ty), oldVal, bitPos), "1"), "0")
	if isArithRight {
		return isZero, em.Select(inRange, "i1", cfRaw, em.ICmp("slt", string(ty), oldVal, "0"))
	}
	return isZero, cfRaw
}

// setShiftFlagsSized updates CF, OF, ZF, SF, PF for SHL/SAL/SHR/SAR of width 8/16/32/64.
func (c *amd64Ctx) setShiftFlagsSized(ty asm.LLVMType, width int, kind string, oldVal, res, maskedCntI64 string, immCount int64) {
	if immCount == 0 {
		return
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	isZero, newCF := c.shiftOutCF(ty, width, kind == "shl", kind == "ashr", oldVal, maskedCntI64, immCount)
	newZF := em.ICmp("eq", string(ty), res, "0")
	newSF := em.ICmp("slt", string(ty), res, "0")
	newPF := c.computeParityFlag(ty, res)
	newOF := "false"
	switch kind {
	case "shl":
		newOF = em.Bin("xor", "i1", newSF, newCF)
	case "lshr":
		newOF = em.ICmp("slt", string(ty), oldVal, "0")
	}
	c.commitConditionalFlags(immCount, isZero,
		x86FlagUpdate{c.flagsZSlot, newZF}, x86FlagUpdate{c.flagsSltSlot, newSF},
		x86FlagUpdate{c.flagsPFSlot, newPF}, x86FlagUpdate{c.flagsCFSlot, newCF}, x86FlagUpdate{c.flagsOFSlot, newOF})
}

// setDoubleShiftFlagsSized updates CF, OF, ZF, SF, PF for SHLD/SHRD of width 16/32/64.
func (c *amd64Ctx) setDoubleShiftFlagsSized(ty asm.LLVMType, width int, isLeft bool, oldDst, res, maskedCntI64 string, immCount int64) {
	if immCount == 0 {
		return
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	isZero, newCF := c.shiftOutCF(ty, width, isLeft, false, oldDst, maskedCntI64, immCount)
	newZF := em.ICmp("eq", string(ty), res, "0")
	newSF := em.ICmp("slt", string(ty), res, "0")
	newOF := em.Bin("xor", "i1", newSF, em.ICmp("slt", string(ty), oldDst, "0"))
	newPF := c.computeParityFlag(ty, res)
	c.commitConditionalFlags(immCount, isZero,
		x86FlagUpdate{c.flagsZSlot, newZF}, x86FlagUpdate{c.flagsSltSlot, newSF},
		x86FlagUpdate{c.flagsPFSlot, newPF}, x86FlagUpdate{c.flagsCFSlot, newCF}, x86FlagUpdate{c.flagsOFSlot, newOF})
}

// setRotateFlagsSized updates CF (and OF for count == 1) for ROL/ROR of width 8/16/32/64.
func (c *amd64Ctx) setRotateFlagsSized(ty asm.LLVMType, width int, isLeft bool, res, maskedCntI64 string, immCount int64) {
	if immCount == 0 {
		return
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	msb := em.ICmp("slt", string(ty), res, "0")
	var newCF, newOF string
	if isLeft {
		newCF = em.ICmp("ne", string(ty), em.Bin("and", string(ty), res, "1"), "0")
		newOF = em.Bin("xor", "i1", msb, newCF)
	} else {
		newCF = msb
		bit2 := em.ICmp("ne", string(ty), em.Bin("and", string(ty), em.Bin("lshr", string(ty), res, fmt.Sprintf("%d", width-2)), "1"), "0")
		newOF = em.Bin("xor", "i1", msb, bit2)
	}
	var isZero string
	if immCount < 0 {
		isZero = em.ICmp("eq", "i64", maskedCntI64, "0")
	}
	c.commitConditionalFlags(immCount, isZero,
		x86FlagUpdate{c.flagsCFSlot, newCF}, x86FlagUpdate{c.flagsOFSlot, newOF})
}
