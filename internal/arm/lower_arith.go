package arm

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *armCtx) lowerArith(op, cond string, setFlags bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	switch op {
	case "ADD", "SUB", "AND", "ORR", "EOR", "RSB", "BIC":
		return true, false, c.lowerARMALU(op, cond, setFlags, ins)
	case "MVN":
		return true, false, c.lowerARMMVN(cond, setFlags, ins)
	case "ADC", "SBC":
		return true, false, c.lowerARMADCSBC(op, cond, setFlags, ins)
	case "MUL", "MULU":
		return true, false, c.lowerARMMUL(cond, setFlags, ins)
	case "MULLU":
		return true, false, c.lowerARMMULLU(cond, setFlags, ins)
	case "MULA":
		return true, false, c.lowerARMMULA(cond, setFlags, ins)
	case "MULAL", "MULALU":
		return true, false, c.lowerARMMULAL(op, cond, setFlags, ins)
	case "MULAWT":
		return true, false, c.lowerARMMULAWT(cond, ins)
	case "DIVUHW":
		return true, false, c.lowerARMDIVUHW(cond, ins)
	case "CLZ":
		return true, false, c.lowerARMCLZ(cond, ins)
	case "MRC":
		return true, false, c.lowerARMMRC(ins)
	case "CMP", "CMN", "TST", "TEQ":
		return true, false, c.lowerARMCompare(op, cond, ins)
	}
	return false, false, nil
}

func (c *armCtx) evalARMLogicSrc(op string, arg asm.Operand, trackCarry bool) (val, carry string, carryDef bool, err error) {
	if trackCarry {
		if arg.Kind == asm.OpRegShift {
			val, carry, err = c.evalShiftWithCarry(arg, true)
			return val, carry, armRegShiftDefinesCarry(arg), err
		}
		if arg.Kind == asm.OpImm && arg.ImmRaw == "" {
			if cf, ok := armImmLogicalCarry(op, arg.Imm); ok {
				carry, carryDef = cf, true
			}
		}
	}
	val, err = c.eval32(arg, false)
	return val, carry, carryDef, err
}

func (c *armCtx) lowerARMALU(op, cond string, setFlags bool, ins asm.Instr) error {
	if len(ins.Args) != 2 && len(ins.Args) != 3 {
		return fmt.Errorf("arm %s expects 2 or 3 operands: %q", op, ins.Raw)
	}
	dst := ins.Args[len(ins.Args)-1]
	if dst.Kind != asm.OpReg {
		return fmt.Errorf("arm %s dst must be reg: %q", op, ins.Raw)
	}
	isLogic := op == "AND" || op == "ORR" || op == "EOR" || op == "BIC"
	src, shiftCarry, carryDef, err := c.evalARMLogicSrc(op, ins.Args[0], setFlags && isLogic)
	if err != nil {
		return err
	}
	var lhs string
	if len(ins.Args) == 2 {
		lhs, err = c.loadReg(dst.Reg)
	} else {
		lhs, err = c.eval32(ins.Args[1], false)
	}
	if err != nil {
		return err
	}
	em := c.em()
	var res string
	switch op {
	case "RSB":
		res = em.Bin("sub", "i32", src, lhs)
	case "BIC":
		res = em.Bin("and", "i32", lhs, em.Bin("xor", "i32", src, "-1"))
	default:
		llOp := map[string]string{"ADD": "add", "SUB": "sub", "AND": "and", "ORR": "or", "EOR": "xor"}[op]
		res = em.Bin(llOp, "i32", lhs, src)
	}
	if err := c.selectRegWrite(dst.Reg, cond, res); err != nil {
		return err
	}
	if !setFlags {
		return nil
	}
	switch op {
	case "ADD":
		return c.setFlagsAdd(cond, lhs, src, res)
	case "SUB":
		return c.setFlagsSub(cond, lhs, src, res)
	case "RSB":
		return c.setFlagsSub(cond, src, lhs, res)
	default:
		return c.setFlagsLogicCarry(cond, res, shiftCarry, carryDef)
	}
}

func (c *armCtx) lowerARMCompare(op, cond string, ins asm.Instr) error {
	if len(ins.Args) != 2 {
		return fmt.Errorf("arm %s expects 2 operands: %q", op, ins.Raw)
	}
	src, shiftCarry, carryDef, err := c.evalARMLogicSrc(op, ins.Args[0], op == "TST" || op == "TEQ")
	if err != nil {
		return err
	}
	lhs, err := c.eval32(ins.Args[1], false)
	if err != nil {
		return err
	}
	em := c.em()
	switch op {
	case "CMP":
		return c.setFlagsSub(cond, lhs, src, em.Bin("sub", "i32", lhs, src))
	case "CMN":
		return c.setFlagsAdd(cond, lhs, src, em.Bin("add", "i32", lhs, src))
	case "TST":
		return c.setFlagsLogicCarry(cond, em.Bin("and", "i32", lhs, src), shiftCarry, carryDef)
	case "TEQ":
		return c.setFlagsLogicCarry(cond, em.Bin("xor", "i32", lhs, src), shiftCarry, carryDef)
	}
	return nil
}

func (c *armCtx) lowerARMMVN(cond string, setFlags bool, ins asm.Instr) error {
	if len(ins.Args) != 2 && len(ins.Args) != 3 {
		return fmt.Errorf("arm MVN expects 2 or 3 operands: %q", ins.Raw)
	}
	srcArg, dst := ins.Args[len(ins.Args)-2], ins.Args[len(ins.Args)-1]
	src, shiftCarry, carryDef, err := c.evalARMLogicSrc("MVN", srcArg, setFlags && srcArg.Kind == asm.OpRegShift)
	if err != nil {
		return err
	}
	if dst.Kind != asm.OpReg {
		return fmt.Errorf("arm MVN dst must be reg: %q", ins.Raw)
	}
	res := c.em().Bin("xor", "i32", src, "-1")
	if err := c.selectRegWrite(dst.Reg, cond, res); err != nil {
		return err
	}
	if setFlags {
		return c.setFlagsLogicCarry(cond, res, shiftCarry, carryDef)
	}
	return nil
}

func (c *armCtx) lowerARMADCSBC(op, cond string, setFlags bool, ins asm.Instr) error {
	src, lhs, dst, err := c.evalARM2or3(op, ins)
	if err != nil {
		return err
	}
	if err := c.requireFlags(armFlagC, op); err != nil {
		return err
	}
	em := c.em()
	cf := em.Load("i1", c.flagsCSlot)
	binOp := "add"
	if op == "SBC" {
		binOp, cf = "sub", em.Bin("xor", "i1", cf, "true")
	}
	cin := em.ZExt("i1", cf, "i32")
	res := em.Bin(binOp, "i32", em.Bin(binOp, "i32", lhs, src), cin)
	if err := c.selectRegWrite(dst, cond, res); err != nil {
		return err
	}
	if setFlags {
		l64, s64, c64 := em.ZExt("i32", lhs, "i64"), em.ZExt("i32", src, "i64"), em.ZExt("i32", cin, "i64")
		if op == "ADC" {
			carry := em.ICmp("ugt", "i64", em.Bin("add", "i64", em.Bin("add", "i64", l64, s64), c64), "4294967295")
			return c.setFlagsAddWithCarry(cond, lhs, src, res, carry)
		}
		nb := em.Bin("xor", "i1", em.ICmp("ult", "i64", l64, em.Bin("add", "i64", s64, c64)), "true")
		return c.setFlagsSubWithCarry(cond, lhs, src, res, nb)
	}
	return nil
}

func (c *armCtx) selectRegPairWrite(hi, lo asm.Reg, cond, newHi, newLo string) error {
	if cond == "" {
		if err := c.storeReg(hi, newHi); err != nil {
			return err
		}
		return c.storeReg(lo, newLo)
	}
	cv, err := c.condValue(cond)
	if err != nil {
		return err
	}
	oldHi, err := c.loadReg(hi)
	if err != nil {
		return err
	}
	oldLo, err := c.loadReg(lo)
	if err != nil {
		return err
	}
	em := c.em()
	if err := c.storeReg(hi, em.Select(cv, "i32", newHi, oldHi)); err != nil {
		return err
	}
	return c.storeReg(lo, em.Select(cv, "i32", newLo, oldLo))
}

func (c *armCtx) lowerARMMUL(cond string, setFlags bool, ins asm.Instr) error {
	a, b, dst, err := c.evalARM2or3("MUL", ins)
	if err != nil {
		return err
	}
	res := c.em().Bin("mul", "i32", a, b)
	if err := c.selectRegWrite(dst, cond, res); err != nil {
		return err
	}
	if setFlags {
		return c.setFlagsLogicCarry(cond, res, "", false)
	}
	return nil
}

func (c *armCtx) lowerARMMULLU(cond string, setFlags bool, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpRegList || len(ins.Args[2].RegList) != 2 {
		return fmt.Errorf("arm MULLU expects src, lhs, (hi,lo): %q", ins.Raw)
	}
	a, err := c.eval32(ins.Args[0], false)
	if err != nil {
		return err
	}
	b, err := c.eval32(ins.Args[1], false)
	if err != nil {
		return err
	}
	em := c.em()
	prod := em.Bin("mul", "i64", c.zextI32ToI64(a), c.zextI32ToI64(b))
	lo, hi := em.Trunc("i64", prod, "i32"), em.Trunc("i64", em.Bin("lshr", "i64", prod, "32"), "i32")
	if err := c.selectRegPairWrite(ins.Args[2].RegList[0], ins.Args[2].RegList[1], cond, hi, lo); err != nil {
		return err
	}
	if setFlags {
		return c.setFlagsLogic64(cond, prod)
	}
	return nil
}

func (c *armCtx) lowerARMMULA(cond string, setFlags bool, ins asm.Instr) error {
	if len(ins.Args) != 4 || ins.Args[3].Kind != asm.OpReg {
		return fmt.Errorf("arm MULA expects a, b, acc, dst: %q", ins.Raw)
	}
	a, err := c.eval32(ins.Args[0], false)
	if err != nil {
		return err
	}
	b, err := c.eval32(ins.Args[1], false)
	if err != nil {
		return err
	}
	acc, err := c.eval32(ins.Args[2], false)
	if err != nil {
		return err
	}
	em := c.em()
	res := em.Bin("add", "i32", em.Bin("mul", "i32", a, b), acc)
	if err := c.selectRegWrite(ins.Args[3].Reg, cond, res); err != nil {
		return err
	}
	if setFlags {
		return c.setFlagsLogicCarry(cond, res, "", false)
	}
	return nil
}

func (c *armCtx) lowerARMMULAL(op, cond string, setFlags bool, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpRegList || len(ins.Args[2].RegList) != 2 {
		return fmt.Errorf("arm %s expects a, b, (hi,lo): %q", op, ins.Raw)
	}
	hiReg, loReg := ins.Args[2].RegList[0], ins.Args[2].RegList[1]
	a, err := c.eval32(ins.Args[0], false)
	if err != nil {
		return err
	}
	b, err := c.eval32(ins.Args[1], false)
	if err != nil {
		return err
	}
	oldHi, err := c.loadReg(hiReg)
	if err != nil {
		return err
	}
	oldLo, err := c.loadReg(loReg)
	if err != nil {
		return err
	}
	em := c.em()
	old64 := em.Bin("or", "i64", em.Bin("shl", "i64", c.zextI32ToI64(oldHi), "32"), c.zextI32ToI64(oldLo))
	extOp := "zext"
	if op == "MULAL" {
		extOp = "sext"
	}
	sum := em.Bin("add", "i64", old64, em.Bin("mul", "i64", em.Cast(extOp, "i32", a, "i64"), em.Cast(extOp, "i32", b, "i64")))
	lo, hi := em.Trunc("i64", sum, "i32"), em.Trunc("i64", em.Bin("lshr", "i64", sum, "32"), "i32")
	if err := c.selectRegPairWrite(hiReg, loReg, cond, hi, lo); err != nil {
		return err
	}
	if setFlags {
		return c.setFlagsLogic64(cond, sum)
	}
	return nil
}

func (c *armCtx) lowerARMMULAWT(cond string, ins asm.Instr) error {
	if len(ins.Args) != 4 || ins.Args[3].Kind != asm.OpReg {
		return fmt.Errorf("arm MULAWT expects a, b, acc, dst: %q", ins.Raw)
	}
	a, err := c.eval32(ins.Args[0], false)
	if err != nil {
		return err
	}
	b, err := c.eval32(ins.Args[1], false)
	if err != nil {
		return err
	}
	acc, err := c.eval32(ins.Args[2], false)
	if err != nil {
		return err
	}
	em := c.em()
	hi := em.Trunc("i64", em.Bin("ashr", "i64", em.Bin("mul", "i64", em.SExt("i32", a, "i64"), em.SExt("i32", b, "i64")), "32"), "i32")
	return c.selectRegWrite(ins.Args[3].Reg, cond, em.Bin("add", "i32", hi, acc))
}

func (c *armCtx) lowerARMDIVUHW(cond string, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm DIVUHW expects divisor, numerator, dst: %q", ins.Raw)
	}
	divisor, err := c.eval32(ins.Args[0], false)
	if err != nil {
		return err
	}
	numer, err := c.eval32(ins.Args[1], false)
	if err != nil {
		return err
	}
	em := c.em()
	return c.selectRegWrite(ins.Args[2].Reg, cond, em.Select(em.ICmp("eq", "i32", divisor, "0"), "i32", "0", em.Bin("udiv", "i32", numer, divisor)))
}

func (c *armCtx) lowerARMCLZ(cond string, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("arm CLZ expects src, dst: %q", ins.Raw)
	}
	src, err := c.eval32(ins.Args[0], false)
	if err != nil {
		return err
	}
	return c.selectRegWrite(ins.Args[1].Reg, cond, c.em().Call("i32", "@llvm.ctlz.i32", "i32 "+src+", i1 false"))
}

func (c *armCtx) lowerARMMRC(ins asm.Instr) error {
	if len(ins.Args) != 6 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm MRC expects coproc, opc1, dst, CRn, CRm, opc2: %q", ins.Raw)
	}
	part := func(op asm.Operand) string {
		return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(op.String())), "$")
	}
	asmStr := fmt.Sprintf("mrc p%s, %s, $0, %s, %s, %s", part(ins.Args[0]), part(ins.Args[1]), part(ins.Args[3]), part(ins.Args[4]), part(ins.Args[5]))
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call i32 asm sideeffect %q, %q()\n", t, asmStr, "=r,~{memory}")
	return c.storeReg(ins.Args[2].Reg, "%"+t)
}
