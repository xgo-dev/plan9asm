package arm

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func armFD(prefix string, base asm.OpSpec) []asm.OpSpec {
	f, d := base, base
	f.Op, f.Width, f.Float = asm.Op(prefix+"F"), 32, true
	d.Op, d.Width, d.Float = asm.Op(prefix+"D"), 64, true
	if f.Effect == asm.EffectNone {
		f.Effect, d.Effect = asm.EffectWriteOnly, asm.EffectWriteOnly
	}
	return []asm.OpSpec{f, d}
}

func armHalfMulSpecs() []asm.OpSpec {
	names := []string{"MULBB", "MULBT", "MULTB", "MULTT", "MULWB", "MULWT", "MULABB", "MULABT", "MULATB", "MULATT", "MULAWB", "MULAWT"}
	out := make([]asm.OpSpec, len(names))
	for i, n := range names {
		out[i] = asm.OpSpec{Op: asm.Op(n), Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: strings.ToLower(n)}
	}
	return out
}

// OpTable is the declarative 32-bit ARM instruction table targeting LLVM IR.
var OpTable = asm.NewOpTable(armScalarSpecs, armBitMulSpecs, armVFPSpecs)

// DeclarativeOpNames returns all opcodes registered in arm OpTable.
func DeclarativeOpNames() []string {
	ops := OpTable.SupportedOps()
	out := make([]string, len(ops))
	for i, op := range ops {
		out[i] = strings.ToUpper(string(op))
	}
	return out
}

var armScalarSpecs = []asm.OpSpec{
	{Op: "MOVW", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteOnly},
	{Op: "MOVB", Family: asm.FamilyMove, Width: 8, Signed: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVBS", Family: asm.FamilyMove, Width: 8, Signed: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVBU", Family: asm.FamilyMove, Width: 8, Effect: asm.EffectWriteOnly},
	{Op: "MOVH", Family: asm.FamilyMove, Width: 16, Signed: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVHS", Family: asm.FamilyMove, Width: 16, Signed: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVHU", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectWriteOnly},
	{Op: "MOVF", Family: asm.FamilyMove, Width: 32, Float: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVD", Family: asm.FamilyMove, Width: 64, Float: true, Effect: asm.EffectWriteOnly},
	{Op: "RSC", Family: asm.FamilyALU, Width: 32, Effect: asm.EffectWriteOnly, Flags: asm.FlagsReadWrite, LLVMOp: "rsc"},
	{Op: "SLL", Family: asm.FamilyShift, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "shl"},
	{Op: "SRL", Family: asm.FamilyShift, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "lshr"},
	{Op: "SRA", Family: asm.FamilyShift, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ashr"},
	{Op: "XTAB", Family: asm.FamilyALU, Width: 32, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "xta"},
	{Op: "XTABU", Family: asm.FamilyALU, Width: 32, SrcWidth: 8, Effect: asm.EffectWriteOnly, LLVMOp: "xta"},
	{Op: "XTAH", Family: asm.FamilyALU, Width: 32, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "xta"},
	{Op: "XTAHU", Family: asm.FamilyALU, Width: 32, SrcWidth: 16, Effect: asm.EffectWriteOnly, LLVMOp: "xta"},
	{Op: "SWPW", Family: asm.FamilyAtomic, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "xchg"},
	{Op: "SWPBU", Family: asm.FamilyAtomic, Width: 8, Effect: asm.EffectWriteOnly, LLVMOp: "xchg"},
	{Op: "PLD", Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "prefetch"},
	{Op: "MCR", Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "mcr"},
	{Op: "RFE", Family: asm.FamilyBranch, Effect: asm.EffectReadOnly, LLVMOp: "rfe"},
	{Op: "BX", Family: asm.FamilyBranch, Effect: asm.EffectReadOnly, LLVMOp: "bx"},
	{Op: "BXRET", Family: asm.FamilyBranch, Effect: asm.EffectReadOnly, LLVMOp: "bx"},
	{Op: "END", Family: asm.FamilyNOP, Effect: asm.EffectNone},
}

var armBitMulSpecs = asm.MergeOpSpecs(
	armHalfMulSpecs(),
	[]asm.OpSpec{
		{Op: "BFC", Family: asm.FamilyBit, Width: 32, Effect: asm.EffectReadWrite, LLVMOp: "bfc"},
		{Op: "BFI", Family: asm.FamilyBit, Width: 32, Effect: asm.EffectReadWrite, LLVMOp: "bfi"},
		{Op: "BFX", Family: asm.FamilyBit, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "bfx"},
		{Op: "BFXU", Family: asm.FamilyBit, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "bfx"},
		{Op: "RBIT", Family: asm.FamilyBit, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "rbit"},
		{Op: "REV", Family: asm.FamilyBit, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "rev"},
		{Op: "REV16", Family: asm.FamilyBit, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "rev16"},
		{Op: "REVSH", Family: asm.FamilyBit, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "revsh"},
		{Op: "DIV", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "sdiv"},
		{Op: "DIVU", Family: asm.FamilyMulDiv, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "udiv"},
		{Op: "MOD", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "srem"},
		{Op: "MODU", Family: asm.FamilyMulDiv, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "urem"},
		{Op: "DIVHW", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "sdiv"},
		{Op: "DIVUHW", Family: asm.FamilyMulDiv, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "udiv"},
		{Op: "MULL", Family: asm.FamilyMulDiv, Width: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "mull"},
		{Op: "MULS", Family: asm.FamilyMulDiv, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "muls"},
		{Op: "MMUL", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "mmul"},
		{Op: "MMULA", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "mmula"},
		{Op: "MMULS", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "mmuls"},
	},
)

var armVFPSpecs = asm.MergeOpSpecs(
	armFD("ADD", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fadd"}),
	armFD("SUB", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fsub"}),
	armFD("MUL", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fmul"}),
	armFD("DIV", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fdiv"}),
	armFD("NMUL", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fnmul"}),
	armFD("ABS", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fabs"}),
	armFD("NEG", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fneg"}),
	armFD("SQRT", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fsqrt"}),
	armFD("CMP", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "fcmp"}),
	armFD("MULA", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "mula"}),
	armFD("MULS", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "muls"}),
	armFD("NMULA", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "nmula"}),
	armFD("NMULS", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "nmuls"}),
	armFD("FMULA", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "fmula"}),
	armFD("FMULS", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "fmuls"}),
	armFD("FNMULA", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "fnmula"}),
	armFD("FNMULS", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadWrite, LLVMOp: "fnmuls"}),
	[]asm.OpSpec{
		{Op: "MOVDF", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2f"},
		{Op: "MOVFD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2f"},
		{Op: "MOVDW", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "MOVFW", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "MOVWD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "MOVWF", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
	},
)

func (c *armCtx) em() asm.IREmitter { return asm.NewIREmitter(c.b, c.newTmp) }

func (c *armCtx) evalARM2or3(op string, ins asm.Instr) (src, lhs string, dst asm.Reg, err error) {
	if len(ins.Args) != 2 && len(ins.Args) != 3 {
		return "", "", "", fmt.Errorf("arm %s expects 2 or 3 operands: %q", op, ins.Raw)
	}
	dstOp := ins.Args[len(ins.Args)-1]
	if dstOp.Kind != asm.OpReg {
		return "", "", "", fmt.Errorf("arm %s dst must be reg: %q", op, ins.Raw)
	}
	if src, err = c.eval32(ins.Args[0], false); err != nil {
		return "", "", "", err
	}
	if len(ins.Args) == 2 {
		lhs, err = c.loadReg(dstOp.Reg)
	} else {
		lhs, err = c.eval32(ins.Args[1], false)
	}
	return src, lhs, dstOp.Reg, err
}

func (c *armCtx) storeFRegCond(dst asm.Reg, cond, raw64 string) error {
	if cond == "" || strings.EqualFold(cond, "AL") {
		return c.storeFReg(dst, raw64)
	}
	cv, err := c.condValue(cond)
	if err != nil {
		return err
	}
	oldV, err := c.loadFReg(dst)
	if err != nil {
		return err
	}
	return c.storeFReg(dst, c.em().Select(cv, "i64", raw64, oldV))
}

func (c *armCtx) lowerDeclarative(op, cond string, postInc, setFlags bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := OpTable.Lookup(asm.Op(op))
	if !found {
		return false, false, nil
	}
	switch spec.Family {
	case asm.FamilyNOP:
		return true, false, nil
	case asm.FamilySystem:
		if spec.LLVMOp == "prefetch" {
			if len(ins.Args) != 1 || (ins.Args[0].Kind != asm.OpMem && ins.Args[0].Kind != asm.OpSym) {
				return true, false, fmt.Errorf("arm %s expects memory operand: %q", op, ins.Raw)
			}
			return true, false, nil
		}
		if spec.LLVMOp == "mcr" {
			if len(ins.Args) != 6 || ins.Args[2].Kind != asm.OpReg {
				return true, false, fmt.Errorf("arm MCR expects coproc, opc1, src, CRn, CRm, opc2: %q", ins.Raw)
			}
			src, err := c.loadReg(ins.Args[2].Reg)
			if err != nil {
				return true, false, err
			}
			part := func(o asm.Operand) string {
				return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(o.String())), "$")
			}
			asmStr := fmt.Sprintf("mcr p%s, %s, $0, %s, %s, %s", part(ins.Args[0]), part(ins.Args[1]), part(ins.Args[3]), part(ins.Args[4]), part(ins.Args[5]))
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", asmStr, "r,~{memory}", src)
			return true, false, nil
		}
	case asm.FamilyBranch:
		if spec.LLVMOp == "bx" {
			return c.lowerARMBX(cond, ins)
		}
		if spec.LLVMOp == "rfe" {
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q()\n", "rfeia sp!", "~{memory}")
			c.lowerRetZero()
			return true, true, nil
		}
	case asm.FamilyAtomic:
		if spec.LLVMOp == "xchg" {
			return true, false, c.lowerARMSWP(spec, cond, ins)
		}
	case asm.FamilyShift:
		return true, false, c.lowerARMShiftOp(spec, cond, setFlags, ins)
	case asm.FamilyALU:
		if spec.LLVMOp == "rsc" {
			return true, false, c.lowerARMRSC(cond, setFlags, ins)
		}
		if spec.LLVMOp == "xta" {
			return true, false, c.lowerARMXTA(spec, cond, ins)
		}
	case asm.FamilyBit:
		return true, false, c.lowerARMDeclarativeBit(spec, cond, ins)
	case asm.FamilyMulDiv:
		return true, false, c.lowerARMDeclarativeMulDiv(spec, cond, setFlags, ins)
	case asm.FamilyFP:
		return true, false, c.lowerARMDeclarativeFP(spec, cond, ins)
	}
	return false, false, nil
}

func (c *armCtx) lowerARMBX(cond string, ins asm.Instr) (bool, bool, error) {
	if len(ins.Args) != 1 {
		return true, false, fmt.Errorf("arm BX expects 1 operand: %q", ins.Raw)
	}
	var addr string
	var err error
	switch ins.Args[0].Kind {
	case asm.OpReg:
		addr, err = c.loadReg(ins.Args[0].Reg)
	case asm.OpMem:
		addr, _, _, err = c.addrI32(ins.Args[0].Mem, false)
	default:
		return true, false, fmt.Errorf("arm BX expects reg or (reg): %q", ins.Raw)
	}
	if err != nil {
		return true, false, err
	}
	emitBX := func() error {
		fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", "bx $0", "r,~{memory}", addr)
		return nil
	}
	if cond != "" {
		return true, false, c.emitConditionalEffect(cond, emitBX)
	}
	if err := emitBX(); err != nil {
		return true, false, err
	}
	c.lowerRetZero()
	return true, true, nil
}

func (c *armCtx) lowerARMSWP(spec asm.OpSpec, cond string, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm %s expects srcReg, (ptr), dstReg: %q", spec.Op, ins.Raw)
	}
	srcArg, memArg := ins.Args[0], ins.Args[1]
	if srcArg.Kind == asm.OpMem && memArg.Kind == asm.OpReg {
		srcArg, memArg = memArg, srcArg
	}
	if srcArg.Kind != asm.OpReg || memArg.Kind != asm.OpMem {
		return fmt.Errorf("arm %s expects srcReg, (ptr), dstReg: %q", spec.Op, ins.Raw)
	}
	return c.emitConditionalEffect(cond, func() error {
		src, err := c.loadReg(srcArg.Reg)
		if err != nil {
			return err
		}
		addr, _, _, err := c.addrI32(memArg.Mem, false)
		if err != nil {
			return err
		}
		em := c.em()
		pt, ty, sv := em.IntToPtr("i32", addr), "i32", src
		if spec.Width == 8 {
			ty, sv = "i8", em.Trunc("i32", src, "i8")
		}
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw xchg ptr %s, %s %s seq_cst\n", old, pt, ty, sv)
		res := "%" + old
		if spec.Width == 8 {
			res = em.ZExt("i8", res, "i32")
		}
		return c.storeReg(ins.Args[2].Reg, res)
	})
}

func (c *armCtx) lowerARMRSC(cond string, setFlags bool, ins asm.Instr) error {
	src, lhs, dst, err := c.evalARM2or3("RSC", ins)
	if err != nil {
		return err
	}
	if err := c.requireFlags(armFlagC, "RSC"); err != nil {
		return err
	}
	em := c.em()
	borrow := em.ZExt("i1", em.Bin("xor", "i1", em.Load("i1", c.flagsCSlot), "true"), "i32")
	res := em.Bin("sub", "i32", em.Bin("sub", "i32", src, lhs), borrow)
	if err := c.selectRegWrite(dst, cond, res); err != nil {
		return err
	}
	if setFlags {
		subtr := em.Bin("add", "i64", c.zextI32ToI64(lhs), c.zextI32ToI64(borrow))
		nb := em.Bin("xor", "i1", em.ICmp("ult", "i64", c.zextI32ToI64(src), subtr), "true")
		return c.setFlagsSubWithCarry(cond, src, lhs, res, nb)
	}
	return nil
}

func (c *armCtx) lowerARMShiftOp(spec asm.OpSpec, cond string, setFlags bool, ins asm.Instr) error {
	if len(ins.Args) != 2 && len(ins.Args) != 3 {
		return fmt.Errorf("arm %s expects 2 or 3 operands: %q", spec.Op, ins.Raw)
	}
	shiftOp := asm.ShiftLeft
	if spec.LLVMOp == "lshr" {
		shiftOp = asm.ShiftRight
	} else if spec.LLVMOp == "ashr" {
		shiftOp = asm.ShiftArith
	}
	var amt string
	carryDef := false
	var err error
	if ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" {
		eff := armImmShiftEffAmount(string(spec.Op), ins.Args[0].Imm)
		amt, carryDef = c.imm32(eff), eff != 0
	} else if amt, err = c.eval32(ins.Args[0], false); err != nil {
		return err
	}
	dstOp := ins.Args[len(ins.Args)-1]
	if dstOp.Kind != asm.OpReg {
		return fmt.Errorf("arm %s dst must be reg: %q", spec.Op, ins.Raw)
	}
	var src string
	if len(ins.Args) == 2 {
		src, err = c.loadReg(dstOp.Reg)
	} else {
		src, err = c.eval32(ins.Args[1], false)
	}
	if err != nil {
		return err
	}
	out, carryOut, err := c.evalARMShift(shiftOp, src, amt, setFlags)
	if err != nil {
		return err
	}
	if err := c.selectRegWrite(dstOp.Reg, cond, out); err != nil {
		return err
	}
	if setFlags {
		return c.setFlagsLogicCarry(cond, out, carryOut, carryDef)
	}
	return nil
}

func (c *armCtx) lowerARMXTA(spec asm.OpSpec, cond string, ins asm.Instr) error {
	src, acc, dst, err := c.evalARM2or3(string(spec.Op), ins)
	if err != nil {
		return err
	}
	em, srcTy, extOp := c.em(), fmt.Sprintf("i%d", spec.SrcWidth), "zext"
	if spec.Signed {
		extOp = "sext"
	}
	return c.selectRegWrite(dst, cond, em.Bin("add", "i32", acc, em.Cast(extOp, srcTy, em.Trunc("i32", src, srcTy), "i32")))
}

func (c *armCtx) lowerARMDeclarativeBit(spec asm.OpSpec, cond string, ins asm.Instr) error {
	em := c.em()
	switch spec.LLVMOp {
	case "rbit", "rev", "rev16", "revsh":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		src, err := c.eval32(ins.Args[0], false)
		if err != nil {
			return err
		}
		var out string
		switch spec.LLVMOp {
		case "rbit":
			out = em.Call("i32", "@llvm.bitreverse.i32", "i32 "+src)
		case "rev":
			out = em.Call("i32", "@llvm.bswap.i32", "i32 "+src)
		case "rev16":
			loSh := em.Bin("shl", "i32", em.Bin("and", "i32", src, "16711935"), "8")
			hi := em.Bin("and", "i32", em.Bin("lshr", "i32", src, "8"), "16711935")
			out = em.Bin("or", "i32", loSh, hi)
		case "revsh":
			out = em.SExt("i16", em.Call("i16", "@llvm.bswap.i16", "i16 "+em.Trunc("i32", src, "i16")), "i32")
		}
		return c.selectRegWrite(ins.Args[1].Reg, cond, out)

	case "bfc", "bfi", "bfx":
		if len(ins.Args) < 2 || len(ins.Args) > 4 || (spec.LLVMOp == "bfc" && len(ins.Args) == 4) {
			return fmt.Errorf("arm %s unexpected operand count: %q", spec.Op, ins.Raw)
		}
		var width, lsb int64
		var srcOp, dstOp asm.Operand
		if len(ins.Args) == 2 || (len(ins.Args) == 3 && ins.Args[0].Kind == asm.OpImm && ins.Args[1].Kind == asm.OpReg) {
			if ins.Args[0].Kind != asm.OpImm || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
				return fmt.Errorf("arm %s expects $width, dst: %q", spec.Op, ins.Raw)
			}
			width = ins.Args[0].Imm & 31
			if width == 0 {
				width = 1
			}
			srcOp, dstOp = ins.Args[1], ins.Args[len(ins.Args)-1]
		} else {
			if ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpImm {
				return fmt.Errorf("arm %s expects $width, $lsb: %q", spec.Op, ins.Raw)
			}
			width, lsb, dstOp = ins.Args[0].Imm, ins.Args[1].Imm, ins.Args[len(ins.Args)-1]
			srcOp = dstOp
			if len(ins.Args) == 4 {
				srcOp = ins.Args[2]
			}
		}
		if width <= 0 || lsb < 0 || lsb+width > 32 {
			return fmt.Errorf("arm %s invalid width=%d lsb=%d: %q", spec.Op, width, lsb, ins.Raw)
		}
		if dstOp.Kind != asm.OpReg {
			return fmt.Errorf("arm %s dst must be reg: %q", spec.Op, ins.Raw)
		}
		mask := uint32(0xffffffff)
		if width < 32 {
			mask = (uint32(1) << uint(width)) - 1
		}
		switch spec.LLVMOp {
		case "bfc":
			dstV, err := c.loadReg(dstOp.Reg)
			if err != nil {
				return err
			}
			return c.selectRegWrite(dstOp.Reg, cond, em.Bin("and", "i32", dstV, strconv.FormatInt(int64(int32(^(mask<<uint(lsb)))), 10)))
		case "bfi":
			srcV, err := c.eval32(srcOp, false)
			if err != nil {
				return err
			}
			dstV, err := c.loadReg(dstOp.Reg)
			if err != nil {
				return err
			}
			cleared := em.Bin("and", "i32", dstV, strconv.FormatInt(int64(int32(^(mask<<uint(lsb)))), 10))
			shifted := em.Bin("shl", "i32", em.Bin("and", "i32", srcV, strconv.FormatInt(int64(int32(mask)), 10)), strconv.FormatInt(lsb, 10))
			return c.selectRegWrite(dstOp.Reg, cond, em.Bin("or", "i32", cleared, shifted))
		case "bfx":
			out, err := c.eval32(srcOp, false)
			if err != nil {
				return err
			}
			if spec.Signed {
				if top := 32 - (lsb + width); top > 0 {
					out = em.Bin("shl", "i32", out, strconv.FormatInt(top, 10))
				}
				if rsh := 32 - width; rsh > 0 {
					out = em.Bin("ashr", "i32", out, strconv.FormatInt(rsh, 10))
				}
				return c.selectRegWrite(dstOp.Reg, cond, out)
			}
			if lsb > 0 {
				out = em.Bin("lshr", "i32", out, strconv.FormatInt(lsb, 10))
			}
			return c.selectRegWrite(dstOp.Reg, cond, em.Bin("and", "i32", out, strconv.FormatInt(int64(int32(mask)), 10)))
		}
	}
	return fmt.Errorf("arm: unhandled declarative bit op %s", spec.Op)
}

func (c *armCtx) lowerARMDeclarativeMulDiv(spec asm.OpSpec, cond string, setFlags bool, ins asm.Instr) error {
	em := c.em()
	switch spec.LLVMOp {
	case "sdiv", "udiv", "srem", "urem":
		divisor, numer, dst, err := c.evalARM2or3(string(spec.Op), ins)
		if err != nil {
			return err
		}
		c.flagsTouched |= armFlagAll
		zero := em.ICmp("eq", "i32", divisor, "0")
		safeDiv := em.Select(zero, "i32", "1", divisor)
		if spec.LLVMOp == "sdiv" || spec.LLVMOp == "srem" {
			ov := em.Bin("and", "i1", em.ICmp("eq", "i32", numer, "-2147483648"), em.ICmp("eq", "i32", safeDiv, "-1"))
			safeDiv = em.Select(ov, "i32", "1", safeDiv)
		}
		return c.selectRegWrite(dst, cond, em.Select(zero, "i32", "0", em.Bin(spec.LLVMOp, "i32", numer, safeDiv)))

	case "mull":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpRegList || len(ins.Args[2].RegList) != 2 {
			return fmt.Errorf("arm MULL expects a, b, (hi,lo): %q", ins.Raw)
		}
		a, err := c.eval32(ins.Args[0], false)
		if err != nil {
			return err
		}
		b, err := c.eval32(ins.Args[1], false)
		if err != nil {
			return err
		}
		prod := em.Bin("mul", "i64", em.SExt("i32", a, "i64"), em.SExt("i32", b, "i64"))
		lo, hi := em.Trunc("i64", prod, "i32"), em.Trunc("i64", em.Bin("lshr", "i64", prod, "32"), "i32")
		if err := c.selectRegPairWrite(ins.Args[2].RegList[0], ins.Args[2].RegList[1], cond, hi, lo); err != nil {
			return err
		}
		if setFlags {
			return c.setFlagsLogic64(cond, prod)
		}
		return nil

	case "muls":
		if len(ins.Args) != 4 || ins.Args[3].Kind != asm.OpReg {
			return fmt.Errorf("arm MULS expects a, b, acc, dst: %q", ins.Raw)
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
		return c.selectRegWrite(ins.Args[3].Reg, cond, em.Bin("sub", "i32", acc, em.Bin("mul", "i32", a, b)))

	case "mmul", "mmula", "mmuls":
		want := 3
		if spec.LLVMOp != "mmul" {
			want = 4
		}
		if len(ins.Args) != want || ins.Args[want-1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects %d operands: %q", spec.Op, want, ins.Raw)
		}
		a, err := c.eval32(ins.Args[0], false)
		if err != nil {
			return err
		}
		b, err := c.eval32(ins.Args[1], false)
		if err != nil {
			return err
		}
		prod := em.Bin("mul", "i64", em.SExt("i32", a, "i64"), em.SExt("i32", b, "i64"))
		var out string
		if spec.LLVMOp == "mmul" {
			out = em.Trunc("i64", em.Bin("ashr", "i64", prod, "32"), "i32")
		} else {
			acc, err := c.eval32(ins.Args[2], false)
			if err != nil {
				return err
			}
			// ARMv7 SMMLA/SMMLS: Rd = ((Ra << 32) +/- SInt(Rn)*SInt(Rm))<63:32>.
			// Doing +/- in 64-bit preserves the bit-31 borrow on SMMLS whenever low32(prod) != 0.
			accHi := em.Bin("shl", "i64", em.SExt("i32", acc, "i64"), "32")
			op := "sub"
			if spec.LLVMOp == "mmula" {
				op = "add"
			}
			out = em.Trunc("i64", em.Bin("lshr", "i64", em.Bin(op, "i64", accHi, prod), "32"), "i32")
		}
		return c.selectRegWrite(ins.Args[want-1].Reg, cond, out)

	default:
		key := spec.LLVMOp
		hasAcc := strings.HasPrefix(key, "mula")
		suffix := strings.TrimPrefix(strings.TrimPrefix(key, "mula"), "mul")
		if len(suffix) != 2 {
			return fmt.Errorf("arm: unsupported multiply op %s", spec.Op)
		}
		want := 3
		if hasAcc {
			want = 4
		}
		if len(ins.Args) != want || ins.Args[want-1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects %d operands: %q", spec.Op, want, ins.Raw)
		}
		a, err := c.eval32(ins.Args[0], false)
		if err != nil {
			return err
		}
		b, err := c.eval32(ins.Args[1], false)
		if err != nil {
			return err
		}
		extractHalf := func(v string, sel byte) string {
			if sel == 't' {
				v = em.Bin("ashr", "i32", v, "16")
			}
			return em.SExt("i16", em.Trunc("i32", v, "i16"), "i32")
		}
		var out string
		if suffix[0] == 'w' {
			// Go Plan 9 MULW{B,T} Rm, Rn, Rd / MULAW{B,T} Rm, Rn, Ra, Rd encodes
			// SMULW{B,T} Rd, Rn, Rm / SMLAW{B,T} Rd, Rn, Rm, Ra: ins.Args[0] (a=Rm)
			// supplies the signed 16-bit halfword and ins.Args[1] (b=Rn) is the 32-bit word.
			ah := extractHalf(a, suffix[1])
			out = em.Trunc("i64", em.Bin("ashr", "i64", em.Bin("mul", "i64", em.SExt("i32", b, "i64"), em.SExt("i32", ah, "i64")), "16"), "i32")
		} else {
			out = em.Bin("mul", "i32", extractHalf(a, suffix[0]), extractHalf(b, suffix[1]))
		}
		if hasAcc {
			acc, err := c.eval32(ins.Args[2], false)
			if err != nil {
				return err
			}
			out = em.Bin("add", "i32", out, acc)
		}
		return c.selectRegWrite(ins.Args[want-1].Reg, cond, out)
	}
}

func (c *armCtx) armLoadFloat(op asm.Operand, bits uint16) (string, error) {
	em := c.em()
	switch op.Kind {
	case asm.OpReg:
		raw, err := c.loadFReg(op.Reg)
		if err != nil {
			return "", err
		}
		if bits == 64 {
			return em.Bitcast("i64", raw, "double"), nil
		}
		return em.Bitcast("i32", em.Trunc("i64", raw, "i32"), "float"), nil
	case asm.OpImm:
		if bits == 64 {
			return asm.FormatLLVMFloat64Literal(float64(op.Imm)), nil
		}
		return asm.FormatLLVMFloat64Literal(float64(float32(op.Imm))), nil
	case asm.OpSym:
		if fv, ok := parseARMFloatDollar(op.Sym); ok {
			if bits == 32 {
				fv = float64(float32(fv))
			}
			return asm.FormatLLVMFloat64Literal(fv), nil
		}
	}
	return "", fmt.Errorf("arm: unsupported f%d operand %s", bits, op.String())
}

func (c *armCtx) armStoreFloat(dst asm.Reg, cond string, val string, bits uint16) error {
	em := c.em()
	var raw64 string
	if bits == 64 {
		raw64 = em.Bitcast("double", val, "i64")
	} else {
		raw64 = em.ZExt("i32", em.Bitcast("float", val, "i32"), "i64")
	}
	return c.storeFRegCond(dst, cond, raw64)
}

func parseARMFloatDollar(sym string) (float64, bool) {
	if !strings.HasPrefix(sym, "$") {
		return 0, false
	}
	s := strings.TrimSpace(strings.TrimPrefix(sym, "$"))
	if fv, err := strconv.ParseFloat(s, 64); err == nil {
		return fv, true
	}
	return asm.ParseImmFloatExpr(s)
}

func (c *armCtx) lowerARMDeclarativeFP(spec asm.OpSpec, cond string, ins asm.Instr) error {
	em, ty, suf := c.em(), "float", "f32"
	if spec.Width == 64 {
		ty, suf = "double", "f64"
	}
	switch spec.LLVMOp {
	case "fadd", "fsub", "fmul", "fdiv", "fnmul":
		if len(ins.Args) != 2 && len(ins.Args) != 3 {
			return fmt.Errorf("arm %s expects 2 or 3 operands: %q", spec.Op, ins.Raw)
		}
		dst := ins.Args[len(ins.Args)-1]
		if dst.Kind != asm.OpReg {
			return fmt.Errorf("arm %s dst must be Freg: %q", spec.Op, ins.Raw)
		}
		src, err := c.armLoadFloat(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		lhsOp := dst
		if len(ins.Args) == 3 {
			lhsOp = ins.Args[1]
		}
		lhs, err := c.armLoadFloat(lhsOp, spec.Width)
		if err != nil {
			return err
		}
		if spec.LLVMOp == "fnmul" {
			return c.armStoreFloat(dst.Reg, cond, em.Unary("fneg", ty, em.Bin("fmul", ty, lhs, src)), spec.Width)
		}
		return c.armStoreFloat(dst.Reg, cond, em.Bin(spec.LLVMOp, ty, lhs, src), spec.Width)

	case "fabs", "fneg", "fsqrt":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		src, err := c.armLoadFloat(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		var out string
		if spec.LLVMOp == "fneg" {
			out = em.Unary("fneg", ty, src)
		} else {
			intr := "fabs"
			if spec.LLVMOp == "fsqrt" {
				intr = "sqrt"
			}
			out = em.Call(ty, fmt.Sprintf("@llvm.%s.%s", intr, suf), ty+" "+src)
		}
		return c.armStoreFloat(ins.Args[1].Reg, cond, out, spec.Width)

	case "fcmp":
		if len(ins.Args) != 1 && len(ins.Args) != 2 {
			return fmt.Errorf("arm %s expects 1 or 2 operands: %q", spec.Op, ins.Raw)
		}
		var lhs, rhs string
		var err error
		if len(ins.Args) == 1 {
			if lhs, err = c.armLoadFloat(ins.Args[0], spec.Width); err != nil {
				return err
			}
			rhs = "0.0"
		} else {
			if rhs, err = c.armLoadFloat(ins.Args[0], spec.Width); err != nil {
				return err
			}
			if lhs, err = c.armLoadFloat(ins.Args[1], spec.Width); err != nil {
				return err
			}
		}
		eq, lt, gt, uno := em.FCmp("oeq", ty, lhs, rhs), em.FCmp("olt", ty, lhs, rhs), em.FCmp("ogt", ty, lhs, rhs), em.FCmp("uno", ty, lhs, rhs)
		return c.setFlagsNZCV(cond, lt, eq, em.Bin("or", "i1", em.Bin("or", "i1", gt, eq), uno), uno)

	case "f2f":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects Fsrc, Fdst: %q", spec.Op, ins.Raw)
		}
		src, err := c.armLoadFloat(ins.Args[0], spec.SrcWidth)
		if err != nil {
			return err
		}
		if spec.Width == 32 {
			return c.armStoreFloat(ins.Args[1].Reg, cond, em.Cast("fptrunc", "double", src, "float"), 32)
		}
		return c.armStoreFloat(ins.Args[1].Reg, cond, em.Cast("fpext", "float", src, "double"), 64)

	case "f2i":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects Fsrc, dst: %q", spec.Op, ins.Raw)
		}
		src, err := c.armLoadFloat(ins.Args[0], spec.SrcWidth)
		if err != nil {
			return err
		}
		srcTy := "float"
		if spec.SrcWidth == 64 {
			srcTy = "double"
		}
		iv := em.Cast("fptosi", srcTy, src, "i32")
		if strings.HasPrefix(string(ins.Args[1].Reg), "F") {
			return c.storeFRegCond(ins.Args[1].Reg, cond, em.ZExt("i32", iv, "i64"))
		}
		return c.selectRegWrite(ins.Args[1].Reg, cond, iv)

	case "i2f":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects src, Fdst: %q", spec.Op, ins.Raw)
		}
		var iv string
		var err error
		if ins.Args[0].Kind == asm.OpReg && strings.HasPrefix(string(ins.Args[0].Reg), "F") {
			var raw string
			if raw, err = c.loadFReg(ins.Args[0].Reg); err == nil {
				iv = em.Trunc("i64", raw, "i32")
			}
		} else {
			iv, err = c.eval32(ins.Args[0], false)
		}
		if err != nil {
			return err
		}
		return c.armStoreFloat(ins.Args[1].Reg, cond, em.Cast("sitofp", "i32", iv, ty), spec.Width)

	case "mula", "muls", "nmula", "nmuls", "fmula", "fmuls", "fnmula", "fnmuls":
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm %s expects [Fa,] Fb, Fdst: %q", spec.Op, ins.Raw)
		}
		dstOp := ins.Args[len(ins.Args)-1]
		a, err := c.armLoadFloat(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		bOp := dstOp
		if len(ins.Args) == 3 {
			bOp = ins.Args[1]
		}
		b, err := c.armLoadFloat(bOp, spec.Width)
		if err != nil {
			return err
		}
		acc, err := c.armLoadFloat(dstOp, spec.Width)
		if err != nil {
			return err
		}
		fused, base := strings.HasPrefix(spec.LLVMOp, "f"), strings.TrimPrefix(spec.LLVMOp, "f")
		negAcc, isSub := strings.HasPrefix(base, "n"), strings.HasSuffix(base, "s")
		if fused {
			if isSub != negAcc {
				a = em.Unary("fneg", ty, a)
			}
			if negAcc {
				acc = em.Unary("fneg", ty, acc)
			}
			return c.armStoreFloat(dstOp.Reg, cond, em.Call(ty, "@llvm.fma."+suf, fmt.Sprintf("%s %s, %s %s, %s %s", ty, a, ty, b, ty, acc)), spec.Width)
		}
		prod := em.Bin("fmul", ty, a, b)
		if isSub {
			if negAcc {
				return c.armStoreFloat(dstOp.Reg, cond, em.Bin("fsub", ty, prod, acc), spec.Width)
			}
			return c.armStoreFloat(dstOp.Reg, cond, em.Bin("fsub", ty, acc, prod), spec.Width)
		}
		out := em.Bin("fadd", ty, acc, prod)
		if negAcc {
			out = em.Unary("fneg", ty, out)
		}
		return c.armStoreFloat(dstOp.Reg, cond, out, spec.Width)
	}
	return fmt.Errorf("arm: unhandled declarative FP op %s", spec.Op)
}

func (c *armCtx) lowerARMMOVFOrD(op, cond string, postInc bool, ins asm.Instr) error {
	if len(ins.Args) != 2 {
		return fmt.Errorf("arm %s expects 2 operands: %q", op, ins.Raw)
	}
	bits := 64
	if op == "MOVF" {
		bits = 32
	}
	src, dst := ins.Args[0], ins.Args[1]
	if cond != "" && (armMoveReadsMemory(src) || dst.Kind == asm.OpMem || dst.Kind == asm.OpSym || dst.Kind == asm.OpFP) {
		return c.emitConditionalEffect(cond, func() error { return c.lowerARMMOVFOrD(op, "", postInc, ins) })
	}
	em := c.em()
	isF := func(o asm.Operand) bool { return o.Kind == asm.OpReg && strings.HasPrefix(string(o.Reg), "F") }
	var val string
	var err error
	switch {
	case isF(src):
		if val, err = c.loadFReg(src.Reg); err == nil && bits == 32 {
			val = em.Trunc("i64", val, "i32")
		}
	case src.Kind == asm.OpMem:
		val, err = c.loadMem(src.Mem, bits, postInc, false)
	case src.Kind == asm.OpFP:
		if bits == 32 {
			val, err = c.evalFPValue32(src)
		} else {
			val, err = c.evalFPValue64(src)
		}
	case src.Kind == asm.OpSym:
		if fv, ok := parseARMFloatDollar(src.Sym); ok {
			if bits == 32 {
				val = strconv.FormatInt(int64(int32(math.Float32bits(float32(fv)))), 10)
			} else {
				val = strconv.FormatInt(int64(math.Float64bits(fv)), 10)
			}
		} else {
			var p string
			if p, err = c.ptrFromSB(src.Sym); err == nil {
				val = em.Load(fmt.Sprintf("i%d", bits), p)
			}
		}
	case src.Kind == asm.OpImm:
		if bits == 32 {
			val = strconv.FormatInt(int64(int32(math.Float32bits(float32(src.Imm)))), 10)
		} else {
			val = strconv.FormatInt(int64(math.Float64bits(float64(src.Imm))), 10)
		}
	default:
		return fmt.Errorf("arm %s unsupported src: %q", op, ins.Raw)
	}
	if err != nil {
		return err
	}
	switch {
	case isF(dst):
		if bits == 32 {
			val = em.ZExt("i32", val, "i64")
		}
		return c.storeFRegCond(dst.Reg, cond, val)
	case dst.Kind == asm.OpMem:
		return c.storeMem(dst.Mem, bits, postInc, val)
	case dst.Kind == asm.OpFP:
		if bits == 32 {
			return c.storeFPMove(dst.FPOffset, bits, val)
		}
		return c.storeFP64(dst.FPOffset, val)
	case dst.Kind == asm.OpSym:
		p, err := c.ptrFromSB(dst.Sym)
		if err != nil {
			return err
		}
		em.Store(fmt.Sprintf("i%d", bits), val, p)
		return nil
	default:
		return fmt.Errorf("arm %s unsupported dst: %q", op, ins.Raw)
	}
}

// AllOpSpecs returns all declarative OpSpecs registered in the ARM OpTable.
func AllOpSpecs() []asm.OpSpec {
	return asm.CollectOpSpecs(OpTable)
}
