package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func arm64XW(prefix string, base asm.OpSpec) []asm.OpSpec {
	xSpec := base
	xSpec.Op = asm.Op(prefix)
	xSpec.Width = 64
	if xSpec.Effect == asm.EffectNone {
		xSpec.Effect = asm.EffectWriteOnly
	}
	wSpec := base
	wSpec.Op = asm.Op(prefix + "W")
	wSpec.Width = 32
	if wSpec.Effect == asm.EffectNone || wSpec.Effect == asm.EffectWriteOnly {
		wSpec.Effect = asm.EffectWriteZeroUpper
	}
	return []asm.OpSpec{xSpec, wSpec}
}

var arm64ExtraScalarSpecs = asm.MergeOpSpecs(
	// 32/64-bit ALU & flag-setting variants (unified X + W)
	arm64XW("ADD", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "add"}),
	arm64XW("ADDS", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsWrite, LLVMOp: "add"}),
	arm64XW("SUB", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "sub"}),
	arm64XW("SUBS", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsWrite, LLVMOp: "sub"}),
	arm64XW("ADC", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsRead, LLVMOp: "adc"}),
	arm64XW("ADCS", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsReadWrite, LLVMOp: "adc"}),
	arm64XW("SBC", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsRead, LLVMOp: "sbc"}),
	arm64XW("SBCS", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsReadWrite, LLVMOp: "sbc"}),
	arm64XW("AND", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "and"}),
	arm64XW("ANDS", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsWrite, LLVMOp: "and"}),
	arm64XW("ORR", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "or"}),
	arm64XW("EOR", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "xor"}),
	arm64XW("BIC", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "bic"}),
	arm64XW("BICS", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, Flags: asm.FlagsWrite, LLVMOp: "bic"}),
	arm64XW("EON", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "eon"}),
	arm64XW("ORN", asm.OpSpec{Family: asm.FamilyALU, ThreeOp: true, LLVMOp: "orn"}),
	arm64XW("MVN", asm.OpSpec{Family: asm.FamilyALU, LLVMOp: "mvn"}),
	arm64XW("NEG", asm.OpSpec{Family: asm.FamilyALU, LLVMOp: "neg"}),
	arm64XW("NEGS", asm.OpSpec{Family: asm.FamilyALU, Flags: asm.FlagsWrite, LLVMOp: "neg"}),
	arm64XW("NGC", asm.OpSpec{Family: asm.FamilyALU, Flags: asm.FlagsRead, LLVMOp: "ngc"}),
	arm64XW("NGCS", asm.OpSpec{Family: asm.FamilyALU, Flags: asm.FlagsReadWrite, LLVMOp: "ngc"}),
	// Compares
	arm64XW("CMP", asm.OpSpec{Family: asm.FamilyCompare, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "cmp"}),
	arm64XW("CMN", asm.OpSpec{Family: asm.FamilyCompare, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "cmn"}),
	arm64XW("TST", asm.OpSpec{Family: asm.FamilyCompare, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "tst"}),
	// Shifts / Rotates
	arm64XW("LSL", asm.OpSpec{Family: asm.FamilyShift, ThreeOp: true, LLVMOp: "shl"}),
	arm64XW("LSR", asm.OpSpec{Family: asm.FamilyShift, ThreeOp: true, LLVMOp: "lshr"}),
	arm64XW("ASR", asm.OpSpec{Family: asm.FamilyShift, Signed: true, ThreeOp: true, LLVMOp: "ashr"}),
	arm64XW("ROR", asm.OpSpec{Family: asm.FamilyShift, ThreeOp: true, LLVMOp: "ror"}),
	// Bit ops
	arm64XW("CLZ", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "clz"}),
	arm64XW("CLS", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "cls"}),
	arm64XW("RBIT", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "rbit"}),
	arm64XW("REV", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "rev"}),
	arm64XW("REV16", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "rev16"}),
	arm64XW("EXTR", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "extr"}),
	// Mul / Div
	arm64XW("MUL", asm.OpSpec{Family: asm.FamilyMulDiv, ThreeOp: true, LLVMOp: "mul"}),
	arm64XW("MADD", asm.OpSpec{Family: asm.FamilyMulDiv, LLVMOp: "madd"}),
	arm64XW("MSUB", asm.OpSpec{Family: asm.FamilyMulDiv, LLVMOp: "msub"}),
	arm64XW("SDIV", asm.OpSpec{Family: asm.FamilyMulDiv, Signed: true, ThreeOp: true, LLVMOp: "sdiv"}),
	arm64XW("UDIV", asm.OpSpec{Family: asm.FamilyMulDiv, ThreeOp: true, LLVMOp: "udiv"}),
	arm64XW("MNEG", asm.OpSpec{Family: asm.FamilyMulDiv, ThreeOp: true, LLVMOp: "mneg"}),
	// Sign/Zero extend
	arm64XW("SXTB", asm.OpSpec{Family: asm.FamilyMove, SrcWidth: 8, Signed: true, LLVMOp: "ext"}),
	arm64XW("SXTH", asm.OpSpec{Family: asm.FamilyMove, SrcWidth: 16, Signed: true, LLVMOp: "ext"}),
	[]asm.OpSpec{
		{Op: "SXTW", Family: asm.FamilyMove, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ext"},
		{Op: "UXTBW", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Effect: asm.EffectWriteZeroUpper, LLVMOp: "ext"},
		{Op: "UXTHW", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Effect: asm.EffectWriteZeroUpper, LLVMOp: "ext"},
		{Op: "MOVK", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectReadWrite, LLVMOp: "movk"},
		{Op: "LDPSW", Family: asm.FamilyMove, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "ldpsw"},
		{Op: "REV32", Family: asm.FamilyBit, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "rev32"},
		{Op: "SMULL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mull"},
		{Op: "UMULL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mull"},
		{Op: "SMADDL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "maddl"},
		{Op: "UMADDL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, Effect: asm.EffectWriteOnly, LLVMOp: "maddl"},
		{Op: "SMSUBL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "msubl"},
		{Op: "UMSUBL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, Effect: asm.EffectWriteOnly, LLVMOp: "msubl"},
		{Op: "SMNEGL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mnegl"},
		{Op: "UMNEGL", Family: asm.FamilyMulDiv, Width: 64, SrcWidth: 32, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mnegl"},
		{Op: "UMULH", Family: asm.FamilyMulDiv, Width: 64, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mulh"},
		{Op: "SMULH", Family: asm.FamilyMulDiv, Width: 64, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "mulh"},
		// PAC / BTI / System / Hints
		{Op: "PACIASP", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "hint #25"},
		{Op: "PACIBSP", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "hint #27"},
		{Op: "AUTIASP", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "hint #29"},
		{Op: "AUTIBSP", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "hint #31"},
		{Op: "AUTIA1716", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "hint #12"},
		{Op: "AUTIB1716", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "hint #14"},
		{Op: "BTI", Family: asm.FamilySystem, Effect: asm.EffectNone, LLVMOp: "nop"},
		{Op: "HINT", Family: asm.FamilySystem, Effect: asm.EffectNone, LLVMOp: "nop"},
		{Op: "NOOP", Family: asm.FamilyNOP, Effect: asm.EffectNone},
		{Op: "END", Family: asm.FamilyNOP, Effect: asm.EffectNone},
		{Op: "WFE", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "wfe"},
		{Op: "WFI", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "wfi"},
		{Op: "SEV", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "sev"},
		{Op: "SEVL", Family: asm.FamilySystem, Effect: asm.EffectNone, InlineAsm: "sevl"},
		{Op: "CLREX", Family: asm.FamilySystem, Effect: asm.EffectNone, LLVMOp: "clrex"},
		{Op: "RPRFM", Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "nop"},
	},
)

var arm64ExtraScalarTable = asm.NewOpTable(arm64ExtraScalarSpecs)

func (c *arm64Ctx) lowerScalarDeclarative(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := arm64ExtraScalarTable.Lookup(op)
	if !found {
		return false, false, nil
	}
	switch spec.Family {
	case asm.FamilyNOP:
		return true, false, nil
	case asm.FamilySystem:
		if spec.LLVMOp == "clrex" {
			if !c.nativeAArch64 {
				return true, false, fmt.Errorf("%w: CLREX needs an AArch64 target", asm.ErrProbeNeedsContext)
			}
			c.b.WriteString("  call void asm sideeffect \"clrex\", \"~{memory}\"()\n")
			return true, false, nil
		}
		if spec.InlineAsm != "" {
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q()\n", spec.InlineAsm, "~{memory}")
		}
		return true, false, nil
	case asm.FamilyCompare:
		return true, false, c.lowerARM64ExtraCompare(spec, ins)
	case asm.FamilyMove:
		return true, false, c.lowerARM64ExtraMove(spec, postInc, ins)
	case asm.FamilyALU:
		return true, false, c.lowerARM64ExtraALU(spec, ins)
	case asm.FamilyShift:
		return true, false, c.lowerARM64ExtraShift(spec, ins)
	case asm.FamilyBit:
		return true, false, c.lowerARM64ExtraBit(spec, ins)
	case asm.FamilyMulDiv:
		return true, false, c.lowerARM64ExtraMulDiv(spec, ins)
	}
	return false, false, nil
}

func (c *arm64Ctx) storeWidth(dst asm.Reg, val string, width uint16) error {
	if width == 32 {
		val = asm.NewIREmitter(c.b, c.newTmp).ZExt("i32", val, "i64")
	}
	return c.storeReg(dst, val)
}

func (c *arm64Ctx) evalWidth(op asm.Operand, width uint16) (string, error) {
	if width == 32 {
		return c.eval32(op)
	}
	return c.eval64(op, false)
}

func (c *arm64Ctx) lowerARM64ExtraCompare(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 {
		return fmt.Errorf("arm64 %s expects 2 operands: %q", spec.Op, ins.Raw)
	}
	em, ty := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("i%d", spec.Width)
	src, err := c.evalWidth(ins.Args[0], spec.Width)
	if err != nil {
		return err
	}
	dst, err := c.evalWidth(ins.Args[1], spec.Width)
	if err != nil {
		return err
	}
	switch spec.LLVMOp {
	case "cmp":
		res := em.Bin("sub", ty, dst, src)
		if spec.Width == 32 {
			c.setFlagsSub32(dst, src, res)
		} else {
			c.setFlagsSub(dst, src, res)
		}
	case "cmn":
		res := em.Bin("add", ty, dst, src)
		if spec.Width == 32 {
			c.setFlagsAdd32(dst, src, res)
		} else {
			c.setFlagsAdd(dst, src, res)
		}
	default: // tst
		res := em.Bin("and", ty, dst, src)
		if spec.Width == 32 {
			c.setFlagsLogic32(res)
		} else {
			c.setFlagsLogic(res)
		}
	}
	return nil
}

func (c *arm64Ctx) lowerARM64ExtraMove(spec asm.OpSpec, postInc bool, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "ext":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		v64, err := c.eval64(ins.Args[0], false)
		if err != nil {
			return err
		}
		srcTy, dstTy, extOp := fmt.Sprintf("i%d", spec.SrcWidth), fmt.Sprintf("i%d", spec.Width), "zext"
		if spec.Signed {
			extOp = "sext"
		}
		return c.storeWidth(ins.Args[1].Reg, em.Cast(extOp, srcTy, em.Trunc("i64", v64, srcTy), dstTy), spec.Width)

	case "movk":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 MOVK expects $imm, dstReg: %q", ins.Raw)
		}
		imm, shift := uint64(ins.Args[0].Imm), uint(0)
		for s := uint(0); s < 64; s += 16 {
			if (imm & ^(uint64(0xffff) << s)) == 0 {
				shift = s
				break
			}
		}
		old, err := c.loadReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		merged := em.Bin("or", "i64", em.Bin("and", "i64", old, fmt.Sprintf("%d", int64(^(uint64(0xffff)<<shift)))), fmt.Sprintf("%d", int64(imm)))
		return c.storeReg(ins.Args[1].Reg, merged)

	case "ldpsw":
		var regs []asm.Reg
		if len(ins.Args) == 2 && ins.Args[1].Kind == asm.OpRegList && len(ins.Args[1].RegList) == 2 {
			regs = ins.Args[1].RegList
		} else if len(ins.Args) == 3 && ins.Args[1].Kind == asm.OpReg && ins.Args[2].Kind == asm.OpReg {
			regs = []asm.Reg{ins.Args[1].Reg, ins.Args[2].Reg}
		} else {
			return fmt.Errorf("arm64 LDPSW expects mem/sym, (r1, r2): %q", ins.Raw)
		}
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		ptr, base, inc, update, err := c.arm64PairPtr(ins.Args[0], preInc, postInc)
		if err != nil {
			return err
		}
		for i, r := range regs {
			p := ptr
			if i != 0 {
				p = em.GEP("i8", ptr, "i64", "4")
			}
			if err := c.storeReg(r, em.SExt("i32", em.Load("i32", p), "i64")); err != nil {
				return err
			}
		}
		if update {
			return c.updatePostInc(base, inc)
		}
		return nil
	}
	return fmt.Errorf("arm64: unhandled move %s", spec.Op)
}

func (c *arm64Ctx) lowerARM64ExtraALU(spec asm.OpSpec, ins asm.Instr) error {
	em, ty := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("i%d", spec.Width)
	switch spec.LLVMOp {
	case "mvn":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		return c.storeWidth(ins.Args[1].Reg, em.Bin("xor", ty, src, "-1"), spec.Width)

	case "neg", "ngc":
		if (len(ins.Args) != 1 && len(ins.Args) != 2) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects [src,] dstReg: %q", spec.Op, ins.Raw)
		}
		dstReg := ins.Args[len(ins.Args)-1].Reg
		src, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		var res, cf string
		if spec.LLVMOp == "neg" {
			res = em.Bin("sub", ty, "0", src)
		} else {
			if err := c.requireFlags(string(spec.Op)); err != nil {
				return err
			}
			cf = em.Load("i1", c.flagsCSlot)
			borrow := em.ZExt("i1", em.Bin("xor", "i1", cf, "true"), ty)
			res = em.Bin("sub", ty, em.Bin("sub", ty, "0", src), borrow)
		}
		if err := c.storeWidth(dstReg, res, spec.Width); err != nil {
			return err
		}
		if spec.Flags == asm.FlagsWrite || spec.Flags == asm.FlagsReadWrite {
			if spec.LLVMOp == "ngc" {
				c.setFlagsAddWithCarry(spec.Width, "0", em.Bin("xor", ty, src, "-1"), cf, res)
			} else if spec.Width == 32 {
				c.setFlagsSub32("0", src, res)
			} else {
				c.setFlagsSub("0", src, res)
			}
		}
		return nil

	default:
		if len(ins.Args) != 2 && len(ins.Args) != 3 {
			return fmt.Errorf("arm64 %s expects 2 or 3 operands: %q", spec.Op, ins.Raw)
		}
		dstOp := ins.Args[len(ins.Args)-1]
		if dstOp.Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s dst must be reg: %q", spec.Op, ins.Raw)
		}
		evalOp := func(op asm.Operand) (string, error) {
			if spec.Width == 32 && spec.Flags == asm.FlagsNone && (spec.LLVMOp == "add" || spec.LLVMOp == "sub" || spec.LLVMOp == "and" || spec.LLVMOp == "or" || spec.LLVMOp == "xor") {
				v64, err := c.eval64(op, false)
				if err != nil {
					return "", err
				}
				return em.Trunc("i64", v64, "i32"), nil
			}
			return c.evalWidth(op, spec.Width)
		}
		src, err := evalOp(ins.Args[0])
		if err != nil {
			return err
		}
		lhsOp := dstOp
		if len(ins.Args) == 3 {
			lhsOp = ins.Args[1]
		}
		lhs, err := evalOp(lhsOp)
		if err != nil {
			return err
		}
		switch spec.LLVMOp {
		case "add", "sub", "and", "or", "xor":
			res := em.Bin(spec.LLVMOp, ty, lhs, src)
			if err := c.storeWidth(dstOp.Reg, res, spec.Width); err != nil {
				return err
			}
			if spec.Flags == asm.FlagsWrite {
				switch {
				case spec.LLVMOp == "add" && spec.Width == 32:
					c.setFlagsAdd32(lhs, src, res)
				case spec.LLVMOp == "add":
					c.setFlagsAdd(lhs, src, res)
				case spec.LLVMOp == "sub" && spec.Width == 32:
					c.setFlagsSub32(lhs, src, res)
				case spec.LLVMOp == "sub":
					c.setFlagsSub(lhs, src, res)
				case spec.Width == 32:
					c.setFlagsLogic32(res)
				default:
					c.setFlagsLogic(res)
				}
			}
			return nil
		case "adc", "sbc":
			if err := c.requireFlags(string(spec.Op)); err != nil {
				return err
			}
			cf := em.Load("i1", c.flagsCSlot)
			var res string
			if spec.LLVMOp == "sbc" {
				cin := em.ZExt("i1", em.Bin("xor", "i1", cf, "true"), ty)
				res = em.Bin("sub", ty, em.Bin("sub", ty, lhs, src), cin)
			} else {
				res = em.Bin("add", ty, em.Bin("add", ty, lhs, src), em.ZExt("i1", cf, ty))
			}
			if err := c.storeWidth(dstOp.Reg, res, spec.Width); err != nil {
				return err
			}
			if spec.Flags == asm.FlagsReadWrite {
				rhsFlag := src
				if spec.LLVMOp == "sbc" {
					rhsFlag = em.Bin("xor", ty, src, "-1")
				}
				c.setFlagsAddWithCarry(spec.Width, lhs, rhsFlag, cf, res)
			}
			return nil
		case "bic", "eon", "orn":
			llvmBin := map[string]string{"bic": "and", "eon": "xor", "orn": "or"}[spec.LLVMOp]
			res := em.Bin(llvmBin, ty, lhs, em.Bin("xor", ty, src, "-1"))
			if err := c.storeWidth(dstOp.Reg, res, spec.Width); err != nil {
				return err
			}
			if spec.Flags == asm.FlagsWrite {
				if spec.Width == 32 {
					c.setFlagsLogic32(res)
				} else {
					c.setFlagsLogic(res)
				}
			}
			return nil
		}
	}
	return fmt.Errorf("arm64: unhandled ALU %s", spec.Op)
}

func (c *arm64Ctx) lowerARM64ExtraShift(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 && len(ins.Args) != 3 {
		return fmt.Errorf("arm64 %s expects 2 or 3 operands: %q", spec.Op, ins.Raw)
	}
	var srcReg, dstReg asm.Reg
	if len(ins.Args) == 2 {
		if ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects shift, dstReg: %q", spec.Op, ins.Raw)
		}
		srcReg, dstReg = ins.Args[1].Reg, ins.Args[1].Reg
	} else {
		if ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects shift, srcReg, dstReg: %q", spec.Op, ins.Raw)
		}
		srcReg, dstReg = ins.Args[1].Reg, ins.Args[2].Reg
	}
	em, bits := asm.NewIREmitter(c.b, c.newTmp), int64(spec.Width)
	ty, mask := fmt.Sprintf("i%d", bits), bits-1
	src, err := c.loadReg(srcReg)
	if err != nil {
		return err
	}
	if bits == 32 {
		src = em.Trunc("i64", src, "i32")
	}
	var shv string
	switch ins.Args[0].Kind {
	case asm.OpImm:
		if ins.Args[0].Imm < 0 || ins.Args[0].Imm > mask {
			return fmt.Errorf("arm64 %s immediate shift out of range: %q", spec.Op, ins.Raw)
		}
		shv = fmt.Sprintf("%d", ins.Args[0].Imm)
	case asm.OpReg:
		sv, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		if bits == 32 {
			sv = em.Trunc("i64", sv, "i32")
		}
		shv = em.Bin("and", ty, sv, fmt.Sprintf("%d", mask))
	default:
		return fmt.Errorf("arm64 %s unsupported shift operand: %q", spec.Op, ins.Raw)
	}
	var res string
	if spec.LLVMOp == "ror" {
		nm := em.Bin("and", ty, em.Bin("sub", ty, fmt.Sprintf("%d", bits), shv), fmt.Sprintf("%d", mask))
		res = em.Bin("or", ty, em.Bin("lshr", ty, src, shv), em.Bin("shl", ty, src, nm))
	} else {
		res = em.Bin(spec.LLVMOp, ty, src, shv)
	}
	return c.storeWidth(dstReg, res, spec.Width)
}

func (c *arm64Ctx) lowerARM64ExtraBit(spec asm.OpSpec, ins asm.Instr) error {
	em, ty := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("i%d", spec.Width)
	switch spec.LLVMOp {
	case "clz", "rbit", "rev":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects reg, reg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		var out string
		switch spec.LLVMOp {
		case "clz":
			out = em.Call(ty, "@llvm.ctlz."+ty, fmt.Sprintf("%s %s, i1 false", ty, src))
		case "rbit":
			out = em.Call(ty, "@llvm.bitreverse."+ty, fmt.Sprintf("%s %s", ty, src))
		case "rev":
			out = em.Call(ty, "@llvm.bswap."+ty, fmt.Sprintf("%s %s", ty, src))
		}
		return c.storeWidth(ins.Args[1].Reg, out, spec.Width)

	case "rev16":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects reg, reg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		lowMask, highMask := int64(0x00ff00ff00ff00ff), int64(-71777214294589696)
		if spec.Width == 32 {
			lowMask, highMask = 0x00ff00ff, -16711936
		}
		out := em.Bin("or", ty,
			em.Bin("shl", ty, em.Bin("and", ty, src, fmt.Sprintf("%d", lowMask)), "8"),
			em.Bin("lshr", ty, em.Bin("and", ty, src, fmt.Sprintf("%d", highMask)), "8"))
		return c.storeWidth(ins.Args[1].Reg, out, spec.Width)

	case "rev32":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 REV32 expects reg, reg: %q", ins.Raw)
		}
		src, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		return c.storeReg(ins.Args[1].Reg, c.rotateInt(em.Call("i64", "@llvm.bswap.i64", "i64 "+src), "i64", 64, "32"))

	case "cls":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		diff := em.Bin("xor", ty, src, em.Bin("ashr", ty, src, fmt.Sprintf("%d", spec.Width-1)))
		lz := em.Call(ty, "@llvm.ctlz."+ty, fmt.Sprintf("%s %s, i1 false", ty, diff))
		out := em.Select(em.ICmp("eq", ty, diff, "0"), ty, fmt.Sprintf("%d", spec.Width-1), em.Bin("sub", ty, lz, "1"))
		return c.storeWidth(ins.Args[1].Reg, out, spec.Width)

	case "extr":
		if len(ins.Args) != 4 || ins.Args[0].Kind != asm.OpImm || ins.Args[3].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects $lsb, rm, rn, dstReg: %q", spec.Op, ins.Raw)
		}
		rm, err := c.evalWidth(ins.Args[1], spec.Width)
		if err != nil {
			return err
		}
		rn, err := c.evalWidth(ins.Args[2], spec.Width)
		if err != nil {
			return err
		}
		lsb := ins.Args[0].Imm & int64(spec.Width-1)
		out := em.Call(ty, "@llvm.fshr."+ty, fmt.Sprintf("%s %s, %s %s, %s %d", ty, rn, ty, rm, ty, lsb))
		return c.storeWidth(ins.Args[3].Reg, out, spec.Width)
	}
	return fmt.Errorf("arm64: unhandled bit op %s", spec.Op)
}

func (c *arm64Ctx) lowerARM64ExtraMulDiv(spec asm.OpSpec, ins asm.Instr) error {
	em, ty := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("i%d", spec.Width)
	switch spec.LLVMOp {
	case "mul", "mneg":
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects a, [b,] dstReg: %q", spec.Op, ins.Raw)
		}
		dstReg := ins.Args[len(ins.Args)-1].Reg
		a, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		b, err := c.evalWidth(ins.Args[1], spec.Width)
		if err != nil {
			return err
		}
		out := em.Bin("mul", ty, b, a)
		if spec.LLVMOp == "mneg" {
			out = em.Bin("sub", ty, "0", out)
		}
		return c.storeWidth(dstReg, out, spec.Width)

	case "madd", "msub":
		if len(ins.Args) != 4 || ins.Args[3].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects a, b, c, dstReg: %q", spec.Op, ins.Raw)
		}
		rm, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		ra, err := c.evalWidth(ins.Args[1], spec.Width)
		if err != nil {
			return err
		}
		rn, err := c.evalWidth(ins.Args[2], spec.Width)
		if err != nil {
			return err
		}
		binOp := "add"
		if spec.LLVMOp == "msub" {
			binOp = "sub"
		}
		return c.storeWidth(ins.Args[3].Reg, em.Bin(binOp, ty, ra, em.Bin("mul", ty, rm, rn)), spec.Width)

	case "sdiv", "udiv", "srem", "urem":
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects divisor, [numer,] dstReg: %q", spec.Op, ins.Raw)
		}
		dstReg := ins.Args[len(ins.Args)-1].Reg
		divisor, err := c.evalWidth(ins.Args[0], spec.Width)
		if err != nil {
			return err
		}
		numer, err := c.evalWidth(ins.Args[1], spec.Width)
		if err != nil {
			return err
		}
		zero := em.ICmp("eq", ty, divisor, "0")
		divIn := em.Select(zero, ty, "1", divisor)
		if spec.Signed {
			minLit := "-9223372036854775808"
			if spec.Width == 32 {
				minLit = "-2147483648"
			}
			ov := em.Bin("and", "i1", em.ICmp("eq", ty, numer, minLit), em.ICmp("eq", ty, divIn, "-1"))
			divIn = em.Select(ov, ty, "1", divIn)
		}
		q, zeroResult := em.Bin(spec.LLVMOp, ty, numer, divIn), "0"
		if spec.LLVMOp == "srem" || spec.LLVMOp == "urem" {
			zeroResult = numer
		}
		return c.storeWidth(dstReg, em.Select(zero, ty, zeroResult, q), spec.Width)

	case "mull", "mnegl", "maddl", "msubl":
		isAcc := spec.LLVMOp == "maddl" || spec.LLVMOp == "msubl"
		minArgs, maxArgs, mulIdxB := 2, 3, 1
		if isAcc {
			minArgs, maxArgs, mulIdxB = 4, 4, 2
		}
		if len(ins.Args) < minArgs || len(ins.Args) > maxArgs || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects %d operands: %q", spec.Op, maxArgs, ins.Raw)
		}
		a32, err := c.eval32(ins.Args[0])
		if err != nil {
			return err
		}
		b32, err := c.eval32(ins.Args[mulIdxB])
		if err != nil {
			return err
		}
		extOp := "zext"
		if spec.Signed {
			extOp = "sext"
		}
		out := em.Bin("mul", "i64", em.Cast(extOp, "i32", a32, "i64"), em.Cast(extOp, "i32", b32, "i64"))
		switch spec.LLVMOp {
		case "mnegl":
			out = em.Bin("sub", "i64", "0", out)
		case "maddl", "msubl":
			acc, err := c.eval64(ins.Args[1], false)
			if err != nil {
				return err
			}
			binOp := "add"
			if spec.LLVMOp == "msubl" {
				binOp = "sub"
			}
			out = em.Bin(binOp, "i64", acc, out)
		}
		return c.storeReg(ins.Args[len(ins.Args)-1].Reg, out)

	case "mulh":
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects a, [b,] dstReg: %q", spec.Op, ins.Raw)
		}
		a, err := c.eval64(ins.Args[0], false)
		if err != nil {
			return err
		}
		b, err := c.eval64(ins.Args[1], false)
		if err != nil {
			return err
		}
		extOp := "zext"
		if spec.Signed {
			extOp = "sext"
		}
		prod := em.Bin("mul", "i128", em.Cast(extOp, "i64", a, "i128"), em.Cast(extOp, "i64", b, "i128"))
		return c.storeReg(ins.Args[len(ins.Args)-1].Reg, em.Trunc("i128", em.Bin("lshr", "i128", prod, "64"), "i64"))
	}
	return fmt.Errorf("arm64: unhandled mul/div %s", spec.Op)
}
