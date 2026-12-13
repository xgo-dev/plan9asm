package arm

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"strings"
)

func (c *armCtx) lowerData(op, cond string, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	return c.lowerDataWithFlags(op, cond, postInc, false, ins)
}

func (c *armCtx) lowerDataWithFlags(op, cond string, postInc, setFlags bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	switch op {
	case "MOVD", "MOVF":
		return true, false, c.lowerARMMOVFOrD(op, cond, postInc, ins)
	case "MOVW":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm MOVW expects 2 operands: %q", ins.Raw)
		}
		src, dst := ins.Args[0], ins.Args[1]
		if cond != "" && (armMoveReadsMemory(src) || src.Kind == asm.OpIdent || dst.Kind == asm.OpMem || dst.Kind == asm.OpFP || dst.Kind == asm.OpSym || dst.Kind == asm.OpIdent) {
			err := c.emitConditionalEffect(cond, func() error {
				_, _, err := c.lowerDataWithFlags(op, "", postInc, setFlags, ins)
				return err
			})
			return true, false, err
		}
		v := ""
		shiftCarry := ""
		carryDef := false
		if src.Kind == asm.OpMem {
			v, err = c.loadMem(src.Mem, 32, postInc, false)
		} else if src.Kind == asm.OpReg && strings.HasPrefix(string(src.Reg), "F") {
			raw, ferr := c.loadFReg(src.Reg)
			if ferr != nil {
				return true, false, ferr
			}
			v = c.em().Trunc("i64", raw, "i32")
		} else if setFlags && src.Kind == asm.OpRegShift {
			v, shiftCarry, err = c.evalShiftWithCarry(src, true)
			carryDef = armRegShiftDefinesCarry(src)
		} else {
			v, err = c.evalFrameMove32(src, 32)
		}
		if err != nil {
			return true, false, err
		}
		if dst.Kind == asm.OpReg && strings.HasPrefix(string(dst.Reg), "F") {
			return true, false, c.storeFRegCond(dst.Reg, cond, c.em().ZExt("i32", v, "i64"))
		}
		if err := c.storeARMValue(dst, v, 32, cond, postInc, ins.Raw); err != nil {
			return true, false, err
		}
		if setFlags && dst.Kind == asm.OpReg {
			return true, false, c.setFlagsLogicCarry(cond, v, shiftCarry, carryDef)
		}
		return true, false, nil
	case "MOVB", "MOVBS", "MOVBU", "MOVH", "MOVHS", "MOVHU":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm %s expects 2 operands: %q", op, ins.Raw)
		}
		src, dst := ins.Args[0], ins.Args[1]
		if cond != "" && (armMoveReadsMemory(src) || dst.Kind == asm.OpMem || dst.Kind == asm.OpFP || dst.Kind == asm.OpSym) {
			err := c.emitConditionalEffect(cond, func() error {
				_, _, err := c.lowerData(op, "", postInc, ins)
				return err
			})
			return true, false, err
		}
		v := ""
		bits := 8
		if op == "MOVH" || op == "MOVHS" || op == "MOVHU" {
			bits = 16
		}
		signed := op == "MOVB" || op == "MOVBS" || op == "MOVH" || op == "MOVHS"
		extOp := "zext"
		if signed {
			extOp = "sext"
		}
		ty := fmt.Sprintf("i%d", bits)
		em := c.em()
		switch src.Kind {
		case asm.OpMem:
			v, err = c.loadMem(src.Mem, bits, postInc, signed)
		case asm.OpSym:
			if strings.HasPrefix(strings.TrimSpace(src.Sym), "$") {
				v, err = c.eval32(src, false)
			} else {
				p, perr := c.ptrFromSB(src.Sym)
				if perr != nil {
					return true, false, perr
				}
				v = em.Cast(extOp, ty, em.Load(ty, p), "i32")
			}
		default:
			v, err = c.evalFrameMove32(src, bits)
			if err == nil && dst.Kind == asm.OpReg {
				v = em.Cast(extOp, ty, em.Trunc("i32", v, ty), "i32")
			}
		}
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeARMValue(dst, v, bits, cond, postInc, ins.Raw)
	}
	return false, false, nil
}

// A skipped load must neither access memory nor update its base register.
func armMoveReadsMemory(src asm.Operand) bool {
	switch src.Kind {
	case asm.OpMem, asm.OpFP:
		return true
	case asm.OpSym:
		return !strings.HasPrefix(strings.TrimSpace(src.Sym), "$")
	default:
		return false
	}
}

func (c *armCtx) emitConditionalEffect(cond string, emit func() error) error {
	if cond == "" || strings.EqualFold(cond, "AL") {
		return emit()
	}
	cv, err := c.condValue(cond)
	if err != nil {
		return err
	}
	id := c.newTmp()
	taken := armLLVMBlockName("cond_effect_taken_" + id)
	done := armLLVMBlockName("cond_effect_done_" + id)
	fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n", cv, taken, done)
	fmt.Fprintf(c.b, "\n%s:\n", taken)
	savedFlagsDef := c.flagsDef
	if err := emit(); err != nil {
		return err
	}
	// Meet the skip edge (savedFlagsDef) and taken edge (c.flagsDef):
	// conditional writes cannot newly define flags, while conditional calls
	// still invalidate flags after the merge.
	c.flagsDef = savedFlagsDef & c.flagsDef
	fmt.Fprintf(c.b, "  br label %%%s\n", done)
	fmt.Fprintf(c.b, "\n%s:\n", done)
	return nil
}

func (c *armCtx) selectRegWrite(dst asm.Reg, cond string, newV string) error {
	if cond == "" || strings.EqualFold(cond, "AL") {
		return c.storeReg(dst, newV)
	}
	cv, err := c.condValue(cond)
	if err != nil {
		return err
	}
	oldV, err := c.loadReg(dst)
	if err != nil {
		return err
	}
	return c.storeReg(dst, c.em().Select(cv, "i32", newV, oldV))
}

func (c *armCtx) storeARMValue(dst asm.Operand, v string, bits int, cond string, postInc bool, raw string) error {
	switch dst.Kind {
	case asm.OpReg:
		return c.selectRegWrite(dst.Reg, cond, v)
	case asm.OpMem:
		if cond != "" {
			return fmt.Errorf("arm conditional store to memory unsupported: %q", raw)
		}
		return c.storeMem(dst.Mem, bits, postInc, v)
	case asm.OpFP:
		if cond != "" {
			return fmt.Errorf("arm conditional store to FP slot unsupported: %q", raw)
		}
		return c.storeFPMove(dst.FPOffset, bits, v)
	case asm.OpSym:
		if cond != "" {
			return fmt.Errorf("arm conditional store to symbol unsupported: %q", raw)
		}
		p, err := c.ptrFromSB(dst.Sym)
		if err != nil {
			return err
		}
		if bits != 32 && bits != 16 && bits != 8 {
			return fmt.Errorf("arm: unsupported symbol store bits %d", bits)
		}
		em, ty := c.em(), fmt.Sprintf("i%d", bits)
		if bits < 32 {
			v = em.Trunc("i32", v, ty)
		}
		em.Store(ty, v, p)
		return nil
	case asm.OpIdent:
		switch strings.ToUpper(dst.Ident) {
		case "CPSR":
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", "msr cpsr_fsxc, $0", "r,~{cc},~{memory}", v)
			c.storeFlagsFromStatus(v)
			return nil
		case "FPCR", "FPSR":
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", "vmsr fpscr, $0", "r,~{memory}", v)
			return nil
		default:
			return fmt.Errorf("arm unsupported system register %q: %q", dst.Ident, raw)
		}
	default:
		return fmt.Errorf("arm unsupported dst operand: %q", raw)
	}
}
