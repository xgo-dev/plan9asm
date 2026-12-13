package arm

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"strings"
)

type armEmitBr func(target string)
type armEmitCondBr func(cond string, target string, fall string) error

func (c *armCtx) lowerBranch(bi int, op, cond string, ins asm.Instr, emitBr armEmitBr, emitCondBr armEmitCondBr) (ok bool, terminated bool, err error) {
	switch op {
	case "JMP":
		op = "B"
	}
	if armIsConditionalBranch(op) && op != "B" {
		cond, op = op[1:], "B"
		switch cond {
		case "CS":
			cond = "HS"
		case "CC":
			cond = "LO"
		}
	}
	if cond == "AL" {
		cond = ""
	}
	switch op {
	case "BL", "CALL":
		if len(ins.Args) != 1 && len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm %s expects 1 operand: %q", op, ins.Raw)
		}
		tgtArg := ins.Args[len(ins.Args)-1]
		emitCall := func() error {
			switch tgtArg.Kind {
			case asm.OpReg:
				addr, err := c.loadReg(tgtArg.Reg)
				if err != nil {
					return err
				}
				fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", "blx $0", "r,~{cc},~{memory}", addr)
				c.flagsDef = 0
				c.flagsTouched |= armFlagAll
				return nil
			case asm.OpMem:
				addr, _, _, err := c.addrI32(tgtArg.Mem, false)
				if err != nil {
					return err
				}
				fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", "blx $0", "r,~{cc},~{memory}", addr)
				c.flagsDef = 0
				c.flagsTouched |= armFlagAll
				return nil
			case asm.OpSym:
				return c.callSym(tgtArg)
			default:
				return fmt.Errorf("arm %s invalid target: %q", op, ins.Raw)
			}
		}
		if cond != "" {
			return true, false, c.emitConditionalEffect(cond, emitCall)
		}
		return true, false, emitCall()
	case "B":
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("arm B expects 1 operand: %q", ins.Raw)
		}
		if cond != "" && ins.Args[0].Kind == asm.OpSym && strings.HasSuffix(ins.Args[0].Sym, "(SB)") {
			if bi+1 >= len(c.blocks) {
				return true, false, fmt.Errorf("arm B.%s needs a fallthrough block", cond)
			}
			cv, err := c.condValue(cond)
			if err != nil {
				return true, false, err
			}
			tailLbl := "p9tail_" + c.newTmp()
			fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n", cv, tailLbl, c.targetLabel(c.blocks[bi+1].name))
			fmt.Fprintf(c.b, "%s:\n", tailLbl)
			return true, true, c.tailCallAndRet(ins.Args[0])
		}
		if cond != "" {
			tgt, ok := c.resolveBranchTarget(bi, ins.Args[0])
			if !ok {
				return true, false, fmt.Errorf("arm B.%s invalid target: %q", cond, ins.Raw)
			}
			if bi+1 >= len(c.blocks) {
				return true, false, fmt.Errorf("arm B.%s needs fallthrough block: %q", cond, ins.Raw)
			}
			if err := emitCondBr(cond, tgt, c.blocks[bi+1].name); err != nil {
				return true, false, err
			}
			return true, true, nil
		}
		if ins.Args[0].Kind == asm.OpSym && strings.HasSuffix(ins.Args[0].Sym, "(SB)") {
			return true, true, c.tailCallAndRet(ins.Args[0])
		}
		if ins.Args[0].Kind == asm.OpMem && ins.Args[0].Mem.Base != asm.PC {
			addr, _, _, err := c.addrI32(ins.Args[0].Mem, false)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i32 %s)\n", "bx $0", "r,~{memory}", addr)
			c.lowerRetZero()
			return true, true, nil
		}
		tgt, ok := c.resolveBranchTarget(bi, ins.Args[0])
		if !ok {
			return true, false, fmt.Errorf("arm B invalid target: %q", ins.Raw)
		}
		emitBr(tgt)
		return true, true, nil

	}
	return false, false, nil
}

func (c *armCtx) castI32RegToArg(v string, to asm.LLVMType) (string, error) {
	em := c.em()
	switch to {
	case asm.I32:
		return v, nil
	case asm.I16, asm.I8, asm.I1:
		return em.Trunc("i32", v, string(to)), nil
	case asm.Ptr:
		return em.IntToPtr("i32", v), nil
	case asm.I64:
		return em.ZExt("i32", v, "i64"), nil
	default:
		return "", fmt.Errorf("unsupported arg type %s", to)
	}
}

func (c *armCtx) loadCallArgs(callee string, csig asm.FuncSig, kind string) (string, error) {
	args := make([]string, 0, len(csig.Args))
	for i, ty := range csig.Args {
		r := asm.Reg(fmt.Sprintf("R%d", i))
		if i < len(csig.ArgRegs) {
			r = csig.ArgRegs[i]
		}
		v, err := c.loadReg(r)
		if err != nil {
			return "", err
		}
		val, err := c.castI32RegToArg(v, ty)
		if err != nil {
			return "", fmt.Errorf("arm %s %q unsupported arg type %s", kind, callee, ty)
		}
		args = append(args, fmt.Sprintf("%s %s", ty, val))
	}
	return strings.Join(args, ", "), nil
}

func (c *armCtx) resolveSBTarget(symOp asm.Operand, kind string) (string, error) {
	if symOp.Kind != asm.OpSym {
		return "", fmt.Errorf("arm %s expects sym operand, got %s", kind, symOp.String())
	}
	s := strings.TrimSpace(symOp.Sym)
	if !strings.HasSuffix(s, "(SB)") {
		return "", fmt.Errorf("arm %s expects (SB) symbol, got %q", kind, s)
	}
	return c.resolve(strings.TrimSuffix(s, "(SB)")), nil
}

func (c *armCtx) tailCallAndRet(symOp asm.Operand) error {
	callee, err := c.resolveSBTarget(symOp, "tailcall")
	if err != nil {
		return err
	}
	if c.kuserCAS[callee] {
		if err := c.emitKuserCAS(); err != nil {
			return err
		}
		return c.returnRegisters()
	}
	csig, ok := c.sigs[callee]
	if !ok {
		csig = c.sig
		csig.Name = callee
	}
	callee = asm.FuncSigSymbol(callee, csig)
	argStr, err := c.loadCallArgs(callee, csig, "tailcall")
	if err != nil {
		return err
	}
	em := c.em()
	if csig.Ret == asm.Void {
		em.CallVoid(asm.LLVMGlobal(callee), argStr)
		if len(c.fpResults) > 0 {
			return c.lowerRET()
		}
		if c.sig.Ret == asm.Void {
			c.b.WriteString("  ret void\n")
		} else {
			fmt.Fprintf(c.b, "  ret %s %s\n", c.sig.Ret, asm.LLVMZeroValue(c.sig.Ret))
		}
		return nil
	}
	retVal := em.Call(string(csig.Ret), asm.LLVMGlobal(callee), argStr)
	if c.sig.Ret == asm.Void {
		c.b.WriteString("  ret void\n")
		return nil
	}
	if c.sig.Ret != csig.Ret {
		switch {
		case csig.Ret == asm.I32 && (c.sig.Ret == asm.I1 || c.sig.Ret == asm.I8 || c.sig.Ret == asm.I16):
			retVal = em.Trunc("i32", retVal, string(c.sig.Ret))
		case (csig.Ret == asm.I1 || csig.Ret == asm.I8 || csig.Ret == asm.I16) && c.sig.Ret == asm.I32:
			retVal = em.ZExt(string(csig.Ret), retVal, "i32")
		case csig.Ret == asm.Ptr && c.sig.Ret == asm.I32:
			retVal = em.PtrToInt(retVal, "i32")
		case csig.Ret == asm.I32 && c.sig.Ret == asm.Ptr:
			retVal = em.IntToPtr("i32", retVal)
		default:
			return fmt.Errorf("arm tailcall return mismatch: caller %s callee %s", c.sig.Ret, csig.Ret)
		}
	}
	fmt.Fprintf(c.b, "  ret %s %s\n", c.sig.Ret, retVal)
	return nil
}

func (c *armCtx) emitKuserCAS() error {
	// Linux/ARM __kuser_cmpxchg (0xffff0fc0): R0=old, R1=new, R2=ptr =>
	// swaps *ptr atomically, sets C=1 and R0=0 on success (C=0, R0=1 on fail).
	oldV, err := c.loadReg("R0")
	if err != nil {
		return err
	}
	newV, err := c.loadReg("R1")
	if err != nil {
		return err
	}
	addr, err := c.loadReg("R2")
	if err != nil {
		return err
	}
	em := c.em()
	pt := em.IntToPtr("i32", addr)
	cx := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = cmpxchg ptr %s, i32 %s, i32 %s seq_cst seq_cst, align 4\n", cx, pt, oldV, newV)
	swapped := em.ExtractValue("{i32, i1}", "%"+cx, 1)
	status := em.ZExt("i1", em.Bin("xor", "i1", swapped, "true"), "i32")
	if err := c.storeReg("R0", status); err != nil {
		return err
	}
	c.storeFlag(c.flagsCSlot, swapped)
	c.flagsDef = armFlagC
	c.flagsTouched |= armFlagAll
	return nil
}

func (c *armCtx) callSym(symOp asm.Operand) error {
	callee, err := c.resolveSBTarget(symOp, "call")
	if err != nil {
		return err
	}
	if callee == "runtime.entersyscall" || callee == "runtime.exitsyscall" {
		return nil
	}
	if c.kuserCAS[callee] {
		return c.emitKuserCAS()
	}
	csig, ok := c.sigs[callee]
	if !ok {
		csig = asm.FuncSig{Name: callee, Ret: asm.Void}
	}
	callee = asm.FuncSigSymbol(callee, csig)
	argStr, err := c.loadCallArgs(callee, csig, "call")
	if err != nil {
		return err
	}
	em := c.em()
	c.flagsDef = 0
	c.flagsTouched |= armFlagAll
	if csig.Ret == asm.Void {
		em.CallVoid(asm.LLVMGlobal(callee), argStr)
		return nil
	}
	res := em.Call(string(csig.Ret), asm.LLVMGlobal(callee), argStr)
	v32, ok, err := armValueAsI32(c, csig.Ret, res)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("arm call %q unsupported return type %s", callee, csig.Ret)
	}
	return c.storeReg("R0", v32)
}

func armIsConditionalBranch(op string) bool {
	switch op {
	case "BEQ", "BNE", "BLT", "BGE", "BGT", "BLE", "BHS", "BHI", "BLS", "BLO", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC":
		return true
	}
	return false
}
