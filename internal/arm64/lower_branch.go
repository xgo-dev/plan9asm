package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) resolveBranchTarget(bi int, op asm.Operand) (string, bool) {
	if tgt, ok := arm64BranchTarget(op); ok {
		return tgt, true
	}
	if op.Kind == asm.OpMem && op.Mem.Base == asm.PC && bi >= 0 && bi < len(c.blocks) {
		block := c.blocks[bi]
		dest := block.startPC + int64(len(block.instrs)) - 1 + op.Mem.Off
		for _, b := range c.blocks {
			if len(b.instrs) != 0 && b.startPC == dest {
				return b.name, true
			}
		}
	}
	return "", false
}

func (c *arm64Ctx) fallthroughBlock(bi int, op asm.Op, raw string) (string, error) {
	if bi+1 >= len(c.blocks) || c.blocks[bi+1].name == "" {
		return "", fmt.Errorf("arm64 %s needs fallthrough block: %q", op, raw)
	}
	return c.blocks[bi+1].name, nil
}

func (c *arm64Ctx) lowerBranch(bi int, op asm.Op, ins asm.Instr, emitBr arm64EmitBr, emitCondBr arm64EmitCondBr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "BL", "BLR", "CALL":
		if c.flagFlow != nil {
			c.flagFlow.clobbers = true
			c.flagsDefined = 0
		}
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("arm64 %s expects 1 operand: %q", op, ins.Raw)
		}
		if ins.Args[0].Kind == asm.OpReg {
			addr, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i64 %s)\n", "blr $0", "r,~{memory}", addr)
			return true, false, nil
		}
		if ins.Args[0].Kind == asm.OpMem && ins.Args[0].Mem.Base != asm.PC {
			addr, _, _, err := c.addrI64(ins.Args[0].Mem, false)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i64 %s)\n", "blr $0", "r,~{memory}", addr)
			return true, false, nil
		}
		if ins.Args[0].Kind != asm.OpSym || !strings.HasSuffix(ins.Args[0].Sym, "(SB)") {
			return true, false, fmt.Errorf("arm64 %s expects symbol(SB)|reg|mem: %q", op, ins.Raw)
		}
		return true, false, c.callSym(ins.Args[0])

	case "B", "JMP":
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("arm64 B expects 1 operand: %q", ins.Raw)
		}
		if ins.Args[0].Kind == asm.OpReg {
			addr, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i64 %s)\n", "br $0", "r,~{memory}", addr)
			c.lowerRetZero()
			return true, true, nil
		}
		if ins.Args[0].Kind == asm.OpMem && ins.Args[0].Mem.Base != asm.PC {
			addr, _, _, err := c.addrI64(ins.Args[0].Mem, false)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i64 %s)\n", "br $0", "r,~{memory}", addr)
			c.lowerRetZero()
			return true, true, nil
		}
		if ins.Args[0].Kind == asm.OpSym && strings.HasSuffix(ins.Args[0].Sym, "(SB)") {
			return true, true, c.tailCallAndRet(ins.Args[0])
		}
		tgt, ok := c.resolveBranchTarget(bi, ins.Args[0])
		if !ok {
			return true, false, fmt.Errorf("arm64 B invalid target: %q", ins.Raw)
		}
		emitBr(tgt)
		return true, true, nil

	case "BEQ", "BNE", "BLO", "BLT", "BHI", "BHS", "BLS", "BGE", "BGT", "BLE", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC":
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("arm64 %s expects label: %q", op, ins.Raw)
		}
		tgt, ok := c.resolveBranchTarget(bi, ins.Args[0])
		if !ok {
			return true, false, fmt.Errorf("arm64 %s invalid target: %q", op, ins.Raw)
		}
		fall, err := c.fallthroughBlock(bi, op, ins.Raw)
		if err != nil {
			return true, false, err
		}
		cond := string(op)[1:]
		if cond == "CC" {
			cond = "LO"
		} else if cond == "CS" {
			cond = "HS"
		}
		return true, true, emitCondBr(cond, tgt, fall)

	case "CBZ", "CBNZ", "CBZW", "CBNZW":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects reg, label: %q", op, ins.Raw)
		}
		rv, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		ty := "i64"
		if op == "CBZW" || op == "CBNZW" {
			ty, rv = "i32", em.Trunc("i64", rv, "i32")
		}
		pred := "eq"
		if op == "CBNZ" || op == "CBNZW" {
			pred = "ne"
		}
		tgt, ok := c.resolveBranchTarget(bi, ins.Args[1])
		if !ok {
			return true, false, fmt.Errorf("arm64 %s invalid target: %q", op, ins.Raw)
		}
		fall, err := c.fallthroughBlock(bi, op, ins.Raw)
		if err != nil {
			return true, false, err
		}
		c.branchIf(em.ICmp(pred, ty, rv, "0"), tgt, fall)
		return true, true, nil

	case "TBZ", "TBNZ":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects $bit, reg, label: %q", op, ins.Raw)
		}
		rv, err := c.loadReg(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		mask := em.Bin("and", "i64", em.Bin("lshr", "i64", rv, fmt.Sprintf("%d", ins.Args[0].Imm)), "1")
		pred := "eq"
		if op == "TBNZ" {
			pred = "ne"
		}
		tgt, ok := c.resolveBranchTarget(bi, ins.Args[2])
		if !ok {
			return true, false, fmt.Errorf("arm64 %s invalid target: %q", op, ins.Raw)
		}
		fall, err := c.fallthroughBlock(bi, op, ins.Raw)
		if err != nil {
			return true, false, err
		}
		c.branchIf(em.ICmp(pred, "i64", mask, "0"), tgt, fall)
		return true, true, nil
	}
	return false, false, nil
}

func (c *arm64Ctx) castScalarValue(from asm.LLVMType, v string, to asm.LLVMType) (string, error) {
	if from == to {
		return v, nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	isSub := func(t asm.LLVMType) bool { return t == asm.I1 || t == asm.I8 || t == asm.I16 || t == asm.I32 }
	switch {
	case from == asm.I64 && isSub(to):
		return em.Trunc("i64", v, string(to)), nil
	case isSub(from) && to == asm.I64:
		return em.ZExt(string(from), v, "i64"), nil
	case from == asm.I64 && to == asm.Ptr:
		return em.IntToPtr("i64", v), nil
	case from == asm.Ptr && to == asm.I64:
		return em.PtrToInt(v, "i64"), nil
	default:
		return "", fmt.Errorf("unsupported arg type %s", to)
	}
}

func (c *arm64Ctx) castI64RegToArg(v string, to asm.LLVMType) (string, error) {
	return c.castScalarValue(asm.I64, v, to)
}

func (c *arm64Ctx) structArgFromSequentialRegs(aggTy asm.LLVMType, regCursor *int) (string, error) {
	fields, ok := asm.ParseLiteralStructFields(aggTy)
	if !ok || !asm.LiteralFieldsAllScalar(fields) {
		return "", fmt.Errorf("unsupported aggregate arg type %s", aggTy)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	agg := "undef"
	for fi, fty := range fields {
		r := asm.Reg(fmt.Sprintf("R%d", *regCursor))
		*regCursor++
		v, err := c.loadReg(r)
		if err != nil {
			return "", err
		}
		val, err := c.castI64RegToArg(v, fty)
		if err != nil {
			return "", err
		}
		agg = em.InsertValue(string(aggTy), agg, string(fty), val, fi)
	}
	return agg, nil
}

func (c *arm64Ctx) spSlotPtr(em asm.IREmitter, spVal string, off int64) string {
	// On ARM64 Go ABI0, 0(RSP) holds the saved link register, so outgoing
	// stack arguments and results begin at 8(RSP) + slot.Offset.
	addr := spVal
	if totalOff := 8 + off; totalOff != 0 {
		addr = em.Bin("add", "i64", spVal, fmt.Sprintf("%d", totalOff))
	}
	return em.IntToPtr("i64", addr)
}

func (c *arm64Ctx) callSym(symOp asm.Operand) error {
	if symOp.Kind != asm.OpSym {
		return fmt.Errorf("arm64 call expects sym operand, got %s", symOp.String())
	}
	s := strings.TrimSpace(symOp.Sym)
	if !strings.HasSuffix(s, "(SB)") {
		return fmt.Errorf("arm64 call expects (SB) symbol, got %q", s)
	}
	callee := c.resolve(strings.TrimSuffix(s, "(SB)"))
	if callee == "runtime.entersyscall" || callee == "runtime.exitsyscall" {
		return nil
	}
	csig, ok := c.sigs[callee]
	if !ok {
		csig = asm.FuncSig{Name: callee, Ret: asm.Void}
	}
	callee = asm.FuncSigSymbol(callee, csig)
	em := asm.NewIREmitter(c.b, c.newTmp)
	args := make([]string, 0, len(csig.Args))
	useStackABI0 := c.stack.Size != 0 && len(csig.ArgRegs) == 0 && len(csig.Frame.Params) > 0 && c.hasOutgoingSPArgs()
	if useStackABI0 {
		spVal, err := c.loadReg(asm.SP)
		if err != nil {
			return err
		}
		findSlot := func(idx, field int) (int64, bool) {
			for _, slot := range csig.Frame.Params {
				if slot.Index == idx && (slot.Field == field || (field < 0 && slot.Field < 0)) {
					return slot.Offset, true
				}
			}
			return 0, false
		}
		for i, argTy := range csig.Args {
			if fields, ok := asm.ParseLiteralStructFields(argTy); ok && asm.LiteralFieldsAllScalar(fields) {
				cur := "undef"
				for fi, fTy := range fields {
					slotOff, found := findSlot(i, fi)
					if !found {
						return fmt.Errorf("arm64 ABI0 call %q: missing frame slot for arg %d field %d", callee, i, fi)
					}
					fv := em.LoadAlign(string(fTy), c.spSlotPtr(em, spVal, slotOff), 1)
					cur = em.InsertValue(string(argTy), cur, string(fTy), fv, fi)
				}
				args = append(args, fmt.Sprintf("%s %s", argTy, cur))
				continue
			}
			slotOff, found := findSlot(i, -1)
			if !found {
				return fmt.Errorf("arm64 ABI0 call %q: missing frame slot for arg %d", callee, i)
			}
			args = append(args, fmt.Sprintf("%s %s", argTy, em.LoadAlign(string(argTy), c.spSlotPtr(em, spVal, slotOff), 1)))
		}
	} else {
		regCursor := 0
		for i, argTy := range csig.Args {
			if len(csig.ArgRegs) == 0 {
				if fields, ok := asm.ParseLiteralStructFields(argTy); ok && asm.LiteralFieldsAllScalar(fields) {
					agg, err := c.structArgFromSequentialRegs(argTy, &regCursor)
					if err != nil {
						return fmt.Errorf("arm64 call %q: %w", callee, err)
					}
					args = append(args, fmt.Sprintf("%s %s", argTy, agg))
					continue
				}
			}
			var r asm.Reg
			if len(csig.ArgRegs) > 0 {
				if i < len(csig.ArgRegs) {
					r = csig.ArgRegs[i]
				} else {
					r = asm.Reg(fmt.Sprintf("R%d", i))
				}
			} else {
				r = asm.Reg(fmt.Sprintf("R%d", regCursor))
				regCursor++
			}
			v, err := c.loadReg(r)
			if err != nil {
				return err
			}
			val, err := c.castI64RegToArg(v, argTy)
			if err != nil {
				return fmt.Errorf("arm64 call %q unsupported arg type %s", callee, argTy)
			}
			args = append(args, fmt.Sprintf("%s %s", argTy, val))
		}
	}
	if csig.Ret == asm.Void {
		em.CallVoid(asm.LLVMGlobal(callee), strings.Join(args, ", "))
		return nil
	}
	res := em.Call(string(csig.Ret), asm.LLVMGlobal(callee), strings.Join(args, ", "))
	if useStackABI0 && len(csig.Frame.Results) > 0 {
		spVal, err := c.loadReg(asm.SP)
		if err != nil {
			return err
		}
		if len(csig.Frame.Results) == 1 && csig.Frame.Results[0].Field < 0 {
			em.StoreAlign(string(csig.Frame.Results[0].Type), res, c.spSlotPtr(em, spVal, csig.Frame.Results[0].Offset), 1)
		} else {
			for _, rs := range csig.Frame.Results {
				val := em.ExtractValue(string(csig.Ret), res, rs.Index)
				if rs.Field >= 0 {
					val = em.ExtractValue(string(rs.Type), val, rs.Field)
				}
				em.StoreAlign(string(rs.Type), val, c.spSlotPtr(em, spVal, rs.Offset), 1)
			}
		}
	}
	if v64, err := c.castScalarValue(csig.Ret, res, asm.I64); err == nil {
		return c.storeReg(asm.Reg("R0"), v64)
	}
	fields, ok := asm.ParseLiteralStructFields(csig.Ret)
	if !ok || !asm.LiteralFieldsAllScalar(fields) {
		return fmt.Errorf("arm64 call %q unsupported return type %s", callee, csig.Ret)
	}
	for i, fieldTy := range fields {
		if i >= 8 {
			return fmt.Errorf("arm64 call %q has %d scalar return fields, maximum is 8", callee, len(fields))
		}
		value, scalar, err := arm64ValueAsI64(c, fieldTy, em.ExtractValue(string(csig.Ret), res, i))
		if err != nil {
			return err
		}
		if !scalar {
			return fmt.Errorf("arm64 call %q unsupported return field type %s", callee, fieldTy)
		}
		if err := c.storeReg(asm.Reg(fmt.Sprintf("R%d", i)), value); err != nil {
			return err
		}
	}
	return nil
}

func (c *arm64Ctx) tailCallAndRet(symOp asm.Operand) error {
	if symOp.Kind != asm.OpSym {
		return fmt.Errorf("arm64 tailcall expects sym operand, got %s", symOp.String())
	}
	s := strings.TrimSpace(symOp.Sym)
	if !strings.HasSuffix(s, "(SB)") {
		return fmt.Errorf("arm64 tailcall expects (SB) symbol, got %q", s)
	}
	callee := c.resolve(strings.TrimSuffix(s, "(SB)"))
	csig, ok := c.sigs[callee]
	if !ok {
		csig = c.sig
		csig.Name = callee
	}
	callee = asm.FuncSigSymbol(callee, csig)
	em := asm.NewIREmitter(c.b, c.newTmp)

	useLLVMArgs := len(csig.ArgRegs) == 0 && len(csig.Args) == len(c.sig.Args) && csig.Ret == c.sig.Ret
	for j := 0; useLLVMArgs && j < len(csig.Args); j++ {
		if csig.Args[j] != c.sig.Args[j] {
			useLLVMArgs = false
		}
	}
	args := make([]string, 0, len(csig.Args))
	regCursor := 0
	for i, toTy := range csig.Args {
		if useLLVMArgs {
			if i >= len(c.sig.Args) {
				return fmt.Errorf("arm64 tailcall %q: need %d args, caller has %d", callee, len(csig.Args), len(c.sig.Args))
			}
			val, err := c.castScalarValue(c.sig.Args[i], fmt.Sprintf("%%arg%d", i), toTy)
			if err != nil {
				return fmt.Errorf("arm64 tailcall %q: unsupported arg cast %s -> %s", callee, c.sig.Args[i], toTy)
			}
			args = append(args, fmt.Sprintf("%s %s", toTy, val))
			continue
		}
		if len(csig.ArgRegs) == 0 {
			if fields, ok := asm.ParseLiteralStructFields(toTy); ok && asm.LiteralFieldsAllScalar(fields) {
				agg, err := c.structArgFromSequentialRegs(toTy, &regCursor)
				if err != nil {
					return fmt.Errorf("arm64 tailcall %q: %w", callee, err)
				}
				args = append(args, fmt.Sprintf("%s %s", toTy, agg))
				continue
			}
		}
		var r asm.Reg
		if i < len(csig.ArgRegs) {
			r = csig.ArgRegs[i]
		} else {
			r = asm.Reg(fmt.Sprintf("R%d", regCursor))
			regCursor++
		}
		v, err := c.loadReg(r)
		if err != nil {
			return err
		}
		val, err := c.castI64RegToArg(v, toTy)
		if err != nil {
			return fmt.Errorf("arm64 tailcall unsupported arg type %q", toTy)
		}
		args = append(args, fmt.Sprintf("%s %s", toTy, val))
	}

	if csig.Ret == asm.Void {
		em.CallVoid(asm.LLVMGlobal(callee), strings.Join(args, ", "))
		if len(c.fpResults) > 0 {
			return c.lowerRET()
		}
		if c.sig.Ret != asm.Void {
			c.emitFuncRet(asm.LLVMZeroValue(c.sig.Ret))
			return nil
		}
		c.emitFuncRet("")
		return nil
	}
	res := em.Call(string(csig.Ret), asm.LLVMGlobal(callee), strings.Join(args, ", "))
	if c.sig.Ret == asm.Void {
		c.emitFuncRet("")
		return nil
	}
	if csig.Ret != c.sig.Ret {
		return fmt.Errorf("arm64 tailcall return mismatch: caller %s callee %s", c.sig.Ret, csig.Ret)
	}
	c.emitFuncRet(res)
	return nil
}
