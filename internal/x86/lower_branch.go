package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) lowerBranch(bi int, ii int, op asm.Op, ins asm.Instr, emitBr amd64EmitBr, emitCondBr amd64EmitCondBr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "CALL":
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("amd64 CALL expects 1 operand: %q", ins.Raw)
		}
		c.x87CWInitialized = false
		switch ins.Args[0].Kind {
		case asm.OpReg:
			addr, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			return true, false, c.callIndirectAddr(addr)
		case asm.OpMem:
			addr, err := c.addrFromMem(ins.Args[0].Mem)
			if err != nil {
				return true, false, err
			}
			return true, false, c.callIndirectAddr(em.PtrToInt(em.LoadAlign("ptr", c.ptrFromAddrI64(addr), 1), "i64"))
		case asm.OpSym:
			s := strings.TrimSpace(ins.Args[0].Sym)
			if strings.HasPrefix(s, "*") {
				addr, err := c.indirectStarTargetAddr(s)
				if err != nil {
					return true, false, err
				}
				return true, false, c.callIndirectAddr(addr)
			}
			return true, false, c.callSym(ins.Args[0])
		default:
			return true, false, fmt.Errorf("amd64 CALL expects reg or symbol(SB) target: %q", ins.Raw)
		}

	case "JMP":
		// ok
	default:
		if !isX86FlagCondJumpOp(op) {
			return false, false, nil
		}
	}
	if len(ins.Args) != 1 {
		return true, false, fmt.Errorf("amd64 %s expects 1 operand: %q", op, ins.Raw)
	}
	target, pcRel, pcOff := "", false, int64(0)
	knownBlock := func(name string) bool {
		for _, blk := range c.blocks {
			if blk.name == name {
				return true
			}
		}
		return false
	}
	switch ins.Args[0].Kind {
	case asm.OpIdent:
		target = ins.Args[0].Ident
	case asm.OpReg:
		// Labels like V1 may be tokenized as registers. Prefer block labels;
		// otherwise treat JMP reg as an indirect tail jump.
		name := string(ins.Args[0].Reg)
		if knownBlock(name) {
			target = name
			break
		}
		if op == "JMP" {
			addr, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			return true, true, c.tailCallIndirectAddrAndRet(addr)
		}
		return true, false, fmt.Errorf("amd64 %s invalid register target: %q", op, ins.Raw)
	case asm.OpSym:
		s := strings.TrimSpace(ins.Args[0].Sym)
		if op == "JMP" && strings.HasPrefix(s, "*") {
			addr, err := c.indirectStarTargetAddr(s)
			if err != nil {
				return true, false, err
			}
			return true, true, c.tailCallIndirectAddrAndRet(addr)
		}
		// Treat JMP foo(SB) as a tailcall to another TEXT (common in stdlib asm).
		if op == "JMP" && strings.HasSuffix(s, "(SB)") {
			return true, true, c.tailCallAndRet(ins.Args[0])
		}
		// Local labels sometimes appear with "<>" or (SB) suffix.
		target = strings.TrimSuffix(strings.TrimSuffix(s, "(SB)"), "<>")
	case asm.OpMem:
		// PC-relative branches like "JEQ 2(PC)" are used as a compact way to skip
		// the next instruction. Handle them by mapping the offset to our block
		// sequence (blocks are split at terminators, so the pattern works well).
		if strings.EqualFold(string(ins.Args[0].Mem.Base), "PC") {
			pcRel, pcOff = true, ins.Args[0].Mem.Off
			break
		}
		if op == "JMP" {
			addr, err := c.addrFromMem(ins.Args[0].Mem)
			if err != nil {
				return true, false, err
			}
			return true, true, c.tailCallIndirectAddrAndRet(em.PtrToInt(em.LoadAlign("ptr", c.ptrFromAddrI64(addr), 1), "i64"))
		}
		fallthrough
	case asm.OpImm:
		if op == "JMP" {
			return true, true, c.tailCallIndirectAddrAndRet(fmt.Sprintf("%d", ins.Args[0].Imm))
		}
		return true, false, fmt.Errorf("amd64 %s invalid target: %q", op, ins.Raw)
	default:
		return true, false, fmt.Errorf("amd64 %s invalid target: %q", op, ins.Raw)
	}
	if !pcRel && target == "" {
		return true, false, fmt.Errorf("amd64 %s empty target: %q", op, ins.Raw)
	}
	if pcRel {
		tgt := c.blockBase[bi] + ii + int(pcOff)
		tbi, ok := c.blockByIdx[tgt]
		if !ok || tbi < 0 || tbi >= len(c.blocks) {
			return true, false, fmt.Errorf("amd64 %s invalid PC-relative target %d(PC): %q", op, pcOff, ins.Raw)
		}
		target = c.blocks[tbi].name
	}
	if op == "JMP" {
		emitBr(target)
		return true, true, nil
	}
	if bi+1 >= len(c.blocks) {
		return true, false, fmt.Errorf("amd64 %s has no fallthrough block: %q", op, ins.Raw)
	}
	cc, okCond := x86CondSuffix(op)
	if !okCond {
		return true, false, fmt.Errorf("amd64: unsupported branch %s", op)
	}
	cond, valid := c.x86CondValue(cc)
	if !valid {
		return true, false, fmt.Errorf("amd64: unsupported branch %s", op)
	}
	return true, true, emitCondBr(cond, target, c.blocks[bi+1].name)
}

func (c *amd64Ctx) indirectStarTargetAddr(s string) (string, error) {
	inner := strings.TrimSpace(strings.TrimPrefix(s, "*"))
	if strings.HasSuffix(inner, "(SB)") {
		p, err := c.ptrFromSB(inner)
		if err != nil {
			return "", err
		}
		em := asm.NewIREmitter(c.b, c.newTmp)
		return em.PtrToInt(em.LoadAlign("ptr", p, 1), "i64"), nil
	}
	return c.loadReg(asm.Reg(strings.ToUpper(inner)))
}

func isSysV386Triple(triple string) bool {
	if isWindowsTriple(triple) {
		return false
	}
	for _, p := range strings.Split(strings.ToLower(strings.TrimSpace(triple)), "-") {
		base := strings.TrimRight(p, "0123456789.")
		switch base {
		case "linux", "freebsd", "netbsd", "openbsd", "dragonfly", "solaris", "illumos", "darwin", "android":
			return true
		}
	}
	return false
}

func (c *amd64Ctx) callIndirectAddr(addr string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	fptr := c.ptrFromAddrI64(addr)
	if c.goarch == "386" {
		if !isSysV386Triple(c.targetTriple) {
			return fmt.Errorf("%w: 386 indirect call has indeterminate calling convention for target %q", asm.ErrProbeNeedsContext, c.targetTriple)
		}
		if c.localStackSlot == "" {
			return fmt.Errorf("386 indirect call requires simulated local stack for stack arguments")
		}
		spVal, err := c.loadReg(asm.SP)
		if err != nil {
			return err
		}
		spPtr := c.ptrFromAddrI64(spVal)
		var vals [6]string
		for i := range vals {
			vals[i] = em.LoadAlign("i32", c.spOffsetPtr(em, spPtr, int64(i*4)), 1)
		}
		// SysV i386 cdecl passes arguments on the stack at 0(SP), 4(SP), ...
		// and returns a 32-bit integer in EAX.
		ret := em.Call("i32", fptr, fmt.Sprintf("i32 %s, i32 %s, i32 %s, i32 %s, i32 %s, i32 %s", vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]))
		return c.storeReg(asm.AX, em.ZExt("i32", ret, "i64"))
	}
	argRegs := [6]asm.Reg{asm.DI, asm.SI, asm.DX, asm.CX, asm.Reg("R8"), asm.Reg("R9")}
	var vals [6]string
	for i, r := range argRegs {
		vals[i] = c.loadRegOrZero(r)
	}
	// Model as a generic C-ABI style call carrying register arguments.
	ret := em.Call("i64", fptr, fmt.Sprintf("i64 %s, i64 %s, i64 %s, i64 %s, i64 %s, i64 %s", vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]))
	return c.storeReg(asm.AX, ret)
}

func (c *amd64Ctx) tailCallIndirectAddrAndRet(addr string) error {
	if err := c.callIndirectAddr(addr); err != nil {
		return err
	}
	return c.lowerRET()
}

// A signature with explicit register assignments describes required inputs.
func (c *amd64Ctx) loadCallArg(r asm.Reg, explicit bool) (string, error) {
	if explicit {
		return c.loadReg(r)
	}
	return c.loadRegOrZero(r), nil
}

func (c *amd64Ctx) castI64RegToArg(v string, to asm.LLVMType) (string, error) {
	return c.castScalarValue(asm.I64, v, to)
}

func (c *amd64Ctx) castScalarValue(from asm.LLVMType, v string, to asm.LLVMType) (string, error) {
	if from == to {
		return v, nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	isSubI64 := func(t asm.LLVMType) bool { return t == asm.I1 || t == asm.I8 || t == asm.I16 || t == asm.I32 }
	switch {
	case from == asm.I64 && isSubI64(to):
		return em.Trunc("i64", v, string(to)), nil
	case isSubI64(from) && to == asm.I64:
		return em.ZExt(string(from), v, "i64"), nil
	case from == asm.I64 && to == asm.Ptr:
		return em.IntToPtr("i64", v), nil
	case from == asm.Ptr && to == asm.I64:
		return em.PtrToInt(v, "i64"), nil
	default:
		return "", fmt.Errorf("unsupported arg type %s", to)
	}
}

func (c *amd64Ctx) structArgFromSequentialRegs(aggTy asm.LLVMType, regs []asm.Reg, regCursor *int) (string, error) {
	fields, ok := asm.ParseLiteralStructFields(aggTy)
	if !ok || !asm.LiteralFieldsAllScalar(fields) {
		return "", fmt.Errorf("unsupported aggregate arg type %s", aggTy)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	agg := "undef"
	for fi, fieldTy := range fields {
		if *regCursor >= len(regs) {
			return "", fmt.Errorf("aggregate arg %s exceeds integer argument registers", aggTy)
		}
		value := c.loadRegOrZero(regs[*regCursor])
		*regCursor = *regCursor + 1
		field, err := c.castI64RegToArg(value, fieldTy)
		if err != nil {
			return "", err
		}
		agg = em.InsertValue(string(aggTy), agg, string(fieldTy), field, fi)
	}
	return agg, nil
}

var x86GoABIRegs = []asm.Reg{asm.AX, asm.BX, asm.CX, asm.DI, asm.SI, asm.Reg("R8"), asm.Reg("R9"), asm.Reg("R10"), asm.Reg("R11")}

func (c *amd64Ctx) spOffsetPtr(em asm.IREmitter, spPtr string, off int64) string {
	if off == 0 {
		return spPtr
	}
	return em.GEP("i8", spPtr, "i64", fmt.Sprintf("%d", off))
}

func (c *amd64Ctx) callSym(symOp asm.Operand) error {
	if symOp.Kind != asm.OpSym {
		return fmt.Errorf("amd64 call expects sym operand, got %s", symOp.String())
	}
	s := strings.TrimSpace(symOp.Sym)
	if !strings.HasSuffix(s, "(SB)") {
		return fmt.Errorf("amd64 call expects (SB) symbol, got %q", s)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if base, off, ok := asm.ParseSBRef(s); ok && base != "" && off != 0 {
		p, err := c.ptrFromSB(s)
		if err != nil {
			return err
		}
		return c.callIndirectAddr(em.PtrToInt(p, "i64"))
	}
	callee := c.resolve(strings.TrimSuffix(s, "(SB)"))
	// Syscall stubs invoke runtime entersyscall/exitsyscall around SYSCALL.
	// llgo runtime does not require these scheduler hooks at this layer.
	if callee == "runtime.entersyscall" || callee == "runtime.exitsyscall" {
		return nil
	}
	csig, ok := c.sigs[callee]
	if !ok {
		return fmt.Errorf("amd64 call missing signature for %q", callee)
	}
	callee = asm.FuncSigSymbol(callee, csig)

	args := make([]string, 0, len(csig.Args))
	useStackABI0 := c.goarch == "amd64" && c.localStackSlot != "" && len(csig.ArgRegs) == 0 && (len(csig.Frame.Params) > 0 || len(csig.Frame.Results) > 0) && c.hasOutgoingSPArgs()
	if useStackABI0 {
		spVal, err := c.loadReg(asm.SP)
		if err != nil {
			return err
		}
		spPtr := em.IntToPtr("i64", spVal)
		findSlot := func(idx, field int) (int64, bool) {
			for _, slot := range csig.Frame.Params {
				if slot.Index == idx && slot.Field == field {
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
						return fmt.Errorf("amd64 ABI0 call %q: missing frame slot for arg %d field %d", callee, i, fi)
					}
					fv := em.LoadAlign(string(fTy), c.spOffsetPtr(em, spPtr, slotOff), 1)
					cur = em.InsertValue(string(argTy), cur, string(fTy), fv, fi)
				}
				args = append(args, fmt.Sprintf("%s %s", argTy, cur))
				continue
			}
			slotOff, found := findSlot(i, -1)
			if !found {
				for _, slot := range csig.Frame.Params {
					if slot.Index == i && slot.Field < 0 {
						slotOff, found = slot.Offset, true
						break
					}
				}
			}
			if !found {
				return fmt.Errorf("amd64 ABI0 call %q: missing frame slot for arg %d", callee, i)
			}
			args = append(args, fmt.Sprintf("%s %s", argTy, em.LoadAlign(string(argTy), c.spOffsetPtr(em, spPtr, slotOff), 1)))
		}
	} else {
		regCursor := 0
		for i, argTy := range csig.Args {
			if len(csig.ArgRegs) == 0 {
				if fields, ok := asm.ParseLiteralStructFields(argTy); ok && asm.LiteralFieldsAllScalar(fields) {
					agg, err := c.structArgFromSequentialRegs(argTy, x86GoABIRegs, &regCursor)
					if err != nil {
						return fmt.Errorf("amd64 call %q: %w", callee, err)
					}
					args = append(args, fmt.Sprintf("%s %s", argTy, agg))
					continue
				}
			}
			var r asm.Reg
			if len(csig.ArgRegs) > 0 {
				if i >= len(csig.ArgRegs) {
					return fmt.Errorf("amd64 call: missing arg reg for %q arg %d", callee, i)
				}
				r = csig.ArgRegs[i]
			} else {
				if regCursor >= len(x86GoABIRegs) {
					return fmt.Errorf("amd64 call: missing arg reg for %q arg %d", callee, i)
				}
				r = x86GoABIRegs[regCursor]
				regCursor++
			}
			v, err := c.loadCallArg(r, len(csig.ArgRegs) != 0)
			if err != nil {
				return fmt.Errorf("amd64 call %q: %w", callee, err)
			}
			value, err := c.castI64RegToArg(v, argTy)
			if err != nil {
				return fmt.Errorf("amd64 call unsupported arg type %q", argTy)
			}
			args = append(args, fmt.Sprintf("%s %s", argTy, value))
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
		spPtr := em.IntToPtr("i64", spVal)
		storeToSP := func(off int64, ty asm.LLVMType, val string) {
			p := c.spOffsetPtr(em, spPtr, off)
			if ty == asm.I1 {
				em.StoreAlign("i8", em.ZExt("i1", val, "i8"), p, 1)
				return
			}
			em.StoreAlign(string(ty), val, p, 1)
		}
		if len(csig.Frame.Results) == 1 && !strings.HasPrefix(strings.TrimSpace(string(csig.Ret)), "{") {
			storeToSP(csig.Frame.Results[0].Offset, csig.Frame.Results[0].Type, res)
			return nil
		}
		multiReturn := false
		for _, rs := range csig.Frame.Results {
			if rs.Index > 0 {
				multiReturn = true
				break
			}
		}
		for _, rs := range csig.Frame.Results {
			var idxPath []string
			if multiReturn {
				idxPath = append(idxPath, fmt.Sprintf("%d", rs.Index))
			}
			if len(rs.Fields) > 0 {
				for _, fi := range rs.Fields {
					idxPath = append(idxPath, fmt.Sprintf("%d", fi))
				}
			} else if rs.Field >= 0 {
				idxPath = append(idxPath, fmt.Sprintf("%d", rs.Field))
			} else if !multiReturn {
				idxPath = append(idxPath, fmt.Sprintf("%d", rs.Index))
			}
			ex := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractvalue %s %s, %s\n", ex, csig.Ret, res, strings.Join(idxPath, ", "))
			storeToSP(rs.Offset, rs.Type, "%"+ex)
		}
		return nil
	}
	if v64, err := c.castScalarValue(csig.Ret, res, asm.I64); err == nil {
		return c.storeReg(asm.AX, v64)
	}
	fields, ok := asm.ParseLiteralStructFields(csig.Ret)
	if !ok || !asm.LiteralFieldsAllScalar(fields) {
		return fmt.Errorf("amd64 call %q unsupported return type %s", callee, csig.Ret)
	}
	if len(fields) > len(x86GoABIRegs) {
		return fmt.Errorf("amd64 call %q has %d scalar return fields, maximum is %d", callee, len(fields), len(x86GoABIRegs))
	}
	for i, fieldTy := range fields {
		extracted := em.ExtractValue(string(csig.Ret), res, i)
		value, scalar, err := amd64ValueAsI64(c, fieldTy, extracted)
		if err != nil {
			return err
		}
		if !scalar {
			return fmt.Errorf("amd64 call %q unsupported return field type %s", callee, fieldTy)
		}
		if err := c.storeReg(x86GoABIRegs[i], value); err != nil {
			return err
		}
	}
	return nil
}

func (c *amd64Ctx) tailCallAndRet(symOp asm.Operand) error {
	if symOp.Kind != asm.OpSym {
		return fmt.Errorf("amd64 tailcall expects sym operand, got %s", symOp.String())
	}
	s := strings.TrimSpace(symOp.Sym)
	if !strings.HasSuffix(s, "(SB)") {
		return fmt.Errorf("amd64 tailcall expects (SB) symbol, got %q", s)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if base, off, ok := asm.ParseSBRef(s); ok && base != "" && off != 0 {
		p, err := c.ptrFromSB(s)
		if err != nil {
			return err
		}
		return c.tailCallIndirectAddrAndRet(em.PtrToInt(p, "i64"))
	}
	callee := c.resolve(strings.TrimSuffix(s, "(SB)"))
	csig, ok := c.sigs[callee]
	if !ok {
		csig = c.sig
		csig.Name = callee
	}
	callee = asm.FuncSigSymbol(callee, csig)

	useLLVMArgs := len(csig.ArgRegs) == 0 && len(csig.Args) == len(c.sig.Args) && csig.Ret == c.sig.Ret
	for j := 0; useLLVMArgs && j < len(csig.Args); j++ {
		if csig.Args[j] != c.sig.Args[j] {
			useLLVMArgs = false
		}
	}
	sysV := []asm.Reg{asm.DI, asm.SI, asm.DX, asm.CX, asm.Reg("R8"), asm.Reg("R9")}
	args := make([]string, 0, len(csig.Args))
	for i, toTy := range csig.Args {
		if useLLVMArgs {
			if i >= len(c.sig.Args) {
				return fmt.Errorf("amd64 tailcall %q: need %d args, caller has %d", callee, len(csig.Args), len(c.sig.Args))
			}
			val, err := c.castScalarValue(c.sig.Args[i], fmt.Sprintf("%%arg%d", i), toTy)
			if err != nil {
				return fmt.Errorf("amd64 tailcall %q: unsupported arg cast %s -> %s", callee, c.sig.Args[i], toTy)
			}
			args = append(args, fmt.Sprintf("%s %s", toTy, val))
			continue
		}
		var r asm.Reg
		if i < len(csig.ArgRegs) {
			r = csig.ArgRegs[i]
		} else if i < len(sysV) {
			r = sysV[i]
		} else {
			return fmt.Errorf("amd64 tailcall: missing arg reg for %q arg %d", callee, i)
		}
		v, err := c.loadCallArg(r, i < len(csig.ArgRegs))
		if err != nil {
			return fmt.Errorf("amd64 tailcall %q: %w", callee, err)
		}
		val, err := c.castI64RegToArg(v, toTy)
		if err != nil {
			return fmt.Errorf("amd64 tailcall unsupported arg type %q", toTy)
		}
		args = append(args, fmt.Sprintf("%s %s", toTy, val))
	}

	if csig.Ret == asm.Void {
		em.CallVoid(asm.LLVMGlobal(callee), strings.Join(args, ", "))
		if len(c.fpResults) > 0 {
			return c.lowerRET()
		}
		if c.sig.Ret == asm.Void {
			c.b.WriteString("  ret void\n")
			return nil
		}
		return fmt.Errorf("amd64 tailcall to %q returns void but caller expects %s", callee, c.sig.Ret)
	}

	res := em.Call(string(csig.Ret), asm.LLVMGlobal(callee), strings.Join(args, ", "))
	if c.sig.Ret == asm.Void {
		c.b.WriteString("  ret void\n")
		return nil
	}
	retVal, err := c.castScalarValue(csig.Ret, res, c.sig.Ret)
	if err != nil {
		return fmt.Errorf("amd64 tailcall return type mismatch for %q: caller %s, callee %s", callee, c.sig.Ret, csig.Ret)
	}
	fmt.Fprintf(c.b, "  ret %s %s\n", c.sig.Ret, retVal)
	return nil
}
