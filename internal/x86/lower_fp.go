package x86

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) lowerFP(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	if raw := string(op); strings.Contains(raw, ".") {
		if i := strings.IndexByte(raw, '.'); i >= 0 {
			op = asm.Op(raw[:i])
		}
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "MOVAPD", "ANDPD", "ANDNPD", "ORPD", "XORPS":
		if op == "MOVAPD" && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpReg && (ins.Args[1].Kind == asm.OpMem || ins.Args[1].Kind == asm.OpSym) {
			if _, ok := amd64ParseXReg(ins.Args[0].Reg); ok {
				v, err := c.loadX(ins.Args[0].Reg)
				if err != nil {
					return true, false, err
				}
				p, ptrType, err := c.resolveMemPtr(ins.Args[1])
				if err != nil {
					return true, false, err
				}
				fmt.Fprintf(c.b, "  store <16 x i8> %s, %s %s, align 1\n", v, ptrType, p)
				return true, false, nil
			}
		}
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects src, Xdst: %q", op, ins.Raw)
		}
		if _, ok := amd64ParseXReg(ins.Args[1].Reg); !ok {
			return false, false, nil
		}
		dst := ins.Args[1].Reg
		srcv, err := c.loadXVecOperand(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		if op == "MOVAPD" {
			return true, false, c.storeX(dst, srcv)
		}
		dstv, err := c.loadX(dst)
		if err != nil {
			return true, false, err
		}
		var out string
		switch op {
		case "ANDPD":
			out = em.Bin("and", "<16 x i8>", dstv, srcv)
		case "ORPD":
			out = em.Bin("or", "<16 x i8>", dstv, srcv)
		case "XORPS":
			out = em.Bin("xor", "<16 x i8>", dstv, srcv)
		case "ANDNPD":
			out = em.Bin("and", "<16 x i8>", em.Bin("xor", "<16 x i8>", dstv, llvmAllOnesI8Vec(16)), srcv)
		}
		return true, false, c.storeX(dst, out)

	case "MOVSD":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("amd64 MOVSD expects src, dst: %q", ins.Raw)
		}
		v, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		switch ins.Args[1].Kind {
		case asm.OpReg:
			if _, ok := amd64ParseXReg(ins.Args[1].Reg); !ok {
				return true, false, fmt.Errorf("amd64 MOVSD expects X-reg destination: %q", ins.Raw)
			}
			return true, false, c.storeXLowF64(ins.Args[1].Reg, v)
		case asm.OpFP:
			return true, false, c.storeFPResult(ins.Args[1].FPOffset, asm.LLVMType("double"), v)
		case asm.OpMem:
			addr, err := c.addrFromMem(ins.Args[1].Mem)
			if err != nil {
				return true, false, err
			}
			em.StoreAlign("double", v, c.ptrFromAddrI64(addr), 1)
			return true, false, nil
		case asm.OpSym:
			p, err := c.ptrFromSB(ins.Args[1].Sym)
			if err != nil {
				return true, false, err
			}
			em.StoreAlign("double", v, p, 1)
			return true, false, nil
		default:
			return true, false, fmt.Errorf("amd64 MOVSD unsupported destination: %q", ins.Raw)
		}

	case "ADDSD", "SUBSD", "MULSD", "DIVSD", "MAXSD", "MINSD":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects src, Xdst: %q", op, ins.Raw)
		}
		if _, ok := amd64ParseXReg(ins.Args[1].Reg); !ok {
			return false, false, nil
		}
		src, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		dst, err := c.loadXLowF64(ins.Args[1].Reg)
		if err != nil {
			return true, false, err
		}
		var out string
		switch op {
		case "ADDSD", "SUBSD", "MULSD", "DIVSD":
			llvmOp := map[asm.Op]string{"ADDSD": "fadd", "SUBSD": "fsub", "MULSD": "fmul", "DIVSD": "fdiv"}[op]
			out = em.Bin(llvmOp, "double", dst, src)
		case "MAXSD":
			out = em.Select(em.FCmp("ogt", "double", dst, src), "double", dst, src)
		case "MINSD":
			out = em.Select(em.FCmp("olt", "double", dst, src), "double", dst, src)
		}
		return true, false, c.storeXLowF64(ins.Args[1].Reg, out)

	case "SQRTSD":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 SQRTSD expects src, Xdst: %q", ins.Raw)
		}
		if _, ok := amd64ParseXReg(ins.Args[1].Reg); !ok {
			return false, false, nil
		}
		src, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeXLowF64(ins.Args[1].Reg, em.Call("double", "@llvm.sqrt.f64", "double "+src))

	case "COMISD":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("amd64 COMISD expects src, dst: %q", ins.Raw)
		}
		src, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		dst, err := c.evalF64(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		em.Store("i1", em.FCmp("ueq", "double", dst, src), c.flagsZSlot)
		em.Store("i1", em.FCmp("ult", "double", dst, src), c.flagsCFSlot)
		em.Store("i1", em.FCmp("uno", "double", dst, src), c.flagsPFSlot)
		em.Store("i1", "false", c.flagsOFSlot)
		em.Store("i1", "false", c.flagsSltSlot)
		c.clearAuxCarryFlag()
		return true, false, nil

	case "CMPSD", "CMPSS", "CMPPS", "CMPPD":
		if len(ins.Args) != 3 {
			return true, false, fmt.Errorf("amd64 %s expects 3 operands: %q", op, ins.Raw)
		}
		var srcOp, dstOp, immOp asm.Operand
		if ins.Args[1].Kind == asm.OpReg && isAMD64XReg(ins.Args[1].Reg) {
			srcOp, dstOp, immOp = ins.Args[0], ins.Args[1], ins.Args[2]
		} else if ins.Args[2].Kind == asm.OpReg && isAMD64XReg(ins.Args[2].Reg) {
			immOp, srcOp, dstOp = ins.Args[0], ins.Args[1], ins.Args[2]
		} else if ins.Args[1].Kind == asm.OpReg {
			return false, false, nil
		} else {
			return true, false, fmt.Errorf("amd64 %s expects src, Xdst, $imm: %q", op, ins.Raw)
		}
		pred := int64(0)
		switch immOp.Kind {
		case asm.OpImm:
			pred = immOp.Imm
		case asm.OpSym:
			n, err := strconv.ParseInt(strings.TrimSpace(immOp.Sym), 0, 64)
			if err != nil {
				return true, false, fmt.Errorf("amd64 %s invalid imm %q: %q", op, immOp.Sym, ins.Raw)
			}
			pred = n
		default:
			return true, false, fmt.Errorf("amd64 %s expects immediate predicate: %q", op, ins.Raw)
		}
		fcmpPred := [8]string{"oeq", "olt", "ole", "uno", "une", "uge", "ugt", "ord"}[pred&7]
		switch op {
		case "CMPSD":
			src, err := c.evalF64(srcOp)
			if err != nil {
				return true, false, err
			}
			dst, err := c.loadXLowF64(dstOp.Reg)
			if err != nil {
				return true, false, err
			}
			return true, false, c.storeXLowI64(dstOp.Reg, em.Select(em.FCmp(fcmpPred, "double", dst, src), "i64", "-1", "0"))
		case "CMPSS":
			src, err := c.evalF32(srcOp)
			if err != nil {
				return true, false, err
			}
			dst, err := c.loadXLowF32(dstOp.Reg)
			if err != nil {
				return true, false, err
			}
			mask := em.Select(em.FCmp(fcmpPred, "float", dst, src), "i32", "-1", "0")
			return true, false, c.storeXLowF32(dstOp.Reg, em.Bitcast("i32", mask, "float"))
		case "CMPPS", "CMPPD":
			srcRaw, err := c.loadXVecOperand(srcOp)
			if err != nil {
				return true, false, err
			}
			dstRaw, err := c.loadX(dstOp.Reg)
			if err != nil {
				return true, false, err
			}
			lanes, fpTy, intTy := 4, "<4 x float>", "<4 x i32>"
			if op == "CMPPD" {
				lanes, fpTy, intTy = 2, "<2 x double>", "<2 x i64>"
			}
			cmp := em.FCmp(fcmpPred, fpTy, em.Bitcast("<16 x i8>", dstRaw, fpTy), em.Bitcast("<16 x i8>", srcRaw, fpTy))
			sx := em.SExt(fmt.Sprintf("<%d x i1>", lanes), cmp, intTy)
			return true, false, c.storeX(dstOp.Reg, em.Bitcast(intTy, sx, "<16 x i8>"))
		}

	case "CVTTSD2SQ", "CVTSD2SL":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects src, dstReg: %q", op, ins.Raw)
		}
		src, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		if op == "CVTTSD2SQ" {
			return true, false, c.storeReg(ins.Args[1].Reg, em.Cast("fptosi", "double", src, "i64"))
		}
		round := em.Call("double", "@llvm.rint.f64", "double "+src)
		return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt("i32", em.Cast("fptosi", "double", round, "i32"), "i64"))

	case "CVTSQ2SD", "CVTSL2SD":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects src, Xdst: %q", op, ins.Raw)
		}
		if _, ok := amd64ParseXReg(ins.Args[1].Reg); !ok {
			return false, false, nil
		}
		src, err := c.evalI64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		if op == "CVTSQ2SD" {
			return true, false, c.storeXLowF64(ins.Args[1].Reg, em.Cast("sitofp", "i64", src, "double"))
		}
		return true, false, c.storeXLowF64(ins.Args[1].Reg, em.Cast("sitofp", "i32", em.Trunc("i64", src, "i32"), "double"))

	case "VADDSD":
		if len(ins.Args) != 3 {
			return false, false, nil
		}
		if ins.Args[2].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 VADDSD expects src1, src2, Xdst: %q", ins.Raw)
		}
		if _, ok := amd64ParseXReg(ins.Args[2].Reg); !ok {
			return false, false, nil
		}
		s1, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		s2, err := c.evalF64(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeXLowF64(ins.Args[2].Reg, em.Bin("fadd", "double", s2, s1))

	case "VFMADD213SD", "VFNMADD231SD":
		args, kreg, hasMask := x86StripEVEXMask(ins.Args)
		zeroMask := strings.Contains(strings.ToUpper(string(ins.Op)), ".Z")
		if len(args) != 3 || args[2].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects src1, src2, Xdst: %q", op, ins.Raw)
		}
		if _, ok := amd64ParseXReg(args[2].Reg); !ok {
			return false, false, nil
		}
		s1, err := c.x86EvalScalarFPMasked(args[0], 64, kreg, hasMask)
		if err != nil {
			return true, false, err
		}
		s2, err := c.x86EvalScalarFPMasked(args[1], 64, kreg, hasMask)
		if err != nil {
			return true, false, err
		}
		dst, err := c.loadXLowF64(args[2].Reg)
		if err != nil {
			return true, false, err
		}
		var out string
		if op == "VFMADD213SD" {
			out = em.Bin("fadd", "double", em.Bin("fmul", "double", dst, s2), s1)
		} else {
			out = em.Bin("fadd", "double", em.Unary("fneg", "double", em.Bin("fmul", "double", s1, s2)), dst)
		}
		if hasMask {
			kv, err := c.loadK(kreg)
			if err != nil {
				return true, false, err
			}
			fb := dst
			if zeroMask {
				fb = "0.0"
			}
			out = em.Select(em.Trunc("i64", kv, "i1"), "double", out, fb)
		}
		return true, false, c.storeXLowF64(args[2].Reg, out)
	}
	return false, false, nil
}

func (c *amd64Ctx) loadVecOperand(op asm.Operand, bytes int) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	vecTy := fmt.Sprintf("<%d x i8>", bytes)
	switch op.Kind {
	case asm.OpReg:
		switch bytes {
		case 16:
			if _, ok := amd64ParseXReg(op.Reg); !ok {
				return "", fmt.Errorf("amd64: expected X register operand, got %s", op.String())
			}
			return c.loadX(op.Reg)
		case 32:
			if _, ok := amd64ParseYReg(op.Reg); !ok {
				return "", fmt.Errorf("amd64: expected Y register operand, got %s", op.String())
			}
			return c.loadY(op.Reg)
		case 64:
			if _, ok := amd64ParseZReg(op.Reg); !ok {
				return "", fmt.Errorf("amd64: expected Z register operand, got %s", op.String())
			}
			return c.loadZ(op.Reg)
		}
	case asm.OpMem:
		addr, err := c.addrFromMem(op.Mem)
		if err != nil {
			return "", err
		}
		return em.LoadAlign(vecTy, c.ptrFromAddrI64(addr), 1), nil
	case asm.OpSym:
		p, err := c.ptrFromSB(op.Sym)
		if err != nil {
			return "", err
		}
		return em.LoadAlign(vecTy, p, 1), nil
	case asm.OpFP:
		return c.loadFPVec(op.FPOffset, bytes)
	}
	return "", fmt.Errorf("amd64: unsupported %d-byte vector operand %s", bytes, op.String())
}

func (c *amd64Ctx) loadXVecOperand(op asm.Operand) (string, error) { return c.loadVecOperand(op, 16) }
func (c *amd64Ctx) loadYVecOperand(op asm.Operand) (string, error) { return c.loadVecOperand(op, 32) }
func (c *amd64Ctx) loadZVecOperand(op asm.Operand) (string, error) { return c.loadVecOperand(op, 64) }

func (c *amd64Ctx) loadXLowI64(r asm.Reg) (string, error) {
	xv, err := c.loadX(r)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", xv, "<2 x i64>"), "i32", "0"), nil
}

func (c *amd64Ctx) loadXLowF64(r asm.Reg) (string, error) {
	lo, err := c.loadXLowI64(r)
	if err != nil {
		return "", err
	}
	return asm.NewIREmitter(c.b, c.newTmp).Bitcast("i64", lo, "double"), nil
}

func (c *amd64Ctx) storeXLowI64(r asm.Reg, low string) error {
	cur, err := c.loadX(r)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	cur2 := em.Bitcast("<16 x i8>", cur, "<2 x i64>")
	hi := em.ExtractElem("<2 x i64>", cur2, "i32", "1")
	v := em.InsertElem("<2 x i64>", em.InsertElem("<2 x i64>", "undef", "i64", low, "i32", "0"), "i64", hi, "i32", "1")
	return c.storeX(r, em.Bitcast("<2 x i64>", v, "<16 x i8>"))
}

func (c *amd64Ctx) storeXLowF64(r asm.Reg, v string) error {
	return c.storeXLowI64(r, asm.NewIREmitter(c.b, c.newTmp).Bitcast("double", v, "i64"))
}

func (c *amd64Ctx) evalF64(op asm.Operand) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op.Kind {
	case asm.OpReg:
		if _, ok := amd64ParseXReg(op.Reg); !ok {
			return "", fmt.Errorf("amd64: expected X register for f64 operand, got %s", op.String())
		}
		return c.loadXLowF64(op.Reg)
	case asm.OpImm:
		return em.Bitcast("i64", fmt.Sprintf("%d", op.Imm), "double"), nil
	case asm.OpFP:
		return c.evalFPToF64(op.FPOffset)
	case asm.OpMem:
		p, ptrType, err := c.ptrFromMem(op.Mem)
		if err != nil {
			return "", err
		}
		return em.LoadAddrAlign("double", ptrType, p, 1), nil
	case asm.OpSym:
		if fv, ok := x86ParseDollarFloat(op.Sym); ok {
			return asm.FormatLLVMFloat64Literal(fv), nil
		}
		p, err := c.ptrFromSB(op.Sym)
		if err != nil {
			return "", err
		}
		return em.LoadAlign("double", p, 1), nil
	default:
		return "", fmt.Errorf("amd64: unsupported f64 operand %s", op.String())
	}
}

func (c *amd64Ctx) evalFPToF64(off int64) (string, error) {
	slot, ok := c.fpParam(off)
	if !ok {
		return "", fmt.Errorf("unsupported FP read slot for f64: +%d(FP)", off)
	}
	idx := slot.Index
	if idx < 0 || idx >= len(c.sig.Args) {
		return "", fmt.Errorf("FP read slot for f64: invalid arg index %d at +%d(FP)", idx, off)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	arg, ty := fmt.Sprintf("%%arg%d", idx), slot.Type
	if c.classicFrame != "" {
		arg = em.LoadAlign(string(ty), c.classicFramePtr(off), 1)
	} else if len(slot.Fields) > 0 || slot.Field >= 0 {
		arg = c.extractFrameSlotArg(c.sig.Args[idx], arg, slot)
	}
	switch ty {
	case asm.LLVMType("double"):
		return arg, nil
	case asm.I64:
		return em.Bitcast("i64", arg, "double"), nil
	default:
		return "", fmt.Errorf("FP read unsupported type %q for f64 at +%d(FP)", ty, off)
	}
}
