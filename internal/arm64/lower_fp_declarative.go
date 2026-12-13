package arm64

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func arm64SD(prefix string, base asm.OpSpec) []asm.OpSpec {
	sSpec, dSpec := base, base
	sSpec.Op, sSpec.Width, sSpec.Float = asm.Op(prefix+"S"), 32, true
	dSpec.Op, dSpec.Width, dSpec.Float = asm.Op(prefix+"D"), 64, true
	if sSpec.Effect == asm.EffectNone {
		sSpec.Effect, dSpec.Effect = asm.EffectWriteOnly, asm.EffectWriteOnly
	}
	return []asm.OpSpec{sSpec, dSpec}
}

var arm64DeclarativeFPSpecs = asm.MergeOpSpecs(
	// Binary FP (S + D)
	arm64SD("FADD", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fadd"}),
	arm64SD("FSUB", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fsub"}),
	arm64SD("FMUL", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fmul"}),
	arm64SD("FDIV", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fdiv"}),
	arm64SD("FNMUL", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fnmul"}),
	arm64SD("FMAXNM", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "maxnum"}),
	arm64SD("FMINNM", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "minnum"}),
	// Unary FP & rounding (S + D)
	arm64SD("FABS", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fabs"}),
	arm64SD("FNEG", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fneg"}),
	arm64SD("FSQRT", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "sqrt"}),
	arm64SD("FRINTA", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "round"}),
	arm64SD("FRINTI", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "nearbyint"}),
	arm64SD("FRINTM", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "floor"}),
	arm64SD("FRINTN", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "roundeven"}),
	arm64SD("FRINTP", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "ceil"}),
	arm64SD("FRINTX", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "rint"}),
	arm64SD("FRINTZ", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "trunc"}),
	// 4-operand FMA (S + D)
	arm64SD("FMADD", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fmadd"}),
	arm64SD("FMSUB", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fmsub"}),
	arm64SD("FNMADD", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fnmadd"}),
	arm64SD("FNMSUB", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fnmsub"}),
	// Compares, conditional compares, selects, moves & pairs (S + D)
	arm64SD("FCMP", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "fcmp"}),
	arm64SD("FCMPE", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "fcmp"}),
	arm64SD("FCCMP", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadOnly, Flags: asm.FlagsReadWrite, LLVMOp: "fccmp"}),
	arm64SD("FCCMPE", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadOnly, Flags: asm.FlagsReadWrite, LLVMOp: "fccmp"}),
	arm64SD("FCSEL", asm.OpSpec{Family: asm.FamilyFP, Flags: asm.FlagsRead, LLVMOp: "fcsel"}),
	arm64SD("FMOV", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fmov"}),
	arm64SD("FLDP", asm.OpSpec{Family: asm.FamilyFP, LLVMOp: "fldp"}),
	arm64SD("FSTP", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectReadOnly, LLVMOp: "fstp"}),
	// Float <-> Int conversions
	[]asm.OpSpec{
		{Op: "FMAXS", Family: asm.FamilyFP, Width: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "maximum"},
		{Op: "FMINS", Family: asm.FamilyFP, Width: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "minimum"},
		{Op: "FMAXD", Family: asm.FamilyFP, Width: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "maximum"},
		{Op: "FMIND", Family: asm.FamilyFP, Width: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "minimum"},
		{Op: "FCVTZSS", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "FCVTZSSW", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "FCVTZSD", Family: asm.FamilyFP, Width: 64, SrcWidth: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "FCVTZSDW", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "FCVTZUS", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "FCVTZUSW", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "FCVTZUD", Family: asm.FamilyFP, Width: 64, SrcWidth: 64, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "FCVTZUDW", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "SCVTFS", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "SCVTFD", Family: asm.FamilyFP, Width: 64, SrcWidth: 64, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "SCVTFWS", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "SCVTFWD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "UCVTFS", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "UCVTFD", Family: asm.FamilyFP, Width: 64, SrcWidth: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "UCVTFWS", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
		{Op: "UCVTFWD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "i2f"},
	},
)

var arm64FPTable = asm.NewOpTable(arm64DeclarativeFPSpecs)

func (c *arm64Ctx) evalF32(op asm.Operand) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op.Kind {
	case asm.OpReg:
		var bits string
		var err error
		if strings.Contains(string(op.Reg), "[") {
			bits, err = c.arm64ExtractVecLaneI64(op.Reg, 32)
		} else {
			bits, err = c.loadReg(op.Reg)
		}
		if err != nil {
			return "", err
		}
		return em.Bitcast("i32", em.Trunc("i64", bits, "i32"), "float"), nil
	case asm.OpImm:
		return asm.FormatLLVMFloat64Literal(float64(float32(op.Imm))), nil
	case asm.OpSym:
		if fv, ok := arm64ParseDollarFloatFlex(op.Sym); ok {
			return asm.FormatLLVMFloat64Literal(float64(float32(fv))), nil
		}
		if iv, ok := arm64ParseDollarInt64(op.Sym); ok {
			return asm.FormatLLVMFloat64Literal(float64(float32(iv))), nil
		}
		return "", fmt.Errorf("arm64: unsupported f32 immediate %q", op.String())
	case asm.OpFP:
		v64, err := c.evalF64(op)
		if err != nil {
			return "", err
		}
		return em.Cast("fptrunc", "double", v64, "float"), nil
	default:
		return "", fmt.Errorf("arm64: unsupported f32 operand %s", op.String())
	}
}

func (c *arm64Ctx) storeF32(dst asm.Operand, v string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ext := em.ZExt("i32", em.Bitcast("float", v, "i32"), "i64")
	switch dst.Kind {
	case asm.OpReg:
		return c.storeReg(dst.Reg, ext)
	case asm.OpFP:
		return c.storeFPNarrow(dst.FPOffset, 32, ext)
	default:
		return fmt.Errorf("arm64: unsupported f32 dst operand %s", dst.String())
	}
}

func arm64ParseDollarFloatFlex(sym string) (float64, bool) {
	if !strings.HasPrefix(sym, "$") {
		return 0, false
	}
	s := strings.TrimSpace(strings.TrimPrefix(sym, "$"))
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && len(s) >= 2 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" || strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") || !strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil
}

func (c *arm64Ctx) evalFP(op asm.Operand, width uint16) (string, error) {
	if width == 32 {
		return c.evalF32(op)
	}
	if op.Kind == asm.OpSym {
		if fv, ok := arm64ParseDollarFloatFlex(op.Sym); ok {
			return asm.FormatLLVMFloat64Literal(fv), nil
		}
	}
	return c.evalF64(op)
}

func (c *arm64Ctx) storeFP(dst asm.Operand, v string, width uint16) error {
	if width == 32 {
		return c.storeF32(dst, v)
	}
	return c.storeF64(dst, v)
}

func (c *arm64Ctx) emitARM64FCmpNZCV(em asm.IREmitter, ty, dst, src string) (n, z, cf, v string) {
	eq, lt, gt, uno := em.FCmp("oeq", ty, dst, src), em.FCmp("olt", ty, dst, src), em.FCmp("ogt", ty, dst, src), em.FCmp("uno", ty, dst, src)
	return lt, eq, em.Bin("or", "i1", em.Bin("or", "i1", gt, eq), uno), uno
}

func (c *arm64Ctx) lowerFPDeclarative(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := arm64FPTable.Lookup(op)
	if !found {
		return false, false, nil
	}
	em, ty, suf := asm.NewIREmitter(c.b, c.newTmp), "double", "f64"
	if spec.Width == 32 {
		ty, suf = "float", "f32"
	}
	switch spec.LLVMOp {
	case "fadd", "fsub", "fmul", "fdiv", "fnmul", "maximum", "minimum", "maxnum", "minnum":
		if len(ins.Args) != 2 && len(ins.Args) != 3 {
			return true, false, fmt.Errorf("arm64 %s expects 2 or 3 operands: %q", op, ins.Raw)
		}
		src, err := c.evalFP(ins.Args[0], spec.Width)
		if err != nil {
			return true, false, err
		}
		dstOp := ins.Args[len(ins.Args)-1]
		lhs, err := c.evalFP(ins.Args[1], spec.Width)
		if err != nil {
			return true, false, err
		}
		var out string
		switch spec.LLVMOp {
		case "fnmul":
			m := em.Bin("fmul", ty, lhs, src)
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = fneg %s %s\n", t, ty, m)
			out = "%" + t
		case "maximum", "minimum", "maxnum", "minnum":
			out = em.Call(ty, fmt.Sprintf("@llvm.%s.%s", spec.LLVMOp, suf), fmt.Sprintf("%s %s, %s %s", ty, lhs, ty, src))
		default:
			out = em.Bin(spec.LLVMOp, ty, lhs, src)
		}
		return true, false, c.storeFP(dstOp, out, spec.Width)

	case "fabs", "fneg", "sqrt", "round", "nearbyint", "floor", "roundeven", "ceil", "rint", "trunc":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects 2 operands: %q", op, ins.Raw)
		}
		src, err := c.evalFP(ins.Args[0], spec.Width)
		if err != nil {
			return true, false, err
		}
		var out string
		if spec.LLVMOp == "fneg" {
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = fneg %s %s\n", t, ty, src)
			out = "%" + t
		} else {
			out = em.Call(ty, fmt.Sprintf("@llvm.%s.%s", spec.LLVMOp, suf), fmt.Sprintf("%s %s", ty, src))
		}
		return true, false, c.storeFP(ins.Args[1], out, spec.Width)

	case "fmadd", "fmsub", "fnmadd", "fnmsub":
		if len(ins.Args) != 4 {
			return true, false, fmt.Errorf("arm64 %s expects 4 operands: %q", op, ins.Raw)
		}
		a, err := c.evalFP(ins.Args[0], spec.Width)
		if err != nil {
			return true, false, err
		}
		b, err := c.evalFP(ins.Args[1], spec.Width)
		if err != nil {
			return true, false, err
		}
		cv, err := c.evalFP(ins.Args[2], spec.Width)
		if err != nil {
			return true, false, err
		}
		fneg := func(v string) string {
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = fneg %s %s\n", t, ty, v)
			return "%" + t
		}
		if spec.LLVMOp == "fmsub" || spec.LLVMOp == "fnmadd" {
			a = fneg(a)
		}
		if spec.LLVMOp == "fnmadd" || spec.LLVMOp == "fnmsub" {
			b = fneg(b)
		}
		out := em.Call(ty, "@llvm.fma."+suf, fmt.Sprintf("%s %s, %s %s, %s %s", ty, a, ty, cv, ty, b))
		return true, false, c.storeFP(ins.Args[3], out, spec.Width)

	case "fcmp":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects 2 operands: %q", op, ins.Raw)
		}
		src, err := c.evalFP(ins.Args[0], spec.Width)
		if err != nil {
			return true, false, err
		}
		dst, err := c.evalFP(ins.Args[1], spec.Width)
		if err != nil {
			return true, false, err
		}
		n, z, cf, v := c.emitARM64FCmpNZCV(em, ty, dst, src)
		c.storeFlag(c.flagsNSlot, n)
		c.storeFlag(c.flagsZSlot, z)
		c.storeFlag(c.flagsCSlot, cf)
		c.storeFlag(c.flagsVSlot, v)
		c.flagsDefined = flagAll
		return true, false, nil

	case "fccmp":
		if len(ins.Args) != 4 || ins.Args[3].Kind != asm.OpImm {
			return true, false, fmt.Errorf("arm64 %s expects cond, src1, src2, $nzcv: %q", op, ins.Raw)
		}
		cond, ok := arm64ConditionOperand(ins.Args[0])
		if !ok {
			return true, false, fmt.Errorf("arm64 %s invalid cond: %q", op, ins.Raw)
		}
		pred := "true"
		if cond != "AL" {
			if pred, err = c.condValue(cond); err != nil {
				return true, false, err
			}
		}
		src, err := c.evalFP(ins.Args[1], spec.Width)
		if err != nil {
			return true, false, err
		}
		dst, err := c.evalFP(ins.Args[2], spec.Width)
		if err != nil {
			return true, false, err
		}
		n, z, cf, v := c.emitARM64FCmpNZCV(em, ty, dst, src)
		nzcv := ins.Args[3].Imm
		selFlag := func(computed string, fb bool) string {
			return em.Select(pred, "i1", computed, fmt.Sprintf("%t", fb))
		}
		c.storeFlag(c.flagsNSlot, selFlag(n, nzcv&8 != 0))
		c.storeFlag(c.flagsZSlot, selFlag(z, nzcv&4 != 0))
		c.storeFlag(c.flagsCSlot, selFlag(cf, nzcv&2 != 0))
		c.storeFlag(c.flagsVSlot, selFlag(v, nzcv&1 != 0))
		c.flagsDefined = flagAll
		return true, false, nil

	case "fcsel":
		if len(ins.Args) != 4 {
			return true, false, fmt.Errorf("arm64 %s expects cond, a, b, dst: %q", op, ins.Raw)
		}
		cond, ok := arm64ConditionOperand(ins.Args[0])
		if !ok {
			return true, false, fmt.Errorf("arm64 %s invalid cond: %q", op, ins.Raw)
		}
		a, err := c.evalFP(ins.Args[1], spec.Width)
		if err != nil {
			return true, false, err
		}
		bv, err := c.evalFP(ins.Args[2], spec.Width)
		if err != nil {
			return true, false, err
		}
		cv := "true"
		if cond != "AL" {
			if cv, err = c.condValue(cond); err != nil {
				return true, false, err
			}
		}
		return true, false, c.storeFP(ins.Args[3], em.Select(cv, ty, a, bv), spec.Width)

	case "f2i":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Fsrc, dstReg: %q", op, ins.Raw)
		}
		src, err := c.evalFP(ins.Args[0], spec.SrcWidth)
		if err != nil {
			return true, false, err
		}
		srcTy := "double"
		if spec.SrcWidth == 32 {
			srcTy = "float"
		}
		dstTy := fmt.Sprintf("i%d", spec.Width)
		out := c.floatToInt(spec.Signed, dstTy, dstTy, srcTy, fmt.Sprintf("f%d", spec.SrcWidth), src)
		return true, false, c.storeWidth(ins.Args[1].Reg, out, spec.Width)

	case "i2f":
		if len(ins.Args) != 2 || (op == "SCVTFD" && ins.Args[0].Kind != asm.OpReg) {
			return true, false, fmt.Errorf("arm64 %s expects srcReg, Fdst: %q", op, ins.Raw)
		}
		iv, err := c.evalWidth(ins.Args[0], spec.SrcWidth)
		if err != nil {
			return true, false, err
		}
		conv := "uitofp"
		if spec.Signed {
			conv = "sitofp"
		}
		return true, false, c.storeFP(ins.Args[1], em.Cast(conv, fmt.Sprintf("i%d", spec.SrcWidth), iv, ty), spec.Width)

	case "fmov":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects 2 operands: %q", op, ins.Raw)
		}
		src, dst := ins.Args[0], ins.Args[1]
		var bits string
		if spec.Width == 64 {
			bits, err = c.evalFMOVDBits(src)
		} else {
			switch src.Kind {
			case asm.OpMem:
				bits, err = c.loadMem(src.Mem, 32, postInc)
			case asm.OpSym:
				if fv, ok := arm64ParseDollarFloatFlex(src.Sym); ok {
					bits = strconv.FormatUint(uint64(math.Float32bits(float32(fv))), 10)
				} else {
					p, perr := c.ptrFromSB(src.Sym)
					if perr != nil {
						return true, false, perr
					}
					bits = em.ZExt("i32", em.Load("i32", p), "i64")
				}
			default:
				bits, err = c.eval64(src, false)
			}
		}
		if err != nil {
			return true, false, err
		}
		switch dst.Kind {
		case asm.OpReg:
			if spec.Width == 32 {
				bits = em.ZExt("i32", em.Trunc("i64", bits, "i32"), "i64")
			}
			return true, false, c.storeReg(dst.Reg, bits)
		case asm.OpMem:
			if spec.Width == 64 && src.Kind != asm.OpReg {
				return true, false, fmt.Errorf("arm64 FMOVD memory dst requires register src: %q", ins.Raw)
			}
			return true, false, c.storeMem(dst.Mem, int(spec.Width), postInc, bits)
		case asm.OpSym:
			if spec.Width == 64 && src.Kind != asm.OpReg {
				return true, false, fmt.Errorf("arm64 FMOVD symbol dst requires register src: %q", ins.Raw)
			}
			p, perr := c.ptrFromSB(dst.Sym)
			if perr != nil {
				return true, false, perr
			}
			if spec.Width == 32 {
				em.Store("i32", em.Trunc("i64", bits, "i32"), p)
			} else {
				em.Store("i64", bits, p)
			}
			return true, false, nil
		case asm.OpFP:
			if spec.Width == 32 {
				return true, false, c.storeFPNarrow(dst.FPOffset, 32, bits)
			}
			return true, false, c.storeFPResult64(dst.FPOffset, bits)
		default:
			return true, false, fmt.Errorf("arm64 %s unsupported dst: %q", op, ins.Raw)
		}

	case "fldp", "fstp":
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects a register pair and memory: %q", op, ins.Raw)
		}
		load := spec.LLVMOp == "fldp"
		pair, mem := ins.Args[0], ins.Args[1]
		if load {
			mem, pair = pair, mem
		}
		if pair.Kind != asm.OpRegList || len(pair.RegList) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects an FP register pair: %q", op, ins.Raw)
		}
		ptr, base, inc, update, err := c.arm64PairPtr(mem, preInc, postInc)
		if err != nil {
			return true, false, err
		}
		iTy := fmt.Sprintf("i%d", spec.Width)
		for i, r := range pair.RegList {
			if _, ok := arm64ParseFReg(r); !ok {
				return true, false, fmt.Errorf("arm64 %s invalid FP register %q", op, r)
			}
			p := ptr
			if i != 0 {
				p = em.GEP("i8", ptr, "i64", fmt.Sprintf("%d", spec.Width/8))
			}
			if load {
				if err := c.storeWidth(r, em.LoadAlign(iTy, p, 1), spec.Width); err != nil {
					return true, false, err
				}
			} else {
				v, err := c.evalWidth(asm.Operand{Kind: asm.OpReg, Reg: r}, spec.Width)
				if err != nil {
					return true, false, err
				}
				fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", iTy, v, p)
			}
		}
		if update {
			return true, false, c.updatePostInc(base, inc)
		}
		return true, false, nil
	}
	return false, false, nil
}

func (c *arm64Ctx) arm64PairPtr(op asm.Operand, preInc, postInc bool) (ptr string, base asm.Reg, inc int64, update bool, err error) {
	if op.Kind == asm.OpSym {
		p, err := c.ptrFromSB(op.Sym)
		return p, "", 0, false, err
	}
	if op.Kind != asm.OpMem {
		return "", "", 0, false, fmt.Errorf("arm64: expected mem or sym operand")
	}
	addr, base, inc, err := c.addrI64(op.Mem, postInc)
	if err != nil {
		return "", "", 0, false, err
	}
	if preInc {
		if err := c.storeReg(base, addr); err != nil {
			return "", "", 0, false, err
		}
	}
	return asm.NewIREmitter(c.b, c.newTmp).IntToPtr("i64", addr), base, inc, postInc, nil
}

// ARM float-to-integer conversions saturate on overflow and return zero for NaN.
func (c *arm64Ctx) floatToInt(signed bool, dstTy, dstSuffix, srcTy, srcSuffix, src string) string {
	op := "fptoui"
	if signed {
		op = "fptosi"
	}
	return asm.NewIREmitter(c.b, c.newTmp).Call(dstTy, fmt.Sprintf("@llvm.%s.sat.%s.%s", op, dstSuffix, srcSuffix), fmt.Sprintf("%s %s", srcTy, src))
}
