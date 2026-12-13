package arm64

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func arm64SUPair(sOp, uOp string, base asm.OpSpec) []asm.OpSpec {
	s, u := base, base
	s.Op, s.Signed = asm.Op(sOp), true
	u.Op, u.Signed = asm.Op(uOp), false
	return []asm.OpSpec{s, u}
}

func arm64RoundingSpecs(prefix, suffix string, base asm.OpSpec, llvmPrefix string) []asm.OpSpec {
	modes := [][2]string{{"A", "round"}, {"M", "floor"}, {"N", "even"}, {"P", "ceil"}}
	var out []asm.OpSpec
	for _, m := range modes {
		sp := base
		sp.LLVMOp = llvmPrefix + m[1]
		out = append(out, arm64SUPair(prefix+m[0]+"S"+suffix, prefix+m[0]+"U"+suffix, sp)...)
	}
	return out
}

// M5 extended ARM64 specs covering unobserved Go encoder-table opcodes and
// high-frequency x/arch ARM64 Plan 9 families using 100% target-independent LLVM IR.
var arm64M5ExtSpecs = asm.MergeOpSpecs(
	arm64XW("REM", asm.OpSpec{Family: asm.FamilyMulDiv, Signed: true, ThreeOp: true, LLVMOp: "srem"}),
	arm64XW("UREM", asm.OpSpec{Family: asm.FamilyMulDiv, ThreeOp: true, LLVMOp: "urem"}),
	arm64XW("MOVN", asm.OpSpec{Family: asm.FamilyMove, LLVMOp: "movn"}),
	arm64XW("MOVZ", asm.OpSpec{Family: asm.FamilyMove, LLVMOp: "movz"}),
	arm64XW("BFM", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectReadWrite, LLVMOp: "bfm"}),
	arm64XW("SBFM", asm.OpSpec{Family: asm.FamilyBit, Signed: true, LLVMOp: "sbfm"}),
	arm64XW("UBFM", asm.OpSpec{Family: asm.FamilyBit, LLVMOp: "ubfm"}),
	arm64XW("LDNP", asm.OpSpec{Family: asm.FamilyMove, LLVMOp: "ldnp"}),
	arm64XW("STNP", asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectReadOnly, LLVMOp: "stnp"}),
	arm64RoundingSpecs("FCVT", "", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectWriteOnly}, "fcvti_"),
	arm64SUPair("FCVTZS", "FCVTZU", asm.OpSpec{Family: asm.FamilyFP, Effect: asm.EffectWriteOnly, LLVMOp: "fcvti_trunc"}),
	arm64SUPair("SCVTF", "UCVTF", asm.OpSpec{Family: asm.FamilyFP, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "icvtf"}),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyCompare, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcmp_mask"}, "FCMEQ", "FCMGE", "FCMGT"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyFP, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fmulx"}, "FMULX", "VFMULX"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecFMA, Signed: true, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "sqdmul"}, "VSQDMLAL", "VSQDMLSL"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecFMA, Signed: true, Saturating: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqdmul"}, "VSQDMULH", "VSQRDMULH", "VSQDMULL"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectNone, LLVMOp: "unsupported_sys"}, "AT", "IC"),
	[]asm.OpSpec{
		{Op: "NEGW", Family: asm.FamilyALU, Width: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "negw"},
		{Op: "UXTB", Family: asm.FamilyMove, Width: 64, SrcWidth: 8, Effect: asm.EffectWriteOnly, LLVMOp: "uext"},
		{Op: "UXTH", Family: asm.FamilyMove, Width: 64, SrcWidth: 16, Effect: asm.EffectWriteOnly, LLVMOp: "uext"},
		{Op: "UXTW", Family: asm.FamilyMove, Width: 64, SrcWidth: 32, Effect: asm.EffectWriteOnly, LLVMOp: "uext"},
		{Op: "FCVTSD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvt"},
		{Op: "FCVTDS", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvt"},
		{Op: "FCVTSH", Family: asm.FamilyFP, Width: 16, SrcWidth: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvt"},
		{Op: "FCVTHS", Family: asm.FamilyFP, Width: 32, SrcWidth: 16, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvt"},
		{Op: "FCVTDH", Family: asm.FamilyFP, Width: 16, SrcWidth: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvt"},
		{Op: "FCVTHD", Family: asm.FamilyFP, Width: 64, SrcWidth: 16, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fcvt"},
		{Op: "MOVBW", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movxw"},
		{Op: "MOVHW", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movxw"},
		{Op: "FMOVB", Family: asm.FamilyFP, Width: 8, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fmov_narrow"},
		{Op: "FMOVH", Family: asm.FamilyFP, Width: 16, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fmov_narrow"},
		{Op: "FMOV", Family: asm.FamilyFP, Width: 128, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fmov_vec"},
		{Op: "FMUL", Family: asm.FamilyFP, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "fmul_vec"},
		{Op: "LD2", Family: asm.FamilyMove, SubOp: 2, Effect: asm.EffectWriteOnly, LLVMOp: "ldn_lane"},
		{Op: "LD3", Family: asm.FamilyMove, SubOp: 3, Effect: asm.EffectWriteOnly, LLVMOp: "ldn_lane"},
		{Op: "LD4", Family: asm.FamilyMove, SubOp: 4, Effect: asm.EffectWriteOnly, LLVMOp: "ldn_lane"},
		{Op: "ST2", Family: asm.FamilyMove, SubOp: 2, Effect: asm.EffectReadOnly, LLVMOp: "stn_lane"},
		{Op: "ST3", Family: asm.FamilyMove, SubOp: 3, Effect: asm.EffectReadOnly, LLVMOp: "stn_lane"},
		{Op: "ST4", Family: asm.FamilyMove, SubOp: 4, Effect: asm.EffectReadOnly, LLVMOp: "stn_lane"},
		{Op: "PRFUM", Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "sys_nop"},
		{Op: "PCALIGNMAX", Family: asm.FamilyNOP, Effect: asm.EffectNone},
		{Op: "DWORD", Family: asm.FamilySystem, Effect: asm.EffectNone, LLVMOp: "unsupported_dword"},
	},
)

var arm64M5ExtTable = asm.NewOpTable(arm64M5ExtSpecs)

func (c *arm64Ctx) loadMemPreOrPost(mem asm.MemRef, bits int, preInc, postInc bool) (string, error) {
	if !preInc {
		return c.loadMem(mem, bits, postInc)
	}
	addr, base, _, err := c.addrI64(mem, false)
	if err != nil {
		return "", err
	}
	if err := c.storeReg(base, addr); err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty := fmt.Sprintf("i%d", bits)
	ld := em.LoadAlign(ty, em.IntToPtr("i64", addr), 1)
	return em.ZExt(ty, ld, "i64"), nil
}

func arm64RoundIntrPrefix(kind string) string {
	switch {
	case strings.HasSuffix(kind, "_round"):
		return "@llvm.round."
	case strings.HasSuffix(kind, "_floor"):
		return "@llvm.floor."
	case strings.HasSuffix(kind, "_even"):
		return "@llvm.roundeven."
	case strings.HasSuffix(kind, "_ceil"):
		return "@llvm.ceil."
	}
	return ""
}

func (c *arm64Ctx) emitARM64PairMem(spec asm.OpSpec, op asm.Op, postInc bool, ins asm.Instr, allowWB, isVec, forceStore, forceLoad bool) error {
	var isStore bool
	switch {
	case forceStore:
		isStore = true
	case forceLoad:
		isStore = false
	default:
		isStore = len(ins.Args) > 0 && ins.Args[0].Kind != asm.OpMem && ins.Args[0].Kind != asm.OpSym
	}
	var memOp asm.Operand
	var regs []asm.Reg
	if !isStore {
		if len(ins.Args) == 2 && ins.Args[1].Kind == asm.OpRegList && len(ins.Args[1].RegList) == 2 {
			memOp, regs = ins.Args[0], ins.Args[1].RegList
		} else if len(ins.Args) == 3 && ins.Args[1].Kind == asm.OpReg && ins.Args[2].Kind == asm.OpReg {
			memOp, regs = ins.Args[0], []asm.Reg{ins.Args[1].Reg, ins.Args[2].Reg}
		} else {
			return fmt.Errorf("arm64 %s expects mem, (r1, r2): %q", op, ins.Raw)
		}
	} else {
		if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpRegList && len(ins.Args[0].RegList) == 2 {
			regs, memOp = ins.Args[0].RegList, ins.Args[1]
		} else if len(ins.Args) == 3 && ins.Args[0].Kind == asm.OpMem && ins.Args[1].Kind == asm.OpReg && ins.Args[2].Kind == asm.OpReg {
			memOp, regs = ins.Args[0], []asm.Reg{ins.Args[1].Reg, ins.Args[2].Reg}
		} else if len(ins.Args) == 3 && ins.Args[0].Kind == asm.OpReg && ins.Args[1].Kind == asm.OpReg {
			regs, memOp = []asm.Reg{ins.Args[0].Reg, ins.Args[1].Reg}, ins.Args[2]
		} else {
			return fmt.Errorf("arm64 %s expects (r1, r2), mem: %q", op, ins.Raw)
		}
	}
	pre, post := false, false
	if allowWB {
		pre = strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		post = postInc
	}
	ptr, base, inc, update, err := c.arm64PairPtr(memOp, pre, post)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	elemBytes := int64(spec.Width / 8)
	elemTy := fmt.Sprintf("i%d", spec.Width)
	if isVec {
		elemBytes, elemTy = 16, "<16 x i8>"
	}
	for i, r := range regs {
		p := ptr
		if i != 0 {
			p = em.GEP("i8", ptr, "i64", strconv.FormatInt(elemBytes, 10))
		}
		if !isStore {
			val := em.LoadAlign(elemTy, p, 1)
			if isVec {
				if err := c.storeVReg(r, val); err != nil {
					return err
				}
				continue
			}
			if spec.Width == 32 {
				ext := "zext"
				if spec.Signed {
					ext = "sext"
				}
				val = em.Cast(ext, "i32", val, "i64")
			}
			if err := c.storeReg(r, val); err != nil {
				return err
			}
		} else {
			var sv string
			if isVec {
				sv, err = c.loadVReg(r)
			} else {
				sv, err = c.loadReg(r)
			}
			if err != nil {
				return err
			}
			if !isVec && spec.Width == 32 {
				sv = em.Trunc("i64", sv, "i32")
			}
			em.StoreAlign(elemTy, sv, p, 1)
		}
	}
	if update {
		return c.updatePostInc(base, inc)
	}
	return nil
}

func (c *arm64Ctx) lowerM5Ext(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := arm64M5ExtTable.Lookup(op)
	if !found {
		return false, false, nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "", "sys_nop":
		return true, false, nil
	case "unsupported_sys":
		return true, false, fmt.Errorf("arm64: unsupported instruction %s (privileged cache/address-translation instruction is not modeled): %q", op, ins.Raw)
	case "unsupported_dword":
		return true, false, fmt.Errorf("arm64: unsupported instruction DWORD (raw 64-bit data/instruction directive is not modeled): %q", ins.Raw)

	case "srem", "urem":
		return true, false, c.lowerARM64ExtraMulDiv(spec, ins)

	case "negw":
		if (len(ins.Args) != 1 && len(ins.Args) != 2) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 NEGW expects 1 or 2 operands with reg dst: %q", ins.Raw)
		}
		src, err := c.eval32(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeWidth(ins.Args[len(ins.Args)-1].Reg, em.Bin("sub", "i32", "0", src), 32)

	case "uext":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects src, dstReg: %q", op, ins.Raw)
		}
		v64, err := c.eval64(ins.Args[0], false)
		if err != nil {
			return true, false, err
		}
		srcTy := fmt.Sprintf("i%d", spec.SrcWidth)
		return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt(srcTy, em.Trunc("i64", v64, srcTy), "i64"))

	case "movn", "movz":
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[len(ins.Args)-1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects $imm[, $shift], dstReg: %q", op, ins.Raw)
		}
		imm := uint64(0)
		if ins.Args[0].Kind == asm.OpImm {
			imm = uint64(ins.Args[0].Imm)
		}
		if len(ins.Args) == 3 && ins.Args[1].Kind == asm.OpImm {
			imm <<= uint(ins.Args[1].Imm & 63)
		}
		if spec.LLVMOp == "movn" {
			imm = ^imm
		}
		if spec.Width == 32 {
			imm = uint64(uint32(imm))
		}
		return true, false, c.storeReg(ins.Args[len(ins.Args)-1].Reg, strconv.FormatInt(int64(imm), 10))

	case "bfm", "sbfm", "ubfm":
		if len(ins.Args) != 4 || ins.Args[0].Kind != asm.OpImm || ins.Args[2].Kind != asm.OpImm || ins.Args[3].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects $immr, Rn, $imms, Rd: %q", op, ins.Raw)
		}
		w := uint64(spec.Width)
		ty := fmt.Sprintf("i%d", spec.Width)
		immr, imms := uint64(ins.Args[0].Imm)&(w-1), uint64(ins.Args[2].Imm)&(w-1)
		src, err := c.evalWidth(ins.Args[1], spec.Width)
		if err != nil {
			return true, false, err
		}
		bitMask := func(width uint64) uint64 {
			m := ^uint64(0)
			if width < 64 {
				m = (uint64(1) << width) - 1
			}
			if spec.Width == 32 {
				m &= 0xffffffff
			}
			return m
		}
		var out string
		if imms >= immr {
			width := imms - immr + 1
			mask := bitMask(width)
			sh := src
			if immr > 0 {
				sh = em.Bin("lshr", ty, src, strconv.FormatUint(immr, 10))
			}
			switch spec.LLVMOp {
			case "ubfm":
				out = em.Bin("and", ty, sh, strconv.FormatInt(int64(mask), 10))
			case "sbfm":
				out = src
				if top := w - (imms + 1); top > 0 {
					out = em.Bin("shl", ty, out, strconv.FormatUint(top, 10))
				}
				if rsh := w - width; rsh > 0 {
					out = em.Bin("ashr", ty, out, strconv.FormatUint(rsh, 10))
				}
			default: // bfm
				dstV, err := c.evalWidth(ins.Args[3], spec.Width)
				if err != nil {
					return true, false, err
				}
				out = em.Bin("or", ty, em.Bin("and", ty, dstV, strconv.FormatInt(int64(^mask), 10)), em.Bin("and", ty, sh, strconv.FormatInt(int64(mask), 10)))
			}
		} else {
			lsb, width := w-immr, imms+1
			mask := bitMask(width)
			shifted := em.Bin("shl", ty, em.Bin("and", ty, src, strconv.FormatInt(int64(mask), 10)), strconv.FormatUint(lsb, 10))
			switch spec.LLVMOp {
			case "ubfm":
				out = shifted
			case "sbfm":
				out = shifted
				if top := w - (lsb + width); top > 0 {
					out = em.Bin("ashr", ty, em.Bin("shl", ty, out, strconv.FormatUint(top, 10)), strconv.FormatUint(top, 10))
				}
			default: // bfm
				dstV, err := c.evalWidth(ins.Args[3], spec.Width)
				if err != nil {
					return true, false, err
				}
				out = em.Bin("or", ty, em.Bin("and", ty, dstV, strconv.FormatInt(int64(^(mask<<lsb)), 10)), shifted)
			}
		}
		return true, false, c.storeWidth(ins.Args[3].Reg, out, spec.Width)

	case "fcvt":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects Fsrc, Fdst: %q", op, ins.Raw)
		}
		fpTy := func(bits uint16) string {
			if bits == 16 {
				return "half"
			}
			if bits == 32 {
				return "float"
			}
			return "double"
		}
		var srcFP string
		if spec.SrcWidth == 16 {
			v64, err := c.eval64(ins.Args[0], false)
			if err != nil {
				return true, false, err
			}
			srcFP = em.Bitcast("i16", em.Trunc("i64", v64, "i16"), "half")
		} else {
			if srcFP, err = c.evalFP(ins.Args[0], spec.SrcWidth); err != nil {
				return true, false, err
			}
		}
		convOp := "fpext"
		if spec.Width < spec.SrcWidth {
			convOp = "fptrunc"
		}
		res := em.Cast(convOp, fpTy(spec.SrcWidth), srcFP, fpTy(spec.Width))
		if spec.Width == 16 {
			return true, false, c.storeReg(ins.Args[1].Reg, em.ZExt("i16", em.Bitcast("half", res, "i16"), "i64"))
		}
		return true, false, c.storeFP(ins.Args[1], res, spec.Width)

	case "movxw", "fmov_narrow":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects 2 operands: %q", op, ins.Raw)
		}
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		isMovXW := spec.LLVMOp == "movxw"
		bits := int(spec.Width)
		if isMovXW {
			bits = int(spec.SrcWidth)
		}
		src, dst := ins.Args[0], ins.Args[1]
		var raw64 string
		switch {
		case src.Kind == asm.OpMem:
			raw64, err = c.loadMemPreOrPost(src.Mem, bits, preInc, postInc)
		case !isMovXW && src.Kind == asm.OpSym:
			if fv, ok := arm64ParseDollarFloatFlex(src.Sym); ok {
				raw64 = strconv.FormatUint(uint64(math.Float32bits(float32(fv)))>>16, 10)
			} else {
				p, perr := c.ptrFromSB(src.Sym)
				if perr != nil {
					return true, false, perr
				}
				ty := fmt.Sprintf("i%d", bits)
				raw64 = em.ZExt(ty, em.LoadAlign(ty, p, 1), "i64")
			}
		default:
			raw64, err = c.eval64(src, false)
		}
		if err != nil {
			return true, false, err
		}
		ty := fmt.Sprintf("i%d", bits)
		switch dst.Kind {
		case asm.OpReg:
			tr := em.Trunc("i64", raw64, ty)
			if isMovXW {
				return true, false, c.storeReg(dst.Reg, em.ZExt("i32", em.SExt(ty, tr, "i32"), "i64"))
			}
			return true, false, c.storeReg(dst.Reg, em.ZExt(ty, tr, "i64"))
		case asm.OpMem:
			if !isMovXW && preInc {
				addr, base, _, aerr := c.addrI64(dst.Mem, false)
				if aerr != nil {
					return true, false, aerr
				}
				if err := c.storeReg(base, addr); err != nil {
					return true, false, err
				}
				em.StoreAlign(ty, em.Trunc("i64", raw64, ty), em.IntToPtr("i64", addr), 1)
				return true, false, nil
			}
			return true, false, c.storeMem(dst.Mem, bits, postInc, raw64)
		default:
			return true, false, fmt.Errorf("arm64 %s unsupported dst: %q", op, ins.Raw)
		}

	case "fmov_vec":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 FMOV expects src, dst: %q", ins.Raw)
		}
		if ins.Args[0].Kind == asm.OpReg && strings.Contains(string(ins.Args[0].Reg), "[") {
			bits, err := c.arm64ExtractVecLaneI64(ins.Args[0].Reg, 64)
			if err != nil {
				return true, false, err
			}
			return true, false, c.storeReg(ins.Args[1].Reg, bits)
		}
		sh := parseNEONShape(ins.Args[1].Reg, false)
		fv := 0.0
		if ins.Args[0].Kind == asm.OpImm {
			fv = float64(ins.Args[0].Imm)
		} else if ins.Args[0].Kind == asm.OpSym {
			if f, ok := arm64ParseDollarFloatFlex(ins.Args[0].Sym); ok {
				fv = f
			}
		}
		elemBitsVal := int64(int32(math.Float32bits(float32(fv))))
		if sh.elemBits == 64 {
			elemBitsVal = int64(math.Float64bits(fv))
		}
		return true, false, c.storeVShape(ins.Args[1].Reg, arm64IntSplat(sh.lanes, sh.elemBits, elemBitsVal), sh)

	case "ldnp", "stnp":
		return true, false, c.emitARM64PairMem(spec, op, postInc, ins, false, false, spec.LLVMOp == "stnp", spec.LLVMOp == "ldnp")

	case "fcvti_round", "fcvti_floor", "fcvti_even", "fcvti_ceil", "fcvti_trunc", "icvtf":
		var fbits int64
		var srcOp, dstOp asm.Operand
		if len(ins.Args) == 3 && ins.Args[0].Kind == asm.OpImm {
			fbits, srcOp, dstOp = ins.Args[0].Imm, ins.Args[1], ins.Args[2]
		} else if len(ins.Args) == 2 {
			srcOp, dstOp = ins.Args[0], ins.Args[1]
		} else {
			return true, false, fmt.Errorf("arm64 %s expects [$fbits,] src, dst: %q", op, ins.Raw)
		}
		if spec.LLVMOp == "icvtf" {
			if dstOp.Kind == asm.OpReg {
				if _, ok := arm64ParseVReg(dstOp.Reg); ok {
					return true, false, c.lowerARM64VecIntCVTF(spec.Signed, fbits, srcOp, dstOp.Reg)
				}
			}
			iv, err := c.eval64(srcOp, false)
			if err != nil {
				return true, false, err
			}
			conv := "uitofp"
			if spec.Signed {
				conv = "sitofp"
			}
			out := em.Cast(conv, "i64", iv, "double")
			if fbits > 0 {
				out = em.Bin("fmul", "double", out, asm.FormatLLVMFloat64Literal(math.Ldexp(1.0, -int(fbits))))
			}
			return true, false, c.storeF64(dstOp, out)
		}
		if dstOp.Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s dst must be reg: %q", op, ins.Raw)
		}
		if _, ok := arm64ParseVReg(dstOp.Reg); ok {
			return true, false, c.lowerARM64VecFCVTInt(spec.LLVMOp, spec.Signed, fbits, srcOp, dstOp.Reg)
		}
		v, err := c.evalF64(srcOp)
		if err != nil {
			return true, false, err
		}
		if fbits > 0 {
			v = em.Bin("fmul", "double", v, asm.FormatLLVMFloat64Literal(math.Ldexp(1.0, int(fbits))))
		}
		if intr := arm64RoundIntrPrefix(spec.LLVMOp); intr != "" {
			v = em.Call("double", intr+"f64", "double "+v)
		}
		return true, false, c.storeReg(dstOp.Reg, c.floatToInt(spec.Signed, "i64", "i64", "double", "f64", v))

	case "fcmp_mask":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects src1, src2, dst: %q", op, ins.Raw)
		}
		pred := "oeq"
		if op == "FCMGE" {
			pred = "oge"
		} else if op == "FCMGT" {
			pred = "ogt"
		}
		rhs, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		lhs, err := c.evalF64(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeReg(ins.Args[2].Reg, em.SExt("i1", em.FCmp(pred, "double", lhs, rhs), "i64"))

	case "fmulx", "fmul_vec":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects src1, src2, dst: %q", op, ins.Raw)
		}
		if _, ok := arm64ParseVReg(ins.Args[2].Reg); ok {
			sh := parseNEONShape(ins.Args[2].Reg, false)
			if sh.elemBits != 32 && sh.elemBits != 64 {
				sh = parseNEONShape("V0.S4", false)
			}
			a, err := c.loadVShapeOperand(ins.Args[0], sh)
			if err != nil {
				return true, false, err
			}
			b, err := c.loadVShapeOperand(ins.Args[1], sh)
			if err != nil {
				return true, false, err
			}
			fpSh := neonShape{lanes: sh.lanes, elemBits: sh.elemBits, half64: sh.half64, float: true}
			m := em.Bin("fmul", fpSh.vecTy(), em.Bitcast(sh.vecTy(), b, fpSh.vecTy()), em.Bitcast(sh.vecTy(), a, fpSh.vecTy()))
			return true, false, c.storeVShape(ins.Args[2].Reg, em.Bitcast(fpSh.vecTy(), m, sh.vecTy()), sh)
		}
		a, err := c.evalF64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		b, err := c.evalF64(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeF64(ins.Args[2], em.Bin("fmul", "double", b, a))

	case "sqdmul":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects src1, src2, dst: %q", op, ins.Raw)
		}
		sh := parseNEONShape(ins.Args[2].Reg, false)
		a, err := c.loadVShapeOperand(ins.Args[0], sh)
		if err != nil {
			return true, false, err
		}
		b, err := c.loadVShapeOperand(ins.Args[1], sh)
		if err != nil {
			return true, false, err
		}
		wideBits := sh.elemBits * 2
		wideTy := fmt.Sprintf("<%d x i%d>", sh.lanes, wideBits)
		valW := em.Bin("shl", wideTy, em.Bin("mul", wideTy, em.SExt(sh.vecTy(), a, wideTy), em.SExt(sh.vecTy(), b, wideTy)), arm64IntSplat(sh.lanes, wideBits, 1))
		if op == "VSQRDMULH" {
			valW = em.Bin("add", wideTy, valW, arm64IntSplat(sh.lanes, wideBits, int64(1)<<uint(sh.elemBits-1)))
		}
		var out string
		if op == "VSQDMULH" || op == "VSQRDMULH" {
			out = em.Trunc(wideTy, em.Bin("ashr", wideTy, valW, arm64IntSplat(sh.lanes, wideBits, int64(sh.elemBits))), sh.vecTy())
		} else {
			out = em.Trunc(wideTy, valW, sh.vecTy())
			if op == "VSQDMLAL" || op == "VSQDMLSL" {
				acc, err := c.loadVShape(ins.Args[2].Reg, sh)
				if err != nil {
					return true, false, err
				}
				intr := "@llvm.sadd.sat."
				if op == "VSQDMLSL" {
					intr = "@llvm.ssub.sat."
				}
				out = em.Call(sh.vecTy(), fmt.Sprintf("%sv%di%d", intr, sh.lanes, sh.elemBits), fmt.Sprintf("%s %s, %s %s", sh.vecTy(), acc, sh.vecTy(), out))
			}
		}
		return true, false, c.storeVShape(ins.Args[2].Reg, out, sh)

	case "ldn_lane", "stn_lane":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects 2 operands: %q", op, ins.Raw)
		}
		var memOp, listOp asm.Operand
		if ins.Args[0].Kind == asm.OpMem {
			memOp, listOp = ins.Args[0], ins.Args[1]
		} else if ins.Args[1].Kind == asm.OpMem {
			memOp, listOp = ins.Args[1], ins.Args[0]
		} else {
			return true, false, fmt.Errorf("arm64 %s expects memory operand: %q", op, ins.Raw)
		}
		regs, laneIdx := arm64ParseRegListWithLane(listOp)
		if len(regs) == 0 {
			return true, false, fmt.Errorf("arm64 %s expects register list: %q", op, ins.Raw)
		}
		sh := parseNEONShape(regs[0], false)
		elemBytes := sh.elemBits / 8
		laneStr := strconv.Itoa(laneIdx % sh.lanes)
		addr, err := c.neonStructureAddress(memOp.Mem, postInc)
		if err != nil {
			return true, false, err
		}
		for k, reg := range regs {
			ak := addr
			if k > 0 {
				ak = em.Bin("add", "i64", addr, strconv.Itoa(k*elemBytes))
			}
			pt := em.IntToPtr("i64", ak)
			cur, err := c.loadVShape(reg, sh)
			if err != nil {
				return true, false, err
			}
			if spec.LLVMOp == "ldn_lane" {
				ld := em.LoadAlign(sh.elemTy(), pt, 1)
				if err := c.storeVShape(reg, em.InsertElem(sh.vecTy(), cur, sh.elemTy(), ld, "i32", laneStr), sh); err != nil {
					return true, false, err
				}
			} else {
				em.StoreAlign(sh.elemTy(), em.ExtractElem(sh.vecTy(), cur, "i32", laneStr), pt, 1)
			}
		}
		return true, false, c.neonStructureWriteback(memOp.Mem, postInc, int64(len(regs)*elemBytes))
	}
	return false, false, nil
}

func (c *arm64Ctx) loadVShapeOperand(op asm.Operand, sh neonShape) (string, error) {
	if op.Kind != asm.OpReg {
		return "zeroinitializer", nil
	}
	s := string(op.Reg)
	if lb := strings.IndexByte(s, '['); lb >= 0 && strings.HasSuffix(s, "]") {
		idx, _ := strconv.Atoi(s[lb+1 : len(s)-1])
		v, err := c.loadVShape(asm.Reg(s[:lb]), sh)
		if err != nil {
			return "", err
		}
		em := asm.NewIREmitter(c.b, c.newTmp)
		el := em.ExtractElem(sh.vecTy(), v, "i32", strconv.Itoa(idx%sh.lanes))
		return em.Splat(sh.vecTy(), sh.elemTy(), el, sh.lanes), nil
	}
	return c.loadVShape(op.Reg, sh)
}

func arm64ParseRegListWithLane(op asm.Operand) ([]asm.Reg, int) {
	if op.Kind == asm.OpRegList {
		return op.RegList, 0
	}
	s := strings.TrimSpace(op.String())
	lane := 0
	if rb := strings.IndexByte(s, ']'); rb >= 0 && strings.HasPrefix(s, "[") {
		rest := strings.TrimSpace(s[rb+1:])
		if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
			if n, err := strconv.Atoi(rest[1 : len(rest)-1]); err == nil {
				lane = n
			}
		}
		var out []asm.Reg
		for _, p := range strings.Split(s[1:rb], ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, asm.Reg(p))
			}
		}
		return out, lane
	}
	return nil, 0
}
