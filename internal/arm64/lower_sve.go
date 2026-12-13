package arm64

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// arm64ParseZReg parses an SVE scalable vector register such as Z7, Z7.D,
// Z5.B[3], Z25[2], Z4.S.UXTW, or Z6.S.SXTW<<1, returning register index 0..31,
// lane width in bits (8/16/32/64/128, or 0 if unspecified), and optional lane
// index (-1 if none).
func arm64ParseZReg(s string) (idx int, laneBits int, elemIdx int, ok bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) < 2 || s[0] != 'Z' || s[1] < '0' || s[1] > '9' {
		return 0, 0, -1, false
	}
	elemIdx = -1
	if sh := strings.Index(s, "<<"); sh >= 0 {
		s = s[:sh]
	}
	if br := strings.IndexByte(s, '['); br >= 0 {
		if end := strings.IndexByte(s[br:], ']'); end > 1 {
			if n, err := strconv.Atoi(s[br+1 : br+end]); err == nil {
				elemIdx = n
			}
		}
		s = s[:br]
	}
	parts := strings.Split(s, ".")
	n, err := strconv.Atoi(parts[0][1:])
	if err != nil || n < 0 || n > 31 {
		return 0, 0, -1, false
	}
	if len(parts) >= 2 {
		laneBits = sveLaneBitsFromSuffix(parts[1])
	}
	return n, laneBits, elemIdx, true
}

// arm64ParsePReg parses an SVE predicate register such as P4, P4.B, P4.M, P1.Z,
// or P1/Z. Predicate-as-counter registers (PN8..PN15) are intentionally rejected.
func arm64ParsePReg(s string) (idx int, laneBits int, mode byte, ok bool) {
	s = strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(s)), "/", ".")
	if strings.IndexByte(s, '[') >= 0 || !strings.HasPrefix(s, "P") || len(s) < 2 || s[1] < '0' || s[1] > '9' {
		return 0, 0, 0, false
	}
	parts := strings.Split(s[1:], ".")
	n, err := strconv.Atoi(parts[0])
	if err != nil || n < 0 || n > 15 {
		return 0, 0, 0, false
	}
	for _, p := range parts[1:] {
		if p == "M" || p == "Z" {
			mode = p[0]
		} else if b := sveLaneBitsFromSuffix(p); b != 0 {
			laneBits = b
		}
	}
	return n, laneBits, mode, true
}

func sveLaneBitsFromSuffix(s string) int {
	switch strings.ToUpper(s) {
	case "B", "B8", "B16":
		return 8
	case "H", "H4", "H8":
		return 16
	case "S", "S2", "S4":
		return 32
	case "D", "D1", "D2":
		return 64
	case "Q", "Q1":
		return 128
	default:
		return 0
	}
}

func arm64OpText(op asm.Operand) string {
	switch op.Kind {
	case asm.OpReg:
		return string(op.Reg)
	case asm.OpSym:
		return op.Sym
	case asm.OpIdent:
		return op.Ident
	default:
		return ""
	}
}

func (c *arm64Ctx) loadZIdx(idx int) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if slot, ok := c.zRegSlot[idx]; ok {
		return em.Load("<vscale x 16 x i8>", slot), nil
	}
	if slot, ok := c.vRegSlot[idx]; ok {
		v := em.Load("<16 x i8>", slot)
		return em.Call("<vscale x 16 x i8>", "@llvm.vector.insert.nxv16i8.v16i8", "<vscale x 16 x i8> zeroinitializer, <16 x i8> "+v+", i64 0"), nil
	}
	return "zeroinitializer", nil
}

func (c *arm64Ctx) storeZIdx(idx int, v string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if slot, ok := c.zRegSlot[idx]; ok {
		em.Store("<vscale x 16 x i8>", v, slot)
	}
	if vSlot, ok := c.vRegSlot[idx]; ok {
		em.Store("<16 x i8>", em.Call("<16 x i8>", "@llvm.vector.extract.v16i8.nxv16i8", "<vscale x 16 x i8> "+v+", i64 0"), vSlot)
	}
	return nil
}

func (c *arm64Ctx) loadPIdx(idx int) string {
	if slot, ok := c.pRegSlot[idx]; ok {
		return asm.NewIREmitter(c.b, c.newTmp).Load("<vscale x 16 x i1>", slot)
	}
	return "zeroinitializer"
}

func (c *arm64Ctx) storePIdx(idx int, p16 string) {
	if slot, ok := c.pRegSlot[idx]; ok {
		asm.NewIREmitter(c.b, c.newTmp).Store("<vscale x 16 x i1>", p16, slot)
	}
}

func (c *arm64Ctx) sveAllTruePred(baseLanes int) string {
	return asm.NewIREmitter(c.b, c.newTmp).Call(
		fmt.Sprintf("<vscale x %d x i1>", baseLanes),
		fmt.Sprintf("@llvm.aarch64.sve.ptrue.nxv%di1", baseLanes), "i32 31",
	)
}

func (c *arm64Ctx) sveSetPredFlags(pg, p16 string) { c.sveSetPredSpanFlags(pg, p16, p16) }

func (c *arm64Ctx) sveSetPredSpanFlags(pg, first, last string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	either := first
	if first != last {
		either = em.Bin("or", "<vscale x 16 x i1>", first, last)
	}
	ptest := func(kind, v string) string {
		return em.Call("i1", "@llvm.aarch64.sve.ptest."+kind, fmt.Sprintf("<vscale x 16 x i1> %s, <vscale x 16 x i1> %s", pg, v))
	}
	em.Store("i1", ptest("first", first), c.flagsNSlot)
	em.Store("i1", em.Bin("xor", "i1", ptest("any", either), "true"), c.flagsZSlot)
	em.Store("i1", em.Bin("xor", "i1", ptest("last", last), "true"), c.flagsCSlot)
	em.Store("i1", "false", c.flagsVSlot)
	c.flagsDefined = flagAll
}

func (c *arm64Ctx) svePredToI1Vec(pIdx, baseLanes int) string {
	pv := c.loadPIdx(pIdx)
	if baseLanes == 16 {
		return pv
	}
	return asm.NewIREmitter(c.b, c.newTmp).Call(
		fmt.Sprintf("<vscale x %d x i1>", baseLanes),
		fmt.Sprintf("@llvm.aarch64.sve.convert.from.svbool.nxv%di1", baseLanes),
		"<vscale x 16 x i1> "+pv,
	)
}

func (c *arm64Ctx) sveI1VecToPred(vec string, baseLanes int) string {
	if baseLanes == 16 {
		return vec
	}
	return asm.NewIREmitter(c.b, c.newTmp).Call(
		"<vscale x 16 x i1>",
		fmt.Sprintf("@llvm.aarch64.sve.convert.to.svbool.nxv%di1", baseLanes),
		fmt.Sprintf("<vscale x %d x i1> %s", baseLanes, vec),
	)
}

func (c *arm64Ctx) sveSplatVal(baseLanes int, elemTy, val string) string {
	em, vecTy := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("<vscale x %d x %s>", baseLanes, elemTy)
	return em.Shuffle(vecTy, em.InsertElem(vecTy, "poison", elemTy, val, "i64", "0"), "poison", fmt.Sprintf("<vscale x %d x i32>", baseLanes), "zeroinitializer")
}

func (c *arm64Ctx) sveScaledVLBytes(mult, baseBytes int64) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	vs := em.Call("i64", "@llvm.vscale.i64", "")
	if factor := mult * baseBytes; factor != 1 {
		return em.Bin("mul", "i64", vs, strconv.FormatInt(factor, 10))
	}
	return vs
}

func (c *arm64Ctx) lowerSVEOrSys(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	spec, found := arm64SVETable.Lookup(op)
	if !found {
		return false, false, nil
	}
	switch spec.LLVMOp {
	case "sys":
		return true, false, c.lowerARM64SysExt(op, ins)
	case "sve_scalar":
		return true, false, c.lowerARM64SVEScalar(op, ins)
	case "sve_pred":
		return true, false, c.lowerARM64SVEPred(op, ins)
	case "sve_pred_iter":
		return true, false, c.lowerSVEPredicateIteration(ins)
	case "sve_pred_select":
		return true, false, c.lowerSVEPredicateSelect(ins)
	case "sve_match":
		return true, false, c.lowerSVEMatch(ins)
	case "sve_mem":
		return true, false, c.lowerARM64SVEMem(op, ins)
	case "sve_struct":
		return true, false, c.lowerSVEStructure(spec, ins)
	case "sve_quad_mem":
		return true, false, c.lowerSVEQuadMemory(spec, ins)
	case "sve_special_load":
		return true, false, c.lowerSVESpecialLoad(spec, ins)
	case "sve_index":
		return true, false, c.lowerSVEIndex(op, ins)
	case "sve_addr":
		return true, false, c.lowerSVEAddress(ins)
	case "sve_integer":
		return true, false, c.lowerSVEInteger(ins)
	case "sve_lane":
		return true, false, c.lowerSVELane(ins)
	case "sve_last":
		return true, false, c.lowerSVELast(ins)
	case "sve_reduce":
		return true, false, c.lowerSVEReduction(ins)
	case "sve_ternary":
		return true, false, c.lowerSVETernary(ins)
	case "sve_crypto":
		return true, false, c.lowerSVECrypto(ins)
	case "sve_pred_fp_native":
		return true, false, c.lowerSVEPredicatedFloat(ins)
	case "sve_find_predicate":
		return true, false, c.lowerSVEFindPredicate(ins)
	case "sve_lookup_small":
		return true, false, c.lowerSVESmallLookup(ins)
	case "sve_lookup":
		return true, false, c.lowerSVELookup(ins)
	case "sve_broadcast":
		return true, false, c.lowerSVEBroadcast(ins)
	case "sve_count_vector":
		return true, false, c.lowerSVECountVector(ins)
	case "sve_fp8_convert":
		return true, false, c.lowerSVEFP8Convert(ins)
	case "sve_dot_matrix":
		if sveFP8Feature(ins.Op, ins.Args) != "" {
			return true, false, c.lowerSVEFP8Product(ins)
		}
		return true, false, c.lowerSVEDotMatrix(ins)
	case "sve_complex":
		return true, false, c.lowerSVEComplex(ins)
	case "sve_bfloat":
		return true, false, c.lowerSVEBFloat(ins)
	case "sve_narrow_pair":
		return true, false, c.lowerSVENarrowPair(ins)
	case "sve_revd":
		return true, false, c.lowerSVEReverseDoubles(ins)
	case "sve_fp_data":
		if ins.Op == "ZFCVTNT" && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpRegList {
			return true, false, c.lowerSVEFP8Convert(ins)
		}
		return true, false, c.lowerSVEFPData(sveFPForm(spec.SubOp), ins)
	case "sve_pmov":
		return true, false, c.lowerSVEPredicateMove(ins)
	case "sve_permute":
		return true, false, c.lowerSVEPermute(op, ins)
	case "sve_cmp":
		return true, false, c.lowerARM64SVECmp(op, ins)
	case "sve_fp":
		return true, false, c.lowerARM64SVEFP(op, ins)
	case "sve_alu":
		return true, false, c.lowerARM64SVEALU(op, ins)
	}
	return false, false, nil
}

// 1. Non-SVE privileged & system instructions.
func (c *arm64Ctx) lowerARM64SysExt(op asm.Op, ins asm.Instr) error {
	switch op {
	case "ADR":
		return c.lowerAddress(op, ins)
	case "SYS", "SYSL", "TLBI":
		return c.lowerSystemRegisterOp(op, ins)
	case "DRPS", "ERET", "DCPS1", "DCPS2", "DCPS3", "HLT", "HVC", "SMC":
		return fmt.Errorf("arm64: unsupported %s exception-level execution contract", op)
	}
	return fmt.Errorf("arm64: unsupported system instruction %s", op)
}

// 2. Scalable SVE scalar VL/PL arithmetic & loop termination.
func (c *arm64Ctx) lowerARM64SVEScalar(op asm.Op, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "RDVL":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 RDVL expects $imm, Rd: %q", ins.Raw)
		}
		return c.storeReg(ins.Args[1].Reg, c.sveScaledVLBytes(ins.Args[0].Imm, 16))
	case "ADDVL", "ADDPL":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects $imm, Rn, Rd: %q", op, ins.Raw)
		}
		rn, err := c.loadReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		baseBytes := int64(16)
		if op == "ADDPL" {
			baseBytes = 2
		}
		return c.storeReg(ins.Args[2].Reg, em.Bin("add", "i64", rn, c.sveScaledVLBytes(ins.Args[0].Imm, baseBytes)))
	case "CNTB", "CNTH", "CNTW", "CNTD":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Rd: %q", op, ins.Raw)
		}
		return c.storeReg(ins.Args[0].Reg, em.Call("i64", "@llvm.aarch64.sve.cnt"+strings.ToLower(string(op[len(op)-1])), "i32 31"))
	default: // CTERMEQ, CTERMEQW, CTERMNE, CTERMNEW
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Rm, Rn: %q", op, ins.Raw)
		}
		rm, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		rn, err := c.loadReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		ty := "i64"
		if strings.HasSuffix(string(op), "W") {
			ty, rm, rn = "i32", em.Trunc("i64", rm, "i32"), em.Trunc("i64", rn, "i32")
		}
		pred := "eq"
		if strings.HasPrefix(string(op), "CTERMNE") {
			pred = "ne"
		}
		eq := em.ICmp(pred, ty, rn, rm)
		em.Store("i1", eq, c.flagsNSlot)
		em.Store("i1", eq, c.flagsZSlot)
		em.Store("i1", "false", c.flagsCSlot)
		em.Store("i1", "false", c.flagsVSlot)
		c.flagsDefined = flagAll
		return nil
	}
}

func (c *arm64Ctx) sveEvalRegName(name string) (string, error) {
	name, shift := strings.ToUpper(strings.TrimSpace(name)), int64(0)
	if idx := strings.Index(name, "<<"); idx >= 0 {
		if n, err := strconv.ParseInt(name[idx+2:], 10, 64); err == nil {
			shift = n
		}
		name = name[:idx]
	}
	if dot := strings.IndexByte(name, '.'); dot >= 0 {
		name = name[:dot]
	}
	v, err := c.loadReg(asm.Reg(name))
	if err != nil || shift <= 0 {
		return v, err
	}
	return asm.NewIREmitter(c.b, c.newTmp).Bin("shl", "i64", v, strconv.FormatInt(shift, 10)), nil
}

// arm64ParseZRegMod parses an SVE vector register together with any optional
// extension (.UXTW/.SXTW) and scale shift (<<0..<<3) attached in text form.
func arm64ParseZRegMod(s string) (idx int, laneBits int, ext asm.ExtendOp, shift uint, ok bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) < 2 || s[0] != 'Z' || s[1] < '0' || s[1] > '9' {
		return 0, 0, "", 0, false
	}
	if sh := strings.Index(s, "<<"); sh >= 0 {
		n, err := strconv.ParseUint(strings.TrimSpace(s[sh+2:]), 10, 64)
		if err != nil || n > 3 {
			return 0, 0, "", 0, false
		}
		shift, s = uint(n), strings.TrimSpace(s[:sh])
	}
	if strings.IndexByte(s, '[') >= 0 {
		return 0, 0, "", 0, false
	}
	parts := strings.Split(s, ".")
	n, err := strconv.Atoi(parts[0][1:])
	if err != nil || n < 0 || n > 31 || len(parts) > 3 {
		return 0, 0, "", 0, false
	}
	if len(parts) >= 2 {
		if laneBits = sveLaneBitsFromSuffix(parts[1]); laneBits == 0 {
			return 0, 0, "", 0, false
		}
	}
	if len(parts) == 3 {
		if e := asm.ExtendOp(parts[2]); e == asm.ExtendUXTW || e == asm.ExtendSXTW {
			ext = e
		} else {
			return 0, 0, "", 0, false
		}
	}
	return n, laneBits, ext, shift, true
}

func sveScaleToShift(scale int64) (uint, bool) {
	switch scale {
	case 0, 1:
		return 0, true
	case 2:
		return 1, true
	case 4:
		return 2, true
	case 8:
		return 3, true
	case 16:
		return 4, true
	default:
		return 0, false
	}
}

func sveParseVLMult(s string) (int64, bool) { return asm.ParseSVEVLMult(s) }

type sveMemEval struct {
	ptr           string
	hasZ          bool
	zIsVectorBase bool
	zIdx          int
	zLaneBits     int
	zExt          asm.ExtendOp
	zShift        uint
	baseAddr      string
}

// sveEvalMemPtr evaluates a scalar, runtime-scalable VL-scaled, or SVE gather/scatter memory operand.
func (c *arm64Ctx) sveEvalMemPtr(op asm.Operand, baseScaleBytes int64) (sveMemEval, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	addOff := func(addr string, off int64) string {
		if off == 0 {
			return addr
		}
		return em.Bin("add", "i64", addr, strconv.FormatInt(off, 10))
	}
	switch op.Kind {
	case asm.OpSym:
		s := strings.TrimSpace(op.Sym)
		if strings.HasSuffix(s, "(SB)") {
			p, e := c.ptrFromSB(s)
			return sveMemEval{ptr: p}, e
		}
		var off, vlMult int64
		hasVL, regName := false, ""
		if lp := strings.LastIndexByte(s, '('); lp >= 0 && strings.HasSuffix(s, ")") {
			regName = s[lp+1 : len(s)-1]
			prefix := strings.Trim(s[:lp], " ()")
			if m, ok := sveParseVLMult(prefix); ok {
				hasVL, vlMult = true, m
			} else if prefix != "" {
				n, ok := asm.ParseImmExpr(prefix)
				if !ok {
					return sveMemEval{}, fmt.Errorf("%w: unresolved SVE displacement %q", asm.ErrProbeNeedsContext, prefix)
				}
				off = int64(n)
			}
		}
		addr, err := c.sveEvalRegName(regName)
		if err != nil {
			return sveMemEval{}, err
		}
		if hasVL && vlMult != 0 {
			addr = em.Bin("add", "i64", addr, c.sveScaledVLBytes(vlMult, baseScaleBytes))
		}
		addr = addOff(addr, off)
		return sveMemEval{ptr: em.IntToPtr("i64", addr), baseAddr: addr}, nil

	case asm.OpMem:
		mem := op.Mem
		evalZMem := func(zi, zlb int, zext asm.ExtendOp, zshift uint, otherReg asm.Reg, isBase bool) (sveMemEval, error) {
			bVal, isVecBase := "0", isBase
			if otherReg != "" {
				isVecBase = false
				var err error
				if bVal, err = c.sveEvalRegName(string(otherReg)); err != nil {
					return sveMemEval{}, err
				}
			}
			bVal = addOff(bVal, mem.Off)
			if !isBase || mem.Scale > 1 {
				sh, shOK := sveScaleToShift(mem.Scale)
				if !shOK {
					return sveMemEval{}, fmt.Errorf("arm64 SVE unsupported gather/scatter scale %d", mem.Scale)
				}
				if zshift == 0 {
					zshift = sh
				}
			}
			if zext == "" {
				zext = mem.IndexExt
			}
			return sveMemEval{hasZ: true, zIsVectorBase: isVecBase, zIdx: zi, zLaneBits: zlb, zExt: zext, zShift: zshift, baseAddr: bVal}, nil
		}
		if zi, zlb, zext, zshift, ok := arm64ParseZRegMod(string(mem.Base)); ok {
			return evalZMem(zi, zlb, zext, zshift, mem.Index, true)
		}
		if zi, zlb, zext, zshift, ok := arm64ParseZRegMod(string(mem.Index)); ok {
			return evalZMem(zi, zlb, zext, zshift, mem.Base, false)
		}
		baseStr, idxStr, addr := string(mem.Base), string(mem.Index), "0"
		if mult, ok := sveParseVLMult(baseStr); ok {
			if idxStr != "" {
				var err error
				if addr, err = c.sveEvalRegName(idxStr); err != nil {
					return sveMemEval{}, err
				}
			}
			if mult != 0 {
				addr = em.Bin("add", "i64", addr, c.sveScaledVLBytes(mult, baseScaleBytes))
			}
		} else {
			if baseStr != "" {
				var err error
				if addr, err = c.sveEvalRegName(baseStr); err != nil {
					return sveMemEval{}, err
				}
			}
			if idxStr != "" {
				iv, err := c.sveEvalRegName(idxStr)
				if err != nil {
					return sveMemEval{}, err
				}
				if mem.IndexExt == asm.ExtendUXTW {
					iv = em.ZExt("i32", em.Trunc("i64", iv, "i32"), "i64")
				} else if mem.IndexExt == asm.ExtendSXTW {
					iv = em.SExt("i32", em.Trunc("i64", iv, "i32"), "i64")
				}
				if mem.Scale > 1 {
					sh, shOK := sveScaleToShift(mem.Scale)
					if !shOK {
						return sveMemEval{}, fmt.Errorf("arm64 SVE unsupported index scale %d", mem.Scale)
					}
					iv = em.Bin("shl", "i64", iv, strconv.FormatUint(uint64(sh), 10))
				}
				addr = em.Bin("add", "i64", addr, iv)
			}
		}
		if mult, ok := sveParseVLMult(mem.OffRaw); ok && mult != 0 {
			addr = em.Bin("add", "i64", addr, c.sveScaledVLBytes(mult, baseScaleBytes))
		}
		addr = addOff(addr, mem.Off)
		return sveMemEval{ptr: em.IntToPtr("i64", addr), baseAddr: addr}, nil

	default:
		return sveMemEval{}, fmt.Errorf("arm64 SVE unsupported memory operand %s", op.String())
	}
}

func (c *arm64Ctx) svePredMemPtr(args []asm.Operand, start int) (string, error) {
	if len(args) == 3 && args[start].Kind == asm.OpReg && args[start+1].Kind == asm.OpImm {
		addr, err := c.loadReg(args[start].Reg)
		if err != nil {
			return "", err
		}
		em := asm.NewIREmitter(c.b, c.newTmp)
		if args[start+1].Imm != 0 {
			addr = em.Bin("add", "i64", addr, c.sveScaledVLBytes(args[start+1].Imm, 2))
		}
		return em.IntToPtr("i64", addr), nil
	}
	me, err := c.sveEvalMemPtr(args[start], 2)
	return me.ptr, err
}

// 3. Scalable SVE Predicate Engine.
func (c *arm64Ctx) lowerARM64SVEPred(op asm.Op, ins asm.Instr) error {
	em, name := asm.NewIREmitter(c.b, c.newTmp), string(op)
	switch {
	case strings.HasPrefix(name, "PPRF"):
		return nil
	case name == "PLDR", name == "PSTR":
		if len(ins.Args) != 2 && len(ins.Args) != 3 {
			return fmt.Errorf("arm64 %s expects mem and P reg: %q", name, ins.Raw)
		}
		pArg, memStart := ins.Args[len(ins.Args)-1], 0
		if name == "PSTR" {
			pArg, memStart = ins.Args[0], 1
		}
		pi, _, _, ok := arm64ParsePReg(arm64OpText(pArg))
		if !ok {
			return fmt.Errorf("arm64 %s expects P reg: %q", name, ins.Raw)
		}
		ptr, err := c.svePredMemPtr(ins.Args, memStart)
		if err != nil {
			return err
		}
		if name == "PLDR" {
			c.storePIdx(pi, em.LoadAlign("<vscale x 16 x i1>", ptr, 1))
		} else {
			em.StoreAlign("<vscale x 16 x i1>", c.loadPIdx(pi), ptr, 1)
		}
		return nil

	case name == "PPFALSE":
		if len(ins.Args) != 1 {
			return fmt.Errorf("arm64 PPFALSE expects Pd: %q", ins.Raw)
		}
		if pi, _, _, ok := arm64ParsePReg(arm64OpText(ins.Args[0])); ok {
			c.storePIdx(pi, "zeroinitializer")
			return nil
		}
		return fmt.Errorf("arm64 PPFALSE expects P dst: %q", ins.Raw)

	case name == "PPEXT":
		return c.lowerSVECountExtract(ins)

	case name == "PPTRUE":
		if len(ins.Args) == 1 {
			if index, suffix, ok := parseSVECountReg(arm64OpText(ins.Args[0])); ok {
				return c.lowerSVECountTrue(ins, index, suffix)
			}
		}
		if len(ins.Args) < 1 || len(ins.Args) > 2 {
			return fmt.Errorf("arm64 PPTRUE expects [pattern,] Pd: %q", ins.Raw)
		}
		pat := int32(31)
		if len(ins.Args) == 2 {
			var ok bool
			if pat, ok = sveParsePTruePattern(ins.Args[0]); !ok {
				return fmt.Errorf("arm64 PPTRUE unsupported pattern %q: %q", arm64OpText(ins.Args[0]), ins.Raw)
			}
		}
		pi, lb, _, ok := arm64ParsePReg(arm64OpText(ins.Args[len(ins.Args)-1]))
		if !ok {
			return fmt.Errorf("arm64 PPTRUE expects P dst: %q", ins.Raw)
		}
		if lb == 0 || lb == 128 {
			lb = 8
		}
		baseLanes := 128 / lb
		p := em.Call(fmt.Sprintf("<vscale x %d x i1>", baseLanes), fmt.Sprintf("@llvm.aarch64.sve.ptrue.nxv%di1", baseLanes), fmt.Sprintf("i32 %d", pat))
		c.storePIdx(pi, c.sveI1VecToPred(p, baseLanes))
		return nil

	case name == "SETFFR":
		if len(ins.Args) != 0 {
			return fmt.Errorf("arm64 SETFFR expects no operands: %q", ins.Raw)
		}
		em.CallVoid("@llvm.aarch64.sve.setffr", "")
		return nil
	case name == "PWRFFR":
		if len(ins.Args) != 1 {
			return fmt.Errorf("arm64 PWRFFR expects Pn: %q", ins.Raw)
		}
		pi, _, _, ok := arm64ParsePReg(arm64OpText(ins.Args[0]))
		if !ok {
			return fmt.Errorf("arm64 PWRFFR expects P src: %q", ins.Raw)
		}
		em.CallVoid("@llvm.aarch64.sve.wrffr", "<vscale x 16 x i1> "+c.loadPIdx(pi))
		return nil

	case name == "PRDFFR" || name == "PRDFFRS":
		if len(ins.Args) < 1 || len(ins.Args) > 2 || (name == "PRDFFRS" && len(ins.Args) != 2) {
			return fmt.Errorf("arm64 %s expects [Pg,] Pd: %q", name, ins.Raw)
		}
		var val, pg string
		if len(ins.Args) == 2 {
			i, _, _, ok := arm64ParsePReg(arm64OpText(ins.Args[0]))
			if !ok {
				return fmt.Errorf("arm64 %s expects predicate guard: %q", name, ins.Raw)
			}
			pg = c.loadPIdx(i)
			val = em.Call("<vscale x 16 x i1>", "@llvm.aarch64.sve.rdffr.z", "<vscale x 16 x i1> "+pg)
		} else {
			val = em.Call("<vscale x 16 x i1>", "@llvm.aarch64.sve.rdffr", "")
		}
		di, _, _, ok := arm64ParsePReg(arm64OpText(ins.Args[len(ins.Args)-1]))
		if !ok {
			return fmt.Errorf("arm64 %s expects P dst: %q", name, ins.Raw)
		}
		c.storePIdx(di, val)
		if name == "PRDFFRS" {
			c.sveSetPredFlags(pg, val)
		}
		return nil

	case name == "PPTEST":
		if len(ins.Args) != 2 {
			return fmt.Errorf("arm64 PPTEST expects Pn, Pg: %q", ins.Raw)
		}
		p1, _, _, ok1 := arm64ParsePReg(arm64OpText(ins.Args[0]))
		p2, _, _, ok2 := arm64ParsePReg(arm64OpText(ins.Args[1]))
		if !ok1 || !ok2 {
			return fmt.Errorf("arm64 PPTEST expects P operands: %q", ins.Raw)
		}
		c.sveSetPredFlags(c.loadPIdx(p2), c.loadPIdx(p1))
		return nil

	case name == "PWHILERW" || name == "PWHILEWR":
		return c.lowerSVEWhileConflict(ins)

	case strings.HasPrefix(name, "PWHILE"):
		if len(ins.Args) == 4 {
			return c.lowerSVECountWhile(name, ins)
		}
		if len(ins.Args) == 3 && ins.Args[2].Kind == asm.OpRegList {
			return c.lowerSVEWhilePair(name, ins)
		}
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects Rm, Rn, Pd: %q", name, ins.Raw)
		}
		limit, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		start, err := c.loadReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		ty := "i64"
		if strings.HasSuffix(name, "W") {
			ty, limit, start = "i32", em.Trunc("i64", limit, "i32"), em.Trunc("i64", start, "i32")
		}
		condPart := strings.TrimSuffix(strings.TrimPrefix(name, "PWHILE"), "W")
		pi, laneBits, _, ok := arm64ParsePReg(arm64OpText(ins.Args[2]))
		if !ok {
			return fmt.Errorf("arm64 %s expects single P dst: %q", name, ins.Raw)
		}
		if laneBits == 0 {
			laneBits = 8
		} else if laneBits == 128 {
			laneBits = 64
		}
		baseLanes := 128 / laneBits
		w := em.Call(
			fmt.Sprintf("<vscale x %d x i1>", baseLanes),
			fmt.Sprintf("@llvm.aarch64.sve.while%s.nxv%di1.%s", strings.ToLower(condPart), baseLanes, ty),
			fmt.Sprintf("%s %s, %s %s", ty, start, ty, limit),
		)
		p16 := c.sveI1VecToPred(w, baseLanes)
		c.storePIdx(pi, p16)
		c.sveSetPredFlags(c.sveI1VecToPred(c.sveAllTruePred(baseLanes), baseLanes), p16)
		return nil

	case name == "PCNTP" || strings.Contains(name, "INCP") || strings.Contains(name, "DECP"):
		if name == "PCNTP" && len(ins.Args) == 3 {
			if _, _, ok := parseSVECountReg(arm64OpText(ins.Args[1])); ok {
				return c.lowerSVECountActive(ins)
			}
		}
		if len(ins.Args) < 2 {
			return fmt.Errorf("arm64 %s expects >=2 operands: %q", name, ins.Raw)
		}
		dst := ins.Args[len(ins.Args)-1]
		var pRegs []int
		laneBits := 8
		for _, a := range ins.Args[:len(ins.Args)-1] {
			if pi, lb, _, ok := arm64ParsePReg(arm64OpText(a)); ok {
				if lb > laneBits {
					laneBits = lb
				}
				pRegs = append(pRegs, pi)
			}
		}
		if len(pRegs) == 0 {
			return fmt.Errorf("arm64 %s expects predicate source: %q", name, ins.Raw)
		}
		if laneBits == 128 {
			laneBits = 64
		}
		baseLanes := 128 / laneBits
		pn := c.svePredToI1Vec(pRegs[0], baseLanes)
		pg := pn
		if len(pRegs) > 1 {
			pg = c.svePredToI1Vec(pRegs[1], baseLanes)
		}
		res := em.Call("i64", fmt.Sprintf("@llvm.aarch64.sve.cntp.nxv%di1", baseLanes),
			fmt.Sprintf("<vscale x %d x i1> %s, <vscale x %d x i1> %s", baseLanes, pg, baseLanes, pn))
		if strings.Contains(name, "INCP") || strings.Contains(name, "DECP") {
			if dst.Kind != asm.OpReg {
				return fmt.Errorf("arm64 %s expects register destination: %q", name, ins.Raw)
			}
			oldV, err := c.loadReg(dst.Reg)
			if err != nil {
				return err
			}
			isSub, is32 := strings.Contains(name, "DECP"), strings.HasSuffix(name, "W")
			if strings.HasPrefix(name, "PSQ") || strings.HasPrefix(name, "PUQ") {
				ty := "i64"
				if is32 {
					ty, oldV, res = "i32", em.Trunc("i64", oldV, "i32"), em.Trunc("i64", res, "i32")
				}
				signChar, opWord := "s", "add"
				if strings.HasPrefix(name, "PUQ") {
					signChar = "u"
				}
				if isSub {
					opWord = "sub"
				}
				res = em.Call(ty, fmt.Sprintf("@llvm.%s%s.sat.%s", signChar, opWord, ty), fmt.Sprintf("%s %s, %s %s", ty, oldV, ty, res))
				if is32 {
					res = em.ZExt("i32", res, "i64")
				}
			} else {
				opCode := "add"
				if isSub {
					opCode = "sub"
				}
				res = em.Bin(opCode, "i64", oldV, res)
			}
		}
		if dst.Kind != asm.OpReg {
			return fmt.Errorf("arm64 %s expects register destination: %q", name, ins.Raw)
		}
		return c.storeReg(dst.Reg, res)

	case name == "PAND" || name == "PANDS" || name == "PBIC" || name == "PBICS" ||
		name == "PEOR" || name == "PEORS" || name == "PNAND" || name == "PNANDS" ||
		name == "PNOR" || name == "PNORS" || name == "PORN" || name == "PORNS" ||
		name == "PORR" || name == "PORRS" || name == "PREV" ||
		name == "PBRKA" || name == "PBRKAS" || name == "PBRKB" || name == "PBRKBS" ||
		name == "PBRKPA" || name == "PBRKPAS" || name == "PBRKPB" || name == "PBRKPBS" ||
		name == "PBRKN" || name == "PBRKNS" ||
		name == "PPUNPKLO" || name == "PPUNPKHI" || name == "PTRN1" || name == "PTRN2" ||
		name == "PUZP1" || name == "PUZP2" || name == "PZIP1" || name == "PZIP2":
		return c.lowerARM64SVEPredLogic(name, ins)

	default:
		return fmt.Errorf("arm64: unsupported SVE predicate instruction %s", name)
	}
}

func (c *arm64Ctx) lowerARM64SVEPredLogic(name string, ins asm.Instr) error {
	if len(ins.Args) < 2 {
		return fmt.Errorf("arm64 %s expects >=2 operands: %q", name, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	setFlags := strings.HasSuffix(name, "S")
	base := strings.TrimSuffix(name, "S")
	var srcs []string
	var gVal string
	var gMode byte
	hasG, predLaneBits := false, 0
	for i := 0; i < len(ins.Args)-1; i++ {
		if pi, lb, mode, ok := arm64ParsePReg(arm64OpText(ins.Args[i])); ok {
			v := c.loadPIdx(pi)
			if mode != 0 && i == len(ins.Args)-2 {
				gVal, gMode, hasG = v, mode, true
			} else {
				srcs = append(srcs, v)
				if lb != 0 && predLaneBits == 0 {
					predLaneBits = lb
				}
			}
		}
	}
	dst, dstPi := ins.Args[len(ins.Args)-1], -1
	if dst.Kind != asm.OpRegList {
		if pi, lb, _, ok := arm64ParsePReg(arm64OpText(dst)); ok {
			dstPi = pi
			if lb != 0 {
				predLaneBits = lb
			}
		}
	}
	if predLaneBits == 0 || predLaneBits == 128 {
		predLaneBits = 8
	}
	predBaseLanes := 128 / predLaneBits
	s0 := "zeroinitializer"
	if len(srcs) > 0 {
		s0 = srcs[0]
	}
	s1 := s0
	if len(srcs) > 1 {
		s1 = srcs[1]
	}
	const p16Ty = "<vscale x 16 x i1>"
	allTrue := c.sveAllTruePred(16)
	pg := allTrue
	if hasG {
		pg = gVal
	}
	var res string
	switch base {
	case "PAND", "PEOR", "PORR":
		llOp := map[string]string{"PAND": "and", "PEOR": "xor", "PORR": "or"}[base]
		res = em.Bin(llOp, p16Ty, s0, s1)
	case "PBIC", "PORN":
		llOp := "and"
		if base == "PORN" {
			llOp = "or"
		}
		res = em.Bin(llOp, p16Ty, s1, em.Bin("xor", p16Ty, s0, allTrue))
	case "PNAND", "PNOR":
		llOp := "and"
		if base == "PNOR" {
			llOp = "or"
		}
		res = em.Bin("xor", p16Ty, em.Bin(llOp, p16Ty, s0, s1), allTrue)
	case "PREV":
		if predBaseLanes == 16 {
			res = em.Call(p16Ty, "@llvm.aarch64.sve.rev.nxv16i1", p16Ty+" "+s0)
		} else {
			if !c.nativeAArch64 {
				return fmt.Errorf("%w: arm64 PREV .%c requires a native AArch64 target", asm.ErrProbeNeedsContext, sveLaneLetter(sveIntShape(predLaneBits))-'a'+'A')
			}
			lane := sveLaneLetter(sveIntShape(predLaneBits))
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = call %s asm \"rev $0.%c, $1.%c\", \"=@3Upa,@3Upa\"(%s %s)\n", t, p16Ty, lane, lane, p16Ty, s0)
			res = "%" + t
		}
	case "PBRKA", "PBRKB":
		fn := strings.ToLower(strings.TrimPrefix(base, "P"))
		if gMode == 'M' && dstPi >= 0 {
			res = em.Call(p16Ty, "@llvm.aarch64.sve."+fn, fmt.Sprintf("%s %s, %s %s, %s %s", p16Ty, c.loadPIdx(dstPi), p16Ty, pg, p16Ty, s0))
		} else {
			res = em.Call(p16Ty, "@llvm.aarch64.sve."+fn+".z", fmt.Sprintf("%s %s, %s %s", p16Ty, pg, p16Ty, s0))
		}
		hasG = false
	case "PBRKPA", "PBRKPB":
		fn := strings.ToLower(strings.TrimPrefix(base, "P"))
		res = em.Call(p16Ty, "@llvm.aarch64.sve."+fn+".z", fmt.Sprintf("%s %s, %s %s, %s %s", p16Ty, pg, p16Ty, s1, p16Ty, s0))
		hasG = false
	case "PBRKN":
		pn, pdm := s0, s1
		if len(srcs) >= 2 {
			pn, pdm = s1, s0
		} else if dstPi >= 0 {
			pdm = c.loadPIdx(dstPi)
		}
		res = em.Call(p16Ty, "@llvm.aarch64.sve.brkn.z", fmt.Sprintf("%s %s, %s %s, %s %s", p16Ty, pg, p16Ty, pn, p16Ty, pdm))
		hasG = false
	case "PPUNPKLO", "PPUNPKHI":
		fn := strings.ToLower(strings.TrimPrefix(base, "P"))
		res = c.sveI1VecToPred(em.Call("<vscale x 8 x i1>", "@llvm.aarch64.sve."+fn, p16Ty+" "+s0), 8)
	case "PTRN1", "PTRN2", "PUZP1", "PUZP2", "PZIP1", "PZIP2":
		fn := strings.ToLower(strings.TrimPrefix(base, "P"))
		if predBaseLanes == 16 {
			res = em.Call(p16Ty, "@llvm.aarch64.sve."+fn+".nxv16i1", fmt.Sprintf("%s %s, %s %s", p16Ty, s1, p16Ty, s0))
		} else {
			if !c.nativeAArch64 {
				return fmt.Errorf("%w: arm64 %s .%c requires a native AArch64 target", asm.ErrProbeNeedsContext, base, sveLaneLetter(sveIntShape(predLaneBits))-'a'+'A')
			}
			lane := sveLaneLetter(sveIntShape(predLaneBits))
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = call %s asm \"%s $0.%c, $1.%c, $2.%c\", \"=@3Upa,@3Upa,@3Upa\"(%s %s, %s %s)\n", t, p16Ty, fn, lane, lane, lane, p16Ty, s1, p16Ty, s0)
			res = "%" + t
		}
	}
	if hasG {
		res = em.Bin("and", p16Ty, res, gVal)
	}
	if dst.Kind == asm.OpRegList {
		for _, r := range dst.RegList {
			if pi, _, _, ok := arm64ParsePReg(string(r)); ok {
				c.storePIdx(pi, res)
			}
		}
	} else if pi, _, _, ok := arm64ParsePReg(arm64OpText(dst)); ok {
		c.storePIdx(pi, res)
	} else {
		return fmt.Errorf("arm64 %s expects P dst: %q", name, ins.Raw)
	}
	if setFlags {
		if gVal == "" {
			gVal = allTrue
		}
		c.sveSetPredFlags(gVal, res)
	}
	return nil
}

func sveMemSpec(name string) (isStore, isBcast, isSigned bool, memBits int, ok bool) {
	if name == "ZLDR" || name == "ZSTR" {
		return name == "ZSTR", false, false, 8, true
	}
	var rest string
	switch {
	case strings.HasPrefix(name, "ZLDNT1"):
		rest = strings.TrimPrefix(name, "ZLDNT1")
	case strings.HasPrefix(name, "ZSTNT1"):
		isStore, rest = true, strings.TrimPrefix(name, "ZSTNT1")
	case strings.HasPrefix(name, "ZLD1R"):
		isBcast, rest = true, strings.TrimPrefix(name, "ZLD1R")
	case strings.HasPrefix(name, "ZLD1"):
		rest = strings.TrimPrefix(name, "ZLD1")
	case strings.HasPrefix(name, "ZST1"):
		isStore, rest = true, strings.TrimPrefix(name, "ZST1")
	default:
		return false, false, false, 0, false
	}
	if !isStore && strings.HasPrefix(rest, "S") {
		isSigned, rest = true, rest[1:]
	}
	switch rest {
	case "B":
		memBits = 8
	case "H":
		memBits = 16
	case "W":
		memBits = 32
	case "D":
		if isSigned {
			return false, false, false, 0, false
		}
		memBits = 64
	default:
		return false, false, false, 0, false
	}
	return isStore, isBcast, isSigned, memBits, true
}

// 4. Scalable SVE Load/Store/Prefetch.
func (c *arm64Ctx) lowerARM64SVEMem(op asm.Op, ins asm.Instr) error {
	name := string(op)
	if name == "ZPRFB" || name == "ZPRFD" || name == "ZPRFH" || name == "ZPRFW" {
		return nil
	}
	isStore, isBcast, isSigned, memBits, supported := sveMemSpec(name)
	if !supported {
		return fmt.Errorf("arm64: unsupported SVE memory instruction %s", name)
	}
	if len(ins.Args) == 3 {
		if pn, suffix, ok := parseSVECountReg(arm64OpText(ins.Args[1])); ok {
			if isBcast || isSigned || name == "ZLDR" || name == "ZSTR" {
				return fmt.Errorf("arm64 %s does not accept a predicate counter: %q", name, ins.Raw)
			}
			return c.lowerSVECountMemory(name, ins, isStore, memBits, pn, suffix)
		}
	}
	var zRegs []int
	laneBits, pIdx, hasMem := memBits, -1, false
	var memOp asm.Operand
	var gprArgs []asm.Reg
	addZ := func(s string) bool {
		if zi, lb, _, ok := arm64ParseZReg(s); ok {
			zRegs = append(zRegs, zi)
			if lb != 0 {
				laneBits = lb
			}
			return true
		}
		return false
	}
	for _, a := range ins.Args {
		switch a.Kind {
		case asm.OpRegList:
			for _, r := range a.RegList {
				addZ(string(r))
			}
		case asm.OpMem:
			memOp, hasMem = a, true
		case asm.OpSym:
			if addZ(a.Sym) {
			} else if pi, _, _, ok := arm64ParsePReg(a.Sym); ok {
				pIdx = pi
			} else if !hasMem {
				memOp, hasMem = a, true
			}
		case asm.OpReg:
			if addZ(string(a.Reg)) {
			} else if pi, _, _, ok := arm64ParsePReg(string(a.Reg)); ok {
				pIdx = pi
			} else {
				gprArgs = append(gprArgs, a.Reg)
			}
		}
	}
	if !hasMem && len(gprArgs) > 0 {
		mem := asm.MemRef{Base: gprArgs[0]}
		if len(gprArgs) > 1 {
			mem.Index = gprArgs[1]
		}
		memOp, hasMem = asm.Operand{Kind: asm.OpMem, Mem: mem}, true
	}
	if !hasMem && len(zRegs) >= 2 {
		off := int64(0)
		for _, a := range ins.Args {
			if a.Kind == asm.OpImm {
				off = a.Imm
			}
		}
		addrZ := zRegs[0]
		if isStore {
			addrZ, zRegs = zRegs[len(zRegs)-1], zRegs[:len(zRegs)-1]
		} else {
			zRegs = zRegs[1:]
		}
		memOp, hasMem = asm.Operand{Kind: asm.OpMem, Mem: asm.MemRef{Base: asm.Reg(fmt.Sprintf("Z%d.D", addrZ)), Off: off}}, true
	}
	if !hasMem || len(zRegs) == 0 {
		return fmt.Errorf("arm64 %s missing mem or Z operand: %q", name, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if name == "ZLDR" || name == "ZSTR" {
		me, err := c.sveEvalMemPtr(memOp, 16)
		if err != nil {
			return err
		}
		if isStore {
			srcB, _ := c.loadZIdx(zRegs[0])
			em.StoreAlign("<vscale x 16 x i8>", srcB, me.ptr, 1)
			return nil
		}
		return c.storeZIdx(zRegs[0], em.LoadAlign("<vscale x 16 x i8>", me.ptr, 1))
	}
	if pIdx < 0 {
		return fmt.Errorf("arm64 %s requires predicate register P0..P15: %q", name, ins.Raw)
	}
	if laneBits == 128 {
		laneBits = 64
	}
	if laneBits < memBits {
		laneBits = memBits
	}
	baseLanes := 16 / (laneBits / 8)
	memBytesPerVec := int64(baseLanes * (memBits / 8))
	me, err := c.sveEvalMemPtr(memOp, memBytesPerVec)
	if err != nil {
		return err
	}
	vecTy := fmt.Sprintf("<vscale x %d x i%d>", baseLanes, laneBits)
	memVecTy := fmt.Sprintf("<vscale x %d x i%d>", baseLanes, memBits)
	predTy := fmt.Sprintf("<vscale x %d x i1>", baseLanes)
	mvec := c.svePredToI1Vec(pIdx, baseLanes)
	extendLoaded := func(loaded string) string {
		if memBits == laneBits {
			return loaded
		}
		extOp := "zext"
		if isSigned {
			extOp = "sext"
		}
		return em.Cast(extOp, memVecTy, loaded, vecTy)
	}
	truncForStore := func(srcVec string) string {
		if memBits == laneBits {
			return srcVec
		}
		return em.Trunc(vecTy, srcVec, memVecTy)
	}

	if me.hasZ {
		zMemLB := me.zLaneBits
		if zMemLB == 0 {
			zMemLB = laneBits
		}
		if zMemLB != 32 && zMemLB != 64 {
			return fmt.Errorf("arm64 %s unsupported SVE gather/scatter index width %d: %q", name, zMemLB, ins.Raw)
		}
		if zMemLB != laneBits {
			return fmt.Errorf("arm64 %s gather/scatter index width %d must match data lane width %d: %q", name, zMemLB, laneBits, ins.Raw)
		}
		maxShift, _ := sveScaleToShift(int64(memBits / 8))
		if me.zShift != 0 && me.zShift != maxShift {
			return fmt.Errorf("arm64 %s invalid gather/scatter shift <<%d for %d-bit memory element: %q", name, me.zShift, memBits, ins.Raw)
		}
		if me.zExt != "" && me.zExt != asm.ExtendUXTW && me.zExt != asm.ExtendSXTW {
			return fmt.Errorf("arm64 %s unsupported gather/scatter extension %s: %q", name, me.zExt, ins.Raw)
		}
		zMemRaw, _ := c.loadZIdx(me.zIdx)
		idxFullTy := fmt.Sprintf("<vscale x %d x i%d>", baseLanes, zMemLB)
		qTy := fmt.Sprintf("<vscale x %d x i64>", baseLanes)
		i64v := em.Bitcast("<vscale x 16 x i8>", zMemRaw, idxFullTy)
		extOp := "zext"
		if me.zExt == asm.ExtendSXTW {
			extOp = "sext"
		}
		if zMemLB == 32 {
			i64v = em.Cast(extOp, idxFullTy, i64v, qTy)
		} else if me.zExt == asm.ExtendUXTW || me.zExt == asm.ExtendSXTW {
			wTy := fmt.Sprintf("<vscale x %d x i32>", baseLanes)
			i64v = em.Cast(extOp, wTy, em.Trunc(idxFullTy, i64v, wTy), qTy)
		}
		if me.zShift > 0 {
			i64v = em.Bin("shl", qTy, i64v, c.sveSplatVal(baseLanes, "i64", strconv.FormatUint(uint64(me.zShift), 10)))
		}
		ptrsTy := fmt.Sprintf("<vscale x %d x ptr>", baseLanes)
		ptrs := em.Cast("inttoptr", qTy, em.Bin("add", qTy, c.sveSplatVal(baseLanes, "i64", me.baseAddr), i64v), ptrsTy)
		if isStore {
			srcB, _ := c.loadZIdx(zRegs[0])
			sv := truncForStore(em.Bitcast("<vscale x 16 x i8>", srcB, vecTy))
			em.CallVoid(fmt.Sprintf("@llvm.masked.scatter.nxv%di%d.nxv%dp0", baseLanes, memBits, baseLanes),
				fmt.Sprintf("%s %s, %s %s, i32 1, %s %s", memVecTy, sv, ptrsTy, ptrs, predTy, mvec))
			return nil
		}
		g := em.Call(memVecTy, fmt.Sprintf("@llvm.masked.gather.nxv%di%d.nxv%dp0", baseLanes, memBits, baseLanes),
			fmt.Sprintf("%s %s, i32 1, %s %s, %s zeroinitializer", ptrsTy, ptrs, predTy, mvec, memVecTy))
		return c.storeZIdx(zRegs[0], em.Bitcast(vecTy, extendLoaded(g), "<vscale x 16 x i8>"))
	}

	if isBcast {
		memElemTy, elemTy := fmt.Sprintf("i%d", memBits), fmt.Sprintf("i%d", laneBits)
		anyActive := em.Call("i1", "@llvm.aarch64.sve.ptest.any",
			fmt.Sprintf("<vscale x 16 x i1> %s, <vscale x 16 x i1> %s", c.sveAllTruePred(16), c.sveI1VecToPred(mvec, baseLanes)))
		m1 := em.InsertElem("<1 x i1>", "poison", "i1", anyActive, "i64", "0")
		ldv := em.Call("<1 x "+memElemTy+">", fmt.Sprintf("@llvm.masked.load.v1i%d.p0", memBits),
			fmt.Sprintf("ptr %s, i32 1, <1 x i1> %s, <1 x %s> zeroinitializer", me.ptr, m1, memElemTy))
		val := em.ExtractElem("<1 x "+memElemTy+">", ldv, "i64", "0")
		if memBits < laneBits {
			extOp := "zext"
			if isSigned {
				extOp = "sext"
			}
			val = em.Cast(extOp, memElemTy, val, elemTy)
		}
		sel := em.SelectVec(predTy, mvec, vecTy, c.sveSplatVal(baseLanes, elemTy, val), "zeroinitializer")
		return c.storeZIdx(zRegs[0], em.Bitcast(vecTy, sel, "<vscale x 16 x i8>"))
	}

	for ri, zi := range zRegs {
		curPtr := me.ptr
		if ri > 0 {
			curPtr = em.GEP("i8", me.ptr, "i64", c.sveScaledVLBytes(int64(ri), memBytesPerVec))
		}
		if isStore {
			srcB, _ := c.loadZIdx(zi)
			sv := truncForStore(em.Bitcast("<vscale x 16 x i8>", srcB, vecTy))
			em.CallVoid(fmt.Sprintf("@llvm.masked.store.nxv%di%d.p0", baseLanes, memBits),
				fmt.Sprintf("%s %s, ptr %s, i32 1, %s %s", memVecTy, sv, curPtr, predTy, mvec))
		} else {
			ld := em.Call(memVecTy, fmt.Sprintf("@llvm.masked.load.nxv%di%d.p0", baseLanes, memBits),
				fmt.Sprintf("ptr %s, i32 1, %s %s, %s zeroinitializer", curPtr, predTy, mvec, memVecTy))
			if err := c.storeZIdx(zi, em.Bitcast(vecTy, extendLoaded(ld), "<vscale x 16 x i8>")); err != nil {
				return err
			}
		}
	}
	return nil
}

var svePTruePatterns = map[string]int32{
	"POW2": 0, "VL1": 1, "VL2": 2, "VL3": 3, "VL4": 4, "VL5": 5, "VL6": 6, "VL7": 7,
	"VL8": 8, "VL16": 9, "VL32": 10, "VL64": 11, "VL128": 12, "VL256": 13,
	"MUL4": 29, "MUL3": 30, "ALL": 31,
}

func sveParsePTruePattern(op asm.Operand) (int32, bool) {
	if op.Kind == asm.OpImm {
		if op.ImmRaw != "" || op.Imm < 0 || op.Imm > 31 {
			return 0, false
		}
		return int32(op.Imm), true
	}
	pat, ok := svePTruePatterns[strings.ToUpper(strings.TrimSpace(arm64OpText(op)))]
	return pat, ok
}

func sveFPALUImmediate(op asm.Operand) (float64, bool) {
	if op.Kind != asm.OpImm || op.ImmRaw != "" {
		return 0, false
	}
	if op.Imm == 0 || op.Imm == 1 || op.Imm == 2 {
		return float64(op.Imm), true
	}
	return sveFloatImmediate(op)
}

func sveFPElemType(laneBits, baseLanes int) (fpElem, mangle, fpTy string) {
	fpElem, mangle = "float", fmt.Sprintf("nxv%df32", baseLanes)
	if laneBits == 16 {
		fpElem, mangle = "half", fmt.Sprintf("nxv%df16", baseLanes)
	} else if laneBits == 64 {
		fpElem, mangle = "double", fmt.Sprintf("nxv%df64", baseLanes)
	}
	return fpElem, mangle, fmt.Sprintf("<vscale x %d x %s>", baseLanes, fpElem)
}

var sveIntCmpPreds = map[string]string{
	"EQ": "eq", "NE": "ne", "GE": "sge", "GT": "sgt", "LE": "sle", "LT": "slt",
	"HI": "ugt", "HS": "uge", "LO": "ult", "LS": "ule",
}

// 5. Scalable SVE Vector Compare -> Predicate.
func (c *arm64Ctx) lowerARM64SVECmp(op asm.Op, ins asm.Instr) error {
	if len(ins.Args) < 3 {
		return fmt.Errorf("arm64 %s expects >=3 operands: %q", op, ins.Raw)
	}
	em, name := asm.NewIREmitter(c.b, c.newTmp), string(op)
	isFP := strings.HasPrefix(name, "ZF")
	if isFP && c.explicitFPEnvironment {
		return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, name)
	}
	dstIdx, laneBits, _, ok := arm64ParsePReg(arm64OpText(ins.Args[len(ins.Args)-1]))
	if !ok {
		return fmt.Errorf("arm64 %s expects P dst: %q", name, ins.Raw)
	}
	gIdx, hasImm, immVal := -1, false, int64(0)
	var vecSrcs []string
	var srcLBs []int
	for _, a := range ins.Args[:len(ins.Args)-1] {
		if a.Kind == asm.OpImm {
			immVal, hasImm = a.Imm, true
		} else if pi, lb, _, ok := arm64ParsePReg(arm64OpText(a)); ok {
			gIdx = pi
			if laneBits == 0 && lb != 0 {
				laneBits = lb
			}
		} else if zi, lb, _, ok := arm64ParseZReg(arm64OpText(a)); ok {
			v, _ := c.loadZIdx(zi)
			vecSrcs, srcLBs = append(vecSrcs, v), append(srcLBs, lb)
		}
	}
	if laneBits == 0 {
		if len(srcLBs) > 0 && srcLBs[len(srcLBs)-1] != 0 {
			laneBits = srcLBs[len(srcLBs)-1]
		} else {
			laneBits = 32
		}
	}
	if laneBits == 128 {
		laneBits = 64
	}
	baseLanes := 16 / (laneBits / 8)
	lhsRaw, rhsRaw := "zeroinitializer", "zeroinitializer"
	if !hasImm && len(vecSrcs) > 1 {
		lhsRaw, rhsRaw = vecSrcs[1], vecSrcs[0]
	} else if len(vecSrcs) > 0 {
		lhsRaw = vecSrcs[0]
	}
	var cmpVec string
	widePredApplied := false
	if isFP {
		_, mangle, fpTy := sveFPElemType(laneBits, baseLanes)
		lhs, rhs := em.Bitcast("<vscale x 16 x i8>", lhsRaw, fpTy), "zeroinitializer"
		if !hasImm && len(vecSrcs) > 1 {
			rhs = em.Bitcast("<vscale x 16 x i8>", rhsRaw, fpTy)
		}
		if name == "ZFACGE" || name == "ZFACGT" {
			lhs = em.Call(fpTy, "@llvm.fabs."+mangle, fpTy+" "+lhs)
			rhs = em.Call(fpTy, "@llvm.fabs."+mangle, fpTy+" "+rhs)
		}
		pred := "oeq"
		for _, kv := range [][2]string{{"GE", "oge"}, {"GT", "ogt"}, {"LE", "ole"}, {"LT", "olt"}, {"NE", "une"}, {"UO", "uno"}} {
			if strings.Contains(name, kv[0]) {
				pred = kv[1]
				break
			}
		}
		cmpVec = em.FCmp(pred, fpTy, lhs, rhs)
	} else if !hasImm && len(vecSrcs) == 2 && srcLBs[0] == 64 && laneBits < 64 {
		vecTy := fmt.Sprintf("<vscale x %d x i%d>", baseLanes, laneBits)
		ab := em.Bitcast("<vscale x 16 x i8>", lhsRaw, vecTy)
		bb := em.Bitcast("<vscale x 16 x i8>", rhsRaw, "<vscale x 2 x i64>")
		suf := ""
		if len(name) >= 2 {
			suf = name[len(name)-2:]
		}
		if _, ok := sveIntCmpPreds[suf]; !ok {
			return fmt.Errorf("arm64: unsupported SVE wide compare instruction %s", name)
		}
		pgLane := c.sveAllTruePred(baseLanes)
		if gIdx >= 0 {
			pgLane = c.svePredToI1Vec(gIdx, baseLanes)
		}
		cmpVec = em.Call(fmt.Sprintf("<vscale x %d x i1>", baseLanes),
			fmt.Sprintf("@llvm.aarch64.sve.cmp%s.wide.nxv%di%d", strings.ToLower(suf), baseLanes, laneBits),
			fmt.Sprintf("<vscale x %d x i1> %s, %s %s, <vscale x 2 x i64> %s", baseLanes, pgLane, vecTy, ab, bb))
		widePredApplied = true
	} else {
		if name == "ZMATCH" || name == "ZNMATCH" {
			return fmt.Errorf("arm64: unsupported SVE match instruction %s", name)
		}
		elemTy := fmt.Sprintf("i%d", laneBits)
		vecTy := fmt.Sprintf("<vscale x %d x %s>", baseLanes, elemTy)
		ab, rhs := em.Bitcast("<vscale x 16 x i8>", lhsRaw, vecTy), "zeroinitializer"
		if hasImm {
			rhs = c.sveSplatVal(baseLanes, elemTy, strconv.FormatInt(immVal, 10))
		} else if len(vecSrcs) > 1 {
			rhs = em.Bitcast("<vscale x 16 x i8>", rhsRaw, vecTy)
		}
		pred := "eq"
		if len(name) >= 2 {
			if p, ok := sveIntCmpPreds[name[len(name)-2:]]; ok {
				pred = p
			}
		}
		cmpVec = em.ICmp(pred, vecTy, ab, rhs)
	}
	res16 := c.sveI1VecToPred(cmpVec, baseLanes)
	pg := c.sveI1VecToPred(c.sveAllTruePred(baseLanes), baseLanes)
	if gIdx >= 0 {
		pg = c.sveI1VecToPred(c.svePredToI1Vec(gIdx, baseLanes), baseLanes)
		if !widePredApplied {
			res16 = em.Bin("and", "<vscale x 16 x i1>", res16, pg)
		}
	}
	c.storePIdx(dstIdx, res16)
	if !isFP {
		c.sveSetPredFlags(pg, res16)
	}
	return nil
}

var (
	sveFPUnaryIntr = map[string]string{
		"ZFSQRT": "sqrt", "ZFABS": "fabs", "ZFRINTI": "nearbyint", "ZFRINTX": "rint",
		"ZFRINTM": "floor", "ZFRINTP": "ceil", "ZFRINTZ": "trunc", "ZFRINTA": "round", "ZFRINTN": "roundeven",
	}
	sveFPBinOp   = map[string]string{"ZFADD": "fadd", "ZFSUB": "fsub", "ZFMUL": "fmul", "ZFDIV": "fdiv"}
	sveFPBinIntr = map[string]string{"ZFMAX": "maximum", "ZFMAXNM": "maxnum", "ZFMIN": "minimum", "ZFMINNM": "minnum"}
)

// 6. Scalable SVE Floating-Point ALU / FMA / Convert.
func (c *arm64Ctx) lowerARM64SVEFP(op asm.Op, ins asm.Instr) error {
	em, name := asm.NewIREmitter(c.b, c.newTmp), string(op)
	if c.explicitFPEnvironment {
		return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, name)
	}
	if len(ins.Args) < 2 {
		return fmt.Errorf("arm64 %s expects >=2 operands: %q", name, ins.Raw)
	}
	dstZ, laneBits, _, dstIsZ := arm64ParseZReg(arm64OpText(ins.Args[len(ins.Args)-1]))
	if !dstIsZ {
		return fmt.Errorf("arm64 %s unsupported dst: %q", name, ins.Raw)
	}
	if laneBits == 0 {
		laneBits = sveInferLaneBits(ins.Args, name)
	}
	if laneBits != 16 && laneBits != 32 && laneBits != 64 {
		laneBits = 32
	}
	baseLanes := 16 / (laneBits / 8)
	fpElem, mangle, fpTy := sveFPElemType(laneBits, baseLanes)

	gIdx, hasImm := -1, false
	var gMode byte
	var srcs []string
	var immFloat float64
	for _, a := range ins.Args[:len(ins.Args)-1] {
		if a.Kind == asm.OpImm {
			f, ok := sveFPALUImmediate(a)
			if !ok {
				return fmt.Errorf("arm64 %s expects an encodable floating-point immediate: %q", name, ins.Raw)
			}
			immFloat, hasImm = f, true
		} else if pi, _, mode, ok := arm64ParsePReg(arm64OpText(a)); ok {
			gIdx, gMode = pi, mode
		} else if zi, _, _, ok := arm64ParseZReg(arm64OpText(a)); ok {
			v, _ := c.loadZIdx(zi)
			srcs = append(srcs, v)
		}
	}
	if len(srcs) == 0 {
		return fmt.Errorf("arm64 %s missing vector source: %q", name, ins.Raw)
	}
	var abVal, bbVal string
	if hasImm {
		lit := "0.0"
		if immFloat != 0 {
			lit = fmt.Sprintf("0x%016X", math.Float64bits(immFloat))
		}
		abVal = c.sveSplatVal(baseLanes, fpElem, lit)
		bbVal = em.Bitcast("<vscale x 16 x i8>", srcs[0], fpTy)
	} else {
		abVal = em.Bitcast("<vscale x 16 x i8>", srcs[0], fpTy)
		bbVal = abVal
		if len(srcs) > 1 {
			bbVal = em.Bitcast("<vscale x 16 x i8>", srcs[1], fpTy)
		}
	}

	var resFP string
	switch {
	case name == "ZFNEG":
		resFP = em.Unary("fneg", fpTy, abVal)
	case sveFPUnaryIntr[name] != "":
		resFP = em.Call(fpTy, "@llvm."+sveFPUnaryIntr[name]+"."+mangle, fpTy+" "+abVal)
	case sveFPBinOp[name] != "":
		resFP = em.Bin(sveFPBinOp[name], fpTy, bbVal, abVal)
	case sveFPBinIntr[name] != "":
		resFP = em.Call(fpTy, "@llvm."+sveFPBinIntr[name]+"."+mangle, fmt.Sprintf("%s %s, %s %s", fpTy, bbVal, fpTy, abVal))
	case name == "ZFMLA" || name == "ZFMLS" || name == "ZFMAD" || name == "ZFMSB":
		oldB, _ := c.loadZIdx(dstZ)
		ob := em.Bitcast("<vscale x 16 x i8>", oldB, fpTy)
		mulA, mulB, acc := abVal, bbVal, ob
		if name == "ZFMAD" || name == "ZFMSB" {
			mulA, mulB, acc = ob, bbVal, abVal
		}
		if name == "ZFMLS" || name == "ZFMSB" {
			mulA = em.Unary("fneg", fpTy, mulA)
		}
		resFP = em.Call(fpTy, "@llvm.fma."+mangle, fmt.Sprintf("%s %s, %s %s, %s %s", fpTy, mulA, fpTy, mulB, fpTy, acc))
	default:
		return fmt.Errorf("arm64: unsupported SVE floating-point instruction %s", name)
	}
	return c.sveStoreVecResult(dstZ, nil, gIdx, gMode, baseLanes, laneBits, em.Bitcast(fpTy, resFP, "<vscale x 16 x i8>"))
}

var (
	sveALUBinOp = map[string]string{"ZAND": "and", "ZORR": "or", "ZEOR": "xor", "ZADD": "add", "ZSUB": "sub", "ZMUL": "mul"}
	sveALUBinIn = map[string]string{
		"ZSQADD": "sadd.sat", "ZUQADD": "uadd.sat", "ZSQSUB": "ssub.sat", "ZUQSUB": "usub.sat",
		"ZSMAX": "smax", "ZSMIN": "smin", "ZUMAX": "umax", "ZUMIN": "umin",
	}
)

// 7. Scalable SVE Integer ALU / Shifts / Unary / Select / Moves.
func (c *arm64Ctx) lowerARM64SVEALU(op asm.Op, ins asm.Instr) error {
	em, name := asm.NewIREmitter(c.b, c.newTmp), string(op)
	if len(ins.Args) < 1 {
		return fmt.Errorf("arm64 %s expects >=1 operand: %q", name, ins.Raw)
	}
	dstOp := ins.Args[len(ins.Args)-1]
	dstZ, dstLB, _, dstIsZ := arm64ParseZReg(arm64OpText(dstOp))
	var dstList []int
	if dstOp.Kind == asm.OpRegList {
		for _, r := range dstOp.RegList {
			if zi, lb, _, ok := arm64ParseZReg(string(r)); ok {
				dstList = append(dstList, zi)
				if lb != 0 {
					dstLB = lb
				}
			}
		}
	}
	if !dstIsZ && len(dstList) == 0 {
		return fmt.Errorf("arm64: unsupported SVE instruction %s", name)
	}
	laneBits := dstLB
	if laneBits == 0 {
		laneBits = sveInferLaneBits(ins.Args, name)
	}
	if laneBits == 0 || laneBits == 128 {
		laneBits = 32
	}
	baseLanes := 16 / (laneBits / 8)
	elemTy := fmt.Sprintf("i%d", laneBits)
	vecTy := fmt.Sprintf("<vscale x %d x %s>", baseLanes, elemTy)
	nxvSuf := fmt.Sprintf("nxv%di%d", baseLanes, laneBits)

	if name == "ZTBL" || name == "ZUMULLB" {
		return c.lowerSVETableOrMultiply(op, ins, dstZ, laneBits)
	}
	gIdx, hasScalar := -1, false
	var gMode byte
	var vecSrcs []string
	var scalarVal string
	for _, a := range ins.Args[:len(ins.Args)-1] {
		if a.Kind == asm.OpImm {
			scalarVal, hasScalar = strconv.FormatInt(a.Imm, 10), true
		} else if pi, _, mode, ok := arm64ParsePReg(arm64OpText(a)); ok {
			gIdx, gMode = pi, mode
		} else if zi, _, _, ok := arm64ParseZReg(arm64OpText(a)); ok {
			v, _ := c.loadZIdx(zi)
			vecSrcs = append(vecSrcs, v)
		} else if a.Kind == asm.OpReg {
			if rv, err := c.loadReg(a.Reg); err == nil {
				scalarVal, hasScalar = rv, true
			}
		}
	}
	splatScalar := func() string {
		sv := scalarVal
		if laneBits < 64 {
			sv = em.Trunc("i64", sv, elemTy)
		}
		return c.sveSplatVal(baseLanes, elemTy, sv)
	}
	var aVec string
	if len(vecSrcs) > 0 {
		aVec = em.Bitcast("<vscale x 16 x i8>", vecSrcs[0], vecTy)
	} else if hasScalar {
		aVec = splatScalar()
	} else {
		return fmt.Errorf("arm64 %s missing source operand: %q", name, ins.Raw)
	}
	bVec := aVec
	if len(vecSrcs) > 1 {
		bVec = em.Bitcast("<vscale x 16 x i8>", vecSrcs[1], vecTy)
	} else if hasScalar && len(vecSrcs) > 0 {
		bVec = splatScalar()
	}

	var resVec string
	switch {
	case name == "ZMOV" || name == "ZDUP" || name == "ZCPY":
		resVec = aVec
		if _, w, lane, ok := arm64ParseZReg(arm64OpText(ins.Args[0])); ok && lane >= 0 && name == "ZDUP" {
			if w == 128 && dstLB == 128 && lane < 4 {
				if !c.nativeAArch64 {
					return fmt.Errorf("%w: arm64 ZDUP .Q requires a native AArch64 target", asm.ErrProbeNeedsContext)
				}
				r := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = call <vscale x 16 x i8> asm \"dup $0.q, $1.q[%d]\", \"=w,w\"(<vscale x 16 x i8> %s)\n", r, lane, vecSrcs[0])
				return c.storeZIdx(dstZ, "%"+r)
			}
			if w != laneBits || w == 128 {
				return fmt.Errorf("unsupported ZDUP indexed width: %s", ins.Raw)
			}
			e := em.ExtractElem(vecTy, aVec, "i64", strconv.Itoa(lane))
			if lane >= baseLanes {
				e = em.Select(em.ICmp("ult", "i64", strconv.Itoa(lane), c.sveScaledVLBytes(1, int64(baseLanes))), elemTy, e, "0")
			}
			resVec = c.sveSplatVal(baseLanes, elemTy, e)
		}
	case name == "ZABS":
		resVec = em.Call(vecTy, "@llvm.abs."+nxvSuf, vecTy+" "+aVec+", i1 false")
	case name == "ZNEG":
		resVec = em.Bin("sub", vecTy, "zeroinitializer", aVec)
	case name == "ZNOT":
		resVec = em.Bin("xor", vecTy, aVec, c.sveSplatVal(baseLanes, elemTy, "-1"))
	case name == "ZCNT":
		resVec = em.Call(vecTy, "@llvm.ctpop."+nxvSuf, vecTy+" "+aVec)
	case name == "ZCLZ":
		resVec = em.Call(vecTy, "@llvm.ctlz."+nxvSuf, vecTy+" "+aVec+", i1 false")
	case name == "ZRBIT":
		resVec = em.Call(vecTy, "@llvm.bitreverse."+nxvSuf, vecTy+" "+aVec)
	case sveALUBinIn[name] != "":
		if !hasScalar && (name == "ZSQSUB" || name == "ZUQSUB") {
			aVec, bVec = bVec, aVec
		}
		resVec = em.Call(vecTy, "@llvm."+sveALUBinIn[name]+"."+nxvSuf, fmt.Sprintf("%s %s, %s %s", vecTy, aVec, vecTy, bVec))
	case sveALUBinOp[name] != "":
		if !hasScalar && name == "ZSUB" {
			aVec, bVec = bVec, aVec
		}
		resVec = em.Bin(sveALUBinOp[name], vecTy, aVec, bVec)
	case name == "ZBIC":
		if !hasScalar {
			aVec, bVec = bVec, aVec
		}
		resVec = em.Bin("and", vecTy, aVec, em.Bin("xor", vecTy, bVec, c.sveSplatVal(baseLanes, elemTy, "-1")))
	case name == "ZLSL" || name == "ZLSR" || name == "ZASR":
		data, count, countsTy, fn := bVec, aVec, vecTy, strings.ToLower(strings.TrimPrefix(name, "Z"))
		if ins.Args[0].Kind == asm.OpImm {
			data, count = aVec, bVec
		} else if _, width, _, ok := arm64ParseZReg(arm64OpText(ins.Args[0])); ok && width == 64 && laneBits < 64 {
			fn, countsTy = fn+".wide", "<vscale x 2 x i64>"
			count = em.Bitcast("<vscale x 16 x i8>", vecSrcs[0], countsTy)
		}
		resVec = em.Call(vecTy, "@llvm.aarch64.sve."+fn+"."+nxvSuf,
			fmt.Sprintf("<vscale x %d x i1> %s, %s %s, %s %s", baseLanes, c.sveAllTruePred(baseLanes), vecTy, data, countsTy, count))
	case name == "ZSEL":
		if gIdx < 0 {
			return fmt.Errorf("arm64 ZSEL requires predicate register: %q", ins.Raw)
		}
		sel := em.SelectVec(fmt.Sprintf("<vscale x %d x i1>", baseLanes), c.svePredToI1Vec(gIdx, baseLanes), vecTy, bVec, aVec)
		return c.sveStoreVecResult(dstZ, dstList, -1, 0, baseLanes, laneBits, em.Bitcast(vecTy, sel, "<vscale x 16 x i8>"))
	default:
		return fmt.Errorf("arm64: unsupported SVE instruction %s", name)
	}
	return c.sveStoreVecResult(dstZ, dstList, gIdx, gMode, baseLanes, laneBits, em.Bitcast(vecTy, resVec, "<vscale x 16 x i8>"))
}

func (c *arm64Ctx) sveStoreVecResult(dstZ int, dstList []int, gIdx int, gMode byte, baseLanes, laneBits int, outBytes string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	applyPred := func(targetIdx int) (string, error) {
		if gIdx < 0 {
			return outBytes, nil
		}
		mv := c.svePredToI1Vec(gIdx, baseLanes)
		vecTy := fmt.Sprintf("<vscale x %d x i%d>", baseLanes, laneBits)
		rb, fb := em.Bitcast("<vscale x 16 x i8>", outBytes, vecTy), "zeroinitializer"
		if gMode != 'Z' {
			oldB, _ := c.loadZIdx(targetIdx)
			fb = em.Bitcast("<vscale x 16 x i8>", oldB, vecTy)
		}
		return em.Bitcast(vecTy, em.SelectVec(fmt.Sprintf("<vscale x %d x i1>", baseLanes), mv, vecTy, rb, fb), "<vscale x 16 x i8>"), nil
	}
	if len(dstList) > 0 {
		for _, zi := range dstList {
			v, err := applyPred(zi)
			if err != nil {
				return err
			}
			if err := c.storeZIdx(zi, v); err != nil {
				return err
			}
		}
		return nil
	}
	v, err := applyPred(dstZ)
	if err != nil {
		return err
	}
	return c.storeZIdx(dstZ, v)
}

func sveInferLaneBits(args []asm.Operand, opName string) int {
	for i := len(args) - 1; i >= 0; i-- {
		if _, lb, _, ok := arm64ParseZReg(arm64OpText(args[i])); ok && lb != 0 {
			return lb
		}
		if _, lb, _, ok := arm64ParsePReg(arm64OpText(args[i])); ok && lb != 0 {
			return lb
		}
	}
	switch {
	case strings.HasSuffix(opName, "B"):
		return 8
	case strings.HasSuffix(opName, "H"):
		return 16
	case strings.HasSuffix(opName, "D"):
		return 64
	default:
		return 32
	}
}

func arm64IntSplat(lanes, bits int, val int64) string {
	elems := make([]string, lanes)
	for i := range elems {
		elems[i] = fmt.Sprintf("i%d %d", bits, val)
	}
	return "<" + strings.Join(elems, ", ") + ">"
}
