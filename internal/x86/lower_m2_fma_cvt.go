package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// M2 Family 1 (FMA3 + 4FMA) and Family 2 (CVT*/VCVT*) declarative specs and
// parameterized LLVM IR lowering templates.

const (
	fmaModeAdd    uint16 = 0
	fmaModeSub    uint16 = 1
	fmaModeNAdd   uint16 = 2
	fmaModeNSub   uint16 = 3
	fmaModeAddSub uint16 = 4
	fmaModeSubAdd uint16 = 5

	fmaOrder132 uint16 = 0 << 4
	fmaOrder213 uint16 = 1 << 4
	fmaOrder231 uint16 = 2 << 4
	fmaOrder4x  uint16 = 3 << 4

	fmaScalarFlag uint16 = 1 << 8
)

const (
	cvtKindSInt uint16 = 0
	cvtKindUInt uint16 = 1
	cvtKindFP   uint16 = 2
	cvtKindFP16 uint16 = 3

	cvtScalarFlag uint16 = 1 << 8
	cvtImmFlag    uint16 = 1 << 9
	cvtMem128Flag uint16 = 1 << 10 // explicit X suffix (128-bit memory src)
	cvtMem256Flag uint16 = 1 << 11 // explicit Y suffix (256-bit memory src)
)

func cvtSub(srcKind, dstKind, flags uint16) uint16 {
	return srcKind | (dstKind << 4) | flags
}

var x86M2FMACVTSpecs = asm.MergeOpSpecs(
	// Family 1: FMA3 (58 ops) + 4FMA (4 ops) = 62 ops
	func() []asm.OpSpec {
		modes := []struct {
			pfx       string
			mode      uint16
			hasScalar bool
		}{
			{"VFMADD", fmaModeAdd, true}, {"VFMSUB", fmaModeSub, true},
			{"VFNMADD", fmaModeNAdd, true}, {"VFNMSUB", fmaModeNSub, true},
			{"VFMADDSUB", fmaModeAddSub, false}, {"VFMSUBADD", fmaModeSubAdd, false},
		}
		orders := []struct {
			s string
			o uint16
		}{{"132", fmaOrder132}, {"213", fmaOrder213}, {"231", fmaOrder231}}
		var out []asm.OpSpec
		for _, m := range modes {
			for _, o := range orders {
				out = append(out,
					asm.OpSpec{Op: asm.Op(m.pfx + o.s + "PS"), Family: asm.FamilyVecFMA, SubOp: m.mode | o.o, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
					asm.OpSpec{Op: asm.Op(m.pfx + o.s + "PD"), Family: asm.FamilyVecFMA, SubOp: m.mode | o.o, LaneBits: 64, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
				)
				if m.hasScalar {
					out = append(out,
						asm.OpSpec{Op: asm.Op(m.pfx + o.s + "SS"), Family: asm.FamilyVecFMA, SubOp: m.mode | o.o | fmaScalarFlag, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
						asm.OpSpec{Op: asm.Op(m.pfx + o.s + "SD"), Family: asm.FamilyVecFMA, SubOp: m.mode | o.o | fmaScalarFlag, LaneBits: 64, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
					)
				}
			}
		}
		return out
	}(),
	// Family 2: Packed & Scalar Conversions (70 ops)
	func() []asm.OpSpec {
		memSuf := []struct {
			s string
			f uint16
		}{{"", 0}, {"X", cvtMem128Flag}, {"Y", cvtMem256Flag}}
		type narrowDef struct {
			op               string
			sk, dk           uint16
			sw, dw           uint16
			isFloat, hasMemS bool
		}
		defs := []narrowDef{
			{"VCVTQQ2PS", cvtKindSInt, cvtKindFP, 64, 32, true, true},
			{"VCVTUQQ2PS", cvtKindUInt, cvtKindFP, 64, 32, true, true},
			{"VCVTPD2DQ", cvtKindFP, cvtKindSInt, 64, 32, false, true},
			{"VCVTTPD2DQ", cvtKindFP, cvtKindSInt, 64, 32, false, true},
			{"VCVTPD2UDQ", cvtKindFP, cvtKindUInt, 64, 32, false, true},
			{"VCVTTPD2UDQ", cvtKindFP, cvtKindUInt, 64, 32, false, true},
			{"VCVTPD2PS", cvtKindFP, cvtKindFP, 64, 32, true, true},
		}
		var out []asm.OpSpec
		for _, d := range defs {
			for _, ms := range memSuf {
				out = append(out, asm.OpSpec{
					Op: asm.Op(d.op + ms.s), Family: asm.FamilyVecUnary, SubOp: cvtSub(d.sk, d.dk, ms.f),
					SrcWidth: d.sw, Width: d.dw, Float: d.isFloat, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt",
				})
			}
		}
		// Scalar FP -> GPR (20 ops)
		for _, pfx := range []string{"VCVT", "VCVTT"} {
			for _, fp := range []struct {
				s string
				w uint16
			}{{"SD", 64}, {"SS", 32}} {
				for _, dst := range []struct {
					s   string
					dk  uint16
					w   uint16
					eff asm.RegEffect
				}{
					{"2SI", cvtKindSInt, 32, asm.EffectWriteZeroUpper}, {"2SIQ", cvtKindSInt, 64, asm.EffectWriteOnly},
					{"2USI", cvtKindUInt, 32, asm.EffectWriteZeroUpper}, {"2USIL", cvtKindUInt, 32, asm.EffectWriteZeroUpper}, {"2USIQ", cvtKindUInt, 64, asm.EffectWriteOnly},
				} {
					out = append(out, asm.OpSpec{
						Op: asm.Op(pfx + fp.s + dst.s), Family: asm.FamilyFP, SubOp: cvtSub(cvtKindFP, dst.dk, cvtScalarFlag),
						SrcWidth: fp.w, Width: dst.w, Effect: dst.eff, LLVMOp: "cvt",
					})
				}
			}
		}
		// Scalar USI -> FP (6 ops)
		for _, fp := range []struct {
			s string
			w uint16
		}{{"SD", 64}, {"SS", 32}} {
			for _, sw := range []struct {
				s string
				w uint16
			}{{"", 32}, {"L", 32}, {"Q", 64}} {
				out = append(out, asm.OpSpec{
					Op: asm.Op("VCVTUSI2" + fp.s + sw.s), Family: asm.FamilyFP, SubOp: cvtSub(cvtKindUInt, cvtKindFP, cvtScalarFlag),
					SrcWidth: sw.w, Width: fp.w, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt",
				})
			}
		}
		return out
	}(),
	[]asm.OpSpec{
		{Op: "V4FMADDPS", Family: asm.FamilyVecFMA, SubOp: fmaModeAdd | fmaOrder4x, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
		{Op: "V4FMADDSS", Family: asm.FamilyVecFMA, SubOp: fmaModeAdd | fmaOrder4x | fmaScalarFlag, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
		{Op: "V4FNMADDPS", Family: asm.FamilyVecFMA, SubOp: fmaModeNAdd | fmaOrder4x, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
		{Op: "V4FNMADDSS", Family: asm.FamilyVecFMA, SubOp: fmaModeNAdd | fmaOrder4x | fmaScalarFlag, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite},
		{Op: "CVTPD2PL", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, cvtMem128Flag), SrcWidth: 64, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTTPD2PL", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, cvtMem128Flag), SrcWidth: 64, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTPD2PS", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindFP, cvtMem128Flag), SrcWidth: 64, Width: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTPL2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindSInt, cvtKindFP, 0), SrcWidth: 32, Width: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTPL2PS", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindSInt, cvtKindFP, 0), SrcWidth: 32, Width: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTPS2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindFP, 0), SrcWidth: 32, Width: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTPS2PL", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 32, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "CVTTPS2PL", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 32, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "cvt"},
		{Op: "VCVTDQ2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindSInt, cvtKindFP, 0), SrcWidth: 32, Width: 64, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTDQ2PS", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindSInt, cvtKindFP, 0), SrcWidth: 32, Width: 32, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTUDQ2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindUInt, cvtKindFP, 0), SrcWidth: 32, Width: 64, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTUDQ2PS", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindUInt, cvtKindFP, 0), SrcWidth: 32, Width: 32, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTQQ2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindSInt, cvtKindFP, 0), SrcWidth: 64, Width: 64, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTUQQ2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindUInt, cvtKindFP, 0), SrcWidth: 64, Width: 64, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPS2PD", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindFP, 0), SrcWidth: 32, Width: 64, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPD2QQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 64, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTTPD2QQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 64, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPD2UQQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindUInt, 0), SrcWidth: 64, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTTPD2UQQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindUInt, 0), SrcWidth: 64, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPS2DQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 32, Width: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTTPS2DQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 32, Width: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPS2UDQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindUInt, 0), SrcWidth: 32, Width: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTTPS2UDQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindUInt, 0), SrcWidth: 32, Width: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPS2QQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 32, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTTPS2QQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindSInt, 0), SrcWidth: 32, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPS2UQQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindUInt, 0), SrcWidth: 32, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTTPS2UQQ", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindUInt, 0), SrcWidth: 32, Width: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPH2PS", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP16, cvtKindFP, 0), SrcWidth: 16, Width: 32, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
		{Op: "VCVTPS2PH", Family: asm.FamilyVecUnary, SubOp: cvtSub(cvtKindFP, cvtKindFP16, cvtImmFlag), SrcWidth: 32, Width: 16, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cvt"},
	},
)

var x86M2FMACVTTable = asm.NewOpTable(x86M2FMACVTSpecs)

func (c *amd64Ctx) lowerM2FMACVT(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	rawOp := strings.ToUpper(string(ins.Op))
	zeroMask, bcst, baseOp := strings.Contains(rawOp, ".Z"), strings.Contains(rawOp, ".BCST"), op
	if dot := strings.IndexByte(string(baseOp), '.'); dot >= 0 {
		baseOp = asm.Op(string(baseOp)[:dot])
	}
	spec, found := x86M2FMACVTTable.Lookup(baseOp)
	if !found {
		return false, false, nil
	}
	if spec.Family == asm.FamilyVecFMA {
		return true, false, c.lowerX86FMA(spec, zeroMask, bcst, ins)
	}
	return true, false, c.lowerX86CVT(spec, zeroMask, bcst, ins)
}

func x86Expand4RegGroup(op asm.Operand) []asm.Reg {
	if op.Kind == asm.OpRegList && len(op.RegList) > 0 {
		return op.RegList
	}
	if op.Kind == asm.OpReg {
		var pfx string
		var idx int
		if i, ok := amd64ParseZReg(op.Reg); ok {
			pfx, idx = "Z", i
		} else if i, ok := amd64ParseXReg(op.Reg); ok {
			pfx, idx = "X", i
		}
		if pfx != "" {
			return []asm.Reg{
				asm.Reg(fmt.Sprintf("%s%d", pfx, idx)), asm.Reg(fmt.Sprintf("%s%d", pfx, (idx+1)&31)),
				asm.Reg(fmt.Sprintf("%s%d", pfx, (idx+2)&31)), asm.Reg(fmt.Sprintf("%s%d", pfx, (idx+3)&31)),
			}
		}
	}
	return nil
}

func (c *amd64Ctx) lowerX86FMA(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 3 || args[2].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src3, src2, [K,] dst: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	mode, order, isScalar := spec.SubOp&0xf, spec.SubOp&0xf0, (spec.SubOp&fmaScalarFlag) != 0

	if order == fmaOrder4x {
		regList := x86Expand4RegGroup(args[1])
		if len(regList) == 0 {
			return fmt.Errorf("amd64 %s expects mem, [reg-list], [K,] dst: %q", spec.Op, ins.Raw)
		}
		memPtr, memPtrTy, err := c.resolveMemPtr(args[0])
		if err != nil {
			return fmt.Errorf("amd64 %s expects memory first operand: %q", spec.Op, ins.Raw)
		}
		var ld4 string
		if hasMask {
			checkLanes := 16
			if isScalar {
				checkLanes = 1
			}
			m1, err := c.x86EmitMaskedAnyActiveI1Vec(kreg, checkLanes)
			if err != nil {
				return err
			}
			m4 := em.Shuffle("<1 x i1>", m1, "poison", "<4 x i32>", "zeroinitializer")
			ld4 = em.Bitcast("<4 x i32>", em.Call("<4 x i32>", "@llvm.masked.load.v4i32.p0", fmt.Sprintf("%s %s, i32 1, <4 x i1> %s, <4 x i32> zeroinitializer", memPtrTy, memPtr, m4)), "<4 x float>")
		} else {
			ld4 = em.LoadAddrAlign("<4 x float>", memPtrTy, memPtr, 1)
		}
		if isScalar {
			acc, err := c.loadXLowF32(args[2].Reg)
			if err != nil {
				return err
			}
			oldAcc := acc
			for i, r := range regList {
				if i >= 4 {
					break
				}
				rv, err := c.loadXLowF32(r)
				if err != nil {
					return err
				}
				mv := em.ExtractElem("<4 x float>", ld4, "i32", fmt.Sprintf("%d", i))
				acc = c.emitX86FMAOp(mode, 1, "float", "@llvm.fma.f32", rv, mv, acc)
			}
			if hasMask {
				if acc, err = c.x86ApplyScalarMask(kreg, zeroMask, "float", acc, oldAcc); err != nil {
					return err
				}
			}
			return c.storeXLowF32(args[2].Reg, acc)
		}
		vi, ok := c.x86VecInfoForReg(args[2].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		lanes := vi.totalBits / 32
		vecTy, intr := fmt.Sprintf("<%d x float>", lanes), fmt.Sprintf("@llvm.fma.v%df32", lanes)
		oldBytes, err := vi.loadReg(args[2].Reg)
		if err != nil {
			return err
		}
		acc := c.x86CastVec(oldBytes, vi.byteVecTy, vecTy)
		for i, r := range regList {
			if i >= 4 {
				break
			}
			rvi, ok := c.x86VecInfoForReg(r)
			if !ok {
				return fmt.Errorf("amd64 %s invalid list reg %s: %q", spec.Op, r, ins.Raw)
			}
			rb, err := rvi.loadReg(r)
			if err != nil {
				return err
			}
			splat := em.Splat(vecTy, "float", em.ExtractElem("<4 x float>", ld4, "i32", fmt.Sprintf("%d", i)), lanes)
			acc = c.emitX86FMAOp(mode, lanes, vecTy, intr, c.x86CastVec(rb, vi.byteVecTy, vecTy), splat, acc)
		}
		return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, acc)
	}

	if isScalar {
		if !isAMD64XReg(args[2].Reg) {
			return fmt.Errorf("amd64 %s expects X dst: %q", spec.Op, ins.Raw)
		}
		scalarBits, fpTy, intr, loadS, storeS := 64, "double", "@llvm.fma.f64", c.loadXLowF64, c.storeXLowF64
		if spec.LaneBits == 32 {
			scalarBits, fpTy, intr, loadS, storeS = 32, "float", "@llvm.fma.f32", c.loadXLowF32, c.storeXLowF32
		}
		op3, err := c.x86EvalScalarFPMasked(args[0], scalarBits, kreg, hasMask)
		if err != nil {
			return err
		}
		op2, err := c.x86EvalScalarFPMasked(args[1], scalarBits, kreg, hasMask)
		if err != nil {
			return err
		}
		op1, err := loadS(args[2].Reg)
		if err != nil {
			return err
		}
		a, b, cv := x86FMASelectOperands(order, op1, op2, op3)
		res := c.emitX86FMAOp(mode, 1, fpTy, intr, a, b, cv)
		if hasMask {
			if res, err = c.x86ApplyScalarMask(kreg, zeroMask, fpTy, res, op1); err != nil {
				return err
			}
		}
		return storeS(args[2].Reg, res)
	}

	vi, ok := c.x86VecInfoForReg(args[2].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	laneBits := int(spec.LaneBits)
	lanes, elemTy, intrSuf := vi.totalBits/laneBits, "double", "f64"
	if laneBits == 32 {
		elemTy, intrSuf = "float", "f32"
	}
	vecTy, intr := fmt.Sprintf("<%d x %s>", lanes, elemTy), fmt.Sprintf("@llvm.fma.v%d%s", lanes, intrSuf)
	raw3, err := c.x86LoadVecMasked(vi, args[0], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	raw2, err := c.x86LoadVecMasked(vi, args[1], false, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	raw1, err := vi.loadReg(args[2].Reg)
	if err != nil {
		return err
	}
	a, b, cv := x86FMASelectOperands(order, c.x86CastVec(raw1, vi.byteVecTy, vecTy), c.x86CastVec(raw2, vi.byteVecTy, vecTy), c.x86CastVec(raw3, vi.byteVecTy, vecTy))
	return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, c.emitX86FMAOp(mode, lanes, vecTy, intr, a, b, cv))
}

func x86FMASelectOperands(order uint16, op1, op2, op3 string) (a, b, c string) {
	switch order {
	case fmaOrder132:
		return op1, op3, op2
	case fmaOrder213:
		return op2, op1, op3
	default:
		return op2, op3, op1
	}
}

func (c *amd64Ctx) emitX86FMAOp(mode uint16, lanes int, ty, intr, a, b, cv string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	fneg := func(v string) string {
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = fneg %s %s\n", t, ty, v)
		return "%" + t
	}
	fma := func(x, y, z string) string {
		return em.Call(ty, intr, fmt.Sprintf("%s %s, %s %s, %s %s", ty, x, ty, y, ty, z))
	}
	switch mode {
	case fmaModeAdd:
		return fma(a, b, cv)
	case fmaModeSub:
		return fma(a, b, fneg(cv))
	case fmaModeNAdd:
		return fma(fneg(a), b, cv)
	case fmaModeNSub:
		return fma(fneg(a), b, fneg(cv))
	default:
		addv, subv := fma(a, b, cv), fma(a, b, fneg(cv))
		maskBits := make([]string, lanes)
		for i := 0; i < lanes; i++ {
			pickAdd := (i%2 == 1) != (mode == fmaModeSubAdd)
			if pickAdd {
				maskBits[i] = "i1 true"
			} else {
				maskBits[i] = "i1 false"
			}
		}
		return em.SelectVec(fmt.Sprintf("<%d x i1>", lanes), "<"+strings.Join(maskBits, ", ")+">", ty, addv, subv)
	}
}

func (c *amd64Ctx) x86ApplyScalarMask(kreg asm.Reg, zeroMask bool, fpTy, resVal, oldVal string) (string, error) {
	kv, err := c.loadK(kreg)
	if err != nil {
		return "", err
	}
	fb := oldVal
	if zeroMask {
		fb = "0.0"
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.Select(em.Trunc("i64", kv, "i1"), fpTy, resVal, fb), nil
}

func x86CVTElemType(kind uint16, bits int) string {
	switch kind {
	case cvtKindFP:
		if bits == 32 {
			return "float"
		}
		return "double"
	case cvtKindFP16:
		return "half"
	default:
		return fmt.Sprintf("i%d", bits)
	}
}

func x86CVTLLVMOp(srcKind uint16, srcBits int, dstKind uint16, dstBits int) string {
	srcFP := srcKind == cvtKindFP || srcKind == cvtKindFP16
	dstFP := dstKind == cvtKindFP || dstKind == cvtKindFP16
	switch {
	case srcFP && dstFP:
		if dstBits > srcBits {
			return "fpext"
		}
		return "fptrunc"
	case srcFP && dstKind == cvtKindSInt:
		return "fptosi"
	case srcFP && dstKind == cvtKindUInt:
		return "fptoui"
	case srcKind == cvtKindSInt && dstFP:
		return "sitofp"
	case srcKind == cvtKindUInt && dstFP:
		return "uitofp"
	default:
		return "bitcast"
	}
}

func (c *amd64Ctx) lowerX86CVT(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	srcKind, dstKind := spec.SubOp&0xf, (spec.SubOp>>4)&0xf
	srcBits, dstBits := int(spec.SrcWidth), int(spec.Width)
	srcElemTy, dstElemTy := x86CVTElemType(srcKind, srcBits), x86CVTElemType(dstKind, dstBits)
	cvtOp := x86CVTLLVMOp(srcKind, srcBits, dstKind, dstBits)

	if (spec.SubOp & cvtScalarFlag) != 0 {
		if spec.ThreeOp {
			if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg || !isAMD64XReg(ins.Args[2].Reg) {
				return fmt.Errorf("amd64 %s expects srcInt, Xsrc2, Xdst: %q", spec.Op, ins.Raw)
			}
			intTy := x86LLVMIntType(uint16(srcBits))
			iv, err := c.evalIntSized(ins.Args[0], intTy)
			if err != nil {
				return err
			}
			x2, err := c.loadXVecOperand(ins.Args[1])
			if err != nil {
				return err
			}
			if err := c.storeX(ins.Args[2].Reg, x2); err != nil {
				return err
			}
			fv := em.Cast(cvtOp, string(intTy), iv, dstElemTy)
			if dstBits == 32 {
				return c.storeXLowF32(ins.Args[2].Reg, fv)
			}
			return c.storeXLowF64(ins.Args[2].Reg, fv)
		}
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects srcFP, dstReg: %q", spec.Op, ins.Raw)
		}
		var fv string
		var err error
		if srcBits == 32 {
			fv, err = c.evalF32(ins.Args[0])
		} else {
			fv, err = c.evalF64(ins.Args[0])
		}
		if err != nil {
			return err
		}
		iv := em.Cast(cvtOp, srcElemTy, fv, dstElemTy)
		if dstBits == 32 {
			return c.storeRegSized(ins.Args[1].Reg, asm.I32, iv)
		}
		return c.storeReg(ins.Args[1].Reg, iv)
	}

	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if (spec.SubOp & cvtImmFlag) != 0 {
		if len(args) != 3 || args[0].Kind != asm.OpImm {
			return fmt.Errorf("amd64 %s expects $imm, src, [K,] dst: %q", spec.Op, ins.Raw)
		}
		args = args[1:]
	} else if len(args) != 2 {
		return fmt.Errorf("amd64 %s expects src, [K,] dst: %q", spec.Op, ins.Raw)
	}
	srcOp, dstOp := args[0], args[1]

	var dstVI x86VecInfo
	dstIsReg := dstOp.Kind == asm.OpReg
	if dstIsReg {
		var ok bool
		if dstVI, ok = c.x86VecInfoForReg(dstOp.Reg); !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
	}

	var lanes int
	if dstBits >= srcBits {
		if !dstIsReg {
			return fmt.Errorf("amd64 %s requires vector register dst: %q", spec.Op, ins.Raw)
		}
		lanes = dstVI.totalBits / dstBits
	} else if srcOp.Kind == asm.OpReg {
		svi, ok := c.x86VecInfoForReg(srcOp.Reg)
		if !ok {
			return fmt.Errorf("amd64 %s invalid src reg %s: %q", spec.Op, srcOp.Reg, ins.Raw)
		}
		lanes = svi.totalBits / srcBits
	} else if (spec.SubOp & cvtMem128Flag) != 0 {
		lanes = 128 / srcBits
	} else if (spec.SubOp & cvtMem256Flag) != 0 {
		lanes = 256 / srcBits
	} else if dstIsReg {
		lanes = dstVI.totalBits / dstBits
	} else {
		lanes = 128 / srcBits
	}

	srcVecTy, dstVecTy := fmt.Sprintf("<%d x %s>", lanes, srcElemTy), fmt.Sprintf("<%d x %s>", lanes, dstElemTy)
	srcVal, err := c.x86LoadTypedLanesMasked(srcOp, lanes, srcBits, srcElemTy, bcst, kreg, hasMask)
	if err != nil {
		return err
	}
	res := em.Cast(cvtOp, srcVecTy, srcVal, dstVecTy)

	if !dstIsReg {
		p, pty, err := c.resolveMemPtr(dstOp)
		if err != nil {
			return fmt.Errorf("amd64 %s unsupported dst %s: %q", spec.Op, dstOp.String(), ins.Raw)
		}
		if hasMask {
			mvec, err := c.x86KToI1Vec(kreg, lanes)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.b, "  call void @llvm.masked.store.%s.p0(%s %s, %s %s, i32 1, <%d x i1> %s)\n", x86LLVMVecMangle(lanes, dstKind, dstBits), dstVecTy, res, pty, p, lanes, mvec)
			return nil
		}
		fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", dstVecTy, res, pty, p)
		return nil
	}

	dstFullLanes := dstVI.totalBits / dstBits
	return c.x86FinishNarrowVec(dstVI, dstOp.Reg, kreg, hasMask, zeroMask, lanes, dstFullLanes, dstVecTy, fmt.Sprintf("<%d x %s>", dstFullLanes, dstElemTy), res)
}

func (c *amd64Ctx) x86LoadTypedLanesMasked(op asm.Operand, lanes, elemBits int, elemTy string, bcst bool, kreg asm.Reg, hasMask bool) (string, error) {
	if !hasMask || (op.Kind != asm.OpMem && op.Kind != asm.OpSym) {
		return c.x86LoadTypedLanes(op, lanes, elemBits, elemTy, bcst)
	}
	p, pty, err := c.resolveMemPtr(op)
	if err != nil {
		return "", err
	}
	intVecTy, vecTy := fmt.Sprintf("<%d x i%d>", lanes, elemBits), fmt.Sprintf("<%d x %s>", lanes, elemTy)
	var raw string
	if bcst {
		raw, err = c.x86EmitMaskedBroadcastLoad(p, pty, lanes, elemBits, kreg)
	} else {
		raw, err = c.x86EmitMaskedVecLoad(p, pty, lanes, elemBits, kreg, "zeroinitializer")
	}
	if err != nil {
		return "", err
	}
	return c.x86CastVec(raw, intVecTy, vecTy), nil
}

func (c *amd64Ctx) x86LoadTypedLanes(op asm.Operand, lanes, elemBits int, elemTy string, bcst bool) (string, error) {
	em, vecTy := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("<%d x %s>", lanes, elemTy)
	if bcst && (op.Kind == asm.OpMem || op.Kind == asm.OpSym) {
		p, pty, err := c.resolveMemPtr(op)
		if err != nil {
			return "", err
		}
		return em.Splat(vecTy, elemTy, em.LoadAddrAlign(elemTy, pty, p, 1), lanes), nil
	}
	switch op.Kind {
	case asm.OpReg:
		svi, ok := c.x86VecInfoForReg(op.Reg)
		if !ok {
			return "", fmt.Errorf("amd64: expected vector reg operand, got %s", op.Reg)
		}
		raw, err := svi.loadReg(op.Reg)
		if err != nil {
			return "", err
		}
		srcFullLanes := svi.totalBits / elemBits
		srcFullTy := fmt.Sprintf("<%d x %s>", srcFullLanes, elemTy)
		bc := c.x86CastVec(raw, svi.byteVecTy, srcFullTy)
		if srcFullLanes == lanes {
			return bc, nil
		}
		if lanes < srcFullLanes {
			return em.Shuffle(srcFullTy, bc, "zeroinitializer", fmt.Sprintf("<%d x i32>", lanes), llvmI32RangeMask(0, lanes)), nil
		}
		return c.x86PadZeroVec(em, srcFullTy, bc, srcFullLanes, lanes), nil
	case asm.OpMem, asm.OpSym:
		p, pty, err := c.resolveMemPtr(op)
		if err != nil {
			return "", err
		}
		return em.LoadAddrAlign(vecTy, pty, p, 1), nil
	default:
		return "", fmt.Errorf("amd64: unsupported vector operand %s", op.String())
	}
}

func (c *amd64Ctx) x86KToI1Vec(kreg asm.Reg, lanes int) (string, error) {
	kv, err := c.loadK(kreg)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	if lanes < 64 {
		kv = em.Trunc("i64", kv, fmt.Sprintf("i%d", lanes))
	}
	return em.Bitcast(fmt.Sprintf("i%d", lanes), kv, fmt.Sprintf("<%d x i1>", lanes)), nil
}

func (c *amd64Ctx) x86PackI1VecToK(cmpVec string, lanes int) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	bc := em.Bitcast(fmt.Sprintf("<%d x i1>", lanes), cmpVec, fmt.Sprintf("i%d", lanes))
	if lanes == 64 {
		return bc
	}
	return em.ZExt(fmt.Sprintf("i%d", lanes), bc, "i64")
}

func x86LLVMVecMangle(lanes int, kind uint16, bits int) string {
	switch kind {
	case cvtKindFP:
		return fmt.Sprintf("v%df%d", lanes, bits)
	case cvtKindFP16:
		return fmt.Sprintf("v%df16", lanes)
	default:
		return fmt.Sprintf("v%di%d", lanes, bits)
	}
}
