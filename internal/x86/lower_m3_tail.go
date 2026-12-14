package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// M3 amd64 instruction specs and the families they describe:
//   1. AVX-512 FP math/rounding/range/class/fixup (54 ops)
//   2. SSE/AVX FP horizontal add/sub, addsub, round (20 ops)
//   3. Vector non-temporal, high/low, maskmov, MMX<->XMM moves (28 ops)
//   4. Scalar MOVBE, MOVNTI, BMI2 PDEP/PEXT, DIVQ/IDIV*, CWD, LAHF/SAHF,
//      PUSHW/POPW/PUSHFW/POPFW, XLAT, amd64 string ops, and system ops (46 ops).

var x86M3TailSpecs = asm.MergeOpSpecs(
	// 1. AVX-512 FP Math / Rounding / Class / Fixup (54 ops; SubOp bit0 = scalar)
	func() []asm.OpSpec {
		type fpGroup struct {
			pfx, llvmOp string
			vecFam      asm.OpFamily
			vec3Op      bool
			hasScalar   bool
			eff         asm.RegEffect
		}
		groups := []fpGroup{
			{"VRCP14", "vrcp", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VRCP28", "vrcp", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VRSQRT14", "vrsqrt", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VRSQRT28", "vrsqrt", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VEXP2", "vexp2", asm.FamilyVecUnary, false, false, asm.EffectWriteZeroUpper},
			{"VGETEXP", "vgetexp", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VGETMANT", "vgetmant", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VRNDSCALE", "vrndscale", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VREDUCE", "vreduce", asm.FamilyVecUnary, false, true, asm.EffectWriteZeroUpper},
			{"VSCALEF", "vscalef", asm.FamilyVecFMA, true, true, asm.EffectWriteZeroUpper},
			{"VRANGE", "vrange", asm.FamilyVecFMA, true, true, asm.EffectWriteZeroUpper},
			{"VFIXUPIMM", "vfixupimm", asm.FamilyVecFMA, true, true, asm.EffectReadWrite},
		}
		var out []asm.OpSpec
		for _, g := range groups {
			out = append(out,
				asm.OpSpec{Op: asm.Op(g.pfx + "PS"), Family: g.vecFam, LaneBits: 32, Float: true, ThreeOp: g.vec3Op, Effect: g.eff, LLVMOp: g.llvmOp},
				asm.OpSpec{Op: asm.Op(g.pfx + "PD"), Family: g.vecFam, LaneBits: 64, Float: true, ThreeOp: g.vec3Op, Effect: g.eff, LLVMOp: g.llvmOp},
			)
			if g.hasScalar {
				out = append(out,
					asm.OpSpec{Op: asm.Op(g.pfx + "SS"), Family: asm.FamilyFP, SubOp: 1, LaneBits: 32, Float: true, ThreeOp: true, Effect: g.eff, LLVMOp: g.llvmOp},
					asm.OpSpec{Op: asm.Op(g.pfx + "SD"), Family: asm.FamilyFP, SubOp: 1, LaneBits: 64, Float: true, ThreeOp: true, Effect: g.eff, LLVMOp: g.llvmOp},
				)
			}
		}
		return out
	}(),
	asm.ExpandWidths("VFPCLASSPS", asm.OpSpec{Family: asm.FamilyCompare, LaneBits: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "vfpclass"},
		asm.WidthVariant{Suffix: "", Width: 0}, asm.WidthVariant{Suffix: "X", Width: 128}, asm.WidthVariant{Suffix: "Y", Width: 256}, asm.WidthVariant{Suffix: "Z", Width: 512}),
	asm.ExpandWidths("VFPCLASSPD", asm.OpSpec{Family: asm.FamilyCompare, LaneBits: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "vfpclass"},
		asm.WidthVariant{Suffix: "", Width: 0}, asm.WidthVariant{Suffix: "X", Width: 128}, asm.WidthVariant{Suffix: "Y", Width: 256}, asm.WidthVariant{Suffix: "Z", Width: 512}),
	// 2. SSE/AVX FP Horizontal Add/Sub, AddSub, Round (20 ops) + VFPCLASS scalar
	x86ExpandLanes("ADDSUB", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "addsub"}, x86LanePSPD...),
	x86ExpandLanes("VADDSUB", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "addsub"}, x86LanePSPD...),
	x86ExpandLanes("HADD", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 0, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fhaddsub"}, x86LanePSPD...),
	x86ExpandLanes("VHADD", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 0, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fhaddsub"}, x86LanePSPD...),
	x86ExpandLanes("HSUB", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 1, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fhaddsub"}, x86LanePSPD...),
	x86ExpandLanes("VHSUB", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 1, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fhaddsub"}, x86LanePSPD...),
	x86ExpandLanes("ROUND", asm.OpSpec{Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "round"}, x86LanePSPD...),
	x86ExpandLanes("VROUND", asm.OpSpec{Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "round"}, x86LanePSPD...),
	// 3. Vector Non-Temporal / High-Low / MaskMov / MMX-XMM Moves (28 ops)
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectReadOnly, LLVMOp: "vmov_nt"}, "MOVNTDQ", "MOVNTO", "MOVNTPD", "MOVNTPS", "MOVNTQ", "VMOVNTPD", "VMOVNTPS"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectReadOnly, Implicit: asm.ImplicitDI, LLVMOp: "maskmov_di"}, "MASKMOVQ", "MASKMOVOU", "VMASKMOVDQU"),
	asm.ExpandWidths("MOVBE", asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "movbe"},
		asm.WidthVariant{Suffix: "W", Width: 16}, asm.WidthVariant{Suffix: "Q", Width: 64}),
	asm.ExpandWidths("CMPS", asm.OpSpec{Family: asm.FamilyString, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite, LLVMOp: "cmps"}, x86WidthBWLQ...),
	asm.ExpandWidths("LODS", asm.OpSpec{Family: asm.FamilyString, Effect: asm.EffectImplicit, LLVMOp: "lods"}, x86WidthBWLQ...),
	asm.ExpandWidths("SCAS", asm.OpSpec{Family: asm.FamilyString, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite, LLVMOp: "scas"}, x86WidthBWLQ...),
	asm.ExpandWidths("MOVS", asm.OpSpec{Family: asm.FamilyString, Effect: asm.EffectImplicit, LLVMOp: "movs"}, x86WidthBWLQ...),
	asm.ExpandWidths("STOS", asm.OpSpec{Family: asm.FamilyString, Effect: asm.EffectImplicit, LLVMOp: "stos"}, x86WidthBWLQ...),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "sys_mem"}, "LGDT", "LIDT"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "sys_rm"}, "LLDT", "LMSW", "LTR", "TPAUSE", "UMWAIT"),
	[]asm.OpSpec{
		{Op: "VFPCLASSSS", Family: asm.FamilyCompare, SubOp: 1, Width: 32, LaneBits: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "vfpclass"},
		{Op: "VFPCLASSSD", Family: asm.FamilyCompare, SubOp: 1, Width: 64, LaneBits: 64, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "vfpclass"},
		{Op: "ROUNDSS", Family: asm.FamilyFP, SubOp: 1, LaneBits: 32, Float: true, Effect: asm.EffectPreserveUpper, LLVMOp: "round"},
		{Op: "ROUNDSD", Family: asm.FamilyFP, SubOp: 1, LaneBits: 64, Float: true, Effect: asm.EffectPreserveUpper, LLVMOp: "round"},
		{Op: "VROUNDSS", Family: asm.FamilyFP, SubOp: 1, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "round"},
		{Op: "VROUNDSD", Family: asm.FamilyFP, SubOp: 1, LaneBits: 64, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "round"},
		{Op: "LDDQU", Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "vmov_nt"},
		{Op: "VLDDQU", Family: asm.FamilyMove, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov_nt"},
		{Op: "MOVNTDQA", Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "vmov_nt"},
		{Op: "VMOVNTDQA", Family: asm.FamilyMove, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov_nt"},
		{Op: "MOVDQ2Q", Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "movdq2q"},
		{Op: "MOVQOZX", Family: asm.FamilyMove, Effect: asm.EffectWriteOnly, LLVMOp: "movqozx"},
		{Op: "MOVHPD", Family: asm.FamilyMove, SubOp: 1, Effect: asm.EffectReadWrite, LLVMOp: "movhl"},
		{Op: "MOVHPS", Family: asm.FamilyMove, SubOp: 1, Effect: asm.EffectReadWrite, LLVMOp: "movhl"},
		{Op: "MOVLPD", Family: asm.FamilyMove, SubOp: 0, Effect: asm.EffectReadWrite, LLVMOp: "movhl"},
		{Op: "MOVLPS", Family: asm.FamilyMove, SubOp: 0, Effect: asm.EffectReadWrite, LLVMOp: "movhl"},
		{Op: "VMOVHPD", Family: asm.FamilyMove, SubOp: 1, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movhl"},
		{Op: "VMOVHPS", Family: asm.FamilyMove, SubOp: 1, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movhl"},
		{Op: "VMOVLPD", Family: asm.FamilyMove, SubOp: 0, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movhl"},
		{Op: "VMOVLPS", Family: asm.FamilyMove, SubOp: 0, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movhl"},
		{Op: "VMASKMOVPS", Family: asm.FamilyMove, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmaskmov"},
		{Op: "VMASKMOVPD", Family: asm.FamilyMove, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmaskmov"},
		{Op: "VPMASKMOVD", Family: asm.FamilyMove, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmaskmov"},
		{Op: "VPMASKMOVQ", Family: asm.FamilyMove, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmaskmov"},
		{Op: "MOVBEL", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movbe"},
		{Op: "MOVNTIL", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectReadOnly, LLVMOp: "movnti"},
		{Op: "MOVNTIQ", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectReadOnly, LLVMOp: "movnti"},
		{Op: "PDEPL", Family: asm.FamilyBit, SubOp: 0, Width: 32, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pdep_pext"},
		{Op: "PDEPQ", Family: asm.FamilyBit, SubOp: 0, Width: 64, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pdep_pext"},
		{Op: "PEXTL", Family: asm.FamilyBit, SubOp: 1, Width: 32, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pdep_pext"},
		{Op: "PEXTQ", Family: asm.FamilyBit, SubOp: 1, Width: 64, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "pdep_pext"},
		{Op: "DIVQ", Family: asm.FamilyMulDiv, Width: 64, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX, Flags: asm.FlagsClobber, LLVMOp: "div_idiv"},
		{Op: "IDIVL", Family: asm.FamilyMulDiv, Width: 32, Signed: true, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX, Flags: asm.FlagsClobber, LLVMOp: "div_idiv"},
		{Op: "IDIVQ", Family: asm.FamilyMulDiv, Width: 64, Signed: true, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX, Flags: asm.FlagsClobber, LLVMOp: "div_idiv"},
		{Op: "CWD", Family: asm.FamilyALU, Width: 16, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX, LLVMOp: "cwd"},
		{Op: "LAHF", Family: asm.FamilySystem, Effect: asm.EffectImplicit, Flags: asm.FlagsRead, LLVMOp: "lahf"},
		{Op: "SAHF", Family: asm.FamilySystem, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "sahf"},
		{Op: "PUSHW", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectImplicit, LLVMOp: "pushw"},
		{Op: "POPW", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectImplicit, LLVMOp: "popw"},
		{Op: "PUSHFW", Family: asm.FamilySystem, Width: 16, Effect: asm.EffectImplicit, LLVMOp: "pushfw"},
		{Op: "POPFW", Family: asm.FamilySystem, Width: 16, Effect: asm.EffectImplicit, LLVMOp: "popfw"},
		{Op: "XLAT", Family: asm.FamilyMove, Width: 8, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitBX, LLVMOp: "xlat"},
	},
)

var x86M3TailTable = asm.NewOpTable(x86M3TailSpecs)

func (c *amd64Ctx) lowerM3Tail(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	rawOp := strings.ToUpper(string(ins.Op))
	zeroMask := strings.Contains(rawOp, ".Z")
	bcst := strings.Contains(rawOp, ".BCST")
	baseOp := op
	if dot := strings.IndexByte(string(baseOp), '.'); dot >= 0 {
		baseOp = asm.Op(string(baseOp)[:dot])
	}
	spec, found := x86M3TailTable.Lookup(baseOp)
	if !found {
		return false, false, nil
	}
	if encoding, ok := avx512FPEncodingFor(spec); ok {
		return true, false, c.lowerAVX512SpecialFP(spec, encoding, ins)
	}
	switch spec.LLVMOp {
	case "round":
		return true, false, c.lowerX86M3FPUnary(spec, zeroMask, bcst, ins)
	case "vfpclass":
		return true, false, c.lowerX86VFPClass(spec, bcst, ins)
	case "addsub", "fhaddsub":
		return true, false, c.lowerX86FPAddSubHoriz(spec, ins)
	case "vmov_nt", "movdq2q", "movqozx", "movhl", "vmaskmov", "maskmov_di":
		return true, false, c.lowerX86M3VecMove(spec, ins)
	case "movbe", "movnti", "pdep_pext", "div_idiv", "cwd", "lahf", "sahf", "pushw", "popw", "pushfw", "popfw", "xlat":
		return true, false, c.lowerX86M3Scalar(spec, ins)
	case "cmps", "lods", "scas", "movs", "stos":
		return true, false, c.lowerX86M3String(spec, ins)
	case "sys_mem", "sys_rm":
		return true, false, fmt.Errorf("amd64: unsupported instruction %s (privileged/system descriptor or wait instruction is not modeled): %q", ins.Op, ins.Raw)
	}
	return false, false, nil
}

func x86RoundIntrinsic(imm int64) string {
	return [4]string{"rint", "floor", "ceil", "trunc"}[imm&3]
}

func (c *amd64Ctx) emitX86FPUnaryCore(_ string, imm int64, fpTy, mangle, x string) string {
	return asm.NewIREmitter(c.b, c.newTmp).Call(fpTy, fmt.Sprintf("@llvm.%s.%s", x86RoundIntrinsic(imm), mangle), fmt.Sprintf("%s %s", fpTy, x))
}

func (c *amd64Ctx) lowerX86M3FPUnary(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) < 3 || args[0].Kind != asm.OpImm {
		return fmt.Errorf("amd64 %s expects $imm, ...: %q", spec.Op, ins.Raw)
	}
	imm, args, laneBits := args[0].Imm, args[1:], int(spec.LaneBits)
	if spec.SubOp == 1 {
		srcOp, upperOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		if !isAMD64XReg(dstOp.Reg) {
			return fmt.Errorf("amd64 %s expects Xdst: %q", spec.Op, ins.Raw)
		}
		up, err := c.loadXVecOperand(upperOp)
		if err != nil {
			return err
		}
		if err := c.storeX(dstOp.Reg, up); err != nil {
			return err
		}
		fpTy, mangle, loadS, storeS := "double", "f64", c.loadXLowF64, c.storeXLowF64
		if laneBits == 32 {
			fpTy, mangle, loadS, storeS = "float", "f32", c.loadXLowF32, c.storeXLowF32
		}
		xv, err := c.x86EvalScalarFPMasked(srcOp, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		oldv, err := loadS(dstOp.Reg)
		if err != nil {
			return err
		}
		res := c.emitX86FPUnaryCore(spec.LLVMOp, imm, fpTy, mangle, xv)
		if hasMask {
			if res, err = c.x86ApplyScalarMask(kreg, zeroMask, fpTy, res, oldv); err != nil {
				return err
			}
		}
		return storeS(dstOp.Reg, res)
	}
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, [K,] dst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	lanes := vi.totalBits / laneBits
	elemTy, mangle := "double", fmt.Sprintf("v%df64", lanes)
	if laneBits == 32 {
		elemTy, mangle = "float", fmt.Sprintf("v%df32", lanes)
	}
	fpVecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
	raw, err := c.x86LoadVecMasked(vi, args[0], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	res := c.emitX86FPUnaryCore(spec.LLVMOp, imm, fpVecTy, mangle, c.x86CastVec(raw, vi.byteVecTy, fpVecTy))
	return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, fpVecTy, res)
}

func (c *amd64Ctx) lowerX86VFPClass(spec asm.OpSpec, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 3 || args[0].Kind != asm.OpImm || args[2].Kind != asm.OpReg || !isAMD64KReg(args[2].Reg) {
		return fmt.Errorf("amd64 %s expects $imm, src, [K,] Kdst: %q", spec.Op, ins.Raw)
	}
	em, imm, laneBits := asm.NewIREmitter(c.b, c.newTmp), args[0].Imm&0xff, int(spec.LaneBits)
	// Map x86 VFPCLASS imm8 bits to LLVM @llvm.is.fpclass mask.
	classBits := [8]int{0x002, 0x040, 0x020, 0x200, 0x004, 0x090, 0x018, 0x001}
	llvmMask := 0
	for b, m := range classBits {
		if imm&(1<<uint(b)) != 0 {
			llvmMask |= m
		}
	}
	if spec.SubOp == 1 {
		fpTy, mangle := "double", "f64"
		if laneBits == 32 {
			fpTy, mangle = "float", "f32"
		}
		fv, err := c.x86EvalScalarFPMasked(args[1], laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		cl := em.Call("i1", "@llvm.is.fpclass."+mangle, fmt.Sprintf("%s %s, i32 %d", fpTy, fv, llvmMask))
		return c.x86FinishKDst(args[2].Reg, em.ZExt("i1", cl, "i64"), kreg, hasMask)
	}
	totalBits := int(spec.Width)
	if totalBits == 0 {
		totalBits = 128
		if args[1].Kind == asm.OpReg {
			if vi, ok := c.x86VecInfoForReg(args[1].Reg); ok {
				totalBits = vi.totalBits
			}
		}
	}
	lanes := totalBits / laneBits
	elemTy, mangle := "double", fmt.Sprintf("v%df64", lanes)
	if laneBits == 32 {
		elemTy, mangle = "float", fmt.Sprintf("v%df32", lanes)
	}
	fpVecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
	sv, err := c.x86LoadTypedLanesMasked(args[1], lanes, laneBits, elemTy, bcst, kreg, hasMask)
	if err != nil {
		return err
	}
	cl := em.Call(fmt.Sprintf("<%d x i1>", lanes), "@llvm.is.fpclass."+mangle, fmt.Sprintf("%s %s, i32 %d", fpVecTy, sv, llvmMask))
	return c.x86FinishKDst(args[2].Reg, c.x86PackI1VecToK(cl, lanes), kreg, hasMask)
}

func (c *amd64Ctx) lowerX86FPAddSubHoriz(spec asm.OpSpec, ins asm.Instr) error {
	srcOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, ins.Args, ins.Raw)
	if err != nil {
		return err
	}
	vi, ok := c.x86VecInfoForReg(dstOp.Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes, elemTy := vi.totalBits/laneBits, "double"
	if laneBits == 32 {
		elemTy = "float"
	}
	vecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
	aRaw, err := vi.loadVec(lhsOp)
	if err != nil {
		return err
	}
	bRaw, err := vi.loadVec(srcOp)
	if err != nil {
		return err
	}
	ab, bb := c.x86CastVec(aRaw, vi.byteVecTy, vecTy), c.x86CastVec(bRaw, vi.byteVecTy, vecTy)
	if spec.LLVMOp == "addsub" {
		mb := make([]string, lanes)
		for i := 0; i < lanes; i++ {
			if i%2 == 1 {
				mb[i] = "i1 true"
			} else {
				mb[i] = "i1 false"
			}
		}
		sel := em.SelectVec(fmt.Sprintf("<%d x i1>", lanes), "<"+strings.Join(mb, ", ")+">", vecTy, em.Bin("fadd", vecTy, ab, bb), em.Bin("fsub", vecTy, ab, bb))
		return vi.storeVec(dstOp.Reg, c.x86CastVec(sel, vecTy, vi.byteVecTy))
	}
	evenM, oddM := x86HorizShuffleMasks(lanes, 128/laneBits)
	mTy, fop := fmt.Sprintf("<%d x i32>", lanes), "fadd"
	if spec.SubOp == 1 {
		fop = "fsub"
	}
	res := em.Bin(fop, vecTy, em.Shuffle(vecTy, ab, bb, mTy, evenM), em.Shuffle(vecTy, ab, bb, mTy, oddM))
	return vi.storeVec(dstOp.Reg, c.x86CastVec(res, vecTy, vi.byteVecTy))
}

func (c *amd64Ctx) lowerX86M3VecMove(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "vmov_nt":
		if len(ins.Args) != 2 {
			return fmt.Errorf("amd64 %s expects 2 operands: %q", spec.Op, ins.Raw)
		}
		if ins.Args[1].Kind == asm.OpReg {
			vi, ok := c.x86VecInfoForReg(ins.Args[1].Reg)
			if !ok {
				return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
			}
			v, err := vi.loadVec(ins.Args[0])
			if err != nil {
				return err
			}
			return vi.storeVec(ins.Args[1].Reg, v)
		}
		if ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s store expects vector reg src: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(ins.Args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s src must be vector reg: %q", spec.Op, ins.Raw)
		}
		v, err := vi.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		p, pty, err := c.resolveMemPtr(ins.Args[1])
		if err != nil {
			return fmt.Errorf("amd64 %s expects mem dst: %q", spec.Op, ins.Raw)
		}
		fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", vi.byteVecTy, v, pty, p)
		return nil

	case "movdq2q":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || !isAMD64MReg(ins.Args[1].Reg) {
			return fmt.Errorf("amd64 MOVDQ2Q expects Xsrc, Mdst: %q", ins.Raw)
		}
		x, err := c.loadX(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		return c.storeM(ins.Args[1].Reg, em.Shuffle("<16 x i8>", x, "poison", "<8 x i32>", llvmI32RangeMask(0, 8)))

	case "movqozx":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg || !isAMD64XReg(ins.Args[1].Reg) {
			return fmt.Errorf("amd64 MOVQOZX expects Msrc/Xsrc, Xdst: %q", ins.Raw)
		}
		if ins.Args[0].Kind == asm.OpReg && isAMD64XReg(ins.Args[0].Reg) {
			x, err := c.loadX(ins.Args[0].Reg)
			if err != nil {
				return err
			}
			return c.storeX(ins.Args[1].Reg, em.Shuffle("<16 x i8>", x, "zeroinitializer", "<16 x i32>",
				"<i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7, i32 16, i32 17, i32 18, i32 19, i32 20, i32 21, i32 22, i32 23>"))
		}
		m, err := c.loadMVecOperand(ins.Args[0])
		if err != nil {
			return err
		}
		return c.storeX(ins.Args[1].Reg, em.Shuffle("<8 x i8>", m, "zeroinitializer", "<16 x i32>", llvmI32RangeMask(0, 16)))

	case "movhl":
		idx := "0"
		if spec.SubOp == 1 {
			idx = "1"
		}
		if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpReg && isAMD64XReg(ins.Args[0].Reg) {
			sx, err := c.loadX(ins.Args[0].Reg)
			if err != nil {
				return err
			}
			if ins.Args[1].Kind == asm.OpReg && isAMD64XReg(ins.Args[1].Reg) {
				dx, err := c.loadX(ins.Args[1].Reg)
				if err != nil {
					return err
				}
				el := em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", sx, "<2 x i64>"), "i32", "0")
				insE := em.InsertElem("<2 x i64>", em.Bitcast("<16 x i8>", dx, "<2 x i64>"), "i64", el, "i32", idx)
				return c.storeX(ins.Args[1].Reg, em.Bitcast("<2 x i64>", insE, "<16 x i8>"))
			}
			el := em.ExtractElem("<2 x i64>", em.Bitcast("<16 x i8>", sx, "<2 x i64>"), "i32", idx)
			p, pty, err := c.resolveMemPtr(ins.Args[1])
			if err != nil {
				return fmt.Errorf("amd64 %s store expects mem dst: %q", spec.Op, ins.Raw)
			}
			fmt.Fprintf(c.b, "  store i64 %s, %s %s, align 1\n", el, pty, p)
			return nil
		}
		memOp, srcXOp, dstXOp, err := x86Unpack2Or3(asm.OpSpec{Op: spec.Op, ThreeOp: len(ins.Args) == 3}, ins.Args, ins.Raw)
		if err != nil {
			return err
		}
		if !isAMD64XReg(dstXOp.Reg) {
			return fmt.Errorf("amd64 %s load expects Xdst: %q", spec.Op, ins.Raw)
		}
		p, pty, err := c.resolveMemPtr(memOp)
		if err != nil {
			return fmt.Errorf("amd64 %s expects mem src: %q", spec.Op, ins.Raw)
		}
		baseX, err := c.loadXVecOperand(srcXOp)
		if err != nil {
			return err
		}
		insE := em.InsertElem("<2 x i64>", em.Bitcast("<16 x i8>", baseX, "<2 x i64>"), "i64", em.LoadAddrAlign("i64", pty, p, 1), "i32", idx)
		return c.storeX(dstXOp.Reg, em.Bitcast("<2 x i64>", insE, "<16 x i8>"))

	case "vmaskmov":
		if len(ins.Args) != 3 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects (mem, Vmask, Vdst) or (Vsrc, Vmask, mem): %q", spec.Op, ins.Raw)
		}
		mvi, ok := c.x86VecInfoForReg(ins.Args[1].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s invalid mask reg: %q", spec.Op, ins.Raw)
		}
		laneBits := int(spec.LaneBits)
		lanes := mvi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		mRaw, err := mvi.loadReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		mCond := em.ICmp("slt", vecTy, c.x86CastVec(mRaw, mvi.byteVecTy, vecTy), "zeroinitializer")
		if ins.Args[2].Kind == asm.OpReg {
			dvi, ok := c.x86VecInfoForReg(ins.Args[2].Reg)
			if !ok {
				return fmt.Errorf("amd64 %s invalid dst reg: %q", spec.Op, ins.Raw)
			}
			p, pty, err := c.resolveMemPtr(ins.Args[0])
			if err != nil {
				return fmt.Errorf("amd64 %s load expects mem src: %q", spec.Op, ins.Raw)
			}
			ld := em.Call(vecTy, fmt.Sprintf("@llvm.masked.load.v%di%d.p0", lanes, laneBits),
				fmt.Sprintf("%s %s, i32 1, <%d x i1> %s, %s zeroinitializer", pty, p, lanes, mCond, vecTy))
			return dvi.storeVec(ins.Args[2].Reg, c.x86CastVec(ld, vecTy, dvi.byteVecTy))
		}
		if ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s store expects Vsrc: %q", spec.Op, ins.Raw)
		}
		svi, ok := c.x86VecInfoForReg(ins.Args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s invalid src reg: %q", spec.Op, ins.Raw)
		}
		sRaw, err := svi.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		p, pty, err := c.resolveMemPtr(ins.Args[2])
		if err != nil {
			return fmt.Errorf("amd64 %s store expects mem dst: %q", spec.Op, ins.Raw)
		}
		fmt.Fprintf(c.b, "  call void @llvm.masked.store.v%di%d.p0(%s %s, %s %s, i32 1, <%d x i1> %s)\n",
			lanes, laneBits, vecTy, c.x86CastVec(sRaw, svi.byteVecTy, vecTy), pty, p, lanes, mCond)
		return nil

	default: // maskmov_di
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects maskReg, srcReg: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(ins.Args[1].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s expects vector regs: %q", spec.Op, ins.Raw)
		}
		maskB, err := vi.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		srcB, err := vi.loadReg(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		di, err := c.loadReg(asm.DI)
		if err != nil {
			return err
		}
		nB := vi.totalBits / 8
		ptr, cond := em.IntToPtr("i64", di), em.ICmp("slt", vi.byteVecTy, maskB, "zeroinitializer")
		fmt.Fprintf(c.b, "  call void @llvm.masked.store.v%di8.p0(%s %s, ptr %s, i32 1, <%d x i1> %s)\n", nB, vi.byteVecTy, srcB, ptr, nB, cond)
		return nil
	}
}

func (c *amd64Ctx) lowerX86M3Scalar(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "movbe", "movnti":
		if len(ins.Args) != 2 {
			return fmt.Errorf("amd64 %s expects 2 operands: %q", spec.Op, ins.Raw)
		}
		ty := x86LLVMIntType(spec.Width)
		v, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		if spec.LLVMOp == "movbe" {
			v = em.Call(string(ty), "@llvm.bswap."+string(ty), fmt.Sprintf("%s %s", ty, v))
			if ins.Args[1].Kind == asm.OpReg {
				return c.storeRegSized(ins.Args[1].Reg, ty, v)
			}
		}
		p, pty, err := c.resolveMemPtr(ins.Args[1])
		if err != nil {
			return fmt.Errorf("amd64 %s unsupported dst: %q", spec.Op, ins.Raw)
		}
		fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, v, pty, p)
		return nil

	case "pdep_pext":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects mask, src, dstReg: %q", spec.Op, ins.Raw)
		}
		bits, ty := int(spec.Width), x86LLVMIntType(spec.Width)
		tyS := string(ty)
		maskV, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		srcV, err := c.evalIntSized(ins.Args[1], ty)
		if err != nil {
			return err
		}
		acc, kPos, isPext := "0", "0", spec.SubOp == 1
		for i := 0; i < bits; i++ {
			idx := fmt.Sprintf("%d", i)
			mBit := em.Bin("and", tyS, em.Bin("lshr", tyS, maskV, idx), "1")
			mNZ := em.ICmp("ne", tyS, mBit, "0")
			shR, shL := kPos, idx
			if isPext {
				shR, shL = idx, kPos
			}
			put := em.Bin("shl", tyS, em.Bin("and", tyS, em.Bin("lshr", tyS, srcV, shR), "1"), shL)
			acc = em.Bin("or", tyS, acc, em.Select(mNZ, tyS, put, "0"))
			kPos = em.Bin("add", tyS, kPos, mBit)
		}
		return c.storeRegSized(ins.Args[2].Reg, ty, acc)

	case "div_idiv":
		if len(ins.Args) != 1 {
			return fmt.Errorf("amd64 %s expects 1 operand: %q", spec.Op, ins.Raw)
		}
		bits, ty := int(spec.Width), x86LLVMIntType(spec.Width)
		tyS, wideTy, extOp := string(ty), fmt.Sprintf("i%d", bits*2), "zext"
		if spec.Signed {
			extOp = "sext"
		}
		dv, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		axVal, err := c.loadReg(asm.AX)
		if err != nil {
			return err
		}
		dxVal, err := c.loadReg(asm.DX)
		if err != nil {
			return err
		}
		if bits == 32 {
			axVal, dxVal = em.Trunc("i64", axVal, "i32"), em.Trunc("i64", dxVal, "i32")
		}
		num := em.Bin("or", wideTy, em.Bin("shl", wideTy, em.ZExt(tyS, dxVal, wideTy), fmt.Sprintf("%d", bits)), em.ZExt(tyS, axVal, wideTy))
		q, r := c.emitX86Div(spec.Width, spec.Signed, num, em.Cast(extOp, tyS, dv, wideTy))
		if err := c.storeRegSized(asm.AX, ty, q); err != nil {
			return err
		}
		return c.storeRegSized(asm.DX, ty, r)

	case "cwd":
		ax, err := c.loadReg(asm.AX)
		if err != nil {
			return err
		}
		return c.storeRegSized(asm.DX, asm.I16, em.Bin("ashr", "i16", em.Trunc("i64", ax, "i16"), "15"))

	case "lahf":
		if len(ins.Args) != 0 {
			return fmt.Errorf("amd64 LAHF takes no operands: %q", ins.Raw)
		}
		af := "false"
		if c.flagsAFSlot != "" {
			af = c.loadFlag(c.flagsAFSlot)
		}
		res := "2"
		for _, fb := range []struct {
			v   string
			bit int
		}{{c.loadFlag(c.flagsCFSlot), 0}, {c.loadFlag(c.flagsPFSlot), 2}, {af, 4}, {c.loadFlag(c.flagsZSlot), 6}, {c.loadFlag(c.flagsSltSlot), 7}} {
			b := em.ZExt("i1", fb.v, "i8")
			if fb.bit > 0 {
				b = em.Bin("shl", "i8", b, fmt.Sprintf("%d", fb.bit))
			}
			res = em.Bin("or", "i8", res, b)
		}
		return c.storeRegSized(asm.AH, asm.I8, res)

	case "sahf":
		if len(ins.Args) != 0 {
			return fmt.Errorf("amd64 SAHF takes no operands: %q", ins.Raw)
		}
		ah64, err := c.loadReg(asm.AH)
		if err != nil {
			return err
		}
		for _, fb := range []struct {
			slot string
			bit  int
		}{{c.flagsCFSlot, 0}, {c.flagsPFSlot, 2}, {c.flagsAFSlot, 4}, {c.flagsZSlot, 6}, {c.flagsSltSlot, 7}} {
			if fb.slot == "" {
				continue
			}
			v := ah64
			if fb.bit > 0 {
				v = em.Bin("lshr", "i64", v, fmt.Sprintf("%d", fb.bit))
			}
			em.Store("i1", em.ICmp("ne", "i64", em.Bin("and", "i64", v, "1"), "0"), fb.slot)
		}
		return nil

	case "pushw", "pushfw":
		if spec.LLVMOp == "pushfw" {
			if len(ins.Args) != 0 {
				return fmt.Errorf("amd64 PUSHFW takes no operands: %q", ins.Raw)
			}
			return c.pushI16(c.truncI64(c.packX86Flags(), asm.I16))
		}
		if len(ins.Args) != 1 {
			return fmt.Errorf("amd64 PUSHW expects 1 operand: %q", ins.Raw)
		}
		if segment := nativeSegmentName(ins.Args[0]); segment != "" {
			return c.lowerNativeSegmentPush("PUSHW", segment)
		}
		val, err := c.evalIntSized(ins.Args[0], asm.I16)
		if err != nil {
			return err
		}
		return c.pushI16(val)

	case "popw", "popfw":
		if spec.LLVMOp == "popfw" {
			if len(ins.Args) != 0 {
				return fmt.Errorf("amd64 POPFW takes no operands: %q", ins.Raw)
			}
			flags16, err := c.popI16()
			if err != nil {
				return err
			}
			c.unpackX86Flags(em.ZExt("i16", flags16, "i64"), 16)
			return nil
		}
		if len(ins.Args) != 1 {
			return fmt.Errorf("amd64 POPW expects 1 operand: %q", ins.Raw)
		}
		if (ins.Args[0].Kind == asm.OpReg && isX86SystemOrSegIdent(string(ins.Args[0].Reg))) ||
			(ins.Args[0].Kind == asm.OpIdent && isX86SystemOrSegIdent(ins.Args[0].Ident)) {
			return fmt.Errorf("amd64: unsupported POPW into segment/system register: %q", ins.Raw)
		}
		ld, err := c.popI16()
		if err != nil {
			return err
		}
		if ins.Args[0].Kind == asm.OpReg {
			return c.storeRegSized(ins.Args[0].Reg, asm.I16, ld)
		}
		if isX86MemOp(ins.Args[0]) {
			p, pty, err := c.resolveMemPtr(ins.Args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(c.b, "  store i16 %s, %s %s, align 1\n", ld, pty, p)
			return nil
		}
		return fmt.Errorf("amd64 POPW unsupported dst: %q", ins.Raw)

	default: // xlat
		bx, err := c.loadReg(asm.BX)
		if err != nil {
			return err
		}
		al64, err := c.loadReg(asm.AL)
		if err != nil {
			return err
		}
		ptr := em.IntToPtr("i64", em.Bin("add", "i64", bx, em.Bin("and", "i64", al64, "255")))
		return c.storeRegSized(asm.AL, asm.I8, em.LoadAlign("i8", ptr, 1))
	}
}

func (c *amd64Ctx) lowerX86M3String(spec asm.OpSpec, ins asm.Instr) error {
	prefix := c.repeatPrefix
	c.repeatPrefix = ""
	if len(ins.Args) != 0 {
		return fmt.Errorf("amd64 %s takes no operands: %q", spec.Op, ins.Raw)
	}
	if prefix == "REPN" && spec.LLVMOp != "scas" && spec.LLVMOp != "cmps" {
		return fmt.Errorf("386 REPN is unsupported for %s", spec.Op)
	}
	if prefix == "" {
		return c.lowerX86M3StringStep(spec)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	hdr, body, done := "rep_hdr_"+c.newTmp(), "rep_body_"+c.newTmp(), "rep_done_"+c.newTmp()
	fmt.Fprintf(c.b, "  br label %%%s\n%s:\n", hdr, hdr)
	cntTy := asm.I64
	if c.goarch == "386" {
		cntTy = asm.I32
	}
	cx, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.CX}, cntTy)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", em.ICmp("ne", string(cntTy), cx, "0"), body, done, body)
	if err := c.lowerX86M3StringStep(spec); err != nil {
		return err
	}
	if err := c.storeRegSized(asm.CX, cntTy, em.Bin("sub", string(cntTy), cx, "1")); err != nil {
		return err
	}
	if spec.LLVMOp == "scas" || spec.LLVMOp == "cmps" {
		zf := c.loadFlag(c.flagsZSlot)
		if prefix == "REPN" {
			fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", zf, done, hdr, done)
		} else {
			fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", zf, hdr, done, done)
		}
		return nil
	}
	fmt.Fprintf(c.b, "  br label %%%s\n%s:\n", hdr, done)
	return nil
}

func (c *amd64Ctx) advanceStringReg(reg asm.Reg, cur string, step int64) error {
	return c.storeStringIndex(reg, cur, fmt.Sprintf("%d", step), c.loadDirectionFlag())
}

func (c *amd64Ctx) lowerX86M3StringStep(spec asm.OpSpec) error {
	em, ty, step := asm.NewIREmitter(c.b, c.newTmp), x86LLVMIntType(spec.Width), int64(spec.Width/8)
	tyS := string(ty)
	loadAX := func() (string, error) {
		ax, err := c.loadReg(asm.AX)
		if err != nil {
			return "", err
		}
		if ty != asm.I64 {
			return em.Trunc("i64", ax, tyS), nil
		}
		return ax, nil
	}
	switch spec.LLVMOp {
	case "lods":
		si, err := c.loadReg(asm.SI)
		if err != nil {
			return err
		}
		ld := em.LoadAlign(tyS, em.IntToPtr("i64", si), 1)
		if err := c.advanceStringReg(asm.SI, si, step); err != nil {
			return err
		}
		return c.storeRegSized(asm.AX, ty, ld)
	case "stos":
		di, err := c.loadReg(asm.DI)
		if err != nil {
			return err
		}
		v, err := loadAX()
		if err != nil {
			return err
		}
		fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", ty, v, em.IntToPtr("i64", di))
		return c.advanceStringReg(asm.DI, di, step)
	case "movs":
		si, err := c.loadReg(asm.SI)
		if err != nil {
			return err
		}
		di, err := c.loadReg(asm.DI)
		if err != nil {
			return err
		}
		ld := em.LoadAlign(tyS, em.IntToPtr("i64", si), 1)
		fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", ty, ld, em.IntToPtr("i64", di))
		if err := c.advanceStringReg(asm.SI, si, step); err != nil {
			return err
		}
		return c.advanceStringReg(asm.DI, di, step)
	case "scas":
		di, err := c.loadReg(asm.DI)
		if err != nil {
			return err
		}
		v, err := loadAX()
		if err != nil {
			return err
		}
		c.setCmpFlagsSized(ty, v, em.LoadAlign(tyS, em.IntToPtr("i64", di), 1))
		return c.advanceStringReg(asm.DI, di, step)
	default: // cmps
		si, err := c.loadReg(asm.SI)
		if err != nil {
			return err
		}
		di, err := c.loadReg(asm.DI)
		if err != nil {
			return err
		}
		c.setCmpFlagsSized(ty, em.LoadAlign(tyS, em.IntToPtr("i64", si), 1), em.LoadAlign(tyS, em.IntToPtr("i64", di), 1))
		if err := c.advanceStringReg(asm.SI, si, step); err != nil {
			return err
		}
		return c.advanceStringReg(asm.DI, di, step)
	}
}
