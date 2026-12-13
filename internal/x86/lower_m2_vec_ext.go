package x86

import (
	"fmt"
	"math"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// M2 Families 3-6:
//   - Family 3: Packed Int Extended (VPMOV narrow/mask, PHADD/PHSUB, PMADD/VNNI/52,
//     VPSHLD/VPSHRD funnel shifts, MPSADBW/VDBPSADBW/VPMULTISHIFTQB, PSHUFW)
//   - Family 4: Vec Compare & Test (VCMPPS/PD/SS/SD, VPTESTM*/VPTESTNM*, PTEST, VTESTPS/PD)
//   - Family 5: Gather & Scatter (VGATHER*/VPGATHER*/VSCATTER*/VPSCATTER*)
//   - Family 6: Permute/Expand/Conflict/LZCNT/Rotate/Subvec-Broadcast/K-Test/VPSHUFBITQMB

var x86M2VecExtSpecs = asm.MergeOpSpecs(
	// Family 3: Packed Int Extended
	[]asm.OpSpec{{Op: "PSHUFW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteOnly, LLVMOp: "pshufw_mmx"}},
	x86ExpandLanes("VPMOV", asm.OpSpec{Family: asm.FamilyMask, Effect: asm.EffectWriteOnly, LLVMOp: "v2m"},
		asm.WidthVariant{Suffix: "B2M", Width: 8}, asm.WidthVariant{Suffix: "W2M", Width: 16}, asm.WidthVariant{Suffix: "D2M", Width: 32}, asm.WidthVariant{Suffix: "Q2M", Width: 64}),
	x86ExpandLanes("VPMOVM2", asm.OpSpec{Family: asm.FamilyMask, Effect: asm.EffectWriteZeroUpper, LLVMOp: "m2v"}, x86LaneBWDQ...),
	// Narrowing VPMOV{,S,US} (SubOp: 0=trunc, 1=signed-sat, 2=unsigned-sat)
	func() []asm.OpSpec {
		pairs := [][3]int{{16, 8, 'W'}, {32, 8, 'D'}, {32, 16, 'D'}, {64, 8, 'Q'}, {64, 16, 'Q'}, {64, 32, 'Q'}}
		dstCh := map[int]string{8: "B", 16: "W", 32: "D"}
		modes := []struct {
			pfx         string
			sub         uint16
			signed, sat bool
		}{{"VPMOV", 0, false, false}, {"VPMOVS", 1, true, true}, {"VPMOVUS", 2, false, true}}
		var out []asm.OpSpec
		for _, m := range modes {
			for _, p := range pairs {
				out = append(out, asm.OpSpec{
					Op: asm.Op(m.pfx + string(rune(p[2])) + dstCh[p[1]]), Family: asm.FamilyVecUnary,
					SubOp: m.sub, SrcWidth: uint16(p[0]), Width: uint16(p[1]), Signed: m.signed, Saturating: m.sat,
					Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpmov_narrow",
				})
			}
		}
		return out
	}(),
	// Horizontal int add/sub (12 ops)
	[]asm.OpSpec{
		{Op: "PHADDW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "hadd"},
		{Op: "PHADDD", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "hadd"},
		{Op: "PHADDSW", Family: asm.FamilyVecShuffle, LaneBits: 16, Signed: true, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "hadd"},
		{Op: "PHSUBW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "hsub"},
		{Op: "PHSUBD", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "hsub"},
		{Op: "PHSUBSW", Family: asm.FamilyVecShuffle, LaneBits: 16, Signed: true, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "hsub"},
		{Op: "VPHADDW", Family: asm.FamilyVecShuffle, LaneBits: 16, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "hadd"},
		{Op: "VPHADDD", Family: asm.FamilyVecShuffle, LaneBits: 32, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "hadd"},
		{Op: "VPHADDSW", Family: asm.FamilyVecShuffle, LaneBits: 16, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "hadd"},
		{Op: "VPHSUBW", Family: asm.FamilyVecShuffle, LaneBits: 16, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "hsub"},
		{Op: "VPHSUBD", Family: asm.FamilyVecShuffle, LaneBits: 32, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "hsub"},
		{Op: "VPHSUBSW", Family: asm.FamilyVecShuffle, LaneBits: 16, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "hsub"},
		// Multiply-add, MulHrs, IFMA52, VNNI dot-products (14 ops)
		{Op: "PMADDWL", Family: asm.FamilyVecFMA, LaneBits: 16, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "pmaddwd"},
		{Op: "VPMADDWD", Family: asm.FamilyVecFMA, LaneBits: 16, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmaddwd"},
		{Op: "PMADDUBSW", Family: asm.FamilyVecFMA, LaneBits: 8, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "pmaddubsw"},
		{Op: "VPMADDUBSW", Family: asm.FamilyVecFMA, LaneBits: 8, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmaddubsw"},
		{Op: "PMULHRSW", Family: asm.FamilyVecFMA, LaneBits: 16, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "pmulhrsw"},
		{Op: "VPMULHRSW", Family: asm.FamilyVecFMA, LaneBits: 16, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmulhrsw"},
		{Op: "VPMADD52LUQ", Family: asm.FamilyVecFMA, SubOp: 0, LaneBits: 64, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "pmadd52"},
		{Op: "VPMADD52HUQ", Family: asm.FamilyVecFMA, SubOp: 1, LaneBits: 64, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "pmadd52"},
		{Op: "VPDPBUSD", Family: asm.FamilyVecFMA, SubOp: 0, LaneBits: 8, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vpdp"},
		{Op: "VPDPBUSDS", Family: asm.FamilyVecFMA, SubOp: 1, LaneBits: 8, Saturating: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vpdp"},
		{Op: "VPDPWSSD", Family: asm.FamilyVecFMA, SubOp: 0, LaneBits: 16, Signed: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vpdp"},
		{Op: "VPDPWSSDS", Family: asm.FamilyVecFMA, SubOp: 1, LaneBits: 16, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vpdp"},
		{Op: "VP4DPWSSD", Family: asm.FamilyVecFMA, SubOp: 0, LaneBits: 16, Signed: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vp4dp"},
		{Op: "VP4DPWSSDS", Family: asm.FamilyVecFMA, SubOp: 1, LaneBits: 16, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vp4dp"},
	},
	// Funnel shifts (12 ops)
	x86ExpandLanes("VPSHLD", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 0, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "funnel_imm"}, x86LaneBWDQ[1:]...),
	x86ExpandLanes("VPSHRD", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 1, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "funnel_imm"}, x86LaneBWDQ[1:]...),
	x86ExpandLanes("VPSHLDV", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 0, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "funnel_var"}, x86LaneBWDQ[1:]...),
	x86ExpandLanes("VPSHRDV", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 1, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "funnel_var"}, x86LaneBWDQ[1:]...),
	// SAD / Multishift + Family 4 Compare & Test
	[]asm.OpSpec{
		{Op: "MPSADBW", Family: asm.FamilyVecShuffle, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "mpsadbw"},
		{Op: "VMPSADBW", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "mpsadbw"},
		{Op: "VDBPSADBW", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "dbpsadbw"},
		{Op: "VPMULTISHIFTQB", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "multishiftqb"},
		{Op: "VCMPPS", Family: asm.FamilyCompare, SubOp: 0, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vcmpfp"},
		{Op: "VCMPPD", Family: asm.FamilyCompare, SubOp: 0, LaneBits: 64, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vcmpfp"},
		{Op: "VCMPSS", Family: asm.FamilyCompare, SubOp: 1, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vcmpfp"},
		{Op: "VCMPSD", Family: asm.FamilyCompare, SubOp: 1, LaneBits: 64, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vcmpfp"},
		{Op: "PTEST", Family: asm.FamilyCompare, LaneBits: 8, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "ptest"},
		{Op: "VPTEST", Family: asm.FamilyCompare, LaneBits: 8, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "ptest"},
		{Op: "VTESTPS", Family: asm.FamilyCompare, LaneBits: 32, Float: true, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "vtestfp"},
		{Op: "VTESTPD", Family: asm.FamilyCompare, LaneBits: 64, Float: true, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "vtestfp"},
	},
	x86ExpandLanes("VPTESTM", asm.OpSpec{Family: asm.FamilyCompare, SubOp: 0, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "vptestm"}, x86LaneBWDQ...),
	x86ExpandLanes("VPTESTNM", asm.OpSpec{Family: asm.FamilyCompare, SubOp: 1, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "vptestm"}, x86LaneBWDQ...),
	// Family 5: Gather & Scatter (16 ops)
	func() []asm.OpSpec {
		var out []asm.OpSpec
		for _, kind := range []struct {
			pfx, op string
			sub     uint16
			eff     asm.RegEffect
		}{{"VGATHER", "gather", 0, asm.EffectReadWrite}, {"VPGATHER", "gather", 0, asm.EffectReadWrite},
			{"VSCATTER", "scatter", 1, asm.EffectReadOnly}, {"VPSCATTER", "scatter", 1, asm.EffectReadOnly}} {
			isFP := kind.pfx == "VGATHER" || kind.pfx == "VSCATTER"
			for _, idx := range []struct {
				ch string
				w  uint16
			}{{"D", 32}, {"Q", 64}} {
				for _, dat := range []struct {
					fpSuf, intSuf string
					w             uint16
				}{{"PS", "D", 32}, {"PD", "Q", 64}} {
					suf := dat.intSuf
					if isFP {
						suf = dat.fpSuf
					}
					out = append(out, asm.OpSpec{
						Op: asm.Op(kind.pfx + idx.ch + suf), Family: asm.FamilyMove, SubOp: kind.sub,
						SrcWidth: idx.w, Width: dat.w, Float: isFP, Effect: kind.eff, LLVMOp: kind.op,
					})
				}
			}
		}
		return out
	}(),
	// Family 6: Permute / Expand / Conflict / LZCNT / Rotate / Subvec-Broadcast / K-Test
	x86ExpandLanes("VPLZCNT", asm.OpSpec{Family: asm.FamilyVecUnary, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vplzcnt"}, x86LaneDQ...),
	x86ExpandLanes("VPROLV", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 0, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vrot_var"}, x86LaneDQ...),
	x86ExpandLanes("VPRORV", asm.OpSpec{Family: asm.FamilyVecShift, SubOp: 1, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vrot_var"}, x86LaneDQ...),
	x86ExpandLanes("VPERM", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vperm1"}, x86LaneBWDQ[1:3]...),
	[]asm.OpSpec{{Op: "VPERMPS", Family: asm.FamilyVecShuffle, LaneBits: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vperm1"}},
	x86ExpandLanes("VPERMI2", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 0, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vperm2"}, x86LaneBWDQ[1:]...),
	x86ExpandLanes("VPERMI2", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 0, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vperm2"}, x86LanePSPD...),
	x86ExpandLanes("VPERMT2", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 1, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vperm2"}, x86LaneBWDQ...),
	x86ExpandLanes("VPERMT2", asm.OpSpec{Family: asm.FamilyVecShuffle, SubOp: 1, Float: true, ThreeOp: true, Effect: asm.EffectReadWrite, LLVMOp: "vperm2"}, x86LanePSPD...),
	x86ExpandLanes("VPEXPAND", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vexpand"}, x86LaneBWDQ...),
	x86ExpandLanes("VEXPAND", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vexpand"}, x86LanePSPD...),
	x86ExpandLanes("VPCONFLICT", asm.OpSpec{Family: asm.FamilyVecUnary, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpconflict"}, x86LaneDQ...),
	asm.ExpandWidths("VBROADCAST", asm.OpSpec{Family: asm.FamilyVecUnary, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vbcast_sub"},
		asm.WidthVariant{Suffix: "F128", Width: 128}, asm.WidthVariant{Suffix: "I128", Width: 128},
		asm.WidthVariant{Suffix: "F32X4", Width: 128}, asm.WidthVariant{Suffix: "F32X8", Width: 256},
		asm.WidthVariant{Suffix: "I32X2", Width: 64}, asm.WidthVariant{Suffix: "I32X4", Width: 128}, asm.WidthVariant{Suffix: "I32X8", Width: 256}),
	asm.ExpandWidths("VBROADCAST", asm.OpSpec{Family: asm.FamilyVecUnary, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vbcast_sub"},
		asm.WidthVariant{Suffix: "F64X2", Width: 128}, asm.WidthVariant{Suffix: "F64X4", Width: 256},
		asm.WidthVariant{Suffix: "I64X2", Width: 128}, asm.WidthVariant{Suffix: "I64X4", Width: 256}),
	asm.ExpandWidths("KTEST", asm.OpSpec{Family: asm.FamilyMask, SubOp: 0, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "ktest"},
		asm.WidthVariant{Suffix: "B", Width: 8}, asm.WidthVariant{Suffix: "W", Width: 16}, asm.WidthVariant{Suffix: "D", Width: 32}, asm.WidthVariant{Suffix: "Q", Width: 64}),
	asm.ExpandWidths("KORTEST", asm.OpSpec{Family: asm.FamilyMask, SubOp: 1, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "ktest"},
		asm.WidthVariant{Suffix: "B", Width: 8}, asm.WidthVariant{Suffix: "W", Width: 16}, asm.WidthVariant{Suffix: "D", Width: 32}, asm.WidthVariant{Suffix: "Q", Width: 64}),
	asm.ExpandWidths("KUNPCK", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "kunpck"},
		asm.WidthVariant{Suffix: "BW", Width: 8}, asm.WidthVariant{Suffix: "WD", Width: 16}, asm.WidthVariant{Suffix: "DQ", Width: 32}),
	[]asm.OpSpec{
		{Op: "VPBROADCASTMB2Q", Family: asm.FamilyVecUnary, SrcWidth: 8, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpbcast_m"},
		{Op: "VPBROADCASTMW2D", Family: asm.FamilyVecUnary, SrcWidth: 16, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpbcast_m"},
		{Op: "VPSHUFBITQMB", Family: asm.FamilyCompare, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "vpshufbitqmb"},
	},
)

var x86M2VecExtTable = asm.NewOpTable(x86M2VecExtSpecs)

func (c *amd64Ctx) lowerM2VecExt(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	rawOp := strings.ToUpper(string(ins.Op))
	zeroMask := strings.Contains(rawOp, ".Z")
	bcst := strings.Contains(rawOp, ".BCST")
	baseOp := op
	if dot := strings.IndexByte(string(baseOp), '.'); dot >= 0 {
		baseOp = asm.Op(string(baseOp)[:dot])
	}
	spec, found := x86M2VecExtTable.Lookup(baseOp)
	if !found {
		return false, false, nil
	}
	switch spec.LLVMOp {
	case "pshufw_mmx":
		return true, false, c.lowerX86PSHUFWMMX(ins)
	case "v2m", "m2v":
		return true, false, c.lowerX86VPMOVMask(spec, ins)
	case "vpmov_narrow":
		return true, false, c.lowerX86VPMOVNarrow(spec, zeroMask, ins)
	case "hadd", "hsub":
		return true, false, c.lowerX86PHAddSub(spec, ins)
	case "pmaddwd", "pmaddubsw", "pmulhrsw", "pmadd52", "vpdp", "vp4dp":
		return true, false, c.lowerX86PMAddDP(spec, zeroMask, bcst, ins)
	case "funnel_imm", "funnel_var", "vrot_var":
		return true, false, c.lowerX86FunnelRot(spec, zeroMask, bcst, ins)
	case "mpsadbw", "dbpsadbw", "multishiftqb":
		return true, false, c.lowerX86SADMultiShift(spec, zeroMask, bcst, ins)
	case "vcmpfp":
		return true, false, c.lowerX86VCMPFP(spec, bcst, ins)
	case "vptestm":
		return true, false, c.lowerX86VPTESTM(spec, bcst, ins)
	case "ptest", "vtestfp":
		return true, false, c.lowerX86PTEST(spec, ins)
	case "gather", "scatter":
		return true, false, c.lowerX86GatherScatter(spec, ins)
	case "vplzcnt":
		return true, false, c.lowerX86VPLZCNT(spec, zeroMask, bcst, ins)
	case "vperm1", "vperm2":
		return true, false, c.lowerX86VPerm(spec, zeroMask, bcst, ins)
	case "vexpand":
		return true, false, c.lowerX86VExpand(spec, zeroMask, ins)
	case "vpconflict":
		return true, false, c.lowerX86VPConflict(spec, zeroMask, bcst, ins)
	case "vbcast_sub":
		return true, false, c.lowerX86VBcastSub(spec, zeroMask, ins)
	case "vpbcast_m":
		return true, false, c.lowerX86VPBcastM(spec, ins)
	case "ktest", "kunpck":
		return true, false, c.lowerX86KTestUnpck(spec, ins)
	case "vpshufbitqmb":
		return true, false, c.lowerX86VPShufBitQMB(ins)
	}
	return false, false, nil
}

func (c *amd64Ctx) x86FindVecInfo(ops ...asm.Operand) (x86VecInfo, bool) {
	for _, op := range ops {
		if op.Kind == asm.OpReg {
			if vi, ok := c.x86VecInfoForReg(op.Reg); ok {
				return vi, true
			}
		}
	}
	return x86VecInfo{}, false
}

func (c *amd64Ctx) x86FinishKDst(dstReg asm.Reg, kv string, kreg asm.Reg, hasMask bool) error {
	if hasMask {
		km, err := c.loadK(kreg)
		if err != nil {
			return err
		}
		kv = asm.NewIREmitter(c.b, c.newTmp).Bin("and", "i64", kv, km)
	}
	return c.storeK(dstReg, kv)
}

func (c *amd64Ctx) x86StoreZFCFFlags(zf, cf string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	em.Store("i1", zf, c.flagsZSlot)
	em.Store("i1", cf, c.flagsCFSlot)
	em.Store("i1", "false", c.flagsOFSlot)
	em.Store("i1", "false", c.flagsSltSlot)
	em.Store("i1", "false", c.flagsPFSlot)
	c.clearAuxCarryFlag()
}

func (c *amd64Ctx) x86PadZeroVec(em asm.IREmitter, vecTy, val string, lanes, fullLanes int) string {
	if lanes >= fullLanes {
		return val
	}
	me := make([]string, fullLanes)
	for i := 0; i < fullLanes; i++ {
		if i < lanes {
			me[i] = fmt.Sprintf("i32 %d", i)
		} else {
			me[i] = fmt.Sprintf("i32 %d", lanes)
		}
	}
	return em.Shuffle(vecTy, val, "zeroinitializer", fmt.Sprintf("<%d x i32>", fullLanes), "<"+strings.Join(me, ", ")+">")
}

func (c *amd64Ctx) lowerX86PSHUFWMMX(ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[2].Kind != asm.OpReg || !isAMD64MReg(ins.Args[2].Reg) {
		return fmt.Errorf("amd64 PSHUFW expects $imm, src, Mdst: %q", ins.Raw)
	}
	src, err := c.loadMVecOperand(ins.Args[1])
	if err != nil {
		return err
	}
	em, imm := asm.NewIREmitter(c.b, c.newTmp), ins.Args[0].Imm
	sh := em.Shuffle("<4 x i16>", em.Bitcast("<8 x i8>", src, "<4 x i16>"), "poison", "<4 x i32>",
		fmt.Sprintf("<i32 %d, i32 %d, i32 %d, i32 %d>", imm&3, (imm>>2)&3, (imm>>4)&3, (imm>>6)&3))
	return c.storeM(ins.Args[2].Reg, em.Bitcast("<4 x i16>", sh, "<8 x i8>"))
}

func (c *amd64Ctx) lowerX86VPMOVMask(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects srcReg, dstReg: %q", spec.Op, ins.Raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	if spec.LLVMOp == "v2m" {
		if !isAMD64KReg(ins.Args[1].Reg) {
			return fmt.Errorf("amd64 %s expects Kdst: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(ins.Args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s expects vector src: %q", spec.Op, ins.Raw)
		}
		raw, err := vi.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		cmp := em.ICmp("slt", vecTy, c.x86CastVec(raw, vi.byteVecTy, vecTy), "zeroinitializer")
		return c.storeK(ins.Args[1].Reg, c.x86PackI1VecToK(cmp, lanes))
	}
	if !isAMD64KReg(ins.Args[0].Reg) {
		return fmt.Errorf("amd64 %s expects Ksrc: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(ins.Args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s expects vector dst: %q", spec.Op, ins.Raw)
	}
	lanes := vi.totalBits / laneBits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	mvec, err := c.x86KToI1Vec(ins.Args[0].Reg, lanes)
	if err != nil {
		return err
	}
	return vi.storeVec(ins.Args[1].Reg, c.x86CastVec(em.SExt(fmt.Sprintf("<%d x i1>", lanes), mvec, vecTy), vecTy, vi.byteVecTy))
}

func (c *amd64Ctx) lowerX86VPMOVNarrow(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 || args[0].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects Vsrc, [K,] dst: %q", spec.Op, ins.Raw)
	}
	svi, ok := c.x86VecInfoForReg(args[0].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s requires vector src: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	srcBits, dstBits := int(spec.SrcWidth), int(spec.Width)
	lanes := svi.totalBits / srcBits
	srcTy, dstTy, mTy := fmt.Sprintf("<%d x i%d>", lanes, srcBits), fmt.Sprintf("<%d x i%d>", lanes, dstBits), fmt.Sprintf("<%d x i1>", lanes)
	raw, err := svi.loadReg(args[0].Reg)
	if err != nil {
		return err
	}
	val := c.x86CastVec(raw, svi.byteVecTy, srcTy)
	if spec.SubOp == 1 {
		loSplat, hiSplat := x86IntSplat(lanes, srcBits, -(int64(1)<<uint(dstBits-1))), x86IntSplat(lanes, srcBits, (int64(1)<<uint(dstBits-1))-1)
		sLo := em.SelectVec(mTy, em.ICmp("slt", srcTy, val, loSplat), srcTy, loSplat, val)
		val = em.SelectVec(mTy, em.ICmp("sgt", srcTy, sLo, hiSplat), srcTy, hiSplat, sLo)
	} else if spec.SubOp == 2 {
		hiSplat := x86IntSplat(lanes, srcBits, (int64(1)<<uint(dstBits))-1)
		val = em.SelectVec(mTy, em.ICmp("ugt", srcTy, val, hiSplat), srcTy, hiSplat, val)
	}
	res := em.Trunc(srcTy, val, dstTy)

	dstOp := args[1]
	if dstOp.Kind == asm.OpReg {
		dvi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		dstFullLanes := dvi.totalBits / dstBits
		return c.x86FinishNarrowVec(dvi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, dstFullLanes, dstTy, fmt.Sprintf("<%d x i%d>", dstFullLanes, dstBits), res)
	}
	p, pty, err := c.resolveMemPtr(dstOp)
	if err != nil {
		return fmt.Errorf("amd64 %s unsupported dst %s: %q", spec.Op, dstOp.String(), ins.Raw)
	}
	if hasMask {
		return c.x86EmitMaskedVecStore(res, p, pty, lanes, dstBits, kreg)
	}
	fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", dstTy, res, pty, p)
	return nil
}

func (c *amd64Ctx) lowerX86PHAddSub(spec asm.OpSpec, ins asm.Instr) error {
	srcOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, ins.Args, ins.Raw)
	if err != nil {
		return err
	}
	vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
	if err != nil {
		return err
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	aRaw, bRaw, err := c.x86LoadVecPairMasked(vi, lhsOp, srcOp, false, laneBits, "", false)
	if err != nil {
		return err
	}
	ab, bb := c.x86CastVec(aRaw, vi.byteVecTy, vecTy), c.x86CastVec(bRaw, vi.byteVecTy, vecTy)
	evenM, oddM := x86HorizShuffleMasks(lanes, minInt(vi.totalBits, 128)/laneBits)
	mTy := fmt.Sprintf("<%d x i32>", lanes)
	ev, od := em.Shuffle(vecTy, ab, bb, mTy, evenM), em.Shuffle(vecTy, ab, bb, mTy, oddM)
	var res string
	switch {
	case spec.LLVMOp == "hadd" && spec.Saturating:
		res = em.Call(vecTy, fmt.Sprintf("@llvm.sadd.sat.v%di%d", lanes, laneBits), fmt.Sprintf("%s %s, %s %s", vecTy, ev, vecTy, od))
	case spec.LLVMOp == "hsub" && spec.Saturating:
		res = em.Call(vecTy, fmt.Sprintf("@llvm.ssub.sat.v%di%d", lanes, laneBits), fmt.Sprintf("%s %s, %s %s", vecTy, ev, vecTy, od))
	case spec.LLVMOp == "hadd":
		res = em.Bin("add", vecTy, ev, od)
	default:
		res = em.Bin("sub", vecTy, ev, od)
	}
	return vi.storeVec(dstOp.Reg, c.x86CastVec(res, vecTy, vi.byteVecTy))
}

func (c *amd64Ctx) lowerX86PMAddDP(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	em := asm.NewIREmitter(c.b, c.newTmp)
	if spec.LLVMOp == "vp4dp" {
		regList := x86Expand4RegGroup(args[1])
		if len(args) != 3 || len(regList) == 0 || args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects mem, [reg-list], [K,] Zdst: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[2].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		p, pty, err := c.ptrFromMem(args[0].Mem)
		if err != nil {
			return err
		}
		lanes := vi.totalBits / 32
		var ld string
		if hasMask {
			m1, err := c.x86EmitMaskedAnyActiveI1Vec(kreg, lanes)
			if err != nil {
				return err
			}
			m4 := em.Shuffle("<1 x i1>", m1, "poison", "<4 x i32>", "zeroinitializer")
			ld = em.Call("<4 x i32>", "@llvm.masked.load.v4i32.p0", fmt.Sprintf("%s %s, i32 1, <4 x i1> %s, <4 x i32> zeroinitializer", pty, p, m4))
		} else {
			ld = em.LoadAddrAlign("<4 x i32>", pty, p, 1)
		}
		vecTy := fmt.Sprintf("<%d x i32>", lanes)
		oldB, err := vi.loadReg(args[2].Reg)
		if err != nil {
			return err
		}
		acc := c.x86CastVec(oldB, vi.byteVecTy, vecTy)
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
			spW := em.Bitcast(vecTy, em.Splat(vecTy, "i32", em.ExtractElem("<4 x i32>", ld, "i32", fmt.Sprintf("%d", i)), lanes), vi.byteVecTy)
			if spec.Saturating {
				acc = c.emitSaturatingPMAddWD(vi.totalBits, rb, spW, acc)
			} else {
				acc = em.Bin("add", vecTy, acc, c.emitPMAddWD(vi.totalBits, 32, rb, spW))
			}
		}
		return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, acc)
	}

	srcOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
	if err != nil {
		return err
	}
	vi, ok := c.x86VecInfoForReg(dstOp.Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	bcstBits := 32
	if spec.LaneBits == 64 {
		bcstBits = 64
	}
	bRaw, err := c.x86LoadVecMasked(vi, srcOp, bcst, bcstBits, kreg, hasMask)
	if err != nil {
		return err
	}
	aRaw, err := c.x86LoadVecMasked(vi, lhsOp, false, bcstBits, kreg, hasMask)
	if err != nil {
		return err
	}
	var resVec, resVecTy string
	var maskLanes int
	switch spec.LLVMOp {
	case "pmaddwd":
		maskLanes, resVecTy = vi.totalBits/32, fmt.Sprintf("<%d x i32>", vi.totalBits/32)
		resVec = c.emitPMAddWD(vi.totalBits, 32, aRaw, bRaw)
	case "pmaddubsw":
		maskLanes, resVecTy = vi.totalBits/16, fmt.Sprintf("<%d x i16>", vi.totalBits/16)
		nB := vi.totalBits / 8
		bTy, wTy := fmt.Sprintf("<%d x i8>", nB), fmt.Sprintf("<%d x i16>", nB)
		mul := em.Bin("mul", wTy, em.ZExt(bTy, aRaw, wTy), em.SExt(bTy, bRaw, wTy))
		evM, odM := x86EvenOddMasks(nB)
		ev := em.Shuffle(wTy, mul, "poison", fmt.Sprintf("<%d x i32>", maskLanes), "<"+evM+">")
		od := em.Shuffle(wTy, mul, "poison", fmt.Sprintf("<%d x i32>", maskLanes), "<"+odM+">")
		resVec = em.Call(resVecTy, fmt.Sprintf("@llvm.sadd.sat.v%di16", maskLanes), fmt.Sprintf("%s %s, %s %s", resVecTy, ev, resVecTy, od))
	case "pmulhrsw":
		maskLanes, resVecTy = vi.totalBits/16, fmt.Sprintf("<%d x i16>", vi.totalBits/16)
		w32Ty := fmt.Sprintf("<%d x i32>", maskLanes)
		mul := em.Bin("mul", w32Ty, em.SExt(resVecTy, c.x86CastVec(aRaw, vi.byteVecTy, resVecTy), w32Ty), em.SExt(resVecTy, c.x86CastVec(bRaw, vi.byteVecTy, resVecTy), w32Ty))
		sh1 := em.Bin("ashr", w32Ty, mul, x86IntSplat(maskLanes, 32, 14))
		sh2 := em.Bin("ashr", w32Ty, em.Bin("add", w32Ty, sh1, x86IntSplat(maskLanes, 32, 1)), x86IntSplat(maskLanes, 32, 1))
		resVec = em.Trunc(w32Ty, sh2, resVecTy)
	case "pmadd52":
		maskLanes, resVecTy = vi.totalBits/64, fmt.Sprintf("<%d x i64>", vi.totalBits/64)
		w128Ty := fmt.Sprintf("<%d x i128>", maskLanes)
		oldB, err := vi.loadReg(dstOp.Reg)
		if err != nil {
			return err
		}
		m52 := x86IntSplat(maskLanes, 64, (int64(1)<<52)-1)
		am := em.Bin("and", resVecTy, c.x86CastVec(aRaw, vi.byteVecTy, resVecTy), m52)
		bm := em.Bin("and", resVecTy, c.x86CastVec(bRaw, vi.byteVecTy, resVecTy), m52)
		prod128 := em.Bin("mul", w128Ty, em.ZExt(resVecTy, am, w128Ty), em.ZExt(resVecTy, bm, w128Ty))
		if spec.SubOp == 1 {
			prod128 = em.Bin("lshr", w128Ty, prod128, x86IntSplat(maskLanes, 128, 52))
		}
		resVec = em.Bin("add", resVecTy, c.x86CastVec(oldB, vi.byteVecTy, resVecTy), em.Bin("and", resVecTy, em.Trunc(w128Ty, prod128, resVecTy), m52))
	case "vpdp":
		maskLanes, resVecTy = vi.totalBits/32, fmt.Sprintf("<%d x i32>", vi.totalBits/32)
		oldB, err := vi.loadReg(dstOp.Reg)
		if err != nil {
			return err
		}
		db := c.x86CastVec(oldB, vi.byteVecTy, resVecTy)
		if spec.LaneBits == 16 && spec.Saturating {
			resVec = c.emitSaturatingPMAddWD(vi.totalBits, aRaw, bRaw, db)
			break
		}
		var dot string
		if spec.LaneBits == 16 {
			dot = c.emitPMAddWD(vi.totalBits, 32, aRaw, bRaw)
		} else {
			nB := vi.totalBits / 8
			bTy, dTy := fmt.Sprintf("<%d x i8>", nB), fmt.Sprintf("<%d x i32>", nB)
			mul := em.Bin("mul", dTy, em.ZExt(bTy, aRaw, dTy), em.SExt(bTy, bRaw, dTy))
			parts := make([]string, 4)
			for k := 0; k < 4; k++ {
				parts[k] = em.Shuffle(dTy, mul, "poison", fmt.Sprintf("<%d x i32>", maskLanes), x86ShuffleMask(maskLanes, func(i int) int { return i*4 + k }))
			}
			dot = em.Bin("add", resVecTy, em.Bin("add", resVecTy, parts[0], parts[1]), em.Bin("add", resVecTy, parts[2], parts[3]))
		}
		if spec.Saturating {
			resVec = em.Call(resVecTy, fmt.Sprintf("@llvm.sadd.sat.v%di32", maskLanes), fmt.Sprintf("%s %s, %s %s", resVecTy, db, resVecTy, dot))
		} else {
			resVec = em.Bin("add", resVecTy, db, dot)
		}
	}
	return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, maskLanes, resVecTy, resVec)
}

func (c *amd64Ctx) emitPMAddWD(totalBits, sumBits int, aBytes, bBytes string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	nW, nD := totalBits/16, totalBits/32
	bTy, wTy, w32Ty, dTy := fmt.Sprintf("<%d x i8>", totalBits/8), fmt.Sprintf("<%d x i16>", nW), fmt.Sprintf("<%d x i32>", nW), fmt.Sprintf("<%d x i32>", nD)
	mul := em.Bin("mul", w32Ty, em.SExt(wTy, em.Bitcast(bTy, aBytes, wTy), w32Ty), em.SExt(wTy, em.Bitcast(bTy, bBytes, wTy), w32Ty))
	evM, odM := x86EvenOddMasks(nW)
	ev := em.Shuffle(w32Ty, mul, "poison", fmt.Sprintf("<%d x i32>", nD), "<"+evM+">")
	od := em.Shuffle(w32Ty, mul, "poison", fmt.Sprintf("<%d x i32>", nD), "<"+odM+">")
	if sumBits == 64 {
		wideTy := fmt.Sprintf("<%d x i64>", nD)
		dTy, ev, od = wideTy, em.SExt(dTy, ev, wideTy), em.SExt(dTy, od, wideTy)
	}
	return em.Bin("add", dTy, ev, od)
}

func (c *amd64Ctx) emitSaturatingPMAddWD(totalBits int, aBytes, bBytes, accumulator string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	dot := c.emitPMAddWD(totalBits, 64, aBytes, bBytes)
	lanes := totalBits / 32
	dTy, wideTy, maskTy := fmt.Sprintf("<%d x i32>", lanes), fmt.Sprintf("<%d x i64>", lanes), fmt.Sprintf("<%d x i1>", lanes)
	minimum, maximum := x86IntSplat(lanes, 64, math.MinInt32), x86IntSplat(lanes, 64, math.MaxInt32)
	sum := em.Bin("add", wideTy, dot, em.SExt(dTy, accumulator, wideTy))
	lower := em.SelectVec(maskTy, em.ICmp("slt", wideTy, sum, minimum), wideTy, minimum, sum)
	clamped := em.SelectVec(maskTy, em.ICmp("sgt", wideTy, lower, maximum), wideTy, maximum, lower)
	return em.Trunc(wideTy, clamped, dTy)
}

func x86EvenOddMasks(n int) (string, string) {
	half := n / 2
	ev, od := make([]string, half), make([]string, half)
	for i := 0; i < half; i++ {
		ev[i], od[i] = fmt.Sprintf("i32 %d", 2*i), fmt.Sprintf("i32 %d", 2*i+1)
	}
	return strings.Join(ev, ", "), strings.Join(od, ", ")
}

func (c *amd64Ctx) lowerX86FunnelRot(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	intrBase := "@llvm.fshl"
	if spec.SubOp == 1 {
		intrBase = "@llvm.fshr"
	}
	if spec.LLVMOp == "funnel_imm" {
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src2, src1, [K,] dst: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[3].Reg, ins.Raw)
		if err != nil {
			return err
		}
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		s2, s1, err := c.x86LoadVecPairMasked(vi, args[1], args[2], bcst, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		hi, lo := c.x86CastVec(s1, vi.byteVecTy, vecTy), c.x86CastVec(s2, vi.byteVecTy, vecTy)
		if spec.SubOp == 1 {
			hi, lo = lo, hi
		}
		amt := x86IntSplat(lanes, laneBits, args[0].Imm&int64(laneBits-1))
		res := em.Call(vecTy, fmt.Sprintf("%s.v%di%d", intrBase, lanes, laneBits), fmt.Sprintf("%s %s, %s %s, %s %s", vecTy, hi, vecTy, lo, vecTy, amt))
		return c.x86FinishMaskedVec(vi, args[3].Reg, kreg, hasMask, zeroMask, lanes, vecTy, res)
	}
	if len(args) != 3 || args[2].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src2, src1, [K,] dst: %q", spec.Op, ins.Raw)
	}
	vi, err := c.x86RequireVec(spec.Op, args[2].Reg, ins.Raw)
	if err != nil {
		return err
	}
	lanes := vi.totalBits / laneBits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	s0, s1, err := c.x86LoadVecPairMasked(vi, args[0], args[1], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	oldB, err := vi.loadReg(args[2].Reg)
	if err != nil {
		return err
	}
	b0, b1, bOld := c.x86CastVec(s0, vi.byteVecTy, vecTy), c.x86CastVec(s1, vi.byteVecTy, vecTy), c.x86CastVec(oldB, vi.byteVecTy, vecTy)
	hi, lo := b1, b1
	if spec.LLVMOp != "vrot_var" {
		hi, lo = bOld, b1
		if spec.SubOp == 1 {
			hi, lo = b1, bOld
		}
	}
	res := em.Call(vecTy, fmt.Sprintf("%s.v%di%d", intrBase, lanes, laneBits), fmt.Sprintf("%s %s, %s %s, %s %s", vecTy, hi, vecTy, lo, vecTy, b0))
	return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, res)
}

func (c *amd64Ctx) lowerX86SADMultiShift(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	em := asm.NewIREmitter(c.b, c.newTmp)
	if spec.LLVMOp == "multishiftqb" {
		if len(args) != 3 || args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 VPMULTISHIFTQB expects src, ctrl, [K,] dst: %q", ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[2].Reg)
		if !ok {
			return fmt.Errorf("amd64 VPMULTISHIFTQB dst must be vector reg: %q", ins.Raw)
		}
		srcB, err := c.x86LoadVecMasked(vi, args[0], bcst, 64, kreg, hasMask)
		if err != nil {
			return err
		}
		ctrlB, err := c.x86LoadVecMasked(vi, args[1], false, 8, kreg, hasMask)
		if err != nil {
			return err
		}
		nB, qTy := vi.totalBits/8, fmt.Sprintf("<%d x i64>", vi.totalBits/64)
		sq := c.x86CastVec(srcB, vi.byteVecTy, qTy)
		acc := "zeroinitializer"
		for bi := 0; bi < nB; bi++ {
			qVal := em.ExtractElem(qTy, sq, "i32", fmt.Sprintf("%d", bi/8))
			sh64 := em.ZExt("i8", em.Bin("and", "i8", em.ExtractElem(vi.byteVecTy, ctrlB, "i32", fmt.Sprintf("%d", bi)), "63"), "i64")
			ror := em.Call("i64", "@llvm.fshr.i64", fmt.Sprintf("i64 %s, i64 %s, i64 %s", qVal, qVal, sh64))
			acc = em.InsertElem(vi.byteVecTy, acc, "i8", em.Trunc("i64", ror, "i8"), "i32", fmt.Sprintf("%d", bi))
		}
		return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, nB, vi.byteVecTy, acc)
	}

	imm, srcOp, lhsOp, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
	if err != nil {
		return err
	}
	vi, ok := c.x86VecInfoForReg(dstOp.Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	srcB, err := c.x86LoadVecMasked(vi, srcOp, false, 16, kreg, hasMask)
	if err != nil {
		return err
	}
	lhsB, err := c.x86LoadVecMasked(vi, lhsOp, false, 16, kreg, hasMask)
	if err != nil {
		return err
	}
	nW := vi.totalBits / 16
	wTy, acc := fmt.Sprintf("<%d x i16>", nW), "zeroinitializer"
	for blk := 0; blk < vi.totalBits/128; blk++ {
		baseB, baseW := blk*16, blk*8
		for j := 0; j < 8; j++ {
			sum := "0"
			for k := 0; k < 4; k++ {
				var ai, bi int
				if spec.LLVMOp == "dbpsadbw" {
					aBase := baseB + (j/2)*4 + (j%2)*4
					if aBase+3 >= baseB+16 {
						aBase = baseB + 12
					}
					bBase := baseB + int((imm>>uint((j%4)*2))&3)*4
					ai, bi = baseB+((aBase-baseB+k)%16), baseB+((bBase-baseB+k)%16)
				} else {
					blkShift := uint((blk % 2) * 3)
					ai = baseB + int((imm>>(blkShift+2))&1)*4 + j + k
					bi = baseB + int((imm>>blkShift)&3)*4 + k
				}
				df := em.Bin("sub", "i16", em.ZExt("i8", em.ExtractElem(vi.byteVecTy, lhsB, "i32", fmt.Sprintf("%d", ai)), "i16"),
					em.ZExt("i8", em.ExtractElem(vi.byteVecTy, srcB, "i32", fmt.Sprintf("%d", bi)), "i16"))
				sum = em.Bin("add", "i16", sum, em.Call("i16", "@llvm.abs.i16", fmt.Sprintf("i16 %s, i1 false", df)))
			}
			acc = em.InsertElem(wTy, acc, "i16", sum, "i32", fmt.Sprintf("%d", baseW+j))
		}
	}
	return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, nW, wTy, acc)
}

func x86FCmpPred(imm int64) string {
	preds := [16]string{"oeq", "olt", "ole", "uno", "une", "uge", "ugt", "ord", "ueq", "ult", "ule", "false", "one", "oge", "ogt", "true"}
	return preds[imm&15]
}

func (c *amd64Ctx) lowerX86VCMPFP(spec asm.OpSpec, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects $imm, src2, src1, [K,] dst: %q", spec.Op, ins.Raw)
	}
	em, pred, laneBits := asm.NewIREmitter(c.b, c.newTmp), x86FCmpPred(args[0].Imm), int(spec.LaneBits)
	kDst := isAMD64KReg(args[3].Reg)
	fpElem := "double"
	if laneBits == 32 {
		fpElem = "float"
	}
	if spec.SubOp == 1 {
		var a, b string
		var err error
		if laneBits == 32 {
			if b, err = c.evalF32(args[1]); err == nil {
				a, err = c.evalF32(args[2])
			}
		} else if b, err = c.evalF64(args[1]); err == nil {
			a, err = c.evalF64(args[2])
		}
		if err != nil {
			return err
		}
		cmp := em.FCmp(pred, fpElem, a, b)
		if kDst {
			return c.x86FinishKDst(args[3].Reg, em.ZExt("i1", cmp, "i64"), kreg, hasMask)
		}
		x1, err := c.loadXVecOperand(args[2])
		if err != nil {
			return err
		}
		intTy, vTy := fmt.Sprintf("i%d", laneBits), fmt.Sprintf("<%d x i%d>", 128/laneBits, laneBits)
		ins0 := em.InsertElem(vTy, em.Bitcast("<16 x i8>", x1, vTy), intTy, em.SExt("i1", cmp, intTy), "i32", "0")
		return c.storeX(args[3].Reg, em.Bitcast(vTy, ins0, "<16 x i8>"))
	}

	var vi x86VecInfo
	var ok bool
	if kDst {
		vi, ok = c.x86FindVecInfo(args[2], args[1])
	} else {
		vi, ok = c.x86VecInfoForReg(args[3].Reg)
	}
	if !ok {
		return fmt.Errorf("amd64 %s requires vector register operand: %q", spec.Op, ins.Raw)
	}
	lanes := vi.totalBits / laneBits
	fpVecTy := fmt.Sprintf("<%d x %s>", lanes, fpElem)
	bRaw, err := c.x86LoadVecMasked(vi, args[1], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	aRaw, err := c.x86LoadVecMasked(vi, args[2], false, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	cmp := em.FCmp(pred, fpVecTy, c.x86CastVec(aRaw, vi.byteVecTy, fpVecTy), c.x86CastVec(bRaw, vi.byteVecTy, fpVecTy))
	if kDst {
		return c.x86FinishKDst(args[3].Reg, c.x86PackI1VecToK(cmp, lanes), kreg, hasMask)
	}
	intVecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	return vi.storeVec(args[3].Reg, c.x86CastVec(em.SExt(fmt.Sprintf("<%d x i1>", lanes), cmp, intVecTy), intVecTy, vi.byteVecTy))
}

func (c *amd64Ctx) lowerX86VPTESTM(spec asm.OpSpec, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 3 || args[2].Kind != asm.OpReg || !isAMD64KReg(args[2].Reg) {
		return fmt.Errorf("amd64 %s expects src2, src1, [K,] Kdst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86FindVecInfo(args[1], args[0])
	if !ok {
		return fmt.Errorf("amd64 %s requires vector source register: %q", spec.Op, ins.Raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	bRaw, err := c.x86LoadVecMasked(vi, args[0], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	aRaw, err := c.x86LoadVecMasked(vi, args[1], false, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	cond := "ne"
	if spec.SubOp == 1 {
		cond = "eq"
	}
	andv := em.Bin("and", vecTy, c.x86CastVec(aRaw, vi.byteVecTy, vecTy), c.x86CastVec(bRaw, vi.byteVecTy, vecTy))
	return c.x86FinishKDst(args[2].Reg, c.x86PackI1VecToK(em.ICmp(cond, vecTy, andv, "zeroinitializer"), lanes), kreg, hasMask)
}

func (c *amd64Ctx) lowerX86PTEST(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(ins.Args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s requires vector register: %q", spec.Op, ins.Raw)
	}
	srcB, err := vi.loadVec(ins.Args[0])
	if err != nil {
		return err
	}
	dstB, err := vi.loadReg(ins.Args[1].Reg)
	if err != nil {
		return err
	}
	em, intTy := asm.NewIREmitter(c.b, c.newTmp), fmt.Sprintf("i%d", vi.totalBits)
	var and1, and2 string
	if spec.LLVMOp == "vtestfp" {
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		signMask := x86IntSplat(lanes, laneBits, int64(1)<<uint(laneBits-1))
		sm := em.Bin("and", vecTy, c.x86CastVec(srcB, vi.byteVecTy, vecTy), signMask)
		dm := em.Bin("and", vecTy, c.x86CastVec(dstB, vi.byteVecTy, vecTy), signMask)
		and1 = em.Bitcast(vecTy, em.Bin("and", vecTy, dm, sm), intTy)
		and2 = em.Bitcast(vecTy, em.Bin("and", vecTy, em.Bin("xor", vecTy, dm, signMask), sm), intTy)
	} else {
		si, di := em.Bitcast(vi.byteVecTy, srcB, intTy), em.Bitcast(vi.byteVecTy, dstB, intTy)
		and1 = em.Bin("and", intTy, di, si)
		and2 = em.Bin("and", intTy, em.Bin("xor", intTy, di, "-1"), si)
	}
	c.x86StoreZFCFFlags(em.ICmp("eq", intTy, and1, "0"), em.ICmp("eq", intTy, and2, "0"))
	return nil
}

func (c *amd64Ctx) lowerX86GatherScatter(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 {
		return fmt.Errorf("amd64 %s expects 3 operands: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	idxBits, dataBits, dataKind := int(spec.SrcWidth), int(spec.Width), cvtKindSInt
	if spec.Float {
		dataKind = cvtKindFP
	}
	dataElemTy := x86CVTElemType(dataKind, dataBits)
	if spec.LLVMOp == "scatter" {
		if ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || !isAMD64KReg(ins.Args[1].Reg) || ins.Args[2].Kind != asm.OpMem {
			return fmt.Errorf("amd64 %s expects Vsrc, Kmask, vsibMem: %q", spec.Op, ins.Raw)
		}
		svi, ok := c.x86VecInfoForReg(ins.Args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s invalid src reg: %q", spec.Op, ins.Raw)
		}
		mem := ins.Args[2].Mem
		ivi, ok := c.x86VecInfoForReg(mem.Index)
		if !ok {
			return fmt.Errorf("amd64 %s requires vector index in VSIB: %q", spec.Op, ins.Raw)
		}
		lanes := minInt(svi.totalBits/dataBits, ivi.totalBits/idxBits)
		ptrs, err := c.emitVSIBPtrs(mem, ivi, idxBits, lanes)
		if err != nil {
			return err
		}
		mvec, err := c.x86KToI1Vec(ins.Args[1].Reg, lanes)
		if err != nil {
			return err
		}
		srcVal, err := c.x86LoadTypedLanes(ins.Args[0], lanes, dataBits, dataElemTy, false)
		if err != nil {
			return err
		}
		vecTy, mangle := fmt.Sprintf("<%d x %s>", lanes, dataElemTy), x86LLVMVecMangle(lanes, dataKind, dataBits)
		fmt.Fprintf(c.b, "  call void @llvm.masked.scatter.%s.v%dp0(%s %s, <%d x ptr> %s, i32 1, <%d x i1> %s)\n", mangle, lanes, vecTy, srcVal, lanes, ptrs, lanes, mvec)
		return c.storeK(ins.Args[1].Reg, "0")
	}

	if ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	dvi, ok := c.x86VecInfoForReg(ins.Args[2].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s invalid dst reg: %q", spec.Op, ins.Raw)
	}
	isAVX512 := ins.Args[0].Kind == asm.OpMem && ins.Args[1].Kind == asm.OpReg && isAMD64KReg(ins.Args[1].Reg)
	var mem asm.MemRef
	if isAVX512 {
		mem = ins.Args[0].Mem
	} else {
		if ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpMem {
			return fmt.Errorf("amd64 %s expects (vsibMem, Kmask, Vdst) or (Vmask, vsibMem, Vdst): %q", spec.Op, ins.Raw)
		}
		mem = ins.Args[1].Mem
	}
	ivi, ok := c.x86VecInfoForReg(mem.Index)
	if !ok {
		return fmt.Errorf("amd64 %s requires vector index in VSIB: %q", spec.Op, ins.Raw)
	}
	dstFullLanes := dvi.totalBits / dataBits
	lanes := minInt(dstFullLanes, ivi.totalBits/idxBits)
	ptrs, err := c.emitVSIBPtrs(mem, ivi, idxBits, lanes)
	if err != nil {
		return err
	}
	var mvec string
	if isAVX512 {
		if mvec, err = c.x86KToI1Vec(ins.Args[1].Reg, lanes); err != nil {
			return err
		}
	} else {
		mvi, ok := c.x86VecInfoForReg(ins.Args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s invalid Vmask reg: %q", spec.Op, ins.Raw)
		}
		mRaw, err := mvi.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		mFull := mvi.totalBits / dataBits
		mFullTy, mTy := fmt.Sprintf("<%d x i%d>", mFull, dataBits), fmt.Sprintf("<%d x i%d>", lanes, dataBits)
		mVal := c.x86CastVec(mRaw, mvi.byteVecTy, mFullTy)
		if mFull != lanes {
			mVal = em.Shuffle(mFullTy, mVal, "zeroinitializer", fmt.Sprintf("<%d x i32>", lanes), llvmI32RangeMask(0, lanes))
		}
		mvec = em.ICmp("slt", mTy, mVal, "zeroinitializer")
	}
	passthru, err := c.x86LoadTypedLanes(ins.Args[2], lanes, dataBits, dataElemTy, false)
	if err != nil {
		return err
	}
	vecTy, mangle := fmt.Sprintf("<%d x %s>", lanes, dataElemTy), x86LLVMVecMangle(lanes, dataKind, dataBits)
	res := em.Call(vecTy, fmt.Sprintf("@llvm.masked.gather.%s.v%dp0", mangle, lanes),
		fmt.Sprintf("<%d x ptr> %s, i32 1, <%d x i1> %s, %s %s", lanes, ptrs, lanes, mvec, vecTy, passthru))
	dstFullTy := fmt.Sprintf("<%d x %s>", dstFullLanes, dataElemTy)
	res = c.x86PadZeroVec(em, vecTy, res, lanes, dstFullLanes)
	if err := dvi.storeVec(ins.Args[2].Reg, c.x86CastVec(res, dstFullTy, dvi.byteVecTy)); err != nil {
		return err
	}
	if isAVX512 {
		return c.storeK(ins.Args[1].Reg, "0")
	}
	mvi, _ := c.x86VecInfoForReg(ins.Args[0].Reg)
	return mvi.storeVec(ins.Args[0].Reg, "zeroinitializer")
}

func (c *amd64Ctx) emitVSIBPtrs(mem asm.MemRef, ivi x86VecInfo, idxBits, lanes int) (string, error) {
	em, baseVal := asm.NewIREmitter(c.b, c.newTmp), "0"
	if mem.Base != "" {
		bv, err := c.loadReg(mem.Base)
		if err != nil {
			return "", err
		}
		baseVal = bv
	} else if mem.Sym != "" {
		p, err := c.ptrFromSB(mem.Sym)
		if err != nil {
			return "", err
		}
		baseVal = em.PtrToInt(p, "i64")
	}
	if mem.Off != 0 {
		baseVal = em.Bin("add", "i64", baseVal, fmt.Sprintf("%d", mem.Off))
	}
	idxRaw, err := ivi.loadReg(mem.Index)
	if err != nil {
		return "", err
	}
	idxFull := ivi.totalBits / idxBits
	idxFullTy, idxTy, qTy := fmt.Sprintf("<%d x i%d>", idxFull, idxBits), fmt.Sprintf("<%d x i%d>", lanes, idxBits), fmt.Sprintf("<%d x i64>", lanes)
	iv := c.x86CastVec(idxRaw, ivi.byteVecTy, idxFullTy)
	if idxFull != lanes {
		iv = em.Shuffle(idxFullTy, iv, "zeroinitializer", fmt.Sprintf("<%d x i32>", lanes), llvmI32RangeMask(0, lanes))
	}
	i64v := iv
	if idxBits == 32 {
		i64v = em.SExt(idxTy, iv, qTy)
	}
	if mem.Scale > 1 {
		i64v = em.Bin("mul", qTy, i64v, x86IntSplat(lanes, 64, int64(mem.Scale)))
	}
	return em.Cast("inttoptr", qTy, em.Bin("add", qTy, em.Splat(qTy, "i64", baseVal, lanes), i64v), fmt.Sprintf("<%d x ptr>", lanes)), nil
}

func (c *amd64Ctx) lowerX86VPLZCNT(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, [K,] dst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	raw, err := c.x86LoadVecMasked(vi, args[0], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	res := em.Call(vecTy, fmt.Sprintf("@llvm.ctlz.v%di%d", lanes, laneBits), fmt.Sprintf("%s %s, i1 false", vecTy, c.x86CastVec(raw, vi.byteVecTy, vecTy)))
	return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, res)
}

func (c *amd64Ctx) lowerX86VPerm(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 3 || args[2].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src1, src2, [K,] dst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(args[2].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	intTy, vecTy := fmt.Sprintf("i%d", laneBits), fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	raw0, err := c.x86LoadVecMasked(vi, args[0], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	raw1, err := c.x86LoadVecMasked(vi, args[1], false, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	oldB, err := vi.loadReg(args[2].Reg)
	if err != nil {
		return err
	}
	b0, b1, bOld := c.x86CastVec(raw0, vi.byteVecTy, vecTy), c.x86CastVec(raw1, vi.byteVecTy, vecTy), c.x86CastVec(oldB, vi.byteVecTy, vecTy)
	var idxVec, tableVec, tableTy string
	var idxMask int
	if spec.LLVMOp == "vperm1" {
		idxVec, tableVec, tableTy, idxMask = b1, b0, vecTy, lanes-1
	} else {
		var t1, t2 string
		if spec.SubOp == 0 {
			idxVec, t1, t2 = bOld, b1, b0
		} else {
			idxVec, t1, t2 = b1, bOld, b0
		}
		tableTy = fmt.Sprintf("<%d x %s>", 2*lanes, intTy)
		tableVec = em.Shuffle(vecTy, t1, t2, fmt.Sprintf("<%d x i32>", 2*lanes), llvmI32RangeMask(0, 2*lanes))
		idxMask = 2*lanes - 1
	}
	acc := "zeroinitializer"
	for i := 0; i < lanes; i++ {
		m := em.Bin("and", intTy, em.ExtractElem(vecTy, idxVec, "i32", fmt.Sprintf("%d", i)), fmt.Sprintf("%d", idxMask))
		acc = em.InsertElem(vecTy, acc, intTy, em.ExtractElem(tableTy, tableVec, intTy, m), "i32", fmt.Sprintf("%d", i))
	}
	return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, acc)
}

func (c *amd64Ctx) lowerX86VExpand(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, [K,] dst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	if !hasMask {
		raw, err := vi.loadVec(args[0])
		if err != nil {
			return err
		}
		return vi.storeVec(args[1].Reg, raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	intTy, vecTy := fmt.Sprintf("i%d", laneBits), fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	kv, err := c.loadK(kreg)
	if err != nil {
		return err
	}
	oldB, err := vi.loadReg(args[1].Reg)
	if err != nil {
		return err
	}
	ob := c.x86CastVec(oldB, vi.byteVecTy, vecTy)
	var srcVec string
	if args[0].Kind == asm.OpReg {
		sr, err := vi.loadReg(args[0].Reg)
		if err != nil {
			return err
		}
		srcVec = c.x86CastVec(sr, vi.byteVecTy, vecTy)
	} else {
		p, ptrType, err := c.resolveMemPtr(args[0])
		if err != nil {
			return err
		}
		kLow := kv
		if lanes < 64 {
			kLow = em.Bin("and", "i64", kv, fmt.Sprintf("%d", (uint64(1)<<uint(lanes))-1))
		}
		cnt32 := em.Trunc("i64", em.Call("i64", "@llvm.ctpop.i64", "i64 "+kLow), "i32")
		prefixMask := c.x86EmitPrefixMask(cnt32, lanes)
		srcVec = em.Call(vecTy, fmt.Sprintf("@llvm.masked.load.v%di%d.p0", lanes, laneBits),
			fmt.Sprintf("%s %s, i32 1, <%d x i1> %s, %s zeroinitializer", ptrType, p, lanes, prefixMask, vecTy))
	}
	acc, pos := "zeroinitializer", "0"
	if !zeroMask {
		acc = ob
	}
	for i := 0; i < lanes; i++ {
		bit := em.Trunc("i64", em.Bin("lshr", "i64", kv, fmt.Sprintf("%d", i)), "i1")
		el := em.ExtractElem(vecTy, srcVec, "i32", pos)
		fallback := "0"
		if !zeroMask {
			fallback = em.ExtractElem(vecTy, ob, "i32", fmt.Sprintf("%d", i))
		}
		acc = em.InsertElem(vecTy, acc, intTy, em.Select(bit, intTy, el, fallback), "i32", fmt.Sprintf("%d", i))
		pos = em.Bin("add", "i32", pos, em.ZExt("i1", bit, "i32"))
	}
	return vi.storeVec(args[1].Reg, c.x86CastVec(acc, vecTy, vi.byteVecTy))
}

func (c *amd64Ctx) lowerX86VPConflict(spec asm.OpSpec, zeroMask, bcst bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, [K,] dst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	intTy, vecTy := fmt.Sprintf("i%d", laneBits), fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	raw, err := c.x86LoadVecMasked(vi, args[0], bcst, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	sb, elems := c.x86CastVec(raw, vi.byteVecTy, vecTy), make([]string, lanes)
	for i := 0; i < lanes; i++ {
		elems[i] = em.ExtractElem(vecTy, sb, "i32", fmt.Sprintf("%d", i))
	}
	acc := "zeroinitializer"
	for i := 1; i < lanes; i++ {
		mask := "0"
		for j := 0; j < i; j++ {
			bit := em.Select(em.ICmp("eq", intTy, elems[i], elems[j]), intTy, fmt.Sprintf("%d", int64(1)<<uint(j)), "0")
			mask = em.Bin("or", intTy, mask, bit)
		}
		acc = em.InsertElem(vecTy, acc, intTy, mask, "i32", fmt.Sprintf("%d", i))
	}
	return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, acc)
}

func (c *amd64Ctx) lowerX86VBcastSub(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, [K,] dst: %q", spec.Op, ins.Raw)
	}
	dvi, ok := c.x86VecInfoForReg(args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	subBytes, dstBytes, laneBits := int(spec.Width)/8, dvi.totalBits/8, int(spec.LaneBits)
	subTy := fmt.Sprintf("<%d x i8>", subBytes)
	var subVal string
	var err error
	if hasMask && (args[0].Kind == asm.OpMem || args[0].Kind == asm.OpSym) {
		subLanes := int(spec.Width) / laneBits
		repeats := (dvi.totalBits / laneBits) / subLanes
		kv, err := c.loadK(kreg)
		if err != nil {
			return err
		}
		folded := kv
		for r := 1; r < repeats; r++ {
			folded = em.Bin("or", "i64", folded, em.Bin("lshr", "i64", kv, fmt.Sprintf("%d", r*subLanes)))
		}
		mv := em.Bitcast(fmt.Sprintf("i%d", subLanes), em.Trunc("i64", folded, fmt.Sprintf("i%d", subLanes)), fmt.Sprintf("<%d x i1>", subLanes))
		p, ptrType, err := c.resolveMemPtr(args[0])
		if err != nil {
			return err
		}
		subLaneTy := fmt.Sprintf("<%d x i%d>", subLanes, laneBits)
		ld := em.Call(subLaneTy, fmt.Sprintf("@llvm.masked.load.v%di%d.p0", subLanes, laneBits),
			fmt.Sprintf("%s %s, i32 1, <%d x i1> %s, %s zeroinitializer", ptrType, p, subLanes, mv, subLaneTy))
		subVal = em.Bitcast(subLaneTy, ld, subTy)
	} else if subVal, err = c.x86LoadTypedLanes(args[0], subBytes, 8, "i8", false); err != nil {
		return err
	}
	sh := em.Shuffle(subTy, subVal, "poison", fmt.Sprintf("<%d x i32>", dstBytes), llvmRepeatI8Mask(subBytes, dstBytes))
	lanes := dvi.totalBits / laneBits
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	return c.x86FinishMaskedVec(dvi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, c.x86CastVec(sh, dvi.byteVecTy, vecTy))
}

func (c *amd64Ctx) lowerX86VPBcastM(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || !isAMD64KReg(ins.Args[0].Reg) || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects Ksrc, Vdst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(ins.Args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	kv, err := c.loadK(ins.Args[0].Reg)
	if err != nil {
		return err
	}
	em, laneBits := asm.NewIREmitter(c.b, c.newTmp), int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	elemTy, vecTy := fmt.Sprintf("i%d", laneBits), fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	val := em.Bin("and", "i64", kv, fmt.Sprintf("%d", (int64(1)<<uint(spec.SrcWidth))-1))
	if laneBits != 64 {
		val = em.Trunc("i64", val, elemTy)
	}
	return vi.storeVec(ins.Args[1].Reg, c.x86CastVec(em.Splat(vecTy, elemTy, val, lanes), vecTy, vi.byteVecTy))
}

func (c *amd64Ctx) lowerX86KTestUnpck(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if spec.LLVMOp == "kunpck" {
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects Ksrc1, Ksrc2, Kdst: %q", spec.Op, ins.Raw)
		}
		k1, err := c.loadK(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		k2, err := c.loadK(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		w := int(spec.Width)
		mask := fmt.Sprintf("%d", (uint64(1)<<uint(w))-1)
		res := em.Bin("or", "i64", em.Bin("shl", "i64", em.Bin("and", "i64", k2, mask), fmt.Sprintf("%d", w)), em.Bin("and", "i64", k1, mask))
		return c.storeK(ins.Args[2].Reg, res)
	}
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects K1, K2: %q", spec.Op, ins.Raw)
	}
	a, err := c.loadK(ins.Args[0].Reg)
	if err != nil {
		return err
	}
	b, err := c.loadK(ins.Args[1].Reg)
	if err != nil {
		return err
	}
	ty := string(x86LLVMIntType(spec.Width))
	if ty != "i64" {
		a, b = em.Trunc("i64", a, ty), em.Trunc("i64", b, ty)
	}
	if spec.SubOp == 1 {
		orv := em.Bin("or", ty, a, b)
		c.x86StoreZFCFFlags(em.ICmp("eq", ty, orv, "0"), em.ICmp("eq", ty, orv, "-1"))
		return nil
	}
	c.x86StoreZFCFFlags(em.ICmp("eq", ty, em.Bin("and", ty, b, a), "0"), em.ICmp("eq", ty, em.Bin("and", ty, em.Bin("xor", ty, b, "-1"), a), "0"))
	return nil
}

func (c *amd64Ctx) lowerX86VPShufBitQMB(ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 3 || args[2].Kind != asm.OpReg || !isAMD64KReg(args[2].Reg) {
		return fmt.Errorf("amd64 VPSHUFBITQMB expects idx, src, [K,] Kdst: %q", ins.Raw)
	}
	vi, ok := c.x86FindVecInfo(args[1], args[0])
	if !ok {
		return fmt.Errorf("amd64 VPSHUFBITQMB requires vector source reg: %q", ins.Raw)
	}
	idxB, err := c.x86LoadVecMasked(vi, args[0], false, 8, kreg, hasMask)
	if err != nil {
		return err
	}
	srcB, err := c.x86LoadVecMasked(vi, args[1], false, 8, kreg, hasMask)
	if err != nil {
		return err
	}
	em, nB, qTy := asm.NewIREmitter(c.b, c.newTmp), vi.totalBits/8, fmt.Sprintf("<%d x i64>", vi.totalBits/64)
	sq, acc := c.x86CastVec(srcB, vi.byteVecTy, qTy), "0"
	for bi := 0; bi < nB; bi++ {
		qv := em.ExtractElem(qTy, sq, "i32", fmt.Sprintf("%d", bi/8))
		sh64 := em.ZExt("i8", em.Bin("and", "i8", em.ExtractElem(vi.byteVecTy, idxB, "i32", fmt.Sprintf("%d", bi)), "63"), "i64")
		bit := em.Bin("and", "i64", em.Bin("lshr", "i64", qv, sh64), "1")
		acc = em.Bin("or", "i64", acc, em.Bin("shl", "i64", bit, fmt.Sprintf("%d", bi)))
	}
	return c.x86FinishKDst(args[2].Reg, acc, kreg, hasMask)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
