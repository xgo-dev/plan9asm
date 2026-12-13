package x86

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

var (
	x86KMaskWidths = []asm.WidthVariant{{Suffix: "B", Width: 8}, {Suffix: "W", Width: 16}, {Suffix: "D", Width: 32}, {Suffix: "Q", Width: 64}}
	x86LaneWD      = []asm.WidthVariant{{Suffix: "W", Width: 16}, {Suffix: "D", Width: 32}}
	x86LaneWDQ     = []asm.WidthVariant{{Suffix: "W", Width: 16}, {Suffix: "D", Width: 32}, {Suffix: "Q", Width: 64}}
)

// x86ExtraSIMDSpecs declaratively models K-mask ops, scalar FP (*SS/V*SS/V*SD),
// unary/move/shift/shuffle/extend/pack/blend/extract/insert/crypto SIMD families.
var x86ExtraSIMDSpecs = asm.MergeOpSpecs(
	// AVX-512 K-mask ALU
	asm.ExpandWidths("KADD", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "add"}, x86KMaskWidths...),
	asm.ExpandWidths("KAND", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "and"}, x86KMaskWidths...),
	asm.ExpandWidths("KANDN", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "andn"}, x86KMaskWidths...),
	asm.ExpandWidths("KOR", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "or"}, x86KMaskWidths...),
	asm.ExpandWidths("KXOR", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "xor"}, x86KMaskWidths...),
	asm.ExpandWidths("KXNOR", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "xnor"}, x86KMaskWidths...),
	asm.ExpandWidths("KNOT", asm.OpSpec{Family: asm.FamilyMask, Effect: asm.EffectWriteOnly, LLVMOp: "not"}, x86KMaskWidths...),
	asm.ExpandWidths("KMOV", asm.OpSpec{Family: asm.FamilyMask, Effect: asm.EffectWriteOnly, LLVMOp: "mov"}, x86KMaskWidths...),
	asm.ExpandWidths("KSHIFTL", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "shl"}, x86KMaskWidths...),
	asm.ExpandWidths("KSHIFTR", asm.OpSpec{Family: asm.FamilyMask, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "lshr"}, x86KMaskWidths...),
	// Packed Unary
	x86ExpandLanes("PABS", asm.OpSpec{Family: asm.FamilyVecUnary, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "abs"}, x86LaneBWD...),
	x86ExpandLanes("VPABS", asm.OpSpec{Family: asm.FamilyVecUnary, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "abs"}, x86LaneBWDQ...),
	x86ExpandLanes("VPOPCNT", asm.OpSpec{Family: asm.FamilyVecUnary, Effect: asm.EffectWriteZeroUpper, LLVMOp: "ctpop"}, x86LaneBWDQ...),
	x86ExpandLanes("SQRT", asm.OpSpec{Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "sqrt"}, x86LanePSPD...),
	x86ExpandLanes("VSQRT", asm.OpSpec{Family: asm.FamilyVecUnary, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "sqrt"}, x86LanePSPD...),
	// Vector moves
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Width: 128, Effect: asm.EffectWriteOnly, LLVMOp: "vmov"}, "MOVOU", "MOVOA", "MOVO", "MOVUPS", "MOVAPS", "MOVUPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov"}, "VMOVDQU", "VMOVDQA", "VMOVUPD", "VMOVUPS"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov"}, "VMOVDQU64", "VMOVDQA64", "VMOVAPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov"}, "VMOVAPS", "VMOVDQU32", "VMOVDQA32"),
	// Shuffles / blends / unpacks / compares / compresses / broadcasts / extract / insert
	x86ExpandLanes("VPBLENDM", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "blendm"}, x86LaneBWDQ...),
	x86ExpandLanes("VBLENDM", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "blendm"}, x86LanePSPD...),
	x86ExpandLanes("VPBROADCAST", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vbroadcast"}, x86LaneBWDQ...),
	x86ExpandLanes("VPTERNLOG", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpternlog"}, x86LaneDQ...),
	x86ExpandLanes("VPCMP", asm.OpSpec{Family: asm.FamilyVecShuffle, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "vpcmp"}, x86LaneBWDQ...),
	x86ExpandLanes("VPCMPU", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "vpcmp"}, x86LaneBWDQ...),
	x86ExpandLanes("VPCOMPRESS", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpcompress"}, x86LaneBWDQ...),
	x86ExpandLanes("VCOMPRESS", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpcompress"}, x86LanePSPD...),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, Width: 128, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vshuf_sub"}, "VSHUFI32X4", "VSHUFF32X4", "VSHUFI64X2", "VSHUFF64X2"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, Width: 128, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vextract_sub"}, "VEXTRACTF128", "VEXTRACTI128", "VEXTRACTF32X4", "VEXTRACTF64X2", "VEXTRACTI32X4", "VEXTRACTI64X2"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, Width: 256, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vextract_sub"}, "VEXTRACTF32X8", "VEXTRACTF64X4", "VEXTRACTI32X8", "VEXTRACTI64X4"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, Width: 128, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vinsert_sub"}, "VINSERTF128", "VINSERTI128", "VINSERTF32X4", "VINSERTF64X2", "VINSERTI32X4", "VINSERTI64X2"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, Width: 256, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vinsert_sub"}, "VINSERTF32X8", "VINSERTF64X4", "VINSERTI32X8", "VINSERTI64X4"),
	x86ExpandLanes("PEXTR", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpextr"}, x86LaneBWDQ...),
	x86ExpandLanes("VPEXTR", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpextr"}, x86LaneBWDQ...),
	x86ExpandLanes("PINSR", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectReadWrite, LLVMOp: "vpinsr"}, x86LaneBWDQ...),
	x86ExpandLanes("VPINSR", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpinsr"}, x86LaneBWDQ...),
	// Packed shifts & rotates
	x86ExpandLanes("VPSLL", asm.OpSpec{Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "shl"}, x86LaneWDQ...),
	x86ExpandLanes("VPSRL", asm.OpSpec{Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "lshr"}, x86LaneWDQ...),
	x86ExpandLanes("VPSRA", asm.OpSpec{Family: asm.FamilyVecShift, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "ashr"}, x86LaneWDQ...),
	x86ExpandLanes("VPSLLV", asm.OpSpec{Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vshl_var"}, x86LaneWDQ...),
	x86ExpandLanes("VPSRLV", asm.OpSpec{Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vlshr_var"}, x86LaneWDQ...),
	x86ExpandLanes("VPSRAV", asm.OpSpec{Family: asm.FamilyVecShift, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vashr_var"}, x86LaneWDQ...),
	x86ExpandLanes("VPROR", asm.OpSpec{Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vror"}, x86LaneDQ...),
	x86ExpandLanes("VPROL", asm.OpSpec{Family: asm.FamilyVecShift, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vrol"}, x86LaneDQ...),
	// Packed string compare & gather/scatter prefetch hints
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite, LLVMOp: "pcmpstr"},
		"PCMPESTRI", "PCMPESTRM", "PCMPISTRI", "PCMPISTRM", "VPCMPESTRI", "VPCMPESTRM", "VPCMPISTRI", "VPCMPISTRM"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "prefetch_gs"},
		"VGATHERPF0DPD", "VGATHERPF0DPS", "VGATHERPF0QPD", "VGATHERPF0QPS",
		"VGATHERPF1DPD", "VGATHERPF1DPS", "VGATHERPF1QPD", "VGATHERPF1QPS",
		"VSCATTERPF0DPD", "VSCATTERPF0DPS", "VSCATTERPF0QPD", "VSCATTERPF0QPS",
		"VSCATTERPF1DPD", "VSCATTERPF1DPS", "VSCATTERPF1QPD", "VSCATTERPF1QPS"),
	// Scalar single/double FP (SSE + VEX/EVEX)
	func() []asm.OpSpec {
		var out []asm.OpSpec
		for _, w := range []struct {
			s   string
			w   uint16
			sse bool
		}{{"SS", 32, true}, {"SD", 64, false}} {
			for _, op := range []struct{ name, llvm string }{
				{"ADD", "fadd"}, {"SUB", "fsub"}, {"MUL", "fmul"}, {"DIV", "fdiv"}, {"MIN", "fmin"}, {"MAX", "fmax"},
			} {
				if w.sse {
					out = append(out, asm.OpSpec{Op: asm.Op(op.name + w.s), Family: asm.FamilyFP, Width: w.w, Float: true, Effect: asm.EffectReadWrite, LLVMOp: op.llvm})
				}
				out = append(out, asm.OpSpec{Op: asm.Op("V" + op.name + w.s), Family: asm.FamilyFP, Width: w.w, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: op.llvm})
			}
			for _, pfx := range []string{"", "U", "V", "VU"} {
				if pfx == "" && w.w == 64 {
					continue
				}
				out = append(out, asm.OpSpec{Op: asm.Op(pfx + "COMI" + w.s), Family: asm.FamilyFP, Width: w.w, Float: true, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "comi"})
			}
		}
		for _, op := range []struct{ pfx, llvm string }{{"SQRT", "sqrt"}, {"RCP", "rcp"}, {"RSQRT", "rsqrt"}} {
			out = append(out,
				asm.OpSpec{Op: asm.Op(op.pfx + "SS"), Family: asm.FamilyFP, Width: 32, Float: true, Effect: asm.EffectPreserveUpper, LLVMOp: op.llvm},
				asm.OpSpec{Op: asm.Op("V" + op.pfx + "SS"), Family: asm.FamilyFP, Width: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: op.llvm},
			)
		}
		// Packed sign/zero extend (24 ops)
		for _, p := range []struct {
			s  string
			sw uint16
			lw uint8
		}{{"BW", 8, 16}, {"BD", 8, 32}, {"BQ", 8, 64}, {"WD", 16, 32}, {"WQ", 16, 64}, {"DQ", 32, 64}} {
			for _, m := range []struct {
				pfx    string
				signed bool
				eff    asm.RegEffect
			}{
				{"PMOVSX", true, asm.EffectWriteOnly}, {"PMOVZX", false, asm.EffectWriteOnly},
				{"VPMOVSX", true, asm.EffectWriteZeroUpper}, {"VPMOVZX", false, asm.EffectWriteZeroUpper},
			} {
				out = append(out, asm.OpSpec{Op: asm.Op(m.pfx + p.s), Family: asm.FamilyVecUnary, SrcWidth: p.sw, LaneBits: p.lw, Signed: m.signed, Effect: m.eff, LLVMOp: "vext"})
			}
		}
		// Unpack low/high (24 ops)
		for _, u := range []struct {
			pfx, suf string
			lw       uint8
			vex      bool
		}{
			{"UNPCK", "PS", 32, false}, {"UNPCK", "PD", 64, false},
			{"PUNPCK", "BW", 8, false}, {"PUNPCK", "WL", 16, false}, {"PUNPCK", "LQ", 32, false}, {"PUNPCK", "QDQ", 64, false},
			{"VUNPCK", "PS", 32, true}, {"VUNPCK", "PD", 64, true},
			{"VPUNPCK", "BW", 8, true}, {"VPUNPCK", "WD", 16, true}, {"VPUNPCK", "DQ", 32, true}, {"VPUNPCK", "QDQ", 64, true},
		} {
			eff := asm.EffectReadWrite
			if u.vex {
				eff = asm.EffectWriteZeroUpper
			}
			out = append(out,
				asm.OpSpec{Op: asm.Op(u.pfx + "L" + u.suf), Family: asm.FamilyVecShuffle, LaneBits: u.lw, ThreeOp: u.vex, Effect: eff, LLVMOp: "unpckl"},
				asm.OpSpec{Op: asm.Op(u.pfx + "H" + u.suf), Family: asm.FamilyVecShuffle, LaneBits: u.lw, ThreeOp: u.vex, Effect: eff, LLVMOp: "unpckh"},
			)
		}
		// AES / VAES (12 ops)
		for _, a := range []struct {
			name, llvm string
			twoOp      bool
		}{{"ENC", "aesenc", false}, {"ENCLAST", "aesenclast", false}, {"DEC", "aesdec", false}, {"DECLAST", "aesdeclast", false}, {"IMC", "aesimc", true}, {"KEYGENASSIST", "aeskeygenassist", true}} {
			eff := asm.EffectReadWrite
			if a.twoOp {
				eff = asm.EffectWriteOnly
			}
			out = append(out,
				asm.OpSpec{Op: asm.Op("AES" + a.name), Family: asm.FamilyCrypto, Effect: eff, LLVMOp: a.llvm, ArchFeature: "+aes"},
				asm.OpSpec{Op: asm.Op("VAES" + a.name), Family: asm.FamilyCrypto, ThreeOp: !a.twoOp, Effect: asm.EffectWriteZeroUpper, LLVMOp: a.llvm, ArchFeature: "+aes,+avx"},
			)
		}
		// Pack (9 ops)
		for _, p := range []struct {
			s      string
			sw     uint16
			lw     uint8
			signed bool
			hasV   bool
		}{{"SSWB", 16, 8, true, true}, {"USWB", 16, 8, false, true}, {"SSLW", 32, 16, true, false}, {"SSDW", 32, 16, true, true}, {"USDW", 32, 16, false, true}} {
			out = append(out, asm.OpSpec{Op: asm.Op("PACK" + p.s), Family: asm.FamilyVecShuffle, SrcWidth: p.sw, LaneBits: p.lw, Signed: p.signed, Effect: asm.EffectReadWrite, LLVMOp: "pack"})
			if p.hasV {
				out = append(out, asm.OpSpec{Op: asm.Op("VPACK" + p.s), Family: asm.FamilyVecShuffle, SrcWidth: p.sw, LaneBits: p.lw, Signed: p.signed, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pack"})
			}
		}
		return out
	}(),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movmsk"}, "MOVMSKPS", "VMOVMSKPS"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movmsk"}, "MOVMSKPD", "VMOVMSKPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShuffle, LaneBits: 8, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movmsk"}, "PMOVMSKB", "VPMOVMSKB"),
	x86ExpandLanes("BLEND", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectReadWrite, LLVMOp: "blend_imm"}, x86LanePSPD...),
	x86ExpandLanes("VBLEND", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "blend_imm"}, x86LanePSPD...),
	x86ExpandLanes("VPBLEND", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "blend_imm"}, x86LaneWD...),
	x86ExpandLanes("BLENDV", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectReadWrite, LLVMOp: "blendv"}, x86LanePSPD...),
	x86ExpandLanes("VBLENDV", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "blendv"}, x86LanePSPD...),
	x86ExpandLanes("SHUF", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectReadWrite, LLVMOp: "shufp"}, x86LanePSPD...),
	x86ExpandLanes("VSHUF", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "shufp"}, x86LanePSPD...),
	x86ExpandLanes("VALIGN", asm.OpSpec{Family: asm.FamilyVecShuffle, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "valign"}, x86LaneDQ...),
	x86ExpandLanes("VPERMIL", asm.OpSpec{Family: asm.FamilyVecShuffle, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpermil"}, x86LanePSPD...),
	x86ExpandLanes("DP", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "dp"}, x86LanePSPD...),
	x86ExpandLanes("VDP", asm.OpSpec{Family: asm.FamilyVecShuffle, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "dp"}, x86LanePSPD...),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShift, LaneBits: 128, Effect: asm.EffectReadWrite, LLVMOp: "shl_byte"}, "PSLLO", "PSLLDQ"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecShift, LaneBits: 128, Effect: asm.EffectReadWrite, LLVMOp: "lshr_byte"}, "PSRLO", "PSRLDQ"),
	[]asm.OpSpec{
		{Op: "MOVSS", Family: asm.FamilyFP, Width: 32, Float: true, Effect: asm.EffectPreserveUpper, LLVMOp: "movs"},
		{Op: "VMOVSS", Family: asm.FamilyFP, Width: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movs"},
		{Op: "VMOVSD", Family: asm.FamilyFP, Width: 64, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movs"},
		{Op: "VSQRTSD", Family: asm.FamilyFP, Width: 64, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "sqrt"},
		{Op: "CVTSL2SS", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Float: true, Signed: true, Effect: asm.EffectPreserveUpper, LLVMOp: "i2f"},
		{Op: "CVTSQ2SS", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Signed: true, Effect: asm.EffectPreserveUpper, LLVMOp: "i2f"},
		{Op: "VCVTSI2SSL", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Float: true, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "i2f"},
		{Op: "VCVTSI2SSQ", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "i2f"},
		{Op: "VCVTSI2SDL", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "i2f"},
		{Op: "VCVTSI2SDQ", Family: asm.FamilyFP, Width: 64, SrcWidth: 64, Float: true, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "i2f"},
		{Op: "CVTSS2SD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, Effect: asm.EffectPreserveUpper, LLVMOp: "f2f"},
		{Op: "CVTSD2SS", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, Effect: asm.EffectPreserveUpper, LLVMOp: "f2f"},
		{Op: "VCVTSS2SD", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2f"},
		{Op: "VCVTSD2SS", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2f"},
		{Op: "CVTSS2SL", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "CVTSS2SQ", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "CVTTSS2SL", Family: asm.FamilyFP, Width: 32, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "CVTTSS2SQ", Family: asm.FamilyFP, Width: 64, SrcWidth: 32, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "CVTSD2SQ", Family: asm.FamilyFP, Width: 64, SrcWidth: 64, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "f2i"},
		{Op: "CVTTSD2SL", Family: asm.FamilyFP, Width: 32, SrcWidth: 64, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "f2i"},
		{Op: "RCPPS", Family: asm.FamilyVecUnary, LaneBits: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "rcp"},
		{Op: "VRCPPS", Family: asm.FamilyVecUnary, LaneBits: 32, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "rcp"},
		{Op: "RSQRTPS", Family: asm.FamilyVecUnary, LaneBits: 32, Float: true, Effect: asm.EffectWriteOnly, LLVMOp: "rsqrt"},
		{Op: "VRSQRTPS", Family: asm.FamilyVecUnary, LaneBits: 32, Float: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "rsqrt"},
		{Op: "VMOVNTDQ", Family: asm.FamilyMove, Effect: asm.EffectReadOnly, LLVMOp: "vmov"},
		{Op: "VMOVDQU8", Family: asm.FamilyMove, LaneBits: 8, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov"},
		{Op: "VMOVDQU16", Family: asm.FamilyMove, LaneBits: 16, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vmov"},
		{Op: "MOVHLPS", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "movhlps"},
		{Op: "MOVLHPS", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "movlhps"},
		{Op: "VMOVHLPS", Family: asm.FamilyVecShuffle, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movhlps"},
		{Op: "VMOVLHPS", Family: asm.FamilyVecShuffle, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movlhps"},
		{Op: "PSHUFD", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteOnly, LLVMOp: "pshufd"},
		{Op: "PSHUFL", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteOnly, LLVMOp: "pshufd"},
		{Op: "VPSHUFD", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pshufd"},
		{Op: "PSHUFB", Family: asm.FamilyVecShuffle, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "vpshufb"},
		{Op: "VPSHUFB", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpshufb"},
		{Op: "PALIGNR", Family: asm.FamilyVecShuffle, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "vpalignr"},
		{Op: "VPALIGNR", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpalignr"},
		{Op: "PSHUFHW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteOnly, LLVMOp: "pshufw_hi"},
		{Op: "PSHUFLW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteOnly, LLVMOp: "pshufw_lo"},
		{Op: "VPSHUFLW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pshufw_lo"},
		{Op: "VPSHUFHW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pshufw_hi"},
		{Op: "PBLENDW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "blend_imm"},
		{Op: "PBLENDVB", Family: asm.FamilyVecShuffle, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "blendv"},
		{Op: "VPBLENDVB", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "blendv"},
		{Op: "VBROADCASTSS", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vbroadcast"},
		{Op: "VBROADCASTSD", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vbroadcast"},
		{Op: "VBROADCASTF32X2", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vbroadcast"},
		{Op: "VPERMB", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpermb"},
		{Op: "VPERMI2B", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpermi2b"},
		{Op: "VGF2P8AFFINEQB", Family: asm.FamilyCrypto, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "gf2affine"},
		{Op: "VGF2P8AFFINEINVQB", Family: asm.FamilyCrypto, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "gf2affineinv"},
		{Op: "VGF2P8MULB", Family: asm.FamilyCrypto, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "gf2mul"},
		{Op: "MOVSLDUP", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteOnly, LLVMOp: "movsldup"},
		{Op: "VMOVSLDUP", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movsldup"},
		{Op: "MOVSHDUP", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteOnly, LLVMOp: "movshdup"},
		{Op: "VMOVSHDUP", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movshdup"},
		{Op: "MOVDDUP", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteOnly, LLVMOp: "movddup"},
		{Op: "VMOVDDUP", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movddup"},
		{Op: "VPERMQ", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpermq"},
		{Op: "VPERMPD", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpermq"},
		{Op: "EXTRACTPS", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpextr"},
		{Op: "VEXTRACTPS", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectWriteZeroUpper, LLVMOp: "vpextr"},
		{Op: "INSERTPS", Family: asm.FamilyVecShuffle, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "insertps"},
		{Op: "VINSERTPS", Family: asm.FamilyVecShuffle, LaneBits: 32, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "insertps"},
		{Op: "PSLLW", Family: asm.FamilyVecShift, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "shl"},
		{Op: "PSRLW", Family: asm.FamilyVecShift, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "lshr"},
		{Op: "PSRAW", Family: asm.FamilyVecShift, LaneBits: 16, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "ashr"},
		{Op: "PSLLL", Family: asm.FamilyVecShift, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "shl"},
		{Op: "PSRLL", Family: asm.FamilyVecShift, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "lshr"},
		{Op: "PSRAL", Family: asm.FamilyVecShift, LaneBits: 32, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "ashr"},
		{Op: "PSLLQ", Family: asm.FamilyVecShift, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "shl"},
		{Op: "PSRLQ", Family: asm.FamilyVecShift, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "lshr"},
		{Op: "VPSLLDQ", Family: asm.FamilyVecShift, LaneBits: 128, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "shl_byte"},
		{Op: "VPSRLDQ", Family: asm.FamilyVecShift, LaneBits: 128, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "lshr_byte"},
		{Op: "PCLMULQDQ", Family: asm.FamilyVecShuffle, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "pclmul"},
		{Op: "VPCLMULQDQ", Family: asm.FamilyVecShuffle, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pclmul"},
		{Op: "PSADBW", Family: asm.FamilyVecShuffle, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "psadbw"},
		{Op: "VPSADBW", Family: asm.FamilyVecShuffle, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "psadbw"},
		{Op: "PHMINPOSUW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteOnly, LLVMOp: "phminposuw"},
		{Op: "VPHMINPOSUW", Family: asm.FamilyVecShuffle, LaneBits: 16, Effect: asm.EffectWriteZeroUpper, LLVMOp: "phminposuw"},
	},
)

var x86ExtraSIMDTable = asm.NewOpTable(x86ExtraSIMDSpecs)

type x86VecInfo struct {
	totalBits int
	byteVecTy string
	loadVec   func(asm.Operand) (string, error)
	loadReg   func(asm.Reg) (string, error)
	storeVec  func(asm.Reg, string) error
}

func amd64ParseMReg(r asm.Reg) (int, bool) {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	if len(s) == 2 && s[0] == 'M' && s[1] >= '0' && s[1] <= '7' {
		return int(s[1] - '0'), true
	}
	return 0, false
}

func isAMD64MReg(r asm.Reg) bool { _, ok := amd64ParseMReg(r); return ok }

func (c *amd64Ctx) loadM(r asm.Reg) (string, error) {
	if _, ok := amd64ParseMReg(r); !ok {
		return "", fmt.Errorf("not an M reg: %s", r)
	}
	v64, err := c.loadReg(r)
	if err != nil {
		return "", err
	}
	return asm.NewIREmitter(c.b, c.newTmp).Bitcast("i64", v64, "<8 x i8>"), nil
}

func (c *amd64Ctx) storeM(r asm.Reg, v string) error {
	if _, ok := amd64ParseMReg(r); !ok {
		return fmt.Errorf("not an M reg: %s", r)
	}
	return c.storeReg(r, asm.NewIREmitter(c.b, c.newTmp).Bitcast("<8 x i8>", v, "i64"))
}

func (c *amd64Ctx) loadMVecOperand(op asm.Operand) (string, error) {
	switch op.Kind {
	case asm.OpReg:
		return c.loadM(op.Reg)
	case asm.OpMem, asm.OpSym:
		p, pty, err := c.resolveMemPtr(op)
		if err != nil {
			return "", err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load <8 x i8>, %s %s, align 1\n", t, pty, p)
		return "%" + t, nil
	default:
		return "", fmt.Errorf("amd64: unsupported M-vector operand %s", op.String())
	}
}

func x86CleanZeroVecVal(v string, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(v, " zeroinitializer") {
		return "zeroinitializer", nil
	}
	return v, nil
}

func (c *amd64Ctx) x86RequireVec(op asm.Op, r asm.Reg, raw string) (x86VecInfo, error) {
	vi, ok := c.x86VecInfoForReg(r)
	if !ok {
		return x86VecInfo{}, fmt.Errorf("amd64 %s requires vector reg: %q", op, raw)
	}
	return vi, nil
}

func (c *amd64Ctx) x86LoadVecPairMasked(vi x86VecInfo, a, b asm.Operand, bcstA bool, laneBits int, kreg asm.Reg, hasMask bool) (string, string, error) {
	av, err := c.x86LoadVecMasked(vi, a, bcstA, laneBits, kreg, hasMask)
	if err != nil {
		return "", "", err
	}
	bv, err := c.x86LoadVecMasked(vi, b, false, laneBits, kreg, hasMask)
	return av, bv, err
}

func x86ShuffleMask(n int, idx func(int) int) string {
	m := make([]string, n)
	for i := 0; i < n; i++ {
		m[i] = fmt.Sprintf("i32 %d", idx(i))
	}
	return "<" + strings.Join(m, ", ") + ">"
}

func x86HorizShuffleMasks(lanes, chunkLanes int) (string, string) {
	evenM, oddM := make([]string, lanes), make([]string, lanes)
	for base := 0; base < lanes; base += chunkLanes {
		half := chunkLanes / 2
		for j := 0; j < half; j++ {
			evenM[base+j], oddM[base+j] = fmt.Sprintf("i32 %d", base+2*j), fmt.Sprintf("i32 %d", base+2*j+1)
			evenM[base+half+j], oddM[base+half+j] = fmt.Sprintf("i32 %d", lanes+base+2*j), fmt.Sprintf("i32 %d", lanes+base+2*j+1)
		}
	}
	return "<" + strings.Join(evenM, ", ") + ">", "<" + strings.Join(oddM, ", ") + ">"
}

func (c *amd64Ctx) x86FinishNarrowVec(dvi x86VecInfo, dstReg asm.Reg, kreg asm.Reg, hasMask, zeroMask bool, lanes, dstFullLanes int, dstTy, dstFullTy, res string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if hasMask {
		oldB, err := dvi.loadReg(dstReg)
		if err != nil {
			return err
		}
		oldN := c.x86CastVec(oldB, dvi.byteVecTy, dstFullTy)
		if lanes < dstFullLanes {
			oldN = em.Shuffle(dstFullTy, oldN, "zeroinitializer", fmt.Sprintf("<%d x i32>", lanes), llvmI32RangeMask(0, lanes))
		}
		if res, err = c.x86ApplyMask(kreg, zeroMask, lanes, dstTy, res, oldN); err != nil {
			return err
		}
	}
	res = c.x86PadZeroVec(em, dstTy, res, lanes, dstFullLanes)
	return dvi.storeVec(dstReg, c.x86CastVec(res, dstFullTy, dvi.byteVecTy))
}

func (c *amd64Ctx) x86VecInfoForReg(r asm.Reg) (x86VecInfo, bool) {
	wrap := func(fn func(asm.Reg) (string, error)) func(asm.Reg) (string, error) {
		return func(reg asm.Reg) (string, error) { return x86CleanZeroVecVal(fn(reg)) }
	}
	switch {
	case isAMD64MReg(r):
		return x86VecInfo{64, "<8 x i8>", c.loadMVecOperand, wrap(c.loadM), c.storeM}, true
	case isAMD64XReg(r):
		return x86VecInfo{128, "<16 x i8>", c.loadXVecOperand, wrap(c.loadX), c.storeX}, true
	case isAMD64YReg(r):
		return x86VecInfo{256, "<32 x i8>", c.loadYVecOperand, wrap(c.loadY), c.storeY}, true
	case isAMD64ZReg(r):
		return x86VecInfo{512, "<64 x i8>", c.loadZVecOperand, wrap(c.loadZ), c.storeZ}, true
	default:
		return x86VecInfo{}, false
	}
}

func isAMD64KReg(r asm.Reg) bool { _, ok := amd64ParseKReg(r); return ok }

// x86StripEVEXMask extracts an optional EVEX writemask register `K1..K7`
// immediately before the final destination operand.
func x86StripEVEXMask(args []asm.Operand) (stripped []asm.Operand, kreg asm.Reg, hasMask bool) {
	if len(args) >= 3 {
		cand := args[len(args)-2]
		if cand.Kind == asm.OpReg && isAMD64KReg(cand.Reg) {
			out := make([]asm.Operand, 0, len(args)-1)
			out = append(out, args[:len(args)-2]...)
			out = append(out, args[len(args)-1])
			return out, cand.Reg, true
		}
	}
	return args, "", false
}

func (c *amd64Ctx) x86ApplyMask(kreg asm.Reg, zeroMask bool, lanes int, vecTy, resVal, oldVal string) (string, error) {
	mv, err := c.x86KToI1Vec(kreg, lanes)
	if err != nil {
		return "", err
	}
	fb := oldVal
	if zeroMask {
		fb = "zeroinitializer"
	}
	return asm.NewIREmitter(c.b, c.newTmp).SelectVec(fmt.Sprintf("<%d x i1>", lanes), mv, vecTy, resVal, fb), nil
}

func (c *amd64Ctx) x86EmitMaskedVecLoad(p, ptrType string, lanes, laneBits int, kreg asm.Reg, passthru string) (string, error) {
	mv, err := c.x86KToI1Vec(kreg, lanes)
	if err != nil {
		return "", err
	}
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	ld := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.masked.load.v%di%d.p0(%s %s, i32 1, <%d x i1> %s, %s %s)\n",
		ld, vecTy, lanes, laneBits, ptrType, p, lanes, mv, vecTy, passthru)
	return "%" + ld, nil
}

func (c *amd64Ctx) x86EmitMaskedVecStore(val, p, ptrType string, lanes, laneBits int, kreg asm.Reg) error {
	mv, err := c.x86KToI1Vec(kreg, lanes)
	if err != nil {
		return err
	}
	vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
	fmt.Fprintf(c.b, "  call void @llvm.masked.store.v%di%d.p0(%s %s, %s %s, i32 1, <%d x i1> %s)\n",
		lanes, laneBits, vecTy, val, ptrType, p, lanes, mv)
	return nil
}

func (c *amd64Ctx) x86EmitMaskedAnyActiveI1Vec(kreg asm.Reg, lanes int) (string, error) {
	kv, err := c.loadK(kreg)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	checked := kv
	if lanes < 64 {
		checked = em.Bin("and", "i64", kv, fmt.Sprintf("%d", (uint64(1)<<uint(lanes))-1))
	}
	return em.Bitcast("i1", em.ICmp("ne", "i64", checked, "0"), "<1 x i1>"), nil
}

func (c *amd64Ctx) x86EmitMaskedBroadcastLoad(p, ptrType string, lanes, laneBits int, kreg asm.Reg) (string, error) {
	m1, err := c.x86EmitMaskedAnyActiveI1Vec(kreg, lanes)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	elemTy := fmt.Sprintf("i%d", laneBits)
	vecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
	ld := em.Call("<1 x "+elemTy+">", fmt.Sprintf("@llvm.masked.load.v1i%d.p0", laneBits),
		fmt.Sprintf("%s %s, i32 1, <1 x i1> %s, <1 x %s> zeroinitializer", ptrType, p, m1, elemTy))
	el := em.ExtractElem("<1 x "+elemTy+">", ld, "i32", "0")
	return em.Splat(vecTy, elemTy, el, lanes), nil
}

func (c *amd64Ctx) x86EmitMaskedScalarLoad(p, ptrType string, bits int, kreg asm.Reg) (string, error) {
	kv, err := c.loadK(kreg)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	elemTy := fmt.Sprintf("i%d", bits)
	m1 := em.Bitcast("i1", em.Trunc("i64", kv, "i1"), "<1 x i1>")
	ld := em.Call("<1 x "+elemTy+">", fmt.Sprintf("@llvm.masked.load.v1i%d.p0", bits),
		fmt.Sprintf("%s %s, i32 1, <1 x i1> %s, <1 x %s> zeroinitializer", ptrType, p, m1, elemTy))
	return em.ExtractElem("<1 x "+elemTy+">", ld, "i32", "0"), nil
}

func (c *amd64Ctx) x86EmitMaskedScalarStore(val, p, ptrType string, bits int, kreg asm.Reg) error {
	kv, err := c.loadK(kreg)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	elemTy := fmt.Sprintf("i%d", bits)
	m1 := em.Bitcast("i1", em.Trunc("i64", kv, "i1"), "<1 x i1>")
	vec := em.InsertElem("<1 x "+elemTy+">", "undef", elemTy, val, "i32", "0")
	em.CallVoid(fmt.Sprintf("@llvm.masked.store.v1i%d.p0", bits),
		fmt.Sprintf("<1 x %s> %s, %s %s, i32 1, <1 x i1> %s", elemTy, vec, ptrType, p, m1))
	return nil
}

func (c *amd64Ctx) x86EvalScalarFPMasked(op asm.Operand, bits int, kreg asm.Reg, hasMask bool) (string, error) {
	if hasMask && (op.Kind == asm.OpMem || op.Kind == asm.OpSym) {
		p, ptrType, err := c.resolveMemPtr(op)
		if err != nil {
			return "", err
		}
		raw, err := c.x86EmitMaskedScalarLoad(p, ptrType, bits, kreg)
		if err != nil {
			return "", err
		}
		fpTy := "double"
		if bits == 32 {
			fpTy = "float"
		}
		return asm.NewIREmitter(c.b, c.newTmp).Bitcast(fmt.Sprintf("i%d", bits), raw, fpTy), nil
	}
	if bits == 32 {
		return c.evalF32(op)
	}
	return c.evalF64(op)
}

func (c *amd64Ctx) x86EmitPrefixMask(countI32 string, lanes int) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	vecTy := fmt.Sprintf("<%d x i32>", lanes)
	splat := em.Splat(vecTy, "i32", countI32, lanes)
	return em.ICmp("ult", vecTy, llvmI32RangeMask(0, lanes), splat)
}

func (c *amd64Ctx) x86LoadVecMasked(vi x86VecInfo, op asm.Operand, bcst bool, laneBits int, kreg asm.Reg, hasMask bool) (string, error) {
	if !hasMask || (op.Kind != asm.OpMem && op.Kind != asm.OpSym) {
		return c.x86LoadVecOrBcst(vi, op, bcst, laneBits)
	}
	if laneBits == 0 {
		laneBits = 8
	}
	lanes := vi.totalBits / laneBits
	p, ptrType, err := c.resolveMemPtr(op)
	if err != nil {
		return "", err
	}
	var typed string
	if bcst {
		typed, err = c.x86EmitMaskedBroadcastLoad(p, ptrType, lanes, laneBits, kreg)
	} else {
		typed, err = c.x86EmitMaskedVecLoad(p, ptrType, lanes, laneBits, kreg, "zeroinitializer")
	}
	if err != nil {
		return "", err
	}
	return c.x86CastVec(typed, fmt.Sprintf("<%d x i%d>", lanes, laneBits), vi.byteVecTy), nil
}

func (c *amd64Ctx) loadXLowF32(r asm.Reg) (string, error) {
	v, err := c.loadX(r)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.ExtractElem("<4 x float>", em.Bitcast("<16 x i8>", v, "<4 x float>"), "i32", "0"), nil
}

func (c *amd64Ctx) storeXLowF32(r asm.Reg, val string) error {
	v, err := c.loadX(r)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	bc := em.Bitcast("<16 x i8>", v, "<4 x float>")
	return c.storeX(r, em.Bitcast("<4 x float>", em.InsertElem("<4 x float>", bc, "float", val, "i32", "0"), "<16 x i8>"))
}

func x86ParseDollarFloat(sym string) (float64, bool) {
	s := strings.TrimSpace(sym)
	if !strings.HasPrefix(s, "$") {
		return 0, false
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "$"))
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && len(s) >= 2 {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" || strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil
}

func (c *amd64Ctx) evalF32(op asm.Operand) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op.Kind {
	case asm.OpReg:
		return c.loadXLowF32(op.Reg)
	case asm.OpImm:
		return em.Cast("fptrunc", "double", em.Bitcast("i64", fmt.Sprintf("%d", op.Imm), "double"), "float"), nil
	case asm.OpMem, asm.OpSym:
		if op.Kind == asm.OpSym {
			if fv, ok := x86ParseDollarFloat(op.Sym); ok {
				return asm.FormatLLVMFloat64Literal(float64(float32(fv))), nil
			}
		}
		p, pty, err := c.resolveMemPtr(op)
		if err != nil {
			return "", err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load float, %s %s, align 1\n", t, pty, p)
		return "%" + t, nil
	case asm.OpFP:
		v64, err := c.evalFPToF64(op.FPOffset)
		if err != nil {
			return "", err
		}
		return em.Cast("fptrunc", "double", v64, "float"), nil
	default:
		return "", fmt.Errorf("amd64: unsupported f32 operand %s", op.String())
	}
}

func (c *amd64Ctx) lowerSIMDDeclarative(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	rawOp := strings.ToUpper(string(ins.Op))
	zeroMask := strings.Contains(rawOp, ".Z")
	baseOp := op
	if dot := strings.IndexByte(string(baseOp), '.'); dot >= 0 {
		baseOp = asm.Op(string(baseOp)[:dot])
	}
	spec, found := x86ExtraSIMDTable.Lookup(baseOp)
	if !found {
		return false, false, nil
	}
	switch spec.Family {
	case asm.FamilyMask:
		return true, false, c.lowerX86KMask(spec, ins)
	case asm.FamilyFP:
		return true, false, c.lowerX86ScalarFPDeclarative(spec, zeroMask, ins)
	case asm.FamilyVecUnary:
		return true, false, c.lowerX86VecUnaryDeclarative(spec, zeroMask, ins)
	case asm.FamilyMove:
		return true, false, c.lowerX86VecMoveDeclarative(spec, zeroMask, ins)
	case asm.FamilyVecShift:
		return true, false, c.lowerX86VecShiftDeclarative(spec, zeroMask, ins)
	case asm.FamilyVecShuffle:
		return true, false, c.lowerX86VecShuffleDeclarative(spec, zeroMask, ins)
	case asm.FamilyCrypto:
		return true, false, c.lowerX86VAESDeclarative(spec, zeroMask, ins)
	case asm.FamilySystem:
		if spec.LLVMOp == "prefetch_gs" {
			return true, false, nil
		}
	}
	return false, false, nil
}

func x86Unpack2Or3(spec asm.OpSpec, args []asm.Operand, raw string) (a, b, dst asm.Operand, err error) {
	if spec.ThreeOp {
		if len(args) != 3 || args[2].Kind != asm.OpReg {
			return a, b, dst, fmt.Errorf("amd64 %s expects 3 operands: %q", spec.Op, raw)
		}
		return args[0], args[1], args[2], nil
	}
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return a, b, dst, fmt.Errorf("amd64 %s expects 2 operands: %q", spec.Op, raw)
	}
	return args[0], args[1], args[1], nil
}

func x86UnpackImm2Or3(spec asm.OpSpec, args []asm.Operand, raw string) (imm int64, a, b, dst asm.Operand, err error) {
	if spec.ThreeOp {
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
			return 0, a, b, dst, fmt.Errorf("amd64 %s expects 4 operands: %q", spec.Op, raw)
		}
		return args[0].Imm, args[1], args[2], args[3], nil
	}
	if len(args) != 3 || args[0].Kind != asm.OpImm || args[2].Kind != asm.OpReg {
		return 0, a, b, dst, fmt.Errorf("amd64 %s expects 3 operands: %q", spec.Op, raw)
	}
	return args[0].Imm, args[1], args[2], args[2], nil
}

func (c *amd64Ctx) lowerX86KMask(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty := x86LLVMIntType(spec.Width)
	maskLow := func(v string) string {
		if spec.Width < 64 {
			return em.Bin("and", "i64", v, fmt.Sprintf("%d", (uint64(1)<<spec.Width)-1))
		}
		return v
	}
	switch spec.LLVMOp {
	case "mov":
		if len(ins.Args) != 2 {
			return fmt.Errorf("amd64 %s expects 2 operands: %q", spec.Op, ins.Raw)
		}
		var v64 string
		var err error
		if ins.Args[0].Kind == asm.OpReg && isAMD64KReg(ins.Args[0].Reg) {
			v64, err = c.loadK(ins.Args[0].Reg)
			if err == nil {
				v64 = maskLow(v64)
			}
		} else {
			v, e := c.evalIntSized(ins.Args[0], ty)
			if e != nil {
				return e
			}
			v64 = v
			if ty != asm.I64 {
				v64 = em.ZExt(string(ty), v, "i64")
			}
		}
		if err != nil {
			return err
		}
		if ins.Args[1].Kind == asm.OpReg && isAMD64KReg(ins.Args[1].Reg) {
			return c.storeK(ins.Args[1].Reg, v64)
		}
		if ins.Args[1].Kind == asm.OpReg {
			return c.storeReg(ins.Args[1].Reg, v64)
		}
		if isX86MemOp(ins.Args[1]) {
			p, ptrType, err := c.resolveMemPtr(ins.Args[1])
			if err != nil {
				return err
			}
			tr := v64
			if ty != asm.I64 {
				tr = em.Trunc("i64", v64, string(ty))
			}
			fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, tr, ptrType, p)
			return nil
		}
		return fmt.Errorf("amd64 %s unsupported dst: %q", spec.Op, ins.Raw)

	case "not":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects Ksrc, Kdst: %q", spec.Op, ins.Raw)
		}
		src, err := c.loadK(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		return c.storeK(ins.Args[1].Reg, maskLow(em.Bin("xor", "i64", src, "-1")))

	case "shl", "lshr":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, Ksrc, Kdst: %q", spec.Op, ins.Raw)
		}
		src, err := c.loadK(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		amt := ins.Args[0].Imm & 63
		if uint16(amt) >= spec.Width {
			return c.storeK(ins.Args[2].Reg, "0")
		}
		sv := src
		if spec.Width < 64 {
			sv = em.Trunc("i64", src, string(ty))
		}
		out := em.Bin(spec.LLVMOp, string(ty), sv, fmt.Sprintf("%d", amt))
		if spec.Width < 64 {
			out = em.ZExt(string(ty), out, "i64")
		}
		return c.storeK(ins.Args[2].Reg, out)

	default:
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects K1, K2, Kdst: %q", spec.Op, ins.Raw)
		}
		a, err := c.loadK(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		b, err := c.loadK(ins.Args[1].Reg)
		if err != nil {
			return err
		}
		var res string
		switch spec.LLVMOp {
		case "add", "and", "or", "xor":
			res = em.Bin(spec.LLVMOp, "i64", b, a)
		case "andn":
			res = em.Bin("and", "i64", em.Bin("xor", "i64", b, "-1"), a)
		case "xnor":
			res = em.Bin("xor", "i64", em.Bin("xor", "i64", b, a), "-1")
		}
		return c.storeK(ins.Args[2].Reg, maskLow(res))
	}
}

func (c *amd64Ctx) lowerX86ScalarFPDeclarative(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty, suf := "float", "f32"
	if spec.Width == 64 {
		ty, suf = "double", "f64"
	}
	evalS := func(o asm.Operand) (string, error) {
		return c.x86EvalScalarFPMasked(o, int(spec.Width), kreg, hasMask)
	}
	loadOldLow := func(r asm.Reg) (string, error) {
		if !hasMask || zeroMask {
			return "", nil
		}
		if spec.Width == 64 {
			return c.loadXLowF64(r)
		}
		return c.loadXLowF32(r)
	}
	storeSWithOld := func(r asm.Reg, val, oldLow string) error {
		if hasMask {
			kv, err := c.loadK(kreg)
			if err != nil {
				return err
			}
			fb := "0.0"
			if !zeroMask {
				fb = oldLow
			}
			val = em.Select(em.Trunc("i64", kv, "i1"), ty, val, fb)
		}
		if spec.Width == 64 {
			return c.storeXLowF64(r, val)
		}
		return c.storeXLowF32(r, val)
	}
	storeS := func(r asm.Reg, val string) error {
		oldLow, err := loadOldLow(r)
		if err != nil {
			return err
		}
		return storeSWithOld(r, val, oldLow)
	}
	unpackScalarUnary := func() (srcOp, dstOp asm.Operand, err error) {
		if spec.ThreeOp && len(args) == 3 {
			srcOp, dstOp = args[0], args[2]
			if upper, e := c.loadXVecOperand(args[1]); e == nil {
				_ = c.storeX(dstOp.Reg, upper)
			}
		} else if len(args) == 2 {
			srcOp, dstOp = args[0], args[1]
		} else {
			return srcOp, dstOp, fmt.Errorf("amd64 %s unexpected operand count: %q", spec.Op, ins.Raw)
		}
		if dstOp.Kind != asm.OpReg {
			return srcOp, dstOp, fmt.Errorf("amd64 %s dst must be Xreg: %q", spec.Op, ins.Raw)
		}
		return srcOp, dstOp, nil
	}

	switch spec.LLVMOp {
	case "movs":
		if len(args) == 3 && args[2].Kind == asm.OpReg {
			lo, err := evalS(args[0])
			if err != nil {
				return err
			}
			oldLow, err := loadOldLow(args[2].Reg)
			if err != nil {
				return err
			}
			upper, err := c.loadXVecOperand(args[1])
			if err != nil {
				return err
			}
			if err := c.storeX(args[2].Reg, upper); err != nil {
				return err
			}
			return storeSWithOld(args[2].Reg, lo, oldLow)
		}
		if len(args) != 2 {
			return fmt.Errorf("amd64 %s expects 2 or 3 operands: %q", spec.Op, ins.Raw)
		}
		v, err := evalS(args[0])
		if err != nil {
			return err
		}
		switch args[1].Kind {
		case asm.OpReg:
			oldLow, err := loadOldLow(args[1].Reg)
			if err != nil {
				return err
			}
			if args[0].Kind != asm.OpReg {
				if err := c.storeX(args[1].Reg, "zeroinitializer"); err != nil {
					return err
				}
			}
			return storeSWithOld(args[1].Reg, v, oldLow)
		case asm.OpMem, asm.OpSym:
			p, ptrType, err := c.resolveMemPtr(args[1])
			if err != nil {
				return err
			}
			if hasMask {
				return c.x86EmitMaskedScalarStore(em.Bitcast(ty, v, fmt.Sprintf("i%d", spec.Width)), p, ptrType, int(spec.Width), kreg)
			}
			fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, v, ptrType, p)
			return nil
		case asm.OpFP:
			return c.storeFPResult(args[1].FPOffset, asm.LLVMType(ty), v)
		default:
			return fmt.Errorf("amd64 %s unsupported dst: %q", spec.Op, ins.Raw)
		}

	case "fadd", "fsub", "fmul", "fdiv", "fmin", "fmax":
		rhsOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		rhs, err := evalS(rhsOp)
		if err != nil {
			return err
		}
		lhs, err := evalS(lhsOp)
		if err != nil {
			return err
		}
		if spec.ThreeOp && lhsOp.Kind == asm.OpReg && lhsOp.Reg != dstOp.Reg {
			if upper, e := c.loadX(lhsOp.Reg); e == nil {
				_ = c.storeX(dstOp.Reg, upper)
			}
		}
		var out string
		switch spec.LLVMOp {
		case "fmin":
			out = em.Select(em.FCmp("olt", ty, lhs, rhs), ty, lhs, rhs)
		case "fmax":
			out = em.Select(em.FCmp("ogt", ty, lhs, rhs), ty, lhs, rhs)
		default:
			out = em.Bin(spec.LLVMOp, ty, lhs, rhs)
		}
		return storeS(dstOp.Reg, out)

	case "sqrt", "rcp", "rsqrt":
		srcOp, dstOp, err := unpackScalarUnary()
		if err != nil {
			return err
		}
		src, err := evalS(srcOp)
		if err != nil {
			return err
		}
		var out string
		switch spec.LLVMOp {
		case "sqrt":
			out = em.Call(ty, "@llvm.sqrt."+suf, ty+" "+src)
		case "rcp":
			out = em.Bin("fdiv", ty, "1.0", src)
		case "rsqrt":
			out = em.Bin("fdiv", ty, "1.0", em.Call(ty, "@llvm.sqrt."+suf, ty+" "+src))
		}
		return storeS(dstOp.Reg, out)

	case "comi":
		if len(args) != 2 {
			return fmt.Errorf("amd64 %s expects 2 operands: %q", spec.Op, ins.Raw)
		}
		src, err := evalS(args[0])
		if err != nil {
			return err
		}
		dst, err := evalS(args[1])
		if err != nil {
			return err
		}
		em.Store("i1", em.FCmp("ueq", ty, dst, src), c.flagsZSlot)
		em.Store("i1", em.FCmp("ult", ty, dst, src), c.flagsCFSlot)
		em.Store("i1", em.FCmp("uno", ty, dst, src), c.flagsPFSlot)
		em.Store("i1", "false", c.flagsOFSlot)
		em.Store("i1", "false", c.flagsSltSlot)
		c.clearAuxCarryFlag()
		return nil

	case "i2f":
		srcOp, dstOp, err := unpackScalarUnary()
		if err != nil {
			return err
		}
		srcTy := x86LLVMIntType(spec.SrcWidth)
		iv, err := c.evalIntSized(srcOp, srcTy)
		if err != nil {
			return err
		}
		return storeS(dstOp.Reg, em.Cast("sitofp", string(srcTy), iv, ty))

	case "f2f":
		srcOp, dstOp, err := unpackScalarUnary()
		if err != nil {
			return err
		}
		var sv string
		if spec.SrcWidth == 32 {
			sv, err = c.evalF32(srcOp)
		} else {
			sv, err = c.evalF64(srcOp)
		}
		if err != nil {
			return err
		}
		if spec.Width == 64 {
			return storeS(dstOp.Reg, em.Cast("fpext", "float", sv, "double"))
		}
		return storeS(dstOp.Reg, em.Cast("fptrunc", "double", sv, "float"))

	case "f2i":
		if len(args) != 2 || args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		srcTy := "double"
		var sv string
		var err error
		if spec.SrcWidth == 32 {
			srcTy = "float"
			sv, err = c.evalF32(args[0])
		} else {
			sv, err = c.evalF64(args[0])
		}
		if err != nil {
			return err
		}
		dstTy := x86LLVMIntType(spec.Width)
		return c.storeRegSized(args[1].Reg, dstTy, em.Cast("fptosi", srcTy, sv, string(dstTy)))
	}
	return fmt.Errorf("amd64: unhandled scalar FP %s", spec.Op)
}

func (c *amd64Ctx) lowerX86VecUnaryDeclarative(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 || args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects src, Vdst: %q", spec.Op, ins.Raw)
	}
	vi, ok := c.x86VecInfoForReg(args[1].Reg)
	if !ok {
		return fmt.Errorf("amd64 %s requires vector dst: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	laneBits := int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	elemTy := fmt.Sprintf("i%d", laneBits)
	if spec.Float {
		if laneBits == 32 {
			elemTy = "float"
		} else {
			elemTy = "double"
		}
	}
	vecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)

	if spec.LLVMOp == "vext" {
		srcBits := int(spec.SrcWidth)
		srcBytes := (lanes * srcBits) / 8
		srcVecTy := fmt.Sprintf("<%d x i%d>", lanes, srcBits)
		var srcVal string
		if args[0].Kind == asm.OpReg {
			svi, ok := c.x86VecInfoForReg(args[0].Reg)
			if !ok {
				return fmt.Errorf("amd64 %s unsupported src reg: %q", spec.Op, ins.Raw)
			}
			sv, err := svi.loadReg(args[0].Reg)
			if err != nil {
				return err
			}
			sub := em.Shuffle(svi.byteVecTy, sv, "poison", fmt.Sprintf("<%d x i32>", srcBytes), llvmI32RangeMask(0, srcBytes))
			srcVal = em.Bitcast(fmt.Sprintf("<%d x i8>", srcBytes), sub, srcVecTy)
		} else if isX86MemOp(args[0]) {
			p, ptrType, err := c.resolveMemPtr(args[0])
			if err != nil {
				return err
			}
			if hasMask {
				srcVal, err = c.x86EmitMaskedVecLoad(p, ptrType, lanes, srcBits, kreg, "zeroinitializer")
				if err != nil {
					return err
				}
			} else {
				t := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = load %s, %s %s, align 1\n", t, srcVecTy, ptrType, p)
				srcVal = "%" + t
			}
		} else {
			return fmt.Errorf("amd64 %s unsupported src: %q", spec.Op, ins.Raw)
		}
		extOp := "zext"
		if spec.Signed {
			extOp = "sext"
		}
		return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, em.Cast(extOp, srcVecTy, srcVal, vecTy))
	}

	rawSrc, err := c.x86LoadVecMasked(vi, args[0], false, laneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	srcV := c.x86CastVec(rawSrc, vi.byteVecTy, vecTy)
	var res string
	switch spec.LLVMOp {
	case "abs":
		res = em.Call(vecTy, fmt.Sprintf("@llvm.abs.v%di%d", lanes, laneBits), fmt.Sprintf("%s %s, i1 false", vecTy, srcV))
	case "ctpop":
		res = em.Call(vecTy, fmt.Sprintf("@llvm.ctpop.v%di%d", lanes, laneBits), vecTy+" "+srcV)
	case "sqrt":
		res = em.Call(vecTy, fmt.Sprintf("@llvm.sqrt.v%df%d", lanes, laneBits), vecTy+" "+srcV)
	case "rcp":
		res = em.Bin("fdiv", vecTy, x86FloatSplat(lanes, elemTy, "1.0"), srcV)
	case "rsqrt":
		sq := em.Call(vecTy, fmt.Sprintf("@llvm.sqrt.v%df%d", lanes, laneBits), vecTy+" "+srcV)
		res = em.Bin("fdiv", vecTy, x86FloatSplat(lanes, elemTy, "1.0"), sq)
	}
	return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, res)
}

func x86FloatSplat(lanes int, elemTy, lit string) string {
	elems := make([]string, lanes)
	for i := range elems {
		elems[i] = elemTy + " " + lit
	}
	return "<" + strings.Join(elems, ", ") + ">"
}

func (c *amd64Ctx) lowerX86VecMoveDeclarative(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	if len(args) != 2 {
		return fmt.Errorf("amd64 %s expects 2 operands: %q", spec.Op, ins.Raw)
	}
	laneBits := int(spec.LaneBits)
	if laneBits == 0 {
		laneBits = 32
		if strings.HasSuffix(string(spec.Op), "PD") || strings.HasSuffix(string(spec.Op), "64") {
			laneBits = 64
		}
	}
	if args[1].Kind == asm.OpReg {
		vi, ok := c.x86VecInfoForReg(args[1].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		if hasMask && isX86MemOp(args[0]) {
			p, ptrType, err := c.resolveMemPtr(args[0])
			if err != nil {
				return err
			}
			lanes := vi.totalBits / laneBits
			vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
			passthru := "zeroinitializer"
			if !zeroMask {
				oldRaw, err := vi.loadReg(args[1].Reg)
				if err != nil {
					return err
				}
				passthru = c.x86CastVec(oldRaw, vi.byteVecTy, vecTy)
			}
			loaded, err := c.x86EmitMaskedVecLoad(p, ptrType, lanes, laneBits, kreg, passthru)
			if err != nil {
				return err
			}
			return vi.storeVec(args[1].Reg, c.x86CastVec(loaded, vecTy, vi.byteVecTy))
		}
		v, err := vi.loadVec(args[0])
		if err != nil {
			return err
		}
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, c.x86CastVec(v, vi.byteVecTy, vecTy))
	}
	if args[0].Kind == asm.OpReg && (args[1].Kind == asm.OpMem || args[1].Kind == asm.OpSym || args[1].Kind == asm.OpFP) {
		vi, ok := c.x86VecInfoForReg(args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s src must be vector reg: %q", spec.Op, ins.Raw)
		}
		v, err := vi.loadReg(args[0].Reg)
		if err != nil {
			return err
		}
		if args[1].Kind == asm.OpFP {
			return c.storeFPVec(args[1].FPOffset, vi.totalBits/8, v)
		}
		p, ptrType, err := c.resolveMemPtr(args[1])
		if err != nil {
			return err
		}
		if hasMask {
			lanes := vi.totalBits / laneBits
			vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
			return c.x86EmitMaskedVecStore(c.x86CastVec(v, vi.byteVecTy, vecTy), p, ptrType, lanes, laneBits, kreg)
		}
		fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", vi.byteVecTy, v, ptrType, p)
		return nil
	}
	return fmt.Errorf("amd64 %s unsupported operands: %q", spec.Op, ins.Raw)
}

func (c *amd64Ctx) lowerX86VecShiftDeclarative(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	cntOp, srcOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
	if err != nil {
		return err
	}
	vi, ok := c.x86VecInfoForReg(dstOp.Reg)
	if !ok {
		return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	shiftLaneBits := int(spec.LaneBits)
	if shiftLaneBits == 0 {
		shiftLaneBits = 8
	}
	srcRaw, err := c.x86LoadVecMasked(vi, srcOp, false, shiftLaneBits, kreg, hasMask)
	if err != nil {
		return err
	}
	if spec.LLVMOp == "shl_byte" || spec.LLVMOp == "lshr_byte" {
		if cntOp.Kind != asm.OpImm {
			return fmt.Errorf("amd64 %s expects $imm: %q", spec.Op, ins.Raw)
		}
		n64, err := x86VecByteShiftCount(spec.Op, cntOp.Imm)
		if err != nil {
			return fmt.Errorf("%v: %q", err, ins.Raw)
		}
		n, totalBytes := int(n64), vi.totalBits/8
		maskStr := x86ShuffleMask(totalBytes, func(k int) int {
			base, i := (k/16)*16, k%16
			if spec.LLVMOp == "shl_byte" {
				if i < n {
					return totalBytes
				}
				return base + i - n
			}
			if i+n >= 16 {
				return totalBytes
			}
			return base + i + n
		})
		return vi.storeVec(dstOp.Reg, em.Shuffle(vi.byteVecTy, srcRaw, "zeroinitializer", fmt.Sprintf("<%d x i32>", totalBytes), maskStr))
	}

	laneBits := int(spec.LaneBits)
	lanes := vi.totalBits / laneBits
	elemTy := fmt.Sprintf("i%d", laneBits)
	vecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
	maskVecTy := fmt.Sprintf("<%d x i1>", lanes)
	srcV := c.x86CastVec(srcRaw, vi.byteVecTy, vecTy)

	if spec.LLVMOp == "vror" || spec.LLVMOp == "vrol" {
		if cntOp.Kind != asm.OpImm {
			return fmt.Errorf("amd64 %s expects $imm: %q", spec.Op, ins.Raw)
		}
		amtVec := x86IntSplat(lanes, laneBits, int64(uint64(cntOp.Imm)%uint64(laneBits)))
		intr := "fshr"
		if spec.LLVMOp == "vrol" {
			intr = "fshl"
		}
		rot := em.Call(vecTy, fmt.Sprintf("@llvm.%s.v%di%d", intr, lanes, laneBits), fmt.Sprintf("%s %s, %s %s, %s %s", vecTy, srcV, vecTy, srcV, vecTy, amtVec))
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, vecTy, rot)
	}
	if spec.LLVMOp == "vshl_var" || spec.LLVMOp == "vlshr_var" || spec.LLVMOp == "vashr_var" {
		cntRaw, err := vi.loadVec(cntOp)
		if err != nil {
			return err
		}
		cbc := c.x86CastVec(cntRaw, vi.byteVecTy, vecTy)
		big := em.ICmp("uge", vecTy, cbc, x86IntSplat(lanes, laneBits, int64(laneBits)))
		clamped := em.SelectVec(maskVecTy, big, vecTy, x86IntSplat(lanes, laneBits, int64(laneBits-1)), cbc)
		llvmOp := map[string]string{"vshl_var": "shl", "vlshr_var": "lshr", "vashr_var": "ashr"}[spec.LLVMOp]
		res := em.Bin(llvmOp, vecTy, srcV, clamped)
		if spec.LLVMOp != "vashr_var" {
			res = em.SelectVec(maskVecTy, big, vecTy, "zeroinitializer", res)
		}
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, vecTy, res)
	}

	var cntI64 string
	switch cntOp.Kind {
	case asm.OpImm:
		if cntOp.Imm < 0 {
			return fmt.Errorf("amd64 %s shift count must be non-negative: %q", spec.Op, ins.Raw)
		}
		cntI64 = fmt.Sprintf("%d", uint8(cntOp.Imm))
	case asm.OpReg:
		if isAMD64MReg(cntOp.Reg) {
			cntI64, err = c.loadReg(cntOp.Reg)
		} else {
			cntI64, err = c.loadXLowI64(cntOp.Reg)
		}
	case asm.OpMem, asm.OpSym:
		cntI64, err = c.evalIntSized(cntOp, asm.I64)
	default:
		return fmt.Errorf("amd64 %s unsupported shift count: %q", spec.Op, ins.Raw)
	}
	if err != nil {
		return err
	}
	big := em.ICmp("uge", "i64", cntI64, fmt.Sprintf("%d", laneBits))
	clamped64 := em.Select(big, "i64", fmt.Sprintf("%d", laneBits-1), cntI64)
	cntElem := clamped64
	if laneBits < 64 {
		cntElem = em.Trunc("i64", clamped64, elemTy)
	}
	res := em.Bin(spec.LLVMOp, vecTy, srcV, em.Splat(vecTy, elemTy, cntElem, lanes))
	if spec.LLVMOp != "ashr" {
		res = em.Select(big, vecTy, "zeroinitializer", res)
	}
	return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, vecTy, res)
}

func (c *amd64Ctx) x86EmitCompressLanes(sv, maskv, initOut, vecTy string, lanes, laneBits int) (outVec, writePos string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	elemTy := fmt.Sprintf("i%d", laneBits)
	outVec, writePos = initOut, "0"
	for i := 0; i < lanes; i++ {
		bit := amd64MaskBitI1(c, maskv, i)
		lane := em.ExtractElem(vecTy, sv, "i32", fmt.Sprintf("%d", i))
		insE := em.InsertElem(vecTy, outVec, elemTy, lane, "i32", writePos)
		outVec = em.Select(bit, vecTy, insE, outVec)
		writePos = em.Bin("add", "i32", writePos, em.ZExt("i1", bit, "i32"))
	}
	return outVec, writePos
}

func (c *amd64Ctx) lowerX86VecShuffleDeclarative(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	em := asm.NewIREmitter(c.b, c.newTmp)
	subLaneBitsForOp := func() int {
		if strings.Contains(string(spec.Op), "64") {
			return 64
		}
		return 32
	}
	switch spec.LLVMOp {
	case "movhlps", "movlhps":
		aOp, bOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		av, err := c.loadXVecOperand(aOp)
		if err != nil {
			return err
		}
		bv, err := c.loadXVecOperand(bOp)
		if err != nil {
			return err
		}
		ab, bb := em.Bitcast("<16 x i8>", av, "<2 x i64>"), em.Bitcast("<16 x i8>", bv, "<2 x i64>")
		var sh string
		if spec.LLVMOp == "movhlps" {
			sh = em.Shuffle("<2 x i64>", ab, bb, "<2 x i32>", "<i32 1, i32 3>")
		} else {
			sh = em.Shuffle("<2 x i64>", bb, ab, "<2 x i32>", "<i32 0, i32 2>")
		}
		return c.storeX(dstOp.Reg, em.Bitcast("<2 x i64>", sh, "<16 x i8>"))

	case "movmsk":
		if len(args) != 2 || args[0].Kind != asm.OpReg || args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects Vsrc, dstReg: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s src must be vector reg: %q", spec.Op, ins.Raw)
		}
		raw, err := vi.loadReg(args[0].Reg)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		if laneBits == 8 && vi.totalBits == 128 {
			return c.storeRegSized(args[1].Reg, asm.I32, c.emitX86PMovMskB128(raw))
		}
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		cmp := em.ICmp("slt", vecTy, c.x86CastVec(raw, vi.byteVecTy, vecTy), "zeroinitializer")
		res := em.Bitcast(fmt.Sprintf("<%d x i1>", lanes), cmp, fmt.Sprintf("i%d", lanes))
		if lanes < 32 {
			res = em.ZExt(fmt.Sprintf("i%d", lanes), res, "i32")
		}
		return c.storeRegSized(args[1].Reg, asm.I32, res)

	case "pshufd", "pshufw_lo", "pshufw_hi":
		if len(args) != 3 || args[0].Kind != asm.OpImm || args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src, dst: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[2].Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		raw, err := c.x86LoadVecMasked(vi, args[1], false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		lanes, imm := vi.totalBits/laneBits, args[0].Imm
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		maskStr := x86ShuffleMask(lanes, func(k int) int {
			if spec.LLVMOp == "pshufd" {
				return (k/4)*4 + int((imm>>(2*(k%4)))&3)
			}
			base, i := (k/8)*8, k%8
			if spec.LLVMOp == "pshufw_lo" && i < 4 {
				return base + int((imm>>(2*i))&3)
			}
			if spec.LLVMOp == "pshufw_hi" && i >= 4 {
				return base + 4 + int((imm>>(2*(i-4)))&3)
			}
			return base + i
		})
		sh := em.Shuffle(vecTy, c.x86CastVec(raw, vi.byteVecTy, vecTy), "poison", fmt.Sprintf("<%d x i32>", lanes), maskStr)
		return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, sh)

	case "vpshufb":
		maskOp, srcOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		maskRaw, srcRaw, err := c.x86LoadVecPairMasked(vi, maskOp, srcOp, false, 8, kreg, hasMask)
		if err != nil {
			return err
		}
		res := c.x86Per128Chunk(vi, []string{srcRaw, maskRaw}, func(ch []string) string { return c.emitX86PShufB128(ch[0], ch[1]) })
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, vi.totalBits/8, vi.byteVecTy, res)

	case "vpalignr":
		imm, src1Op, src2Op, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		src1Raw, src2Raw, err := c.x86LoadVecPairMasked(vi, src1Op, src2Op, false, 8, kreg, hasMask)
		if err != nil {
			return err
		}
		n := int64(uint8(imm))
		res := c.x86Per128Chunk(vi, []string{src1Raw, src2Raw}, func(ch []string) string { return c.emitAlignRight16(ch[0], ch[1], n) })
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, vi.totalBits/8, vi.byteVecTy, res)

	case "pclmul":
		imm, srcOp, lhsOp, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		srcRaw, lhsRaw, err := c.x86LoadVecPairMasked(vi, srcOp, lhsOp, false, 64, "", false)
		if err != nil {
			return err
		}
		res := c.x86Per128Chunk(vi, []string{lhsRaw, srcRaw}, func(ch []string) string {
			return em.Bitcast("<2 x i64>", c.emitX86PCLMULQDQ(em.Bitcast("<16 x i8>", ch[0], "<2 x i64>"), em.Bitcast("<16 x i8>", ch[1], "<2 x i64>"), imm&0xff), "<16 x i8>")
		})
		return vi.storeVec(dstOp.Reg, res)

	case "shufp":
		imm, rhsOp, lhsOp, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		lhsRaw, rhsRaw, err := c.x86LoadVecPairMasked(vi, lhsOp, rhsOp, false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		vecTy, per128 := fmt.Sprintf("<%d x i%d>", lanes, laneBits), 128/laneBits
		maskStr := x86ShuffleMask(lanes, func(k int) int {
			base, i := (k/per128)*per128, k%per128
			if laneBits == 64 {
				return i*lanes + base + int((imm>>uint((base/2)*2+i))&1)
			}
			off := 0
			if i >= 2 {
				off = lanes
			}
			return off + base + int((imm>>uint(2*i))&3)
		})
		sh := em.Shuffle(vecTy, c.x86CastVec(lhsRaw, vi.byteVecTy, vecTy), c.x86CastVec(rhsRaw, vi.byteVecTy, vecTy), fmt.Sprintf("<%d x i32>", lanes), maskStr)
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, vecTy, sh)

	case "unpckl", "unpckh":
		rhsOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		lhsRaw, rhsRaw, err := c.x86LoadVecPairMasked(vi, lhsOp, rhsOp, false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		vecTy, per128 := fmt.Sprintf("<%d x i%d>", lanes, laneBits), minInt(vi.totalBits, 128)/laneBits
		off := 0
		if spec.LLVMOp == "unpckh" {
			off = per128 / 2
		}
		maskStr := x86ShuffleMask(lanes, func(k int) int {
			base, i := (k/per128)*per128, k%per128
			return (i%2)*lanes + base + off + i/2
		})
		sh := em.Shuffle(vecTy, c.x86CastVec(lhsRaw, vi.byteVecTy, vecTy), c.x86CastVec(rhsRaw, vi.byteVecTy, vecTy), fmt.Sprintf("<%d x i32>", lanes), maskStr)
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, vecTy, sh)

	case "blendm":
		if len(args) != 3 || args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src1, src2, [K,] dst: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[2].Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		rhsRaw, lhsRaw, err := c.x86LoadVecPairMasked(vi, args[0], args[1], false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		res := c.x86CastVec(rhsRaw, vi.byteVecTy, vecTy)
		if hasMask {
			if res, err = c.x86ApplyMask(kreg, zeroMask, lanes, vecTy, res, c.x86CastVec(lhsRaw, vi.byteVecTy, vecTy)); err != nil {
				return err
			}
		}
		return vi.storeVec(args[2].Reg, c.x86CastVec(res, vecTy, vi.byteVecTy))

	case "vbroadcast":
		if len(args) != 2 || args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, Vdst: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[1].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		ty := x86LLVMIntType(uint16(laneBits))
		vecTy := fmt.Sprintf("<%d x %s>", lanes, ty)
		var elem string
		if args[0].Kind == asm.OpReg && isAMD64XReg(args[0].Reg) {
			xv, err := c.loadX(args[0].Reg)
			if err != nil {
				return err
			}
			srcTy := fmt.Sprintf("<%d x %s>", 128/laneBits, ty)
			elem = em.ExtractElem(srcTy, c.x86CastVec(xv, "<16 x i8>", srcTy), "i32", "0")
		} else if hasMask && isX86MemOp(args[0]) {
			p, ptrType, err := c.resolveMemPtr(args[0])
			if err != nil {
				return err
			}
			m1, err := c.x86EmitMaskedAnyActiveI1Vec(kreg, lanes)
			if err != nil {
				return err
			}
			ld := em.Call(fmt.Sprintf("<1 x %s>", ty), fmt.Sprintf("@llvm.masked.load.v1i%d.p0", laneBits),
				fmt.Sprintf("%s %s, i32 1, <1 x i1> %s, <1 x %s> zeroinitializer", ptrType, p, m1, ty))
			elem = em.ExtractElem(fmt.Sprintf("<1 x %s>", ty), ld, "i32", "0")
		} else {
			if args[0].Kind == asm.OpImm || (args[0].Kind == asm.OpSym && strings.HasPrefix(strings.TrimSpace(args[0].Sym), "$")) ||
				(args[0].Kind == asm.OpReg && (isAMD64YReg(args[0].Reg) || isAMD64ZReg(args[0].Reg))) {
				return fmt.Errorf("amd64 %s unsupported source: %q", spec.Op, ins.Raw)
			}
			var err error
			elem, err = c.evalIntSized(args[0], ty)
			if err != nil {
				return err
			}
		}
		if laneBits == 64 && !hasMask {
			nBytes := vi.totalBits / 8
			return vi.storeVec(args[1].Reg, em.Shuffle("<8 x i8>", em.Bitcast("i64", elem, "<8 x i8>"), "poison", fmt.Sprintf("<%d x i32>", nBytes), llvmRepeatI8Mask(8, nBytes)))
		}
		return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, em.Splat(vecTy, string(ty), elem, lanes))

	case "vshuf_sub":
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src1, src2, dst: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[3].Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := subLaneBitsForOp()
		rhsRaw, lhsRaw, err := c.x86LoadVecPairMasked(vi, args[1], args[2], false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		imm, totalBytes := args[0].Imm, vi.totalBits/8
		numChunks := totalBytes / 16
		maskStr := x86ShuffleMask(totalBytes, func(k int) int {
			ch, b := k/16, k%16
			sel := int((imm >> uint(2*ch)) & 3)
			if numChunks == 2 {
				sel = int((imm >> uint(ch)) & 1)
			}
			srcBase := sel * 16
			if ch >= numChunks/2 {
				srcBase += totalBytes
			}
			return srcBase + b
		})
		sh := em.Shuffle(vi.byteVecTy, lhsRaw, rhsRaw, fmt.Sprintf("<%d x i32>", totalBytes), maskStr)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		return c.x86FinishMaskedVec(vi, args[3].Reg, kreg, hasMask, zeroMask, lanes, vecTy, c.x86CastVec(sh, vi.byteVecTy, vecTy))

	case "movsldup", "movshdup", "movddup":
		if len(args) != 2 || args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[1].Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		raw, err := c.x86LoadVecMasked(vi, args[0], false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		oddOff := 0
		if spec.LLVMOp == "movshdup" {
			oddOff = 1
		}
		sh := em.Shuffle(vecTy, c.x86CastVec(raw, vi.byteVecTy, vecTy), "poison", fmt.Sprintf("<%d x i32>", lanes), x86ShuffleMask(lanes, func(i int) int { return (i &^ 1) + oddOff }))
		return c.x86FinishMaskedVec(vi, args[1].Reg, kreg, hasMask, zeroMask, lanes, vecTy, sh)

	case "blend_imm", "blendv":
		var selOp, rhsOp, lhsOp, dstOp asm.Operand
		if spec.ThreeOp {
			if len(args) != 4 || args[3].Kind != asm.OpReg {
				return fmt.Errorf("amd64 %s expects 4 operands: %q", spec.Op, ins.Raw)
			}
			selOp, rhsOp, lhsOp, dstOp = args[0], args[1], args[2], args[3]
		} else {
			if len(args) != 3 || args[2].Kind != asm.OpReg {
				return fmt.Errorf("amd64 %s expects 3 operands: %q", spec.Op, ins.Raw)
			}
			selOp, rhsOp, lhsOp, dstOp = args[0], args[1], args[2], args[2]
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		lhsRaw, rhsRaw, err := c.x86LoadVecPairMasked(vi, lhsOp, rhsOp, false, int(spec.LaneBits), "", false)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		lb, rb := c.x86CastVec(lhsRaw, vi.byteVecTy, vecTy), c.x86CastVec(rhsRaw, vi.byteVecTy, vecTy)
		var res string
		if spec.LLVMOp == "blend_imm" {
			if selOp.Kind != asm.OpImm {
				return fmt.Errorf("amd64 %s expects $imm: %q", spec.Op, ins.Raw)
			}
			per := lanes
			if laneBits == 16 && lanes > 8 {
				per = 8
			}
			maskStr := x86ShuffleMask(lanes, func(i int) int {
				if (selOp.Imm>>uint(i%per))&1 != 0 {
					return lanes + i
				}
				return i
			})
			res = em.Shuffle(vecTy, lb, rb, fmt.Sprintf("<%d x i32>", lanes), maskStr)
		} else {
			svRaw, err := vi.loadVec(selOp)
			if err != nil {
				return err
			}
			cmp := em.ICmp("slt", vecTy, c.x86CastVec(svRaw, vi.byteVecTy, vecTy), "zeroinitializer")
			res = em.SelectVec(fmt.Sprintf("<%d x i1>", lanes), cmp, vecTy, rb, lb)
		}
		return vi.storeVec(dstOp.Reg, c.x86CastVec(res, vecTy, vi.byteVecTy))

	case "pack":
		rhsOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, err := c.x86RequireVec(spec.Op, dstOp.Reg, ins.Raw)
		if err != nil {
			return err
		}
		lhsRaw, rhsRaw, err := c.x86LoadVecPairMasked(vi, lhsOp, rhsOp, false, int(spec.LaneBits), "", false)
		if err != nil {
			return err
		}
		srcBits, dstBits := int(spec.SrcWidth), int(spec.LaneBits)
		srcLanes, dstLanes := vi.totalBits/srcBits, vi.totalBits/dstBits
		srcTy, dstTy, halfDstTy := fmt.Sprintf("<%d x i%d>", srcLanes, srcBits), fmt.Sprintf("<%d x i%d>", dstLanes, dstBits), fmt.Sprintf("<%d x i%d>", srcLanes, dstBits)
		srcMaskTy := fmt.Sprintf("<%d x i1>", srcLanes)
		var loLit, hiLit int64 = 0, (int64(1) << dstBits) - 1
		if spec.Signed {
			loLit, hiLit = -(int64(1) << (dstBits - 1)), (int64(1)<<(dstBits-1))-1
		}
		loVec, hiVec := x86IntSplat(srcLanes, srcBits, loLit), x86IntSplat(srcLanes, srcBits, hiLit)
		clamp := func(raw string) string {
			v := c.x86CastVec(raw, vi.byteVecTy, srcTy)
			sLo := em.SelectVec(srcMaskTy, em.ICmp("slt", srcTy, v, loVec), srcTy, loVec, v)
			return em.Trunc(srcTy, em.SelectVec(srcMaskTy, em.ICmp("sgt", srcTy, sLo, hiVec), srcTy, hiVec, sLo), halfDstTy)
		}
		srcPer128 := minInt(vi.totalBits, 128) / srcBits
		maskStr := x86ShuffleMask(dstLanes, func(k int) int {
			ch, pos := k/(2*srcPer128), k%(2*srcPer128)
			if pos >= srcPer128 {
				return srcLanes + ch*srcPer128 + (pos - srcPer128)
			}
			return ch*srcPer128 + pos
		})
		sh := em.Shuffle(halfDstTy, clamp(lhsRaw), clamp(rhsRaw), fmt.Sprintf("<%d x i32>", dstLanes), maskStr)
		return vi.storeVec(dstOp.Reg, c.x86CastVec(sh, dstTy, vi.byteVecTy))

	case "valign":
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src1, src2, dst: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[3].Reg, ins.Raw)
		if err != nil {
			return err
		}
		loRaw, hiRaw, err := c.x86LoadVecPairMasked(vi, args[1], args[2], false, int(spec.LaneBits), "", false)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		sh := em.Shuffle(vecTy, c.x86CastVec(loRaw, vi.byteVecTy, vecTy), c.x86CastVec(hiRaw, vi.byteVecTy, vecTy), fmt.Sprintf("<%d x i32>", lanes), llvmI32RangeMask(int(args[0].Imm)%lanes, lanes))
		return c.x86FinishMaskedVec(vi, args[3].Reg, kreg, hasMask, zeroMask, lanes, vecTy, sh)

	case "vpermil", "vpermq":
		if len(args) != 3 || args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects 3 operands: %q", spec.Op, ins.Raw)
		}
		vi, err := c.x86RequireVec(spec.Op, args[2].Reg, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		if args[0].Kind == asm.OpImm {
			raw, err := vi.loadVec(args[1])
			if err != nil {
				return err
			}
			imm, per128 := args[0].Imm, 128/laneBits
			maskStr := x86ShuffleMask(lanes, func(k int) int {
				if spec.LLVMOp == "vpermq" {
					return (k/4)*4 + int((imm>>(2*(k%4)))&3)
				}
				base, i := (k/per128)*per128, k%per128
				if laneBits == 64 {
					return base + int((imm>>uint((base/2)*2+i))&1)
				}
				return base + int((imm>>(2*i))&3)
			})
			sh := em.Shuffle(vecTy, c.x86CastVec(raw, vi.byteVecTy, vecTy), "poison", fmt.Sprintf("<%d x i32>", lanes), maskStr)
			return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, sh)
		}
		ctrlRaw, srcRaw, err := c.x86LoadVecPairMasked(vi, args[0], args[1], false, laneBits, "", false)
		if err != nil {
			return err
		}
		cb, sb := c.x86CastVec(ctrlRaw, vi.byteVecTy, vecTy), c.x86CastVec(srcRaw, vi.byteVecTy, vecTy)
		cur, per128 := "undef", 128/laneBits
		for i := 0; i < lanes; i++ {
			base := (i / per128) * per128
			cEl := em.ExtractElem(vecTy, cb, "i32", fmt.Sprintf("%d", i))
			var idx32 string
			if laneBits == 64 {
				idx32 = em.Trunc("i64", em.Bin("and", "i64", em.Bin("lshr", "i64", cEl, "1"), "1"), "i32")
			} else {
				idx32 = em.Bin("and", "i32", cEl, "3")
			}
			ex := em.ExtractElem(vecTy, sb, "i32", em.Bin("add", "i32", idx32, fmt.Sprintf("%d", base)))
			cur = em.InsertElem(vecTy, cur, fmt.Sprintf("i%d", laneBits), ex, "i32", fmt.Sprintf("%d", i))
		}
		return vi.storeVec(args[2].Reg, c.x86CastVec(cur, vecTy, vi.byteVecTy))

	case "vextract_sub":
		if len(args) != 3 || args[0].Kind != asm.OpImm {
			return fmt.Errorf("amd64 %s expects $imm, src, dst: %q", spec.Op, ins.Raw)
		}
		srcInfo, ok := c.x86VecInfoForReg(args[1].Reg)
		if !ok || srcInfo.totalBits <= int(spec.Width) {
			return fmt.Errorf("amd64 %s src must be wider vector reg: %q", spec.Op, ins.Raw)
		}
		srcRaw, err := srcInfo.loadReg(args[1].Reg)
		if err != nil {
			return err
		}
		subBytes := int(spec.Width) / 8
		start := (int(args[0].Imm) % ((srcInfo.totalBits / 8) / subBytes)) * subBytes
		res := em.Shuffle(srcInfo.byteVecTy, srcRaw, "poison", fmt.Sprintf("<%d x i32>", subBytes), llvmI32RangeMask(start, subBytes))
		laneBits := subLaneBitsForOp()
		lanes := int(spec.Width) / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		if args[2].Kind == asm.OpReg {
			dstInfo, ok := c.x86VecInfoForReg(args[2].Reg)
			if !ok {
				return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
			}
			return c.x86FinishMaskedVec(dstInfo, args[2].Reg, kreg, hasMask, zeroMask, lanes, vecTy, c.x86CastVec(res, dstInfo.byteVecTy, vecTy))
		}
		if isX86MemOp(args[2]) {
			p, ptrType, err := c.resolveMemPtr(args[2])
			if err != nil {
				return err
			}
			if hasMask {
				return c.x86EmitMaskedVecStore(c.x86CastVec(res, fmt.Sprintf("<%d x i8>", subBytes), vecTy), p, ptrType, lanes, laneBits, kreg)
			}
			fmt.Fprintf(c.b, "  store <%d x i8> %s, %s %s, align 1\n", subBytes, res, ptrType, p)
			return nil
		}
		return fmt.Errorf("amd64 %s unsupported dst: %q", spec.Op, ins.Raw)

	case "vinsert_sub":
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, subSrc, fullSrc, dst: %q", spec.Op, ins.Raw)
		}
		dstInfo, ok := c.x86VecInfoForReg(args[3].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		fullBytes, subBytes := dstInfo.totalBits/8, int(spec.Width)/8
		fullRaw, err := dstInfo.loadVec(args[2])
		if err != nil {
			return err
		}
		subRaw, err := c.loadVecOperand(args[1], subBytes)
		if err != nil {
			return err
		}
		padded := em.Shuffle(fmt.Sprintf("<%d x i8>", subBytes), subRaw, "poison", fmt.Sprintf("<%d x i32>", fullBytes),
			x86ShuffleMask(fullBytes, func(i int) int {
				if i < subBytes {
					return i
				}
				return 0
			}))
		start := (int(args[0].Imm) % (fullBytes / subBytes)) * subBytes
		sh := em.Shuffle(dstInfo.byteVecTy, fullRaw, padded, fmt.Sprintf("<%d x i32>", fullBytes),
			x86ShuffleMask(fullBytes, func(i int) int {
				if i >= start && i < start+subBytes {
					return fullBytes + (i - start)
				}
				return i
			}))
		laneBits := subLaneBitsForOp()
		lanes := dstInfo.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		return c.x86FinishMaskedVec(dstInfo, args[3].Reg, kreg, hasMask, zeroMask, lanes, vecTy, c.x86CastVec(sh, dstInfo.byteVecTy, vecTy))

	case "vpextr":
		if len(args) != 3 || args[0].Kind != asm.OpImm {
			return fmt.Errorf("amd64 %s expects $imm, Xsrc, dst: %q", spec.Op, ins.Raw)
		}
		raw, err := c.loadXVecOperand(args[1])
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := 128 / laneBits
		ty := x86LLVMIntType(uint16(laneBits))
		vecTy := fmt.Sprintf("<%d x %s>", lanes, ty)
		ex := em.ExtractElem(vecTy, em.Bitcast("<16 x i8>", raw, vecTy), "i32", fmt.Sprintf("%d", int(args[0].Imm)%lanes))
		switch args[2].Kind {
		case asm.OpReg:
			if laneBits < 32 {
				return c.storeRegSized(args[2].Reg, asm.I32, em.ZExt(string(ty), ex, "i32"))
			}
			return c.storeRegSized(args[2].Reg, ty, ex)
		case asm.OpMem, asm.OpSym:
			p, ptrType, err := c.resolveMemPtr(args[2])
			if err != nil {
				return err
			}
			fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, ex, ptrType, p)
			return nil
		default:
			return fmt.Errorf("amd64 %s unsupported dst: %q", spec.Op, ins.Raw)
		}

	case "vpinsr":
		imm, scalarOp, baseOp, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := 128 / laneBits
		ty := x86LLVMIntType(uint16(laneBits))
		vecTy := fmt.Sprintf("<%d x %s>", lanes, ty)
		sc, err := c.evalIntSized(scalarOp, ty)
		if err != nil {
			return err
		}
		base, err := c.loadXVecOperand(baseOp)
		if err != nil {
			return err
		}
		insE := em.InsertElem(vecTy, em.Bitcast("<16 x i8>", base, vecTy), string(ty), sc, "i32", fmt.Sprintf("%d", int(imm)%lanes))
		return c.storeX(dstOp.Reg, em.Bitcast(vecTy, insE, "<16 x i8>"))

	case "insertps":
		imm, srcOp, baseOp, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		baseRaw, err := c.loadXVecOperand(baseOp)
		if err != nil {
			return err
		}
		var el string
		if srcOp.Kind == asm.OpReg {
			sr, err := c.loadX(srcOp.Reg)
			if err != nil {
				return err
			}
			el = em.ExtractElem("<4 x float>", em.Bitcast("<16 x i8>", sr, "<4 x float>"), "i32", fmt.Sprintf("%d", (imm>>6)&3))
		} else {
			el, err = c.evalF32(srcOp)
			if err != nil {
				return err
			}
		}
		cur := em.InsertElem("<4 x float>", em.Bitcast("<16 x i8>", baseRaw, "<4 x float>"), "float", el, "i32", fmt.Sprintf("%d", (imm>>4)&3))
		for i := 0; i < 4; i++ {
			if (imm>>uint(i))&1 != 0 {
				cur = em.InsertElem("<4 x float>", cur, "float", "0.0", "i32", fmt.Sprintf("%d", i))
			}
		}
		return c.storeX(dstOp.Reg, em.Bitcast("<4 x float>", cur, "<16 x i8>"))

	case "dp":
		imm, rhsOp, lhsOp, dstOp, err := x86UnpackImm2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, ok := c.x86VecInfoForReg(dstOp.Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		lhsRaw, err := vi.loadVec(lhsOp)
		if err != nil {
			return err
		}
		rhsRaw, err := vi.loadVec(rhsOp)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		elemTy := "float"
		if laneBits == 64 {
			elemTy = "double"
		}
		vecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
		prod := em.Bin("fmul", vecTy, em.Bitcast(vi.byteVecTy, lhsRaw, vecTy), em.Bitcast(vi.byteVecTy, rhsRaw, vecTy))
		per128, cur := 128/laneBits, "zeroinitializer"
		for base := 0; base < lanes; base += per128 {
			sum := "0.0"
			for i := 0; i < per128; i++ {
				if (imm>>uint(4+i))&1 != 0 {
					sum = em.Bin("fadd", elemTy, sum, em.ExtractElem(vecTy, prod, "i32", fmt.Sprintf("%d", base+i)))
				}
			}
			for i := 0; i < per128; i++ {
				if (imm>>uint(i))&1 != 0 {
					cur = em.InsertElem(vecTy, cur, elemTy, sum, "i32", fmt.Sprintf("%d", base+i))
				}
			}
		}
		return vi.storeVec(dstOp.Reg, em.Bitcast(vecTy, cur, vi.byteVecTy))

	case "psadbw":
		rhsOp, lhsOp, dstOp, err := x86Unpack2Or3(spec, args, ins.Raw)
		if err != nil {
			return err
		}
		vi, ok := c.x86VecInfoForReg(dstOp.Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		lhsRaw, err := vi.loadVec(lhsOp)
		if err != nil {
			return err
		}
		rhsRaw, err := vi.loadVec(rhsOp)
		if err != nil {
			return err
		}
		nBytes, nQwords := vi.totalBits/8, vi.totalBits/64
		ty8, ty16, ty64 := vi.byteVecTy, fmt.Sprintf("<%d x i16>", nBytes), fmt.Sprintf("<%d x i64>", nQwords)
		diff := em.Bin("sub", ty16, em.ZExt(ty8, lhsRaw, ty16), em.ZExt(ty8, rhsRaw, ty16))
		absd := em.Call(ty16, fmt.Sprintf("@llvm.abs.v%di16", nBytes), fmt.Sprintf("%s %s, i1 false", ty16, diff))
		cur := "zeroinitializer"
		for q := 0; q < nQwords; q++ {
			sum := "0"
			for b := 0; b < 8; b++ {
				sum = em.Bin("add", "i16", sum, em.ExtractElem(ty16, absd, "i32", fmt.Sprintf("%d", q*8+b)))
			}
			cur = em.InsertElem(ty64, cur, "i64", em.ZExt("i16", sum, "i64"), "i32", fmt.Sprintf("%d", q))
		}
		return vi.storeVec(dstOp.Reg, em.Bitcast(ty64, cur, vi.byteVecTy))

	case "phminposuw":
		if len(args) != 2 || args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, Xdst: %q", spec.Op, ins.Raw)
		}
		raw, err := c.loadXVecOperand(args[0])
		if err != nil {
			return err
		}
		bc := em.Bitcast("<16 x i8>", raw, "<8 x i16>")
		curMin, curIdx := em.ExtractElem("<8 x i16>", bc, "i32", "0"), "0"
		for i := 1; i < 8; i++ {
			el := em.ExtractElem("<8 x i16>", bc, "i32", fmt.Sprintf("%d", i))
			cmp := em.ICmp("ult", "i16", el, curMin)
			curMin = em.Select(cmp, "i16", el, curMin)
			curIdx = em.Select(cmp, "i16", fmt.Sprintf("%d", i), curIdx)
		}
		v0 := em.InsertElem("<8 x i16>", "zeroinitializer", "i16", curMin, "i32", "0")
		v1 := em.InsertElem("<8 x i16>", v0, "i16", curIdx, "i32", "1")
		return c.storeX(args[1].Reg, em.Bitcast("<8 x i16>", v1, "<16 x i8>"))

	case "vpternlog":
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src1, src2, dst: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[3].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		bcst := strings.Contains(strings.ToUpper(string(ins.Op)), ".BCST")
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		aRaw, err := c.x86LoadVecMasked(vi, args[1], bcst, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		bRaw, err := c.x86LoadVecMasked(vi, args[2], false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		cRaw, err := vi.loadReg(args[3].Reg)
		if err != nil {
			return err
		}
		imm := uint8(args[0].Imm)
		var resBytes string
		switch imm {
		case 0x00:
			resBytes = "zeroinitializer"
		case 0xff:
			resBytes = x86IntSplat(vi.totalBits/8, 8, -1)
		case 0x96:
			resBytes = em.Bin("xor", vi.byteVecTy, em.Bin("xor", vi.byteVecTy, cRaw, bRaw), aRaw)
		default:
			ones := x86IntSplat(vi.totalBits/8, 8, -1)
			nc, nb, na := em.Bin("xor", vi.byteVecTy, cRaw, ones), em.Bin("xor", vi.byteVecTy, bRaw, ones), em.Bin("xor", vi.byteVecTy, aRaw, ones)
			acc := ""
			for bit := uint(0); bit < 8; bit++ {
				if (imm>>bit)&1 == 0 {
					continue
				}
				tc, tb, ta := nc, nb, na
				if bit&4 != 0 {
					tc = cRaw
				}
				if bit&2 != 0 {
					tb = bRaw
				}
				if bit&1 != 0 {
					ta = aRaw
				}
				m := em.Bin("and", vi.byteVecTy, em.Bin("and", vi.byteVecTy, tc, tb), ta)
				if acc == "" {
					acc = m
				} else {
					acc = em.Bin("or", vi.byteVecTy, acc, m)
				}
			}
			resBytes = acc
		}
		if hasMask {
			blended, err := c.x86ApplyMask(kreg, zeroMask, lanes, vecTy, c.x86CastVec(resBytes, vi.byteVecTy, vecTy), c.x86CastVec(cRaw, vi.byteVecTy, vecTy))
			if err != nil {
				return err
			}
			resBytes = c.x86CastVec(blended, vecTy, vi.byteVecTy)
		}
		return vi.storeVec(args[3].Reg, resBytes)

	case "vpcmp":
		if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg || !isAMD64KReg(args[3].Reg) {
			return fmt.Errorf("amd64 %s expects $imm, src1, src2, [Kmask,] Kdst: %q", spec.Op, ins.Raw)
		}
		var vi x86VecInfo
		var ok bool
		if args[2].Kind == asm.OpReg {
			vi, ok = c.x86VecInfoForReg(args[2].Reg)
		}
		if !ok && args[1].Kind == asm.OpReg {
			vi, ok = c.x86VecInfoForReg(args[1].Reg)
		}
		if !ok {
			return fmt.Errorf("amd64 %s requires vector source register: %q", spec.Op, ins.Raw)
		}
		bcst := strings.Contains(strings.ToUpper(string(ins.Op)), ".BCST")
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		rhsRaw, err := c.x86LoadVecMasked(vi, args[1], bcst, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		lhsRaw, err := c.x86LoadVecMasked(vi, args[2], false, laneBits, kreg, hasMask)
		if err != nil {
			return err
		}
		lhs, rhs := c.x86CastVec(lhsRaw, vi.byteVecTy, vecTy), c.x86CastVec(rhsRaw, vi.byteVecTy, vecTy)
		predIdx := args[0].Imm & 7
		var kv string
		if predIdx == 3 {
			kv = "0"
		} else if predIdx == 7 {
			if lanes == 64 {
				kv = "-1"
			} else {
				kv = fmt.Sprintf("%d", (uint64(1)<<uint(lanes))-1)
			}
		} else {
			preds := [8]string{"eq", "ult", "ule", "", "ne", "uge", "ugt", ""}
			if spec.Signed {
				preds = [8]string{"eq", "slt", "sle", "", "ne", "sge", "sgt", ""}
			}
			cmp := em.ICmp(preds[predIdx], vecTy, lhs, rhs)
			kv = em.Bitcast(fmt.Sprintf("<%d x i1>", lanes), cmp, fmt.Sprintf("i%d", lanes))
			if lanes < 64 {
				kv = em.ZExt(fmt.Sprintf("i%d", lanes), kv, "i64")
			}
		}
		if hasMask {
			km, err := c.loadK(kreg)
			if err != nil {
				return err
			}
			kv = em.Bin("and", "i64", kv, km)
		}
		return c.storeK(args[3].Reg, kv)

	case "vpcompress":
		if len(args) != 2 || args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects Vsrc, [Kmask,] dst: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[0].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s src must be vector reg: %q", spec.Op, ins.Raw)
		}
		srcRaw, err := vi.loadReg(args[0].Reg)
		if err != nil {
			return err
		}
		laneBits := int(spec.LaneBits)
		lanes := vi.totalBits / laneBits
		vecTy := fmt.Sprintf("<%d x i%d>", lanes, laneBits)
		sv := c.x86CastVec(srcRaw, vi.byteVecTy, vecTy)
		if args[1].Kind == asm.OpReg {
			dstVi, ok := c.x86VecInfoForReg(args[1].Reg)
			if !ok || dstVi.totalBits != vi.totalBits {
				return fmt.Errorf("amd64 %s dst register width mismatch: %q", spec.Op, ins.Raw)
			}
			if !hasMask {
				return dstVi.storeVec(args[1].Reg, srcRaw)
			}
			maskv, err := c.loadK(kreg)
			if err != nil {
				return err
			}
			initOut := "zeroinitializer"
			if !zeroMask {
				oldRaw, err := dstVi.loadReg(args[1].Reg)
				if err != nil {
					return err
				}
				initOut = c.x86CastVec(oldRaw, vi.byteVecTy, vecTy)
			}
			outVec, _ := c.x86EmitCompressLanes(sv, maskv, initOut, vecTy, lanes, laneBits)
			return dstVi.storeVec(args[1].Reg, c.x86CastVec(outVec, vecTy, vi.byteVecTy))
		}
		if args[1].Kind == asm.OpMem || args[1].Kind == asm.OpSym {
			basePtr, ptrType, err := c.resolveMemPtr(args[1])
			if err != nil {
				return err
			}
			if !hasMask {
				fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", vi.byteVecTy, srcRaw, ptrType, basePtr)
				return nil
			}
			maskv, err := c.loadK(kreg)
			if err != nil {
				return err
			}
			packed, writePos := c.x86EmitCompressLanes(sv, maskv, "zeroinitializer", vecTy, lanes, laneBits)
			prefixMask := c.x86EmitPrefixMask(writePos, lanes)
			fmt.Fprintf(c.b, "  call void @llvm.masked.store.v%di%d.p0(%s %s, %s %s, i32 1, <%d x i1> %s)\n",
				lanes, laneBits, vecTy, packed, ptrType, basePtr, lanes, prefixMask)
			return nil
		}
		return fmt.Errorf("amd64 %s unsupported dst: %q", spec.Op, ins.Raw)

	case "vpermb", "vpermi2b":
		if len(args) != 3 || args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src1, src2, [Kmask,] dst: %q", spec.Op, ins.Raw)
		}
		vi, ok := c.x86VecInfoForReg(args[2].Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		lanes := vi.totalBits / 8
		src1, err := c.x86LoadVecMasked(vi, args[0], false, 8, kreg, hasMask)
		if err != nil {
			return err
		}
		src2, err := c.x86LoadVecMasked(vi, args[1], false, 8, kreg, hasMask)
		if err != nil {
			return err
		}
		var table1 string
		if spec.LLVMOp == "vpermi2b" {
			table1, err = vi.loadReg(args[2].Reg)
			if err != nil {
				return err
			}
		}
		cur, maskBits := "undef", fmt.Sprintf("%d", lanes-1)
		for i := 0; i < lanes; i++ {
			ix := em.ExtractElem(vi.byteVecTy, src2, "i32", fmt.Sprintf("%d", i))
			low := em.Bin("and", "i8", ix, maskBits)
			var pick string
			if spec.LLVMOp == "vpermb" {
				pick = em.ExtractElem(vi.byteVecTy, src1, "i8", low)
			} else {
				isHi := em.ICmp("ne", "i8", em.Bin("and", "i8", ix, fmt.Sprintf("%d", lanes)), "0")
				pick = em.Select(isHi, "i8", em.ExtractElem(vi.byteVecTy, src1, "i8", low), em.ExtractElem(vi.byteVecTy, table1, "i8", low))
			}
			cur = em.InsertElem(vi.byteVecTy, cur, "i8", pick, "i32", fmt.Sprintf("%d", i))
		}
		return c.x86FinishMaskedVec(vi, args[2].Reg, kreg, hasMask, zeroMask, lanes, vi.byteVecTy, cur)
	}
	return fmt.Errorf("amd64: unhandled SIMD shuffle %s", spec.Op)
}

func (c *amd64Ctx) x86LoadVecOrBcst(vi x86VecInfo, op asm.Operand, bcst bool, laneBits int) (string, error) {
	if bcst && op.Kind == asm.OpMem {
		em := asm.NewIREmitter(c.b, c.newTmp)
		lanes := vi.totalBits / laneBits
		elemTy := fmt.Sprintf("i%d", laneBits)
		vecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
		p, ptrType, err := c.ptrFromMem(op.Mem)
		if err != nil {
			return "", err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load %s, %s %s, align 1\n", t, elemTy, ptrType, p)
		return c.x86CastVec(em.Splat(vecTy, elemTy, "%"+t, lanes), vecTy, vi.byteVecTy), nil
	}
	return vi.loadVec(op)
}

func (c *amd64Ctx) lowerX86VAESDeclarative(spec asm.OpSpec, zeroMask bool, ins asm.Instr) error {
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "gf2affine", "gf2affineinv", "gf2mul":
		bcst := strings.Contains(strings.ToUpper(string(ins.Op)), ".BCST")
		var matOp, srcOp, dstOp asm.Operand
		var imm int64
		if spec.LLVMOp == "gf2mul" {
			if len(args) != 3 || args[2].Kind != asm.OpReg {
				return fmt.Errorf("amd64 %s expects src1, src2, [K,] dst: %q", spec.Op, ins.Raw)
			}
			matOp, srcOp, dstOp = args[0], args[1], args[2]
		} else {
			if len(args) != 4 || args[0].Kind != asm.OpImm || args[3].Kind != asm.OpReg {
				return fmt.Errorf("amd64 %s expects $imm, mat, src, [K,] dst: %q", spec.Op, ins.Raw)
			}
			imm, matOp, srcOp, dstOp = args[0].Imm&255, args[1], args[2], args[3]
		}
		vi, ok := c.x86VecInfoForReg(dstOp.Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		matRaw, err := c.x86LoadVecMasked(vi, matOp, bcst, 64, kreg, hasMask)
		if err != nil {
			return err
		}
		srcRaw, err := c.x86LoadVecMasked(vi, srcOp, false, 8, kreg, hasMask)
		if err != nil {
			return err
		}
		nBytes := vi.totalBits / 8
		var res string
		if spec.LLVMOp == "gf2mul" {
			res = c.emitX86GF2P8MulB(vi.byteVecTy, nBytes, srcRaw, matRaw)
		} else {
			inBytes := srcRaw
			if spec.LLVMOp == "gf2affineinv" {
				inBytes = c.emitX86GF2P8InvB(vi.byteVecTy, nBytes, srcRaw)
			}
			acc := "zeroinitializer"
			for bit := 0; bit < 8; bit++ {
				rowIdx := 7 - bit
				rowVec := em.Shuffle(vi.byteVecTy, matRaw, "poison", fmt.Sprintf("<%d x i32>", nBytes), x86ShuffleMask(nBytes, func(i int) int { return (i/8)*8 + rowIdx }))
				prod := em.Bin("and", vi.byteVecTy, inBytes, rowVec)
				pop := em.Call(vi.byteVecTy, fmt.Sprintf("@llvm.ctpop.v%di8", nBytes), vi.byteVecTy+" "+prod)
				term := em.Bin("and", vi.byteVecTy, pop, x86IntSplat(nBytes, 8, 1))
				if bit > 0 {
					term = em.Bin("shl", vi.byteVecTy, term, x86IntSplat(nBytes, 8, int64(bit)))
				}
				if acc == "zeroinitializer" {
					acc = term
				} else {
					acc = em.Bin("or", vi.byteVecTy, acc, term)
				}
			}
			if imm != 0 {
				acc = em.Bin("xor", vi.byteVecTy, acc, x86IntSplat(nBytes, 8, imm))
			}
			res = acc
		}
		return c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, nBytes, vi.byteVecTy, res)

	case "aesimc":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, Xdst: %q", spec.Op, ins.Raw)
		}
		src, err := c.loadXVecOperand(ins.Args[0])
		if err != nil {
			return err
		}
		res := c.emitX86AESIMC(em.Bitcast("<16 x i8>", src, "<2 x i64>"))
		return c.storeX(ins.Args[1].Reg, em.Bitcast("<2 x i64>", res, "<16 x i8>"))

	case "aeskeygenassist":
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src, Xdst: %q", spec.Op, ins.Raw)
		}
		src, err := c.loadXVecOperand(ins.Args[1])
		if err != nil {
			return err
		}
		res := c.emitX86AESKeyGenAssist(em.Bitcast("<16 x i8>", src, "<2 x i64>"), ins.Args[0].Imm)
		return c.storeX(ins.Args[2].Reg, em.Bitcast("<2 x i64>", res, "<16 x i8>"))

	default:
		keyOp, stOp, dstOp, err := x86Unpack2Or3(spec, ins.Args, ins.Raw)
		if err != nil {
			return err
		}
		vi, ok := c.x86VecInfoForReg(dstOp.Reg)
		if !ok {
			return fmt.Errorf("amd64 %s dst must be vector reg: %q", spec.Op, ins.Raw)
		}
		keyRaw, err := vi.loadVec(keyOp)
		if err != nil {
			return err
		}
		stRaw, err := vi.loadVec(stOp)
		if err != nil {
			return err
		}
		qTy := fmt.Sprintf("<%d x i64>", vi.totalBits/64)
		res := c.emitX86AESRound(spec.LLVMOp, vi.totalBits, em.Bitcast(vi.byteVecTy, stRaw, qTy), em.Bitcast(vi.byteVecTy, keyRaw, qTy))
		return vi.storeVec(dstOp.Reg, em.Bitcast(qTy, res, vi.byteVecTy))
	}
}

func (c *amd64Ctx) emitX86GF2P8MulB(vecTy string, nBytes int, a, b string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ones, poly, maskTy := x86IntSplat(nBytes, 8, 1), x86IntSplat(nBytes, 8, 0x1b), fmt.Sprintf("<%d x i1>", nBytes)
	acc, curA, curB := "zeroinitializer", a, b
	for step := 0; step < 8; step++ {
		cmp := em.ICmp("ne", vecTy, em.Bin("and", vecTy, curB, ones), "zeroinitializer")
		acc = em.Bin("xor", vecTy, acc, em.SelectVec(maskTy, cmp, vecTy, curA, "zeroinitializer"))
		if step < 7 {
			hi := em.ICmp("slt", vecTy, curA, "zeroinitializer")
			shl := em.Bin("shl", vecTy, curA, ones)
			curA = em.SelectVec(maskTy, hi, vecTy, em.Bin("xor", vecTy, shl, poly), shl)
			curB = em.Bin("lshr", vecTy, curB, ones)
		}
	}
	return acc
}

func (c *amd64Ctx) emitX86GF2P8InvB(vecTy string, nBytes int, x string) string {
	sq := c.emitX86GF2P8MulB(vecTy, nBytes, x, x)
	acc, cur := sq, sq
	for i := 0; i < 6; i++ {
		cur = c.emitX86GF2P8MulB(vecTy, nBytes, cur, cur)
		acc = c.emitX86GF2P8MulB(vecTy, nBytes, acc, cur)
	}
	return acc
}

func x86IntSplat(lanes, bits int, val int64) string {
	elems := make([]string, lanes)
	for i := range elems {
		elems[i] = fmt.Sprintf("i%d %d", bits, val)
	}
	return "<" + strings.Join(elems, ", ") + ">"
}
