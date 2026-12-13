package x86

import (
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// OpTable is the declarative x86/amd64 instruction table modeled after Go's
// cmd/internal/obj/x86 optab, targeting LLVM IR lowering and ABI0 effect analysis.
var OpTable = asm.NewOpTable(
	x86ScalarSpecs,
	x86BranchAndSystemSpecs,
	x86VecBinOpSpecs,
	x86VecOtherSpecs,
	x86ExtraScalarSpecs,
	x86ExtraSIMDSpecs,
	x86M2FMACVTSpecs,
	x86M2VecExtSpecs,
	x86M3TailSpecs,
)

func x86ExpandLanes(prefix string, base asm.OpSpec, lanes ...asm.WidthVariant) []asm.OpSpec {
	out := make([]asm.OpSpec, len(lanes))
	for i, v := range lanes {
		s := base
		s.Op = asm.Op(prefix + v.Suffix)
		s.LaneBits = uint8(v.Width)
		out[i] = s
	}
	return out
}

var (
	x86LaneBWDQ  = []asm.WidthVariant{{Suffix: "B", Width: 8}, {Suffix: "W", Width: 16}, {Suffix: "D", Width: 32}, {Suffix: "Q", Width: 64}}
	x86LaneBWLDQ = []asm.WidthVariant{{Suffix: "B", Width: 8}, {Suffix: "W", Width: 16}, {Suffix: "D", Width: 32}, {Suffix: "L", Width: 32}, {Suffix: "Q", Width: 64}}
	x86LaneBW    = []asm.WidthVariant{{Suffix: "B", Width: 8}, {Suffix: "W", Width: 16}}
	x86LaneBWD   = []asm.WidthVariant{{Suffix: "B", Width: 8}, {Suffix: "W", Width: 16}, {Suffix: "D", Width: 32}}
	x86LaneDQ    = []asm.WidthVariant{{Suffix: "D", Width: 32}, {Suffix: "Q", Width: 64}}
	x86LanePSPD  = []asm.WidthVariant{{Suffix: "PS", Width: 32}, {Suffix: "PD", Width: 64}}
)

var x86ScalarSpecs = asm.MergeOpSpecs(
	asm.ExpandWidths("CMP", asm.OpSpec{Family: asm.FamilyCompare, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite}, x86WidthBWLQ...),
	asm.ExpandWidths("TEST", asm.OpSpec{Family: asm.FamilyCompare, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite}, x86WidthBWLQ...),
	[]asm.OpSpec{
		{Op: "MOVB", Family: asm.FamilyMove, Width: 8, Effect: asm.EffectWriteOnly},
		{Op: "MOVW", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectWriteOnly},
		{Op: "MOVL", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper},
		{Op: "MOVQ", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly},
		{Op: "MOVBLZX", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper},
		{Op: "MOVBQZX", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly},
		{Op: "MOVWLZX", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper},
		{Op: "MOVWQZX", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly},
		{Op: "MOVLQZX", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly},
		{Op: "MOVWQSX", Family: asm.FamilyMove, Width: 64, Signed: true, Effect: asm.EffectWriteOnly},
		{Op: "MOVLQSX", Family: asm.FamilyMove, Width: 64, Signed: true, Effect: asm.EffectWriteOnly},
		{Op: "LEAL", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper},
		{Op: "LEAQ", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly},
	},
)

var x86BranchAndSystemSpecs = []asm.OpSpec{
	{Op: "CALL", Family: asm.FamilyBranch, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX, Flags: asm.FlagsClobber},
	{Op: "JMP", Family: asm.FamilyBranch, Effect: asm.EffectReadOnly},
	{Op: "RET", Family: asm.FamilyBranch, Effect: asm.EffectReadOnly},
	{Op: "SYSCALL", Family: asm.FamilySyscall, Width: 64, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX | asm.ImplicitCX, Flags: asm.FlagsClobber},
	{Op: "INT", Family: asm.FamilySyscall, Width: 32, Effect: asm.EffectImplicit, Flags: asm.FlagsClobber},
	{Op: "CPUID", Family: asm.FamilySystem, Width: 32, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitBX | asm.ImplicitCX | asm.ImplicitDX},
	{Op: "XGETBV", Family: asm.FamilySystem, Width: 32, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitCX | asm.ImplicitDX},
	{Op: "RDTSC", Family: asm.FamilySystem, Width: 32, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX},
	{Op: "RDTSCP", Family: asm.FamilySystem, Width: 32, Effect: asm.EffectImplicit, Implicit: asm.ImplicitAX | asm.ImplicitDX | asm.ImplicitCX},
	{Op: "NOP", Family: asm.FamilyNOP, Effect: asm.EffectNone},
	{Op: "VZEROUPPER", Family: asm.FamilyNOP, Effect: asm.EffectNone},
	{Op: "VZEROALL", Family: asm.FamilyNOP, Effect: asm.EffectImplicit},
}

// x86VecBinOpSpecs declaratively defines packed SIMD binary operations lowered
// across XMM (128-bit), YMM (256-bit), and ZMM (512-bit) by lowerDeclarativeVecBinOp.
var x86VecBinOpSpecs = asm.MergeOpSpecs(
	// Legacy 2-op SSE2 packed int/FP
	x86ExpandLanes("PADD", asm.OpSpec{Family: asm.FamilyVecBinOp, Effect: asm.EffectReadWrite, LLVMOp: "add"}, x86LaneBWLDQ...),
	x86ExpandLanes("PSUB", asm.OpSpec{Family: asm.FamilyVecBinOp, Effect: asm.EffectReadWrite, LLVMOp: "sub"}, x86LaneBWLDQ...),
	x86ExpandLanes("PADDS", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "sadd.sat"}, x86LaneBW...),
	x86ExpandLanes("PADDUS", asm.OpSpec{Family: asm.FamilyVecBinOp, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "uadd.sat"}, x86LaneBW...),
	x86ExpandLanes("PSUBS", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "ssub.sat"}, x86LaneBW...),
	x86ExpandLanes("PSUBUS", asm.OpSpec{Family: asm.FamilyVecBinOp, Saturating: true, Effect: asm.EffectReadWrite, LLVMOp: "usub.sat"}, x86LaneBW...),
	x86ExpandLanes("PSIGN", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "psign"}, x86LaneBWD...),
	x86ExpandLanes("PCMPEQ", asm.OpSpec{Family: asm.FamilyVecBinOp, Effect: asm.EffectReadWrite, LLVMOp: "cmpeq"}, x86LaneBWLDQ...),
	x86ExpandLanes("PCMPGT", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "cmpgt"}, x86LaneBWLDQ...),
	x86ExpandLanes("PAVG", asm.OpSpec{Family: asm.FamilyVecBinOp, Effect: asm.EffectReadWrite, LLVMOp: "pavg"}, x86LaneBW...),
	x86ExpandLanes("ADD", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fadd"}, x86LanePSPD...),
	x86ExpandLanes("SUB", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fsub"}, x86LanePSPD...),
	x86ExpandLanes("MUL", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fmul"}, x86LanePSPD...),
	x86ExpandLanes("DIV", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fdiv"}, x86LanePSPD...),
	x86ExpandLanes("MIN", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fmin"}, x86LanePSPD...),
	x86ExpandLanes("MAX", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, Effect: asm.EffectReadWrite, LLVMOp: "fmax"}, x86LanePSPD...),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "and"}, "PAND", "ANDPS", "ANDPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "andn"}, "PANDN", "ANDNPS"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "or"}, "POR", "ORPS", "ORPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "xor"}, "PXOR", "XORPS", "XORPD"),
	// VEX/EVEX 3-op packed int/FP
	x86ExpandLanes("VPADD", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "add", ArchFeature: "+avx2"}, x86LaneBWDQ...),
	x86ExpandLanes("VPSUB", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "sub", ArchFeature: "+avx2"}, x86LaneBWDQ...),
	x86ExpandLanes("VPADDS", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "sadd.sat", ArchFeature: "+avx2"}, x86LaneBW...),
	x86ExpandLanes("VPADDUS", asm.OpSpec{Family: asm.FamilyVecBinOp, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "uadd.sat", ArchFeature: "+avx2"}, x86LaneBW...),
	x86ExpandLanes("VPSUBS", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "ssub.sat", ArchFeature: "+avx2"}, x86LaneBW...),
	x86ExpandLanes("VPSUBUS", asm.OpSpec{Family: asm.FamilyVecBinOp, Saturating: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "usub.sat", ArchFeature: "+avx2"}, x86LaneBW...),
	x86ExpandLanes("VPSIGN", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "psign", ArchFeature: "+avx2"}, x86LaneBWD...),
	x86ExpandLanes("VPCMPEQ", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cmpeq", ArchFeature: "+avx2"}, x86LaneBWDQ...),
	x86ExpandLanes("VPCMPGT", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "cmpgt", ArchFeature: "+avx2"}, x86LaneBWDQ...),
	x86ExpandLanes("VPAVG", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pavg", ArchFeature: "+avx2"}, x86LaneBW...),
	x86ExpandLanes("VPMINU", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "umin", ArchFeature: "+avx2"}, x86LaneBWD...),
	x86ExpandLanes("VPMAXU", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "umax", ArchFeature: "+avx2"}, x86LaneBWD...),
	x86ExpandLanes("VPMINS", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "smin", ArchFeature: "+avx2"}, x86LaneBWD...),
	x86ExpandLanes("VPMAXS", asm.OpSpec{Family: asm.FamilyVecBinOp, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "smax", ArchFeature: "+avx2"}, x86LaneBWD...),
	x86ExpandLanes("VPAND", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "and", ArchFeature: "+avx512f"}, x86LaneDQ...),
	x86ExpandLanes("VPOR", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "or", ArchFeature: "+avx512f"}, x86LaneDQ...),
	x86ExpandLanes("VPXOR", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "xor", ArchFeature: "+avx512f"}, x86LaneDQ...),
	x86ExpandLanes("VPANDN", asm.OpSpec{Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "andn", ArchFeature: "+avx512f"}, x86LaneDQ...),
	x86ExpandLanes("VADD", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fadd", ArchFeature: "+avx"}, x86LanePSPD...),
	x86ExpandLanes("VSUB", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fsub", ArchFeature: "+avx"}, x86LanePSPD...),
	x86ExpandLanes("VMUL", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fmul", ArchFeature: "+avx"}, x86LanePSPD...),
	x86ExpandLanes("VDIV", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fdiv", ArchFeature: "+avx"}, x86LanePSPD...),
	x86ExpandLanes("VMIN", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fmin", ArchFeature: "+avx"}, x86LanePSPD...),
	x86ExpandLanes("VMAX", asm.OpSpec{Family: asm.FamilyVecBinOp, Float: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "fmax", ArchFeature: "+avx"}, x86LanePSPD...),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "and", ArchFeature: "+avx"}, "VPAND", "VANDPS", "VANDPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "andn", ArchFeature: "+avx"}, "VPANDN", "VANDNPS", "VANDNPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "or", ArchFeature: "+avx"}, "VPOR", "VORPS", "VORPD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyVecBinOp, LaneBits: 8, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "xor", ArchFeature: "+avx"}, "VPXOR", "VXORPS", "VXORPD"),
	[]asm.OpSpec{
		{Op: "PMULLW", Family: asm.FamilyVecBinOp, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "mul"},
		{Op: "PMULLD", Family: asm.FamilyVecBinOp, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "mul", ArchFeature: "+sse4.1"},
		{Op: "VPMULLW", Family: asm.FamilyVecBinOp, LaneBits: 16, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "mul", ArchFeature: "+avx"},
		{Op: "VPMULLD", Family: asm.FamilyVecBinOp, LaneBits: 32, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "mul", ArchFeature: "+avx"},
		{Op: "VPMULLQ", Family: asm.FamilyVecBinOp, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "mul", ArchFeature: "+avx512dq"},
		{Op: "PMULULQ", Family: asm.FamilyVecBinOp, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "pmuludq", ArchFeature: "+sse2"},
		{Op: "PMULUDQ", Family: asm.FamilyVecBinOp, LaneBits: 64, Effect: asm.EffectReadWrite, LLVMOp: "pmuludq", ArchFeature: "+sse2"},
		{Op: "VPMULUDQ", Family: asm.FamilyVecBinOp, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmuludq", ArchFeature: "+avx2"},
		{Op: "PMULDQ", Family: asm.FamilyVecBinOp, LaneBits: 64, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "pmuldq", ArchFeature: "+sse4.1"},
		{Op: "VPMULDQ", Family: asm.FamilyVecBinOp, LaneBits: 64, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmuldq", ArchFeature: "+avx2"},
		{Op: "PMULHW", Family: asm.FamilyVecBinOp, LaneBits: 16, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "pmulhw", ArchFeature: "+sse2"},
		{Op: "VPMULHW", Family: asm.FamilyVecBinOp, LaneBits: 16, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmulhw", ArchFeature: "+avx2"},
		{Op: "PMULHUW", Family: asm.FamilyVecBinOp, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "pmulhuw", ArchFeature: "+sse2"},
		{Op: "VPMULHUW", Family: asm.FamilyVecBinOp, LaneBits: 16, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "pmulhuw", ArchFeature: "+avx2"},
		{Op: "PMINUB", Family: asm.FamilyVecBinOp, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "umin"},
		{Op: "PMAXUB", Family: asm.FamilyVecBinOp, LaneBits: 8, Effect: asm.EffectReadWrite, LLVMOp: "umax"},
		{Op: "PMINSB", Family: asm.FamilyVecBinOp, LaneBits: 8, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "smin", ArchFeature: "+sse4.1"},
		{Op: "PMAXSB", Family: asm.FamilyVecBinOp, LaneBits: 8, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "smax", ArchFeature: "+sse4.1"},
		{Op: "PMINSW", Family: asm.FamilyVecBinOp, LaneBits: 16, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "smin"},
		{Op: "PMAXSW", Family: asm.FamilyVecBinOp, LaneBits: 16, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "smax"},
		{Op: "PMINUW", Family: asm.FamilyVecBinOp, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "umin", ArchFeature: "+sse4.1"},
		{Op: "PMAXUW", Family: asm.FamilyVecBinOp, LaneBits: 16, Effect: asm.EffectReadWrite, LLVMOp: "umax", ArchFeature: "+sse4.1"},
		{Op: "PMINSD", Family: asm.FamilyVecBinOp, LaneBits: 32, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "smin", ArchFeature: "+sse4.1"},
		{Op: "PMAXSD", Family: asm.FamilyVecBinOp, LaneBits: 32, Signed: true, Effect: asm.EffectReadWrite, LLVMOp: "smax", ArchFeature: "+sse4.1"},
		{Op: "PMINUD", Family: asm.FamilyVecBinOp, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "umin", ArchFeature: "+sse4.1"},
		{Op: "PMAXUD", Family: asm.FamilyVecBinOp, LaneBits: 32, Effect: asm.EffectReadWrite, LLVMOp: "umax", ArchFeature: "+sse4.1"},
		{Op: "VPMINSQ", Family: asm.FamilyVecBinOp, LaneBits: 64, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "smin", ArchFeature: "+avx512f"},
		{Op: "VPMAXSQ", Family: asm.FamilyVecBinOp, LaneBits: 64, Signed: true, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "smax", ArchFeature: "+avx512f"},
		{Op: "VPMINUQ", Family: asm.FamilyVecBinOp, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "umin", ArchFeature: "+avx512f"},
		{Op: "VPMAXUQ", Family: asm.FamilyVecBinOp, LaneBits: 64, ThreeOp: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "umax", ArchFeature: "+avx512f"},
	},
)

var x86VecOtherSpecs = asm.MergeOpSpecs(
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Width: 128, Effect: asm.EffectWriteOnly}, "MOVDQU", "MOVDQA"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyMove, Effect: asm.EffectWriteZeroUpper}, "VMOVQ", "VMOVD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyCrypto, Width: 32, Effect: asm.EffectReadWrite, ArchFeature: "+sse4.2"}, "CRC32B", "CRC32W", "CRC32L"),
	[]asm.OpSpec{{Op: "CRC32Q", Family: asm.FamilyCrypto, Width: 64, Effect: asm.EffectReadWrite, ArchFeature: "+sse4.2"}},
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly}, "PREFETCHT0", "PREFETCHT1", "PREFETCHT2", "PREFETCHNTA", "PREFETCHW"),
)

// x86CastVec emits a bitcast only when fromTy != toTy.
func (c *amd64Ctx) x86CastVec(val, fromTy, toTy string) string {
	if fromTy == toTy {
		return val
	}
	return asm.NewIREmitter(c.b, c.newTmp).Bitcast(fromTy, val, toTy)
}

// x86FinishMaskedVec applies optional EVEX K-masking, bitcasts back to byteVecTy, and stores into dstReg.
func (c *amd64Ctx) x86FinishMaskedVec(vi x86VecInfo, dstReg, kreg asm.Reg, hasMask, zeroMask bool, lanes int, vecTy, res string) error {
	if hasMask {
		oldRaw, err := vi.loadReg(dstReg)
		if err != nil {
			return err
		}
		res, err = c.x86ApplyMask(kreg, zeroMask, lanes, vecTy, res, c.x86CastVec(oldRaw, vi.byteVecTy, vecTy))
		if err != nil {
			return err
		}
	}
	return vi.storeVec(dstReg, c.x86CastVec(res, vecTy, vi.byteVecTy))
}

// x86Per128Chunk applies fn independently to each 128-bit (<16 x i8>) lane of vecs and merges results.
func (c *amd64Ctx) x86Per128Chunk(vi x86VecInfo, vecs []string, fn func([]string) string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	chunks := vi.totalBits / 128
	parts := make([]string, chunks)
	slice := make([]string, len(vecs))
	for ch := 0; ch < chunks; ch++ {
		if chunks == 1 {
			copy(slice, vecs)
		} else {
			mask := llvmI32RangeMask(ch*16, 16)
			for i, v := range vecs {
				slice[i] = em.Shuffle(vi.byteVecTy, v, "poison", "<16 x i32>", mask)
			}
		}
		parts[ch] = fn(slice)
	}
	switch chunks {
	case 2:
		return em.Shuffle("<16 x i8>", parts[0], parts[1], "<32 x i32>", llvmI32RangeMask(0, 32))
	case 4:
		m0 := em.Shuffle("<16 x i8>", parts[0], parts[1], "<32 x i32>", llvmI32RangeMask(0, 32))
		m1 := em.Shuffle("<16 x i8>", parts[2], parts[3], "<32 x i32>", llvmI32RangeMask(0, 32))
		return em.Shuffle("<32 x i8>", m0, m1, "<64 x i32>", llvmI32RangeMask(0, 64))
	default:
		return parts[0]
	}
}

// lowerDeclarativeVecBinOp lowers any FamilyVecBinOp entry from OpTable across
// 128-bit XMM, 256-bit YMM, and 512-bit ZMM registers (including EVEX K-masked
// and .Z zero-masked forms) using one parameterized LLVM IR template.
func (c *amd64Ctx) lowerDeclarativeVecBinOp(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	rawOp := strings.ToUpper(string(ins.Op))
	zeroMask := strings.Contains(rawOp, ".Z")
	bcst := strings.Contains(rawOp, ".BCST")
	baseOp := op
	if dot := strings.IndexByte(string(baseOp), '.'); dot >= 0 {
		baseOp = asm.Op(string(baseOp)[:dot])
	}
	spec, found := OpTable.Lookup(baseOp)
	if !found || spec.Family != asm.FamilyVecBinOp || spec.LLVMOp == "" {
		return false, false, nil
	}
	args, kreg, hasMask := x86StripEVEXMask(ins.Args)
	wantArgs := 2
	if spec.ThreeOp {
		wantArgs = 3
	}
	if len(args) != wantArgs {
		return true, false, fmt.Errorf("x86 %s expects %d operands: %q", op, wantArgs, ins.Raw)
	}
	dstOp := args[wantArgs-1]
	if dstOp.Kind != asm.OpReg {
		return true, false, fmt.Errorf("x86 %s requires vector register destination: %q", op, ins.Raw)
	}

	kDst := isAMD64KReg(dstOp.Reg) && (spec.LLVMOp == "cmpeq" || spec.LLVMOp == "cmpgt")
	var vi x86VecInfo
	if kDst {
		if len(args) >= 2 && args[1].Kind == asm.OpReg {
			vi, ok = c.x86VecInfoForReg(args[1].Reg)
		}
		if !ok && args[0].Kind == asm.OpReg {
			vi, ok = c.x86VecInfoForReg(args[0].Reg)
		}
	} else {
		vi, ok = c.x86VecInfoForReg(dstOp.Reg)
	}
	if !ok {
		return true, false, fmt.Errorf("x86 %s unsupported destination register %s: %q", op, dstOp.Reg, ins.Raw)
	}

	lhsOp, rhsOp := dstOp, args[0]
	if spec.ThreeOp {
		lhsOp = args[1]
	}

	laneBits := int(spec.LaneBits)
	if laneBits == 0 {
		laneBits = 8
	}
	lanes := vi.totalBits / laneBits
	elemTy := fmt.Sprintf("i%d", laneBits)
	if spec.Float {
		if laneBits == 32 {
			elemTy = "float"
		} else {
			elemTy = "double"
		}
	}
	opVecTy := fmt.Sprintf("<%d x %s>", lanes, elemTy)
	maskVecTy := fmt.Sprintf("<%d x i1>", lanes)

	lhsRaw, err := c.x86LoadVecMasked(vi, lhsOp, false, laneBits, kreg, hasMask)
	if err != nil {
		return true, false, err
	}
	rhsRaw, err := c.x86LoadVecMasked(vi, rhsOp, bcst, laneBits, kreg, hasMask)
	if err != nil {
		return true, false, err
	}
	lhsVal := c.x86CastVec(lhsRaw, vi.byteVecTy, opVecTy)
	rhsVal := c.x86CastVec(rhsRaw, vi.byteVecTy, opVecTy)
	em := asm.NewIREmitter(c.b, c.newTmp)

	var resVal string
	switch spec.LLVMOp {
	case "umin", "umax", "smin", "smax":
		pred := map[string]string{"umin": "ult", "umax": "ugt", "smin": "slt", "smax": "sgt"}[spec.LLVMOp]
		resVal = em.SelectVec(maskVecTy, em.ICmp(pred, opVecTy, lhsVal, rhsVal), opVecTy, lhsVal, rhsVal)
	case "fmin", "fmax":
		pred := "olt"
		if spec.LLVMOp == "fmax" {
			pred = "ogt"
		}
		resVal = em.SelectVec(maskVecTy, em.FCmp(pred, opVecTy, lhsVal, rhsVal), opVecTy, lhsVal, rhsVal)
	case "andn":
		inv := em.Bin("xor", opVecTy, lhsVal, x86IntSplat(lanes, laneBits, -1))
		resVal = em.Bin("and", opVecTy, inv, rhsVal)
	case "sadd.sat", "uadd.sat", "ssub.sat", "usub.sat":
		resVal = em.Call(opVecTy, fmt.Sprintf("@llvm.%s.v%di%d", spec.LLVMOp, lanes, laneBits), fmt.Sprintf("%s %s, %s %s", opVecTy, lhsVal, opVecTy, rhsVal))
	case "psign":
		neg := em.Bin("sub", opVecTy, "zeroinitializer", lhsVal)
		isNeg := em.ICmp("slt", opVecTy, rhsVal, "zeroinitializer")
		isZero := em.ICmp("eq", opVecTy, rhsVal, "zeroinitializer")
		s1 := em.SelectVec(maskVecTy, isNeg, opVecTy, neg, lhsVal)
		resVal = em.SelectVec(maskVecTy, isZero, opVecTy, "zeroinitializer", s1)
	case "cmpeq", "cmpgt":
		pred := "eq"
		if spec.LLVMOp == "cmpgt" {
			pred = "sgt"
		}
		cmp := em.ICmp(pred, opVecTy, lhsVal, rhsVal)
		if kDst {
			kv := em.Bitcast(maskVecTy, cmp, fmt.Sprintf("i%d", lanes))
			if lanes < 64 {
				kv = em.ZExt(fmt.Sprintf("i%d", lanes), kv, "i64")
			}
			if hasMask {
				km, err := c.loadK(kreg)
				if err != nil {
					return true, false, err
				}
				kv = em.Bin("and", "i64", kv, km)
			}
			return true, false, c.storeK(dstOp.Reg, kv)
		}
		resVal = em.SExt(maskVecTy, cmp, opVecTy)
	case "pmuludq", "pmuldq":
		ty32, ext := fmt.Sprintf("<%d x i32>", lanes), "zext"
		if spec.LLVMOp == "pmuldq" {
			ext = "sext"
		}
		le := em.Cast(ext, ty32, em.Trunc(opVecTy, lhsVal, ty32), opVecTy)
		re := em.Cast(ext, ty32, em.Trunc(opVecTy, rhsVal, ty32), opVecTy)
		resVal = em.Bin("mul", opVecTy, le, re)
	case "pmulhw", "pmulhuw":
		wTy, ext := fmt.Sprintf("<%d x i32>", lanes), "zext"
		if spec.LLVMOp == "pmulhw" {
			ext = "sext"
		}
		prod := em.Bin("mul", wTy, em.Cast(ext, opVecTy, lhsVal, wTy), em.Cast(ext, opVecTy, rhsVal, wTy))
		resVal = em.Trunc(wTy, em.Bin("lshr", wTy, prod, x86IntSplat(lanes, 32, 16)), opVecTy)
	case "pavg":
		wBits := laneBits * 2
		wTy := fmt.Sprintf("<%d x i%d>", lanes, wBits)
		sum := em.Bin("add", wTy, em.ZExt(opVecTy, lhsVal, wTy), em.ZExt(opVecTy, rhsVal, wTy))
		sum1 := em.Bin("add", wTy, sum, x86IntSplat(lanes, wBits, 1))
		resVal = em.Trunc(wTy, em.Bin("lshr", wTy, sum1, x86IntSplat(lanes, wBits, 1)), opVecTy)
	default:
		resVal = em.Bin(spec.LLVMOp, opVecTy, lhsVal, rhsVal)
	}

	return true, false, c.x86FinishMaskedVec(vi, dstOp.Reg, kreg, hasMask, zeroMask, lanes, opVecTy, resVal)
}

func isAMD64XReg(r asm.Reg) bool { _, ok := amd64ParseXReg(r); return ok }
func isAMD64YReg(r asm.Reg) bool { _, ok := amd64ParseYReg(r); return ok }

// x86CondSuffixes lists every Plan 9 condition suffix recognized by x86CondValue
// for parameterized SET<cc> and CMOV{W,L,Q}<cc> instructions.
var x86CondSuffixes = []string{
	"EQ", "E", "Z",
	"NE", "NZ",
	"LT", "L", "NGE",
	"GE", "NL",
	"LE", "NG",
	"GT", "G", "NLE",
	"CS", "LO", "B", "C", "NAE",
	"CC", "HS", "AE", "NC", "NB",
	"LS", "BE", "NA",
	"HI", "A", "NBE",
	"MI", "S",
	"PL", "NS",
	"OS", "O",
	"OC", "NO",
	"PS", "P", "PE",
	"PC", "NP", "PO",
}

// DeclarativeOpNames returns all opcodes registered in x86 declarative tables
// and parameterized scalar condition dispatchers (SET<cc>, CMOV{W,L,Q}<cc>).
func DeclarativeOpNames() []string {
	ops := OpTable.SupportedOps()
	seen := make(map[string]struct{}, len(ops)+len(x86CondSuffixes)*4+len(x87TranscendentalSpecs))
	for _, op := range ops {
		seen[strings.ToUpper(string(op))] = struct{}{}
	}
	for _, cc := range x86CondSuffixes {
		seen["SET"+cc] = struct{}{}
		seen["CMOVW"+cc] = struct{}{}
		seen["CMOVL"+cc] = struct{}{}
		seen["CMOVQ"+cc] = struct{}{}
	}
	for op := range x87TranscendentalSpecs {
		seen[strings.ToUpper(string(op))] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for op := range seen {
		out = append(out, op)
	}
	sort.Strings(out)
	return out
}

// AllOpSpecs returns all declarative OpSpecs across every x86 lowering table.
func AllOpSpecs() []asm.OpSpec {
	return asm.CollectOpSpecs(OpTable, x86ExtraScalarTable, x86ExtraSIMDTable, x86M2FMACVTTable, x86M2VecExtTable, x86M3TailTable)
}
