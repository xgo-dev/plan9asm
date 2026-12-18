package arm64

import (
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// OpTable is the declarative AArch64 instruction specification table, mirroring
// Go's cmd/internal/obj/arm64 optab for LLVM IR lowering and ABI0 analysis.
var OpTable = asm.NewOpTable(
	arm64ScalarSpecs,
	arm64BranchAtomicSpecs,
	arm64LSEOpSpecs(),
	arm64SIMDAndCryptoSpecs,
	arm64ExtraScalarSpecs,
	arm64DeclarativeFPSpecs,
	arm64NEONSpecs,
	arm64SVESpecs,
	sveIntOpSpecs(),
	sveLaneOpSpecs(),
	sveReduceOpSpecs(),
	sveFPOpSpecs(),
	sveExtendedOpSpecs(),
	arm64M5ExtSpecs,
	arm64M6Specs,
)

var arm64ScalarSpecs = []asm.OpSpec{
	{Op: "MOVD", Family: asm.FamilyMove, Width: 64, Effect: asm.EffectWriteOnly},
	{Op: "MOVW", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper},
	{Op: "MOVWU", Family: asm.FamilyMove, Width: 32, Effect: asm.EffectWriteZeroUpper},
	{Op: "MOVH", Family: asm.FamilyMove, Width: 16, Signed: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVHU", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectWriteZeroUpper},
	{Op: "MOVB", Family: asm.FamilyMove, Width: 8, Signed: true, Effect: asm.EffectWriteOnly},
	{Op: "MOVBU", Family: asm.FamilyMove, Width: 8, Effect: asm.EffectWriteZeroUpper},
	{Op: "LDP", Family: asm.FamilyMove, Width: 128, Effect: asm.EffectWriteOnly},
	{Op: "STP", Family: asm.FamilyMove, Width: 128, Effect: asm.EffectReadOnly},
	{Op: "CSEL", Family: asm.FamilyCMov, Width: 64, Effect: asm.EffectWriteOnly, Flags: asm.FlagsRead},
	{Op: "CSET", Family: asm.FamilyCMov, Width: 64, Effect: asm.EffectWriteOnly, Flags: asm.FlagsRead},
}

var arm64BranchAtomicSpecs = asm.MergeOpSpecs(
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyBranch, Effect: asm.EffectReadOnly}, "B", "CBZ", "CBNZ", "TBZ", "TBNZ", "RET"),
	[]asm.OpSpec{
		{Op: "BL", Family: asm.FamilyBranch, Effect: asm.EffectImplicit, Flags: asm.FlagsClobber},
		{Op: "SVC", Family: asm.FamilySyscall, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite},
		{Op: "SB", Family: asm.FamilySystem, Effect: asm.EffectNone},
		{Op: "MRS", Family: asm.FamilySystem, Width: 64, Effect: asm.EffectWriteOnly},
		{Op: "LDAR", Family: asm.FamilyAtomic, Width: 64, Effect: asm.EffectWriteOnly},
		{Op: "STLR", Family: asm.FamilyAtomic, Width: 64, Effect: asm.EffectReadOnly},
		{Op: "CASALD", Family: asm.FamilyAtomic, Width: 64, Effect: asm.EffectReadWrite, ArchFeature: "+lse"},
		{Op: "LDADDALD", Family: asm.FamilyAtomic, Width: 64, Effect: asm.EffectWriteOnly, ArchFeature: "+lse"},
		{Op: "SWPALD", Family: asm.FamilyAtomic, Width: 64, Effect: asm.EffectWriteOnly, ArchFeature: "+lse"},
	},
)

var arm64SIMDAndCryptoSpecs = asm.MergeOpSpecs(
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyCrypto, Width: 128, Effect: asm.EffectReadWrite, ArchFeature: "+aes"}, "AESE", "AESD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyCrypto, Width: 128, Effect: asm.EffectWriteOnly, ArchFeature: "+aes"}, "AESMC", "AESIMC"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyCrypto, Width: 32, Effect: asm.EffectReadWrite, ArchFeature: "+crc"}, "CRC32B", "CRC32H", "CRC32W", "CRC32CB", "CRC32CH", "CRC32CW"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyCrypto, Width: 64, Effect: asm.EffectReadWrite, ArchFeature: "+crc"}, "CRC32X", "CRC32CX"),
	[]asm.OpSpec{
		{Op: "VADD", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "add"},
		{Op: "VSUB", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sub"},
		{Op: "VEOR", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "xor"},
		{Op: "VAND", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "and"},
		{Op: "VORR", Family: asm.FamilyVecBinOp, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "or"},
	},
)

// DeclarativeOpNames returns all opcodes registered in arm64 OpTable.
func DeclarativeOpNames() []string {
	ops := OpTable.SupportedOps()
	out := make([]string, len(ops))
	for i, op := range ops {
		out[i] = strings.ToUpper(string(op))
	}
	return out
}

// AllOpSpecs returns all declarative OpSpecs across every arm64 lowering table.
func AllOpSpecs() []asm.OpSpec {
	return asm.CollectOpSpecs(OpTable, arm64ExtraScalarTable, arm64FPTable, arm64NEONTable, arm64M5ExtTable, arm64M6Table, arm64SVETable)
}
