package asm

import (
	"sort"
	"strings"
)

// OpFamily classifies an instruction's lowering template, analogous to
// Go cmd/internal/obj's optab classes and LLVM MCInstrDesc, targeting LLVM IR
// emission and static ABI0 analysis.
type OpFamily uint16

const (
	FamilyUnknown OpFamily = iota
	FamilyNOP
	FamilyMove
	FamilyALU        // scalar integer add/sub/and/or/xor/neg/not
	FamilyShift      // scalar shift/rotate
	FamilyMulDiv     // scalar mul/imul/div/idiv
	FamilyBit        // bsf/bsr/tzcnt/lzcnt/popcnt/bswap/bt/bmi
	FamilyCMov       // conditional move / setcc / csel
	FamilyCompare    // cmp/test/comi/fcmp
	FamilyBranch     // jmp/jcc/call/ret
	FamilyFP         // scalar floating-point arithmetic/convert/sqrt
	FamilyVecBinOp   // packed SIMD binary op (add/sub/mul/and/or/xor/min/max/avg/cmp)
	FamilyVecUnary   // packed SIMD unary op (abs/sqrt/not/neg/broadcast/convert)
	FamilyVecShift   // packed SIMD shift (logical/arithmetic/byte/variable)
	FamilyVecShuffle // packed SIMD shuffle/permute/unpack/blend/align/insert/extract
	FamilyVecFMA     // fused multiply-add (FMA3/NEON FMLA)
	FamilyCrypto     // AES/SHA/CLMUL/CRC32
	FamilyAtomic     // lock/cmpxchg/ldxr/stxr/lse atomics
	FamilyString     // movs/stos/scas/cmps
	FamilyX87        // legacy x87 FPU
	FamilySyscall    // syscall/svc/swi
	FamilySystem     // cpuid/xgetbv/rdtsc/mrs/msr/fence/hints
	FamilyMask       // AVX-512 K-mask / SVE predicate operations
)

// RegEffect describes how an instruction reads and writes its destination operand
// for ABI0 result initialization and liveness analysis.
type RegEffect uint8

const (
	EffectNone           RegEffect = iota
	EffectWriteOnly                // overwrites destination without reading it (MOV, V-3op, LOAD)
	EffectReadWrite                // reads destination and writes result back (2-op ADD/SUB/PADDD/MUL)
	EffectReadOnly                 // reads operands only, updates flags or memory (CMP, TEST, STORE)
	EffectWriteZeroUpper           // overwrites low lanes and zeroes upper vector/register lanes
	EffectPreserveUpper            // writes low lanes while preserving upper vector/register lanes
	EffectImplicit                 // touches architecture-specific implicit regs (MUL/DIV/CMPXCHG/CPUID/SYSCALL)
)

// FlagEffect describes how an instruction interacts with architectural condition flags.
type FlagEffect uint8

const (
	FlagsNone      FlagEffect = iota
	FlagsWrite                // defines condition flags
	FlagsRead                 // consumes condition flags
	FlagsReadWrite            // both reads and updates flags
	FlagsClobber              // leaves flags undefined
)

// RegMask records implicit architectural register/state dependencies for an
// instruction descriptor so analyzers and lowerers share one source of truth.
type RegMask uint16

const (
	ImplicitNone RegMask = 0
	ImplicitAX   RegMask = 1 << iota
	ImplicitDX
	ImplicitCX
	ImplicitBX
	ImplicitSI
	ImplicitDI
	ImplicitSP
	ImplicitFlags
	ImplicitMem
	ImplicitX0
	ImplicitLR
)

// FormMask describes accepted operand-shape properties for an instruction.
type FormMask uint16

const (
	FormAny FormMask = 0
	Form0Op FormMask = 1 << iota
	Form1Op
	Form2Op
	Form3Op
	Form4Op
	FormRegMem
	FormImm
	FormCond
	FormMaskK // accepts optional EVEX K mask operand
	FormPair  // accepts register pair operand (R1, R2)
)

// OpSpec is a single declarative instruction descriptor (modeled after Go's
// cmd/internal/obj optab and LLVM MCInstrDesc, adapted for LLVM IR lowering
// and ABI0 checking).
//
// Storing ISA knowledge as compact static OpSpec tables keeps SSA instruction
// counts near zero (rodata globals) while driving opcode discovery, ABI0 effect
// analysis, and parameterized LLVM IR lowering without per-instruction files.
type OpSpec struct {
	Op          Op
	Family      OpFamily
	SubOp       uint16     // family-specific semantic selector (atomic op, cond, rounding, etc.)
	Width       uint16     // destination/operation bit width (8, 16, 32, 64, 128, 256, 512; 0 = inferred)
	SrcWidth    uint16     // source operand bit width when different from Width (extends/converts)
	LaneBits    uint8      // SIMD lane width in bits (8, 16, 32, 64; 0 = scalar)
	Signed      bool       // signed integer semantics where applicable
	Float       bool       // floating-point semantics
	Saturating  bool       // saturating arithmetic semantics
	ThreeOp     bool       // non-destructive 3-operand form (VEX/EVEX/ARM64)
	Effect      RegEffect  // destination read/write behavior for ABI0 tracking
	Flags       FlagEffect // condition-flag interaction
	Implicit    RegMask    // implicit register/memory dependencies
	Forms       FormMask   // supported operand form flags
	LLVMOp      string     // LLVM IR opcode ("add", "fadd", ...), semantic key, or intrinsic name
	InlineAsm   string     // optional hardware inline-asm template for System/Hint/Barrier ops
	Constraints string     // optional LLVM inline-asm constraints (defaults to "~{memory}")
	ArchFeature string     // optional LLVM target feature attribute ("+avx2", "+aes", "+crc")
}

// OpTable indexes declarative OpSpecs for an architecture backend.
type OpTable struct {
	specs map[Op]OpSpec
}

// NewOpTable constructs an immutable lookup table from one or more spec slices.
func NewOpTable(groups ...[]OpSpec) *OpTable {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	m := make(map[Op]OpSpec, total)
	for _, g := range groups {
		for _, s := range g {
			m[Op(strings.ToUpper(string(s.Op)))] = s
		}
	}
	return &OpTable{specs: m}
}

// Lookup returns the OpSpec for op (case-insensitive).
func (t *OpTable) Lookup(op Op) (OpSpec, bool) {
	if t == nil {
		return OpSpec{}, false
	}
	s, ok := t.specs[Op(strings.ToUpper(string(op)))]
	return s, ok
}

// SupportedOps returns all registered opcodes in deterministic sorted order.
func (t *OpTable) SupportedOps() []Op {
	if t == nil {
		return nil
	}
	out := make([]Op, 0, len(t.specs))
	for op := range t.specs {
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Len returns the number of registered opcodes.
func (t *OpTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.specs)
}

// ArchFeature returns the LLVM target feature string recorded on op's OpSpec,
// or "" if op is not registered or has no feature requirement.
func (t *OpTable) ArchFeature(op Op) string {
	if s, ok := t.Lookup(op); ok {
		return s.ArchFeature
	}
	return ""
}

// ExpandOps clones base once for each opcode name in ops.
func ExpandOps(base OpSpec, ops ...Op) []OpSpec {
	out := make([]OpSpec, len(ops))
	for i, op := range ops {
		s := base
		s.Op = op
		out[i] = s
	}
	return out
}

// WidthVariant defines a suffix + width override for ExpandWidths.
type WidthVariant struct {
	Suffix string
	Width  uint16
}

// ExpandWidths builds one OpSpec per (prefix+suffix, width) variant from base.
func ExpandWidths(prefix string, base OpSpec, variants ...WidthVariant) []OpSpec {
	out := make([]OpSpec, len(variants))
	for i, v := range variants {
		s := base
		s.Op = Op(prefix + v.Suffix)
		s.Width = v.Width
		out[i] = s
	}
	return out
}

// MergeOpSpecs flattens multiple OpSpec slices into one slice.
func MergeOpSpecs(groups ...[]OpSpec) []OpSpec {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	out := make([]OpSpec, 0, total)
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// CollectOpSpecs returns the deduplicated union of all OpSpecs across tables,
// sorted deterministically by uppercase opcode name. The first table's spec
// wins when a mnemonic appears in more than one table.
func CollectOpSpecs(tables ...*OpTable) []OpSpec {
	seen := make(map[Op]OpSpec)
	for _, tbl := range tables {
		if tbl == nil {
			continue
		}
		for op, spec := range tbl.specs {
			if _, ok := seen[op]; !ok {
				spec.Op = op
				seen[op] = spec
			}
		}
	}
	ops := make([]Op, 0, len(seen))
	for op := range seen {
		ops = append(ops, op)
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i] < ops[j] })
	out := make([]OpSpec, len(ops))
	for i, op := range ops {
		out[i] = seen[op]
	}
	return out
}
