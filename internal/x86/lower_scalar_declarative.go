package x86

import (
	"fmt"
	"math/bits"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

var x86WidthBWLQ = []asm.WidthVariant{
	{Suffix: "B", Width: 8}, {Suffix: "W", Width: 16}, {Suffix: "L", Width: 32}, {Suffix: "Q", Width: 64},
}
var x86WidthWLQ = []asm.WidthVariant{
	{Suffix: "W", Width: 16}, {Suffix: "L", Width: 32}, {Suffix: "Q", Width: 64},
}
var x86WidthLQ = []asm.WidthVariant{
	{Suffix: "L", Width: 32}, {Suffix: "Q", Width: 64},
}

func x86ExpandWriteZeroUpper(stem string, base asm.OpSpec, variants ...asm.WidthVariant) []asm.OpSpec {
	specs := asm.ExpandWidths(stem, base, variants...)
	for i := range specs {
		if specs[i].Width == 32 && specs[i].Effect == asm.EffectWriteOnly {
			specs[i].Effect = asm.EffectWriteZeroUpper
		}
	}
	return specs
}

func x86InlineSysSpecs(ops ...string) []asm.OpSpec {
	out := make([]asm.OpSpec, 0, len(ops))
	for _, op := range ops {
		out = append(out, asm.OpSpec{Op: asm.Op(op), Family: asm.FamilySystem, InlineAsm: strings.ToLower(op)})
	}
	return out
}

var x86ExtraScalarSpecs = asm.MergeOpSpecs(
	asm.ExpandWidths("ADD", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "add"}, x86WidthBWLQ...),
	asm.ExpandWidths("SUB", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "sub"}, x86WidthBWLQ...),
	asm.ExpandWidths("XOR", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "xor"}, x86WidthBWLQ...),
	asm.ExpandWidths("AND", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "and"}, x86WidthBWLQ...),
	asm.ExpandWidths("OR", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "or"}, x86WidthBWLQ...),
	asm.ExpandWidths("ADC", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsReadWrite, LLVMOp: "adc"}, x86WidthBWLQ...),
	asm.ExpandWidths("SBB", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsReadWrite, LLVMOp: "sbb"}, x86WidthBWLQ...),
	asm.ExpandWidths("INC", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "inc"}, x86WidthBWLQ...),
	asm.ExpandWidths("DEC", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "dec"}, x86WidthBWLQ...),
	asm.ExpandWidths("NEG", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "neg"}, x86WidthBWLQ...),
	asm.ExpandWidths("NOT", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, LLVMOp: "not"}, x86WidthBWLQ...),
	asm.ExpandWidths("ADCX", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsReadWrite, LLVMOp: "adcx", ArchFeature: "+adx"}, x86WidthLQ...),
	asm.ExpandWidths("ADOX", asm.OpSpec{Family: asm.FamilyALU, Effect: asm.EffectReadWrite, Flags: asm.FlagsReadWrite, LLVMOp: "adox", ArchFeature: "+adx"}, x86WidthLQ...),
	asm.ExpandWidths("SHL", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "shl"}, x86WidthBWLQ...),
	asm.ExpandWidths("SAL", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "shl"}, x86WidthBWLQ...),
	asm.ExpandWidths("SHR", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "lshr"}, x86WidthBWLQ...),
	asm.ExpandWidths("SAR", asm.OpSpec{Family: asm.FamilyShift, Signed: true, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "ashr"}, x86WidthBWLQ...),
	asm.ExpandWidths("ROL", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "rol"}, x86WidthBWLQ...),
	asm.ExpandWidths("ROR", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "ror"}, x86WidthBWLQ...),
	asm.ExpandWidths("RCL", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsReadWrite, LLVMOp: "rcl"}, x86WidthBWLQ...),
	asm.ExpandWidths("RCR", asm.OpSpec{Family: asm.FamilyShift, Effect: asm.EffectReadWrite, Flags: asm.FlagsReadWrite, LLVMOp: "rcr"}, x86WidthBWLQ...),
	asm.ExpandWidths("IMUL", asm.OpSpec{Family: asm.FamilyMulDiv, Signed: true, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "imul"}, x86WidthWLQ...),
	asm.ExpandWidths("IMUL3", asm.OpSpec{Family: asm.FamilyMulDiv, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "imul3"}, x86WidthWLQ...),
	asm.ExpandWidths("MUL", asm.OpSpec{Family: asm.FamilyMulDiv, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite, Implicit: asm.ImplicitAX | asm.ImplicitDX, LLVMOp: "mul"}, x86WidthWLQ...),
	asm.ExpandWidths("DIV", asm.OpSpec{Family: asm.FamilyMulDiv, Effect: asm.EffectImplicit, Flags: asm.FlagsClobber, Implicit: asm.ImplicitAX | asm.ImplicitDX, LLVMOp: "div"}, x86WidthWLQ...),
	asm.ExpandWidths("IDIV", asm.OpSpec{Family: asm.FamilyMulDiv, Signed: true, Effect: asm.EffectImplicit, Flags: asm.FlagsClobber, Implicit: asm.ImplicitAX | asm.ImplicitDX, LLVMOp: "idiv"}, x86WidthWLQ...),
	asm.ExpandWidths("BT", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "bt"}, x86WidthWLQ...),
	asm.ExpandWidths("BTS", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "bts"}, x86WidthWLQ...),
	asm.ExpandWidths("BTR", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "btr"}, x86WidthWLQ...),
	asm.ExpandWidths("BTC", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "btc"}, x86WidthWLQ...),
	asm.ExpandWidths("BSF", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "bsf"}, x86WidthWLQ...),
	asm.ExpandWidths("BSR", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "bsr"}, x86WidthWLQ...),
	asm.ExpandWidths("BSWAP", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectReadWrite, LLVMOp: "bswap"}, x86WidthLQ...),
	asm.ExpandWidths("TZCNT", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "tzcnt", ArchFeature: "+bmi"}, x86WidthWLQ...),
	asm.ExpandWidths("LZCNT", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "lzcnt", ArchFeature: "+lzcnt"}, x86WidthWLQ...),
	asm.ExpandWidths("POPCNT", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "popcnt", ArchFeature: "+popcnt"}, x86WidthWLQ...),
	// BMI1 / BMI2
	x86ExpandWriteZeroUpper("ANDN", asm.OpSpec{Family: asm.FamilyBit, ThreeOp: true, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "andn", ArchFeature: "+bmi"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("BLSI", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "blsi", ArchFeature: "+bmi"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("BLSMSK", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "blsmsk", ArchFeature: "+bmi"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("BLSR", asm.OpSpec{Family: asm.FamilyBit, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "blsr", ArchFeature: "+bmi"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("BEXTR", asm.OpSpec{Family: asm.FamilyBit, ThreeOp: true, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "bextr", ArchFeature: "+bmi"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("BZHI", asm.OpSpec{Family: asm.FamilyBit, ThreeOp: true, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "bzhi", ArchFeature: "+bmi2"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("SHLX", asm.OpSpec{Family: asm.FamilyBit, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "shlx", ArchFeature: "+bmi2"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("SHRX", asm.OpSpec{Family: asm.FamilyBit, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "shrx", ArchFeature: "+bmi2"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("SARX", asm.OpSpec{Family: asm.FamilyBit, Signed: true, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "sarx", ArchFeature: "+bmi2"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("RORX", asm.OpSpec{Family: asm.FamilyBit, ThreeOp: true, Effect: asm.EffectWriteOnly, LLVMOp: "rorx", ArchFeature: "+bmi2"}, x86WidthLQ...),
	asm.ExpandWidths("MULX", asm.OpSpec{Family: asm.FamilyMulDiv, ThreeOp: true, Effect: asm.EffectImplicit, Implicit: asm.ImplicitDX, LLVMOp: "mulx", ArchFeature: "+bmi2"}, x86WidthLQ...),
	// Width-parameterized system / crypto / selector instructions
	asm.ExpandWidths("LEAVE", asm.OpSpec{Family: asm.FamilySystem, Implicit: asm.ImplicitSP, LLVMOp: "leave"}, x86WidthWLQ...),
	x86ExpandWriteZeroUpper("RDRAND", asm.OpSpec{Family: asm.FamilyCrypto, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "rdrand"}, x86WidthWLQ...),
	x86ExpandWriteZeroUpper("RDSEED", asm.OpSpec{Family: asm.FamilyCrypto, Effect: asm.EffectWriteOnly, Flags: asm.FlagsWrite, LLVMOp: "rdseed"}, x86WidthWLQ...),
	x86ExpandWriteZeroUpper("RDFSBASE", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "rdfsbase"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("RDGSBASE", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "rdgsbase"}, x86WidthLQ...),
	asm.ExpandWidths("WRFSBASE", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "wrfsbase"}, x86WidthLQ...),
	asm.ExpandWidths("WRGSBASE", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "wrgsbase"}, x86WidthLQ...),
	x86ExpandWriteZeroUpper("LFS", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "unsupported_far_ptr"}, x86WidthWLQ...),
	x86ExpandWriteZeroUpper("LGS", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "unsupported_far_ptr"}, x86WidthWLQ...),
	x86ExpandWriteZeroUpper("LSS", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "unsupported_far_ptr"}, x86WidthWLQ...),
	x86ExpandWriteZeroUpper("SLDT", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "native_state_read"},
		asm.WidthVariant{Suffix: "", Width: 16}, asm.WidthVariant{Suffix: "W", Width: 16}, asm.WidthVariant{Suffix: "L", Width: 32}, asm.WidthVariant{Suffix: "Q", Width: 64}),
	x86ExpandWriteZeroUpper("SMSW", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "native_state_read"},
		asm.WidthVariant{Suffix: "", Width: 16}, asm.WidthVariant{Suffix: "W", Width: 16}, asm.WidthVariant{Suffix: "L", Width: 32}, asm.WidthVariant{Suffix: "Q", Width: 64}),
	x86ExpandWriteZeroUpper("STR", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "native_state_read"},
		asm.WidthVariant{Suffix: "", Width: 16}, asm.WidthVariant{Suffix: "W", Width: 16}, asm.WidthVariant{Suffix: "L", Width: 32}, asm.WidthVariant{Suffix: "Q", Width: 64}),
	asm.ExpandWidths("LAR", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "native_selector"}, x86WidthWLQ...),
	asm.ExpandWidths("LSL", asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "native_selector"}, x86WidthWLQ...),
	// Grouped NOP / system / inline-asm families
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilyNOP, Effect: asm.EffectNone}, "XACQUIRE", "XRELEASE", "WAIT", "NOPL", "NOPW", "ENDBR64", "ENDBR32"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "cache_hint"}, "CLDEMOTE", "CLFLUSH", "CLFLUSHOPT", "CLWB"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectImplicit, LLVMOp: "unsupported_far_frame"}, "ENTER", "RETFW", "RETFL", "RETFQ"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectImplicit, LLVMOp: "unsupported_port_io"}, "INB", "INW", "INL", "OUTB", "OUTW", "OUTL"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectImplicit, LLVMOp: "unsupported_duff"}, "DUFFZERO", "DUFFCOPY"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "unsupported_tlb"}, "INVLPG", "INVPCID"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Width: 8, Implicit: asm.ImplicitAX, Flags: asm.FlagsReadWrite, LLVMOp: "bcd_adj"}, "AAA", "AAS", "DAA", "DAS"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Width: 8, Implicit: asm.ImplicitAX, Flags: asm.FlagsWrite, LLVMOp: "bcd_adj"}, "AAM", "AAD"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "fx_spill"}, "FXSAVE", "FXSAVE64", "XSAVE", "XSAVE64"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "fx_spill"}, "FXRSTOR", "FXRSTOR64", "XRSTOR", "XRSTOR64"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "unsupported_ext_state"}, "XSAVEC", "XSAVEC64", "XSAVEOPT", "XSAVEOPT64", "XSAVES", "XSAVES64"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "unsupported_ext_state"}, "XRSTORS", "XRSTORS64"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectWriteOnly, LLVMOp: "native_state_read"}, "SGDT", "SIDT"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Effect: asm.EffectReadOnly, Flags: asm.FlagsWrite, LLVMOp: "native_selector"}, "VERR", "VERW"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Width: 32, Effect: asm.EffectReadOnly, LLVMOp: "ldmxcsr"}, "LDMXCSR", "VLDMXCSR"),
	asm.ExpandOps(asm.OpSpec{Family: asm.FamilySystem, Width: 32, Effect: asm.EffectWriteOnly, LLVMOp: "stmxcsr"}, "STMXCSR", "VSTMXCSR"),
	x86InlineSysSpecs(
		"CLAC", "STAC", "CLI", "STI", "CLTS", "HLT", "INVD", "WBINVD",
		"IRETW", "IRETL", "IRETQ", "MONITOR", "MWAIT",
		"INSB", "INSW", "INSL", "OUTSB", "OUTSW", "OUTSL",
		"RDMSR", "WRMSR", "RDPKRU", "WRPKRU", "SWAPGS", "SYSEXIT", "SYSRET",
		"RSM", "UD2", "XEND", "XSETBV", "RDPMC", "SYSENTER",
	),
	[]asm.OpSpec{
		{Op: "LEAW", Family: asm.FamilyMove, Width: 16, Effect: asm.EffectWriteOnly, LLVMOp: "leaw"},
		{Op: "MOVBWSX", Family: asm.FamilyMove, Width: 16, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "movext"},
		{Op: "MOVBWZX", Family: asm.FamilyMove, Width: 16, SrcWidth: 8, Effect: asm.EffectWriteOnly, LLVMOp: "movext"},
		{Op: "MOVBLSX", Family: asm.FamilyMove, Width: 32, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movext"},
		{Op: "MOVBQSX", Family: asm.FamilyMove, Width: 64, SrcWidth: 8, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "movext"},
		{Op: "MOVWLSX", Family: asm.FamilyMove, Width: 32, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteZeroUpper, LLVMOp: "movext"},
		{Op: "MOVSWW", Family: asm.FamilyMove, Width: 16, SrcWidth: 16, Signed: true, Effect: asm.EffectWriteOnly, LLVMOp: "movext"},
		{Op: "MOVZWW", Family: asm.FamilyMove, Width: 16, SrcWidth: 16, Effect: asm.EffectWriteOnly, LLVMOp: "movext"},
		{Op: "MULB", Family: asm.FamilyMulDiv, Width: 8, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite, Implicit: asm.ImplicitAX, LLVMOp: "mul"},
		{Op: "IMULB", Family: asm.FamilyMulDiv, Width: 8, Signed: true, Effect: asm.EffectImplicit, Flags: asm.FlagsWrite, Implicit: asm.ImplicitAX, LLVMOp: "imul1"},
		{Op: "DIVB", Family: asm.FamilyMulDiv, Width: 8, Effect: asm.EffectImplicit, Flags: asm.FlagsClobber, Implicit: asm.ImplicitAX, LLVMOp: "div"},
		{Op: "IDIVB", Family: asm.FamilyMulDiv, Width: 8, Signed: true, Effect: asm.EffectImplicit, Flags: asm.FlagsClobber, Implicit: asm.ImplicitAX, LLVMOp: "idiv"},
		{Op: "CLC", Family: asm.FamilySystem, Flags: asm.FlagsWrite, LLVMOp: "clc"},
		{Op: "STC", Family: asm.FamilySystem, Flags: asm.FlagsWrite, LLVMOp: "stc"},
		{Op: "CMC", Family: asm.FamilySystem, Flags: asm.FlagsReadWrite, LLVMOp: "cmc"},
		{Op: "CBW", Family: asm.FamilySystem, Width: 16, Implicit: asm.ImplicitAX, LLVMOp: "cbw"},
		{Op: "CWDE", Family: asm.FamilySystem, Width: 32, Implicit: asm.ImplicitAX, LLVMOp: "cwde"},
		{Op: "CDQE", Family: asm.FamilySystem, Width: 64, Implicit: asm.ImplicitAX, LLVMOp: "cdqe"},
		{Op: "CDQ", Family: asm.FamilySystem, Width: 32, Implicit: asm.ImplicitAX | asm.ImplicitDX, LLVMOp: "cdq"},
		{Op: "CQO", Family: asm.FamilySystem, Width: 64, Implicit: asm.ImplicitAX | asm.ImplicitDX, LLVMOp: "cqo"},
		{Op: "XBEGIN", Family: asm.FamilySystem, Effect: asm.EffectImplicit, LLVMOp: "unsupported_rtm"},
		{Op: "XABORT", Family: asm.FamilySystem, LLVMOp: "unsupported_rtm"},
		{Op: "XTEST", Family: asm.FamilySystem, Flags: asm.FlagsWrite, LLVMOp: "unsupported_rtm"},
		{Op: "INTO", Family: asm.FamilySystem, Effect: asm.EffectNone, Flags: asm.FlagsRead, LLVMOp: "native_selector"},
		{Op: "ARPL", Family: asm.FamilySystem, Width: 16, Effect: asm.EffectReadWrite, Flags: asm.FlagsWrite, LLVMOp: "native_selector"},
		{Op: "BOUNDW", Family: asm.FamilySystem, Width: 16, Effect: asm.EffectReadOnly, LLVMOp: "native_selector"},
		{Op: "BOUNDL", Family: asm.FamilySystem, Width: 32, Effect: asm.EffectReadOnly, LLVMOp: "native_selector"},
		{Op: "RDPID", Family: asm.FamilySystem, Width: 64, Effect: asm.EffectWriteOnly, LLVMOp: "rdpid"},
		{Op: "UMONITOR", Family: asm.FamilySystem, Effect: asm.EffectReadOnly, LLVMOp: "unsupported_user_wait"},
		{Op: "ICEBP", Family: asm.FamilySystem, InlineAsm: ".byte 0xf1"},
		{Op: "WBNOINVD", Family: asm.FamilySystem, InlineAsm: ".byte 0xf3, 0x0f, 0x09"},
		{Op: "UD1", Family: asm.FamilySystem, InlineAsm: "ud2"},
		{Op: "SYSENTER64", Family: asm.FamilySystem, InlineAsm: "sysenter"},
		{Op: "SYSEXIT64", Family: asm.FamilySystem, InlineAsm: "sysexit"},
	},
)

var x86ExtraScalarTable = asm.NewOpTable(x86ExtraScalarSpecs)

var x86UnsupportedSysReason = map[string]string{
	"unsupported_far_frame": "far return / nested frame semantics are not modeled",
	"unsupported_port_io":   "port I/O is not modeled",
	"unsupported_rtm":       "RTM transactional memory is not modeled",
	"unsupported_tlb":       "privileged TLB invalidation is not modeled",
	"unsupported_user_wait": "user-wait monitor is not modeled",
	"unsupported_ext_state": "extended FPU/AVX state save/restore is not modeled",
	"unsupported_far_ptr":   "far pointer segment load is not modeled",
	"unsupported_duff":      "Go compiler memory pseudo-op is not modeled",
}

// x86CondValue evaluates any Plan 9 x86 condition code suffix into an LLVM i1 SSA value.
func (c *amd64Ctx) x86CondValue(cc string) (string, bool) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	not := func(v string) string { return em.Bin("xor", "i1", v, "true") }
	lt := func() string { return em.Bin("xor", "i1", c.loadFlag(c.flagsSltSlot), c.loadFlag(c.flagsOFSlot)) }
	le := func() string { return em.Bin("or", "i1", lt(), c.loadFlag(c.flagsZSlot)) }
	ls := func() string { return em.Bin("or", "i1", c.loadFlag(c.flagsCFSlot), c.loadFlag(c.flagsZSlot)) }
	switch strings.ToUpper(cc) {
	case "EQ", "E", "Z":
		return c.loadFlag(c.flagsZSlot), true
	case "NE", "NZ":
		return not(c.loadFlag(c.flagsZSlot)), true
	case "LT", "L", "NGE":
		return lt(), true
	case "GE", "NL":
		return not(lt()), true
	case "LE", "NG":
		return le(), true
	case "GT", "G", "NLE":
		return not(le()), true
	case "CS", "LO", "B", "C", "NAE":
		return c.loadFlag(c.flagsCFSlot), true
	case "CC", "HS", "AE", "NC", "NB":
		return not(c.loadFlag(c.flagsCFSlot)), true
	case "LS", "BE", "NA":
		return ls(), true
	case "HI", "A", "NBE":
		return not(ls()), true
	case "MI", "S":
		return c.loadFlag(c.flagsSltSlot), true
	case "PL", "NS":
		return not(c.loadFlag(c.flagsSltSlot)), true
	case "OS", "O":
		return c.loadFlag(c.flagsOFSlot), true
	case "OC", "NO":
		return not(c.loadFlag(c.flagsOFSlot)), true
	case "PS", "P", "PE":
		return c.loadFlag(c.flagsPFSlot), true
	case "PC", "NP", "PO":
		return not(c.loadFlag(c.flagsPFSlot)), true
	default:
		return "", false
	}
}

func (c *amd64Ctx) lowerScalarDeclarative(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	s := string(op)
	em := asm.NewIREmitter(c.b, c.newTmp)
	// Parameterized CMOV{W,L,Q}<cc> (48 opcodes)
	if strings.HasPrefix(s, "CMOV") && len(s) >= 7 {
		ty := map[byte]asm.LLVMType{'W': asm.I16, 'L': asm.I32, 'Q': asm.I64}[s[4]]
		if ty != "" {
			if cond, valid := c.x86CondValue(s[5:]); valid {
				if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
					return true, false, fmt.Errorf("amd64 %s expects src, dstReg: %q", op, ins.Raw)
				}
				srcV, err := c.evalIntSized(ins.Args[0], ty)
				if err != nil {
					return true, false, err
				}
				dstV, err := c.evalIntSized(ins.Args[1], ty)
				if err != nil {
					return true, false, err
				}
				return true, false, c.storeRegSized(ins.Args[1].Reg, ty, em.Select(cond, string(ty), srcV, dstV))
			}
		}
	}
	// Parameterized SET<cc> (all 16 x86 conditions)
	if strings.HasPrefix(s, "SET") && len(s) >= 4 {
		if cond, valid := c.x86CondValue(s[3:]); valid {
			if len(ins.Args) != 1 {
				return true, false, fmt.Errorf("amd64 %s expects 1 dst operand: %q", op, ins.Raw)
			}
			z := em.Select(cond, "i8", "1", "0")
			switch ins.Args[0].Kind {
			case asm.OpReg:
				return true, false, c.storeRegSized(ins.Args[0].Reg, asm.I8, z)
			case asm.OpMem:
				p, ptrType, err := c.ptrFromMem(ins.Args[0].Mem)
				if err != nil {
					return true, false, err
				}
				fmt.Fprintf(c.b, "  store i8 %s, %s %s, align 1\n", z, ptrType, p)
				return true, false, nil
			case asm.OpFP:
				return true, false, c.storeFPResult(ins.Args[0].FPOffset, asm.I8, z)
			case asm.OpSym:
				p, err := c.ptrFromSB(ins.Args[0].Sym)
				if err != nil {
					return true, false, err
				}
				em.StoreAlign("i8", z, p, 1)
				return true, false, nil
			default:
				return true, false, fmt.Errorf("amd64 %s unsupported dst: %q", op, ins.Raw)
			}
		}
	}

	spec, found := x86ExtraScalarTable.Lookup(op)
	if !found {
		return false, false, nil
	}
	switch spec.Family {
	case asm.FamilyNOP:
		return true, false, nil
	case asm.FamilyMove:
		return true, false, c.lowerX86ExtraMove(spec, ins)
	case asm.FamilyALU:
		return true, false, c.lowerX86ExtraALU(spec, ins)
	case asm.FamilyShift:
		return true, false, c.lowerX86ExtraShift(spec, ins)
	case asm.FamilyMulDiv:
		return true, false, c.lowerX86ExtraMulDiv(spec, ins)
	case asm.FamilyBit:
		return true, false, c.lowerX86ExtraBit(spec, ins)
	case asm.FamilyCrypto, asm.FamilySystem:
		return true, false, c.lowerX86ExtraSystem(spec, ins)
	}
	return false, false, nil
}

func x86LLVMIntType(bits uint16) asm.LLVMType {
	switch bits {
	case 8:
		return asm.I8
	case 16:
		return asm.I16
	case 32:
		return asm.I32
	case 128:
		return asm.LLVMType("i128")
	default:
		return asm.I64
	}
}

func (c *amd64Ctx) lowerX86ExtraMove(spec asm.OpSpec, ins asm.Instr) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "leaw":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 LEAW expects mem, reg: %q", ins.Raw)
		}
		var addr string
		var err error
		switch ins.Args[0].Kind {
		case asm.OpMem:
			addr, err = c.addrFromMem(ins.Args[0].Mem)
		case asm.OpSym:
			p, perr := c.ptrFromSB(ins.Args[0].Sym)
			if perr != nil {
				return perr
			}
			addr = em.PtrToInt(p, "i64")
		default:
			return fmt.Errorf("amd64 LEAW unsupported src: %q", ins.Raw)
		}
		if err != nil {
			return err
		}
		return c.storeRegSized(ins.Args[1].Reg, asm.I16, em.Trunc("i64", addr, "i16"))

	case "movext":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		srcTy, dstTy := x86LLVMIntType(spec.SrcWidth), x86LLVMIntType(spec.Width)
		sv, err := c.evalIntSized(ins.Args[0], srcTy)
		if err != nil {
			return err
		}
		if srcTy != dstTy {
			ext := "zext"
			if spec.Signed {
				ext = "sext"
			}
			sv = em.Cast(ext, string(srcTy), sv, string(dstTy))
		}
		return c.storeRegSized(ins.Args[1].Reg, dstTy, sv)
	}
	return fmt.Errorf("amd64: unhandled move %s", spec.Op)
}

func (c *amd64Ctx) lowerX86ExtraALU(spec asm.OpSpec, ins asm.Instr) error {
	ty := x86LLVMIntType(spec.Width)
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "add", "sub", "xor", "and", "or":
		if len(ins.Args) != 2 {
			return fmt.Errorf("amd64 %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		srcV, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		dstV, storeDst, err := c.loadIntDestination(ins.Args[1], ty)
		if err != nil {
			return err
		}
		res := em.Bin(spec.LLVMOp, string(ty), dstV, srcV)
		if err := storeDst(res); err != nil {
			return err
		}
		switch spec.LLVMOp {
		case "add":
			c.setAddFlagsSized(ty, dstV, srcV, res)
		case "sub":
			c.setSubFlagsSized(ty, dstV, srcV, res)
		default:
			c.setLogicFlagsSized(ty, res)
		}
		return nil

	case "inc", "dec", "neg", "not":
		if len(ins.Args) != 1 {
			return fmt.Errorf("amd64 %s expects 1 operand: %q", spec.Op, ins.Raw)
		}
		cur, storeDst, err := c.loadIntDestination(ins.Args[0], ty)
		if err != nil {
			return err
		}
		var res string
		switch spec.LLVMOp {
		case "inc":
			res = em.Bin("add", string(ty), cur, "1")
		case "dec":
			res = em.Bin("sub", string(ty), cur, "1")
		case "neg":
			res = em.Bin("sub", string(ty), "0", cur)
		case "not":
			res = em.Bin("xor", string(ty), cur, "-1")
		}
		if err := storeDst(res); err != nil {
			return err
		}
		if spec.Flags == asm.FlagsWrite {
			switch spec.LLVMOp {
			case "inc":
				c.setIncDecFlagsSized(ty, cur, res, false)
			case "dec":
				c.setIncDecFlagsSized(ty, cur, res, true)
			case "neg":
				c.setNegFlagsSized(ty, cur, res)
			}
		}
		return nil

	case "adc", "sbb", "adcx", "adox":
		if len(ins.Args) != 2 {
			return fmt.Errorf("amd64 %s expects src, dst: %q", spec.Op, ins.Raw)
		}
		srcV, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		dstV, storeDst, err := c.loadIntDestination(ins.Args[1], ty)
		if err != nil {
			return err
		}
		flagSlot := c.flagsCFSlot
		if spec.LLVMOp == "adox" {
			flagSlot = c.flagsOFSlot
		}
		cf := c.loadFlag(flagSlot)
		if spec.LLVMOp == "adc" || spec.LLVMOp == "sbb" {
			cfT := em.ZExt("i1", cf, string(ty))
			opStr := "add"
			if spec.LLVMOp == "sbb" {
				opStr = "sub"
			}
			out := em.Bin(opStr, string(ty), em.Bin(opStr, string(ty), dstV, srcV), cfT)
			if err := storeDst(out); err != nil {
				return err
			}
			if spec.LLVMOp == "adc" {
				c.setAddCarryFlagsSized(ty, dstV, srcV, cf, out)
			} else {
				c.setSubBorrowFlagsSized(ty, dstV, srcV, cf, out)
			}
			return nil
		}
		wTy := fmt.Sprintf("i%d", spec.Width*2)
		sum := em.Bin("add", wTy, em.Bin("add", wTy, em.ZExt(string(ty), dstV, wTy), em.ZExt(string(ty), srcV, wTy)), em.ZExt("i1", cf, wTy))
		cout := em.ICmp("ne", wTy, em.Bin("lshr", wTy, sum, fmt.Sprintf("%d", spec.Width)), "0")
		if err := storeDst(em.Trunc(wTy, sum, string(ty))); err != nil {
			return err
		}
		em.Store("i1", cout, flagSlot)
		return nil
	}
	return fmt.Errorf("amd64: unhandled ALU %s", spec.Op)
}

func (c *amd64Ctx) lowerX86ExtraShift(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) == 3 && (spec.LLVMOp == "shl" || spec.LLVMOp == "lshr") && spec.Width >= 16 {
		return c.lowerDoubleShift(spec.Op, ins)
	}
	ty := x86LLVMIntType(spec.Width)
	var cntOp, dstOp asm.Operand
	allowImplicitOne := spec.LLVMOp == "rcl" || spec.LLVMOp == "rcr" || (spec.Width < 32 && spec.LLVMOp != "shl" && spec.Op != "SHRW")
	switch {
	case len(ins.Args) == 1 && allowImplicitOne:
		cntOp, dstOp = asm.Operand{Kind: asm.OpImm, Imm: 1}, ins.Args[0]
	case len(ins.Args) == 2:
		cntOp, dstOp = ins.Args[0], ins.Args[1]
	default:
		return fmt.Errorf("amd64 %s expects count, dst: %q", spec.Op, ins.Raw)
	}
	cur, storeDst, err := c.loadIntDestination(dstOp, ty)
	if err != nil {
		return err
	}
	cntRaw, err := c.evalIntSized(cntOp, ty)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	mask := uint64(spec.Width - 1)
	if spec.Width < 32 {
		mask = 31
	}
	immCount := int64(-1)
	if cntOp.Kind == asm.OpImm {
		immCount = cntOp.Imm & int64(mask)
	}
	cntM := em.Bin("and", string(ty), cntRaw, fmt.Sprintf("%d", mask))
	cntM64 := cntM
	if ty != asm.I64 {
		cntM64 = em.ZExt(string(ty), cntM, "i64")
	}
	cnt := cntM
	if spec.Width < 32 && (spec.LLVMOp == "rol" || spec.LLVMOp == "ror") {
		cnt = em.Bin("urem", string(ty), cntM, fmt.Sprintf("%d", spec.Width))
	}
	switch spec.LLVMOp {
	case "ashr", "shl", "lshr":
		var resVal string
		if spec.Width < 32 {
			// On x86, 8/16-bit shift counts are masked by 31; counts >= width zero-fill
			// (for SHL/SHR) or sign-fill (for SAR) without invoking LLVM poison.
			inRange := em.ICmp("ult", string(ty), cntM, fmt.Sprintf("%d", spec.Width))
			safeAmt := em.Select(inRange, string(ty), cntM, fmt.Sprintf("%d", spec.Width-1))
			resVal = em.Bin(spec.LLVMOp, string(ty), cur, safeAmt)
			if spec.LLVMOp != "ashr" {
				resVal = em.Select(inRange, string(ty), resVal, "0")
			}
		} else {
			resVal = em.Bin(spec.LLVMOp, string(ty), cur, cnt)
		}
		if err := storeDst(resVal); err != nil {
			return err
		}
		c.setShiftFlagsSized(ty, int(spec.Width), spec.LLVMOp, cur, resVal, cntM64, immCount)
		return nil
	case "rol", "ror":
		intr := "fshl"
		if spec.LLVMOp == "ror" {
			intr = "fshr"
		}
		res := em.Call(string(ty), fmt.Sprintf("@llvm.%s.%s", intr, ty), fmt.Sprintf("%s %s, %s %s, %s %s", ty, cur, ty, cur, ty, cnt))
		if err := storeDst(res); err != nil {
			return err
		}
		c.setRotateFlagsSized(ty, int(spec.Width), spec.LLVMOp == "rol", res, cntM64, immCount)
		return nil
	case "rcl", "rcr":
		// Rotate through carry across (Width + 1) bits.
		extBits := spec.Width + 1
		eTy := fmt.Sprintf("i%d", extBits)
		cfE := em.ZExt("i1", c.loadFlag(c.flagsCFSlot), eTy)
		vE := em.ZExt(string(ty), cur, eTy)
		cntMod := em.Bin("urem", eTy, em.ZExt(string(ty), cnt, eTy), fmt.Sprintf("%d", extBits))
		pack := em.Bin("or", eTy, vE, em.Bin("shl", eTy, cfE, fmt.Sprintf("%d", spec.Width)))
		intr := "fshl"
		if spec.LLVMOp == "rcr" {
			intr = "fshr"
		}
		rot := em.Call(eTy, fmt.Sprintf("@llvm.%s.%s", intr, eTy), fmt.Sprintf("%s %s, %s %s, %s %s", eTy, pack, eTy, pack, eTy, cntMod))
		outV := em.Trunc(eTy, rot, string(ty))
		newCF := em.Trunc(eTy, em.Bin("lshr", eTy, rot, fmt.Sprintf("%d", spec.Width)), "i1")
		em.Store("i1", newCF, c.flagsCFSlot)
		// Effective rotate-through-carry count 0 leaves OF untouched; count 1 defines OF.
		isZero := em.ICmp("eq", eTy, cntMod, "0")
		msb := em.ICmp("slt", string(ty), outV, "0")
		ofBit := newCF
		if spec.LLVMOp == "rcr" {
			ofBit = em.ICmp("ne", string(ty), em.Bin("and", string(ty), em.Bin("lshr", string(ty), outV, fmt.Sprintf("%d", spec.Width-2)), "1"), "0")
		}
		em.Store("i1", em.Select(isZero, "i1", c.loadFlag(c.flagsOFSlot), em.Bin("xor", "i1", msb, ofBit)), c.flagsOFSlot)
		return storeDst(outV)
	}
	return fmt.Errorf("amd64: unhandled shift %s", spec.Op)
}

// emitX86Div lowers architectural x86 DIV/IDIV with explicit #DE checks for
// divide-by-zero, signed wide-dividend INT_MIN/-1, and quotient overflow into
// the narrow result width (8/16/32/64 bits).
func (c *amd64Ctx) emitX86Div(width uint16, signed bool, numerW, divW string) (string, string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty := x86LLVMIntType(width)
	wTy := fmt.Sprintf("i%d", int(width)*2)
	divOp, remOp, extOp := "udiv", "urem", "zext"
	if signed {
		divOp, remOp, extOp = "sdiv", "srem", "sext"
	}

	preTrap := em.ICmp("eq", wTy, divW, "0")
	if signed {
		minWide := map[uint16]string{
			8:  "-32768",
			16: "-2147483648",
			32: "-9223372036854775808",
			64: "-170141183460469231731687303715884105728",
		}[width]
		minNeg1 := em.Bin("and", "i1", em.ICmp("eq", wTy, numerW, minWide), em.ICmp("eq", wTy, divW, "-1"))
		preTrap = em.Bin("or", "i1", preTrap, minNeg1)
	}

	trapLbl, divLbl, okLbl := c.newTmp()+"_div_trap", c.newTmp()+"_div_nz", c.newTmp()+"_div_ok"
	fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", preTrap, trapLbl, divLbl, divLbl)
	qW := em.Bin(divOp, wTy, numerW, divW)
	rW := em.Bin(remOp, wTy, numerW, divW)
	q := em.Trunc(wTy, qW, string(ty))
	ovf := em.ICmp("ne", wTy, em.Cast(extOp, string(ty), q, wTy), qW)
	fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", ovf, trapLbl, okLbl, trapLbl)
	if c.isX86TargetTriple() {
		// Raise architectural x86 #DE (SIGFPE on Unix, EXCEPTION_INT_DIVIDE_BY_ZERO
		// on Windows) with defined inline asm: no LLVM udiv-by-zero UB and no
		// non-entry dynamic alloca (which would emit __chkstk / ___chkstk_ms on Windows).
		c.b.WriteString("  call void asm sideeffect \"xorl %eax, %eax; divl %eax\", \"~{eax},~{edx},~{flags}\"()\n")
	} else {
		// Target-independent fallback when lowering x86 IR for a non-x86 host triple.
		c.b.WriteString("  call void @llvm.trap()\n")
	}
	fmt.Fprintf(c.b, "  unreachable\n%s:\n", okLbl)
	return q, em.Trunc(wTy, rW, string(ty))
}

func (c *amd64Ctx) lowerX86ExtraMulDiv(spec asm.OpSpec, ins asm.Instr) error {
	ty := x86LLVMIntType(spec.Width)
	wTy := x86LLVMIntType(spec.Width * 2)
	em := asm.NewIREmitter(c.b, c.newTmp)
	extOp := "zext"
	if spec.Signed {
		extOp = "sext"
	}
	wideMul := func(a, b string) (prod, lo, hi string) {
		prod = em.Bin("mul", string(wTy), em.Cast(extOp, string(ty), a, string(wTy)), em.Cast(extOp, string(ty), b, string(wTy)))
		lo = em.Trunc(string(wTy), prod, string(ty))
		shOp := "lshr"
		if spec.Signed && spec.LLVMOp == "imul" {
			shOp = "ashr"
		}
		hi = em.Trunc(string(wTy), em.Bin(shOp, string(wTy), prod, fmt.Sprintf("%d", spec.Width)), string(ty))
		return prod, lo, hi
	}
	switch spec.LLVMOp {
	case "imul":
		switch len(ins.Args) {
		case 1:
			src, err := c.evalIntSized(ins.Args[0], ty)
			if err != nil {
				return err
			}
			ax, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.AX}, ty)
			if err != nil {
				return err
			}
			prod, lo, hi := wideMul(ax, src)
			if err := c.storeRegSized(asm.AX, ty, lo); err != nil {
				return err
			}
			if err := c.storeRegSized(asm.DX, ty, hi); err != nil {
				return err
			}
			c.setSignedMulFlags(ty, wTy, lo, prod)
			return nil
		case 2:
			if ins.Args[1].Kind != asm.OpReg {
				return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
			}
			src, err := c.evalIntSized(ins.Args[0], ty)
			if err != nil {
				return err
			}
			dst, err := c.evalIntSized(ins.Args[1], ty)
			if err != nil {
				return err
			}
			prod, res, _ := wideMul(dst, src)
			if err := c.storeRegSized(ins.Args[1].Reg, ty, res); err != nil {
				return err
			}
			c.setSignedMulFlags(ty, wTy, res, prod)
			return nil
		default:
			return fmt.Errorf("amd64 %s expects 1 or 2 operands: %q", spec.Op, ins.Raw)
		}

	case "imul3":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects $imm, src, dstReg: %q", spec.Op, ins.Raw)
		}
		imm, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		src, err := c.evalIntSized(ins.Args[1], ty)
		if err != nil {
			return err
		}
		prod, res, _ := wideMul(src, imm)
		if err := c.storeRegSized(ins.Args[2].Reg, ty, res); err != nil {
			return err
		}
		c.setSignedMulFlags(ty, wTy, res, prod)
		return nil

	case "mul", "imul1":
		if len(ins.Args) != 1 {
			return fmt.Errorf("amd64 %s expects 1 operand: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		ax, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.AX}, ty)
		if err != nil {
			return err
		}
		prod, lo, hi := wideMul(ax, src)
		if spec.Width == 8 {
			if err := c.storeRegSized(asm.AX, asm.I16, prod); err != nil {
				return err
			}
		} else {
			if err := c.storeRegSized(asm.AX, ty, lo); err != nil {
				return err
			}
			if err := c.storeRegSized(asm.DX, ty, hi); err != nil {
				return err
			}
		}
		if spec.Signed {
			c.setSignedMulFlags(ty, wTy, lo, prod)
		} else {
			c.setUnsignedMulFlags(ty, hi)
		}
		return nil

	case "div", "idiv":
		if len(ins.Args) != 1 {
			return fmt.Errorf("amd64 %s expects 1 divisor operand: %q", spec.Op, ins.Raw)
		}
		divS, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		divW := em.Cast(extOp, string(ty), divS, string(wTy))
		var numerW string
		if spec.Width == 8 {
			if numerW, err = c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.AX}, asm.I16); err != nil {
				return err
			}
		} else {
			axV, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.AX}, ty)
			if err != nil {
				return err
			}
			dxV, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.DX}, ty)
			if err != nil {
				return err
			}
			numerW = em.Bin("or", string(wTy),
				em.Bin("shl", string(wTy), em.ZExt(string(ty), dxV, string(wTy)), fmt.Sprintf("%d", spec.Width)),
				em.ZExt(string(ty), axV, string(wTy)))
		}
		q, r := c.emitX86Div(spec.Width, spec.Signed, numerW, divW)
		if spec.Width == 8 {
			if err := c.storeRegSized(asm.AL, asm.I8, q); err != nil {
				return err
			}
			return c.storeRegSized(asm.AH, asm.I8, r)
		}
		if err := c.storeRegSized(asm.AX, ty, q); err != nil {
			return err
		}
		return c.storeRegSized(asm.DX, ty, r)

	case "mulx":
		// Plan 9 puts the low destination first. When both alias, the
		// architectural high half is the final value.
		if len(ins.Args) != 3 || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("x86 %s expects src, loReg, hiReg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		dx, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.DX}, ty)
		if err != nil {
			return err
		}
		_, lo, hi := wideMul(src, dx)
		if err := c.storeRegSized(ins.Args[1].Reg, ty, lo); err != nil {
			return err
		}
		return c.storeRegSized(ins.Args[2].Reg, ty, hi)
	}
	return fmt.Errorf("amd64: unhandled mul/div %s", spec.Op)
}

// For memory, a register index selects a word by signed division rounded
// down. An immediate index (and any index on a register base) wraps in-word.
func (c *amd64Ctx) bitStringPtr(dst, index asm.Operand, ty asm.LLVMType, width uint16, value, ptr, ptrType string) (string, error) {
	if index.Kind != asm.OpReg {
		return ptr, nil
	}
	if dst.Kind == asm.OpFP || (dst.Kind == asm.OpMem && (dst.Mem.Base == asm.SP || dst.Mem.Index == asm.SP)) {
		return "", fmt.Errorf("%w: register bit offset on private x86 frame storage", asm.ErrProbeNeedsContext)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	word := em.Bin("ashr", string(ty), value, fmt.Sprintf("%d", bits.TrailingZeros16(width)))
	addr := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = getelementptr %s, %s %s, %s %s\n", addr, ty, ptrType, ptr, ty, word)
	return "%" + addr, nil
}

func (c *amd64Ctx) bitStringDestination(dst, index asm.Operand, ty asm.LLVMType, width uint16, value string) (string, func(string) error, error) {
	if dst.Kind == asm.OpFP && index.Kind == asm.OpReg {
		return "", nil, fmt.Errorf("%w: register bit offset on private x86 frame storage", asm.ErrProbeNeedsContext)
	}
	if !isX86MemOp(dst) || index.Kind != asm.OpReg {
		return c.loadIntDestination(dst, ty)
	}
	ptr, ptrType, err := c.resolveMemPtr(dst)
	if err != nil {
		return "", nil, err
	}
	ptr, err = c.bitStringPtr(dst, index, ty, width, value, ptr, ptrType)
	if err != nil {
		return "", nil, err
	}
	v := asm.NewIREmitter(c.b, c.newTmp).LoadAddrAlign(string(ty), ptrType, ptr, 1)
	return v, func(out string) error {
		fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, out, ptrType, ptr)
		return nil
	}, nil
}

func (c *amd64Ctx) lowerX86ExtraBit(spec asm.OpSpec, ins asm.Instr) error {
	ty := x86LLVMIntType(spec.Width)
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "bt", "bts", "btr", "btc":
		if len(ins.Args) != 2 {
			return fmt.Errorf("amd64 %s expects bit, dst: %q", spec.Op, ins.Raw)
		}
		bitRaw, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		amt := em.Bin("and", string(ty), bitRaw, fmt.Sprintf("%d", spec.Width-1))
		cur, storeDst, err := c.bitStringDestination(ins.Args[1], ins.Args[0], ty, spec.Width, bitRaw)
		if err != nil {
			return err
		}
		bit := em.Bin("and", string(ty), em.Bin("lshr", string(ty), cur, amt), "1")
		em.Store("i1", em.ICmp("ne", string(ty), bit, "0"), c.flagsCFSlot)
		if spec.LLVMOp == "bt" {
			return nil
		}
		one := em.Bin("shl", string(ty), "1", amt)
		var res string
		switch spec.LLVMOp {
		case "bts":
			res = em.Bin("or", string(ty), cur, one)
		case "btr":
			res = em.Bin("and", string(ty), cur, em.Bin("xor", string(ty), one, "-1"))
		case "btc":
			res = em.Bin("xor", string(ty), cur, one)
		}
		return storeDst(res)

	case "bsf", "bsr":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		em.Store("i1", em.ICmp("eq", string(ty), src, "0"), c.flagsZSlot)
		workTy, workVal, maxBit := ty, src, int(spec.Width)-1
		if spec.Width == 16 {
			workTy, workVal, maxBit = asm.I32, em.ZExt("i16", src, "i32"), 31
		}
		var res string
		if spec.LLVMOp == "bsf" {
			res = em.Call(string(workTy), "@llvm.cttz."+string(workTy), fmt.Sprintf("%s %s, i1 false", workTy, workVal))
		} else {
			clz := em.Call(string(workTy), "@llvm.ctlz."+string(workTy), fmt.Sprintf("%s %s, i1 false", workTy, workVal))
			res = em.Bin("sub", string(workTy), fmt.Sprintf("%d", maxBit), clz)
		}
		if spec.Width == 16 {
			res = em.Trunc("i32", res, "i16")
		}
		return c.storeRegSized(ins.Args[1].Reg, ty, res)

	case "bswap":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects reg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		return c.storeRegSized(ins.Args[0].Reg, ty, em.Call(string(ty), "@llvm.bswap."+string(ty), fmt.Sprintf("%s %s", ty, src)))

	case "tzcnt", "lzcnt", "popcnt":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		var out string
		switch spec.LLVMOp {
		case "tzcnt":
			out = em.Call(string(ty), "@llvm.cttz."+string(ty), fmt.Sprintf("%s %s, i1 false", ty, src))
		case "lzcnt":
			out = em.Call(string(ty), "@llvm.ctlz."+string(ty), fmt.Sprintf("%s %s, i1 false", ty, src))
		case "popcnt":
			out = em.Call(string(ty), "@llvm.ctpop."+string(ty), fmt.Sprintf("%s %s", ty, src))
		}
		if err := c.storeRegSized(ins.Args[1].Reg, ty, out); err != nil {
			return err
		}
		if spec.LLVMOp == "popcnt" {
			em.Store("i1", em.ICmp("eq", string(ty), src, "0"), c.flagsZSlot)
			for _, slot := range []string{c.flagsCFSlot, c.flagsOFSlot, c.flagsSltSlot, c.flagsPFSlot} {
				em.Store("i1", "false", slot)
			}
			c.clearAuxCarryFlag()
			return nil
		}
		em.Store("i1", em.ICmp("eq", string(ty), out, "0"), c.flagsZSlot)
		em.Store("i1", em.ICmp("eq", string(ty), src, "0"), c.flagsCFSlot)
		return nil

	case "blsi", "blsmsk", "blsr":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects src, dstReg: %q", spec.Op, ins.Raw)
		}
		src, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		var out string
		switch spec.LLVMOp {
		case "blsi":
			out = em.Bin("and", string(ty), src, em.Bin("sub", string(ty), "0", src))
		case "blsmsk":
			out = em.Bin("xor", string(ty), src, em.Bin("sub", string(ty), src, "1"))
		case "blsr":
			out = em.Bin("and", string(ty), src, em.Bin("sub", string(ty), src, "1"))
		}
		if err := c.storeRegSized(ins.Args[1].Reg, ty, out); err != nil {
			return err
		}
		if spec.LLVMOp == "blsmsk" {
			em.Store("i1", "false", c.flagsZSlot)
		} else {
			em.Store("i1", em.ICmp("eq", string(ty), out, "0"), c.flagsZSlot)
		}
		em.Store("i1", em.ICmp("slt", string(ty), out, "0"), c.flagsSltSlot)
		cfPred := "eq"
		if spec.LLVMOp == "blsi" {
			cfPred = "ne"
		}
		em.Store("i1", em.ICmp(cfPred, string(ty), src, "0"), c.flagsCFSlot)
		em.Store("i1", "false", c.flagsOFSlot)
		return nil

	case "andn", "shlx", "shrx", "sarx", "rorx", "bzhi", "bextr":
		if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects 3 operands: %q", spec.Op, ins.Raw)
		}
		a, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		b, err := c.evalIntSized(ins.Args[1], ty)
		if err != nil {
			return err
		}
		lowMask := func(val, bitsCount string) (string, string) {
			ge := em.ICmp("uge", string(ty), bitsCount, fmt.Sprintf("%d", spec.Width))
			safe := em.Select(ge, string(ty), "0", bitsCount)
			mask := em.Bin("sub", string(ty), em.Bin("shl", string(ty), "1", safe), "1")
			return em.Select(ge, string(ty), val, em.Bin("and", string(ty), val, mask)), ge
		}
		var out, bzhiCF string
		switch spec.LLVMOp {
		case "andn":
			// Plan 9 ANDN src1(rm), src2(vvvv), dst => (~src2) & src1
			out = em.Bin("and", string(ty), em.Bin("xor", string(ty), b, "-1"), a)
		case "shlx", "shrx", "sarx":
			llvmOp := map[string]string{"shlx": "shl", "shrx": "lshr", "sarx": "ashr"}[spec.LLVMOp]
			out = em.Bin(llvmOp, string(ty), b, em.Bin("and", string(ty), a, fmt.Sprintf("%d", spec.Width-1)))
		case "rorx":
			m := em.Bin("and", string(ty), a, fmt.Sprintf("%d", spec.Width-1))
			out = em.Call(string(ty), "@llvm.fshr."+string(ty), fmt.Sprintf("%s %s, %s %s, %s %s", ty, b, ty, b, ty, m))
		case "bzhi":
			out, bzhiCF = lowMask(b, em.Bin("and", string(ty), a, "255"))
		case "bextr":
			// Plan 9 BEXTR ctrl, src, dst: start = ctrl&0xff, len = (ctrl>>8)&0xff
			start := em.Bin("and", string(ty), a, "255")
			lenV := em.Bin("and", string(ty), em.Bin("lshr", string(ty), a, "8"), "255")
			startGe := em.ICmp("uge", string(ty), start, fmt.Sprintf("%d", spec.Width))
			sVal := em.Select(startGe, string(ty), "0", em.Bin("lshr", string(ty), b, em.Select(startGe, string(ty), "0", start)))
			out, _ = lowMask(sVal, lenV)
		}
		if err := c.storeRegSized(ins.Args[2].Reg, ty, out); err != nil {
			return err
		}
		if spec.LLVMOp == "andn" || spec.LLVMOp == "bzhi" || spec.LLVMOp == "bextr" {
			em.Store("i1", em.ICmp("eq", string(ty), out, "0"), c.flagsZSlot)
			if spec.LLVMOp != "bextr" {
				em.Store("i1", em.ICmp("slt", string(ty), out, "0"), c.flagsSltSlot)
			}
			cfVal := "false"
			if spec.LLVMOp == "bzhi" {
				cfVal = bzhiCF
			}
			em.Store("i1", cfVal, c.flagsCFSlot)
			em.Store("i1", "false", c.flagsOFSlot)
		}
		return nil
	}
	return fmt.Errorf("amd64: unhandled bit op %s", spec.Op)
}

func (c *amd64Ctx) lowerX86ExtraSystem(spec asm.OpSpec, ins asm.Instr) error {
	if c.goarch == "386" {
		switch spec.Op {
		case "RDFSBASEL", "RDFSBASEQ", "RDGSBASEL", "RDGSBASEQ",
			"WRFSBASEL", "WRFSBASEQ", "WRGSBASEL", "WRGSBASEQ",
			"RDRANDQ", "RDSEEDQ":
			return fmt.Errorf("386: %s requires 64-bit mode", spec.Op)
		}
	}
	if spec.InlineAsm != "" && spec.LLVMOp == "" {
		fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q()\n", spec.InlineAsm, "~{memory}")
		return nil
	}
	if reason, ok := x86UnsupportedSysReason[spec.LLVMOp]; ok {
		return fmt.Errorf("%s: unsupported instruction %s (%s): %q", c.goarch, spec.Op, reason, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch spec.LLVMOp {
	case "cache_hint":
		if len(ins.Args) < 1 {
			return fmt.Errorf("amd64 %s expects memory operand: %q", spec.Op, ins.Raw)
		}
		return nil
	case "native_selector":
		return c.lowerNativeSelector(spec, ins)
	case "native_state_read":
		return c.lowerNativeStateRead(spec, ins)
	case "clc", "stc":
		val := "false"
		if spec.LLVMOp == "stc" {
			val = "true"
		}
		em.Store("i1", val, c.flagsCFSlot)
		return nil
	case "cmc":
		em.Store("i1", em.Bin("xor", "i1", c.loadFlag(c.flagsCFSlot), "true"), c.flagsCFSlot)
		return nil
	case "cbw", "cwde", "cdqe":
		srcReg := asm.AX
		srcTy, dstTy := asm.I16, asm.I32
		if spec.LLVMOp == "cbw" {
			srcReg, srcTy, dstTy = asm.AL, asm.I8, asm.I16
		} else if spec.LLVMOp == "cdqe" {
			srcTy, dstTy = asm.I32, asm.I64
		}
		v, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: srcReg}, srcTy)
		if err != nil {
			return err
		}
		se := em.SExt(string(srcTy), v, string(dstTy))
		if dstTy == asm.I64 {
			return c.storeReg(asm.AX, se)
		}
		return c.storeRegSized(asm.AX, dstTy, se)
	case "cdq", "cqo":
		if spec.LLVMOp == "cdq" {
			ax, err := c.evalIntSized(asm.Operand{Kind: asm.OpReg, Reg: asm.AX}, asm.I32)
			if err != nil {
				return err
			}
			return c.storeRegSized(asm.DX, asm.I32, em.Bin("ashr", "i32", ax, "31"))
		}
		ax, err := c.loadReg(asm.AX)
		if err != nil {
			return err
		}
		return c.storeReg(asm.DX, em.Bin("ashr", "i64", ax, "63"))
	case "leave":
		bp, err := c.loadReg(asm.BP)
		if err != nil {
			return err
		}
		if err := c.storeRegUnchecked(asm.SP, bp); err != nil {
			return err
		}
		switch spec.Width {
		case 16:
			v16, err := c.popI16()
			if err != nil {
				return err
			}
			return c.storeRegSized(asm.BP, asm.I16, v16)
		case 32:
			v32, err := c.popI32()
			if err != nil {
				return err
			}
			return c.storeRegSized(asm.BP, asm.I32, v32)
		default:
			return c.storeReg(asm.BP, c.popI64())
		}
	case "bcd_adj":
		return c.lowerX86BCDAdj(spec, ins)
	case "rdpid":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 RDPID expects dstReg: %q", ins.Raw)
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call i64 asm sideeffect %q, %q()\n", t, "rdpid $0", "=r,~{memory}")
		return c.storeReg(ins.Args[0].Reg, "%"+t)
	case "rdrand", "rdseed":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects dstReg: %q", spec.Op, ins.Raw)
		}
		ty := x86LLVMIntType(spec.Width)
		res := c.emitX86RandCall(spec.LLVMOp, int(spec.Width), ty)
		aggTy := fmt.Sprintf("{ %s, i32 }", ty)
		val := em.ExtractValue(aggTy, res, 0)
		okv := em.ExtractValue(aggTy, res, 1)
		em.Store("i1", em.ICmp("ne", "i32", okv, "0"), c.flagsCFSlot)
		for _, slot := range []string{c.flagsOFSlot, c.flagsZSlot, c.flagsSltSlot, c.flagsPFSlot} {
			em.Store("i1", "false", slot)
		}
		c.clearAuxCarryFlag()
		return c.storeRegSized(ins.Args[0].Reg, ty, val)
	case "rdfsbase", "rdgsbase":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects dstReg: %q", spec.Op, ins.Raw)
		}
		ty := x86LLVMIntType(spec.Width)
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, %q()\n", t, ty, spec.LLVMOp+" $0", "=r,~{memory}")
		return c.storeRegSized(ins.Args[0].Reg, ty, "%"+t)
	case "wrfsbase", "wrgsbase":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
			return fmt.Errorf("amd64 %s expects srcReg: %q", spec.Op, ins.Raw)
		}
		ty := x86LLVMIntType(spec.Width)
		v, err := c.evalIntSized(ins.Args[0], ty)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(%s %s)\n", spec.LLVMOp+" $0", "r,~{memory}", ty, v)
		return nil
	case "stmxcsr", "ldmxcsr":
		if len(ins.Args) != 1 || !isX86MemOp(ins.Args[0]) {
			return fmt.Errorf("amd64 %s expects mem: %q", spec.Op, ins.Raw)
		}
		p, _, err := c.resolveMemPtr(ins.Args[0])
		if err != nil {
			return err
		}
		c.emitX86MXCSRCall(spec.LLVMOp, p)
		return nil
	}
	return fmt.Errorf("amd64: unhandled system op %s", spec.Op)
}

func (c *amd64Ctx) lowerX86BCDAdj(spec asm.OpSpec, ins asm.Instr) error {
	if c.goarch != "386" {
		return fmt.Errorf("amd64: unsupported instruction %s (legacy 32-bit BCD instruction is invalid in 64-bit mode): %q", spec.Op, ins.Raw)
	}
	ax, err := c.loadReg(asm.AX)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	al := em.Trunc("i64", ax, "i8")
	ah := em.Trunc("i64", em.Bin("lshr", "i64", ax, "8"), "i8")
	afOld := "false"
	if c.flagsAFSlot != "" {
		afOld = c.loadFlag(c.flagsAFSlot)
	}
	switch spec.Op {
	case "AAA", "AAS":
		cond := em.Bin("or", "i1", em.ICmp("ugt", "i8", em.Bin("and", "i8", al, "15"), "9"), afOld)
		opAX := "add"
		if spec.Op == "AAS" {
			opAX = "sub"
		}
		ax16In := em.Trunc("i64", ax, "i16")
		nAX := em.Select(cond, "i16", em.Bin(opAX, "i16", ax16In, "262"), ax16In) // 0x0106
		outAX := em.Bin("or", "i16", em.Bin("and", "i16", nAX, "-256"), em.Bin("and", "i16", nAX, "15"))
		em.Store("i1", cond, c.flagsCFSlot)
		if c.flagsAFSlot != "" {
			em.Store("i1", cond, c.flagsAFSlot)
		}
		return c.storeRegSized(asm.AX, asm.I16, outAX)
	case "AAM":
		base := int64(10)
		if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].Imm != 0 {
			base = ins.Args[0].Imm & 0xff
		}
		q := em.Bin("udiv", "i8", al, fmt.Sprintf("%d", base))
		r := em.Bin("urem", "i8", al, fmt.Sprintf("%d", base))
		ax16 := em.Bin("or", "i16", em.Bin("shl", "i16", em.ZExt("i8", q, "i16"), "8"), em.ZExt("i8", r, "i16"))
		c.setZSPFlagsSized(asm.I8, r)
		return c.storeRegSized(asm.AX, asm.I16, ax16)
	case "AAD":
		base := int64(10)
		if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm {
			base = ins.Args[0].Imm & 0xff
		}
		sum := em.Bin("add", "i8", em.Bin("mul", "i8", ah, fmt.Sprintf("%d", base)), al)
		c.setZSPFlagsSized(asm.I8, sum)
		return c.storeRegSized(asm.AX, asm.I16, em.ZExt("i8", sum, "i16"))
	default: // DAA, DAS
		opStr := "add"
		if spec.Op == "DAS" {
			opStr = "sub"
		}
		cfOld := c.loadFlag(c.flagsCFSlot)
		needLo := em.Bin("or", "i1", em.ICmp("ugt", "i8", em.Bin("and", "i8", al, "15"), "9"), afOld)
		adj1 := em.Bin(opStr, "i8", al, "6")
		al1 := em.Select(needLo, "i8", adj1, al)
		loCarry := em.ICmp("ult", "i8", adj1, al)
		if spec.Op == "DAS" {
			loCarry = em.ICmp("ult", "i8", al, "6")
		}
		cfMid := em.Bin("or", "i1", cfOld, em.Bin("and", "i1", needLo, loCarry))
		needHi := em.Bin("or", "i1", em.ICmp("ugt", "i8", al, "153"), cfOld)
		al2 := em.Select(needHi, "i8", em.Bin(opStr, "i8", al1, "96"), al1)
		em.Store("i1", em.Bin("or", "i1", cfMid, needHi), c.flagsCFSlot)
		if c.flagsAFSlot != "" {
			em.Store("i1", needLo, c.flagsAFSlot)
		}
		c.setZSPFlagsSized(asm.I8, al2)
		return c.storeRegSized(asm.AL, asm.I8, al2)
	}
}
