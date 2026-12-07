package asm

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ErrProbeNeedsContext reports that an instruction or source construct requires
// additional function/package context rather than isolated probing.
var ErrProbeNeedsContext = errors.New("instruction probe needs function context")

type LLVMType string

const (
	Void LLVMType = "void"
	I1   LLVMType = "i1"
	I8   LLVMType = "i8"
	I16  LLVMType = "i16"
	I32  LLVMType = "i32"
	I64  LLVMType = "i64"
	Ptr  LLVMType = "ptr"
)

type FuncSig struct {
	Name  string
	Args  []LLVMType
	Ret   LLVMType // use Void for void-return
	Attrs string   // optional function attributes group (e.g. "#0")

	// WASMContext is the physical closure-environment parameter carried in
	// WebAssembly's CTXT pseudo-register. It precedes Args in the LLVM entry but
	// is not part of the Go function signature, so FrameSlot.Index continues to
	// address Args without an offset. The zero value means that the entry does
	// not consume an incoming CTXT value.
	WASMContext LLVMType

	// WASMNative keeps the function's declared WebAssembly signature when
	// Options.WASMABI selects the official Go stack ABI. It is used for the
	// small set of runtime exports and assembly helpers that intentionally do
	// not use the resumable (PC_B) -> unwind convention.
	WASMNative bool

	// ArgRegs optionally specifies which architectural registers correspond to
	// Args for arm64 asm that passes values in non-sequential registers.
	//
	// When empty, args are assumed to map to R0..R7 in order (ABIInternal-ish).
	ArgRegs []Reg

	// Frame provides a minimal stack-frame model for resolving name+off(FP)
	// references in Go/Plan9 assembly into LLVM function args/returns.
	Frame FrameLayout

	// FrameLease optionally carries a live-owner validation hook attached by
	// GoAMD64FrameSource.BindFixedLocal so revoked/stale leases are rejected.
	FrameLease func() error
}

// WASMABI selects the physical ABI used for WebAssembly Plan 9 assembly.
type WASMABI uint8

const (
	WASMABIDirect WASMABI = iota
	WASMABIGo
)

func (a WASMABI) Valid() bool { return a == WASMABIDirect || a == WASMABIGo }

type FrameLayout struct {
	Params  []FrameSlot
	Results []FrameSlot
}

type FrameSlot struct {
	Offset int64
	Type   LLVMType
	Index  int // index into LLVM function arguments (for Params) or results tuple (for Results)
	// Field is the index of the extracted field within the argument aggregate.
	// When Field < 0, the slot refers directly to %arg(Index).
	Field int
	// Fields holds a multi-level extractvalue path for nested structs/arrays.
	Fields []int
	// Name optionally preserves the Go result parameter name.
	Name string
}

func (s FrameSlot) storageBytes(pointerBytes int64) int64 {
	switch s.Type {
	case I1, I8:
		return 1
	case I16:
		return 2
	case I32, "float":
		return 4
	case I64, "double":
		return 8
	case Ptr:
		return pointerBytes
	}
	return 0
}

// Contains reports whether the complete byte range belongs to this slot.
func (s FrameSlot) Contains(off, bytes, pointerBytes int64) bool {
	size := s.storageBytes(pointerBytes)
	return s.Offset >= 0 && off >= s.Offset && bytes > 0 && off-s.Offset <= size-bytes
}

// PartialFrameSlot locates a store narrower than its enclosing ABI0 value.
func PartialFrameSlot(slots []FrameSlot, off, bytes, pointerBytes int64) (FrameSlot, bool) {
	for _, slot := range slots {
		size := slot.storageBytes(pointerBytes)
		if bytes < size && slot.Contains(off, bytes, pointerBytes) {
			return slot, true
		}
	}
	return FrameSlot{}, false
}

// MovesToParameter identifies direct writes to the Go argument area, including
// writes to the interior of a parameter. The linear path models immutable SSA arguments.
func (f FrameLayout) MovesToParameter(insns []Instr, pointerBytes int64) bool {
	for _, ins := range insns {
		if len(ins.Args) != 2 || ins.Args[1].Kind != OpFP {
			continue
		}
		op, _, _ := strings.Cut(string(ins.Op), ".")
		switch op {
		case "MOVB", "MOVBS", "MOVBU", "MOVH", "MOVHS", "MOVHU", "MOVW", "MOVWU", "MOVQ", "MOVL", "MOVD", "MOVF", "FMOVS", "FMOVD":
			off := ins.Args[1].FPOffset
			for _, s := range f.Params {
				if s.Offset >= 0 && off >= s.Offset && off-s.Offset < s.storageBytes(pointerBytes) {
					return true
				}
			}
		}
	}
	return false
}

// IntegerMoveBytes is the memory width of a scalar integer move. MOVW is
// a halfword on x86 and a full word on ARM.
func IntegerMoveBytes(arch Arch, op Op) int64 {
	switch op {
	case "MOVB", "MOVBU", "MOVBS":
		return 1
	case "MOVH", "MOVHU", "MOVHS":
		return 2
	case "MOVW", "MOVWU":
		if arch == ArchAMD64 {
			return 2
		}
		return 4
	case "MOVL":
		return 4
	case "MOVD", "MOVQ":
		return 8
	}
	return 0
}

// NeedsFrameMoves selects addressable lowering for moves that cannot use an
// immutable SSA parameter or replace an entire SSA result.
func (f FrameLayout) NeedsFrameMoves(insns []Instr, arch Arch) bool {
	ptrBytes := int64(8)
	if arch == ArchARM {
		ptrBytes = 4
	}
	if f.MovesToParameter(insns, ptrBytes) {
		return true
	}
	for _, ins := range insns {
		if len(ins.Args) != 2 {
			continue
		}
		width := IntegerMoveBytes(arch, ins.Op)
		if width == 0 {
			continue
		}
		src, dst := ins.Args[0], ins.Args[1]
		for _, r := range f.Results {
			if src.Kind == OpFP && src.FPOffset >= r.Offset && src.FPOffset-r.Offset < r.storageBytes(ptrBytes) {
				return true
			}
		}
		if dst.Kind == OpFP {
			if _, ok := PartialFrameSlot(f.Results, dst.FPOffset, width, ptrBytes); ok {
				return true
			}
		}
		if src.Kind == OpFP {
			if slot, ok := PartialFrameSlot(f.Params, src.FPOffset, width, ptrBytes); ok && src.FPOffset != slot.Offset {
				return true
			}
		}
	}
	return false
}

// StorageSize computes the byte extent of a statically described ABI0 frame.
func (f FrameLayout) StorageSize(pointerBytes int64) (int64, error) {
	var end int64
	for _, slots := range [][]FrameSlot{f.Params, f.Results} {
		for _, s := range slots {
			n := s.storageBytes(pointerBytes)
			if n == 0 {
				return 0, fmt.Errorf("%w: invalid ABI0 frame slot type %q", ErrProbeNeedsContext, s.Type)
			}
			if s.Offset < 0 || s.Offset > math.MaxInt64-n {
				return 0, fmt.Errorf("%w: invalid ABI0 frame offset %d", ErrProbeNeedsContext, s.Offset)
			}
			if s.Offset+n > end {
				end = s.Offset + n
			}
		}
	}
	return end, nil
}

// AddressedSize returns the storage needed if these instructions take a frame
// address. Every such address is relative to the same ABI0 storage.
func (f FrameLayout) AddressedSize(insns []Instr, pointerBytes int64) (int64, error) {
	var n int64
	for _, ins := range insns {
		for _, a := range ins.Args {
			if a.Kind != OpFPAddr {
				continue
			}
			if n == 0 {
				var err error
				n, err = f.StorageSize(pointerBytes)
				if err != nil {
					return 0, err
				}
			}
			if a.FPOffset < 0 || a.FPOffset >= n {
				return 0, fmt.Errorf("%w: unbound FP address %s", ErrProbeNeedsContext, a.String())
			}
		}
	}
	return n, nil
}

// ExtractIndices returns the LLVM extractvalue indices for a frame component.
func (s FrameSlot) ExtractIndices() string {
	if len(s.Fields) == 0 {
		if s.Field < 0 {
			return ""
		}
		return strconv.Itoa(s.Field)
	}
	parts := make([]string, len(s.Fields))
	for i, n := range s.Fields {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}

// X87Mode selects how explicit x87 instructions in 386 Plan 9 assembly are lowered.
type X87Mode uint8

const (
	X87Auto X87Mode = iota
	X87Hardware
	X87Software
)

func (m X87Mode) Valid() bool {
	return m >= X87Auto && m <= X87Software
}

type Options struct {
	TargetTriple string

	// ResolveSym maps the TEXT symbol (with (SB) trimmed) into the final linker
	// symbol name to emit in LLVM IR. If nil, the symbol is used as-is.
	ResolveSym func(sym string) string

	// Sigs maps resolved symbol name -> signature.
	Sigs map[string]FuncSig

	// Goarch selects the source instruction mode. ArchAMD64 defaults to amd64;
	// specify "386" for 32-bit x86 assembly.
	Goarch string

	// WASMABI selects the WebAssembly physical ABI.
	WASMABI WASMABI

	// WASMModule supplies bindings for table and passive-segment instructions.
	WASMModule *WASMModuleBindings

	// X87Mode controls explicit x87 instruction lowering for GOARCH=386.
	X87Mode X87Mode

	// AnnotateSource emits source asm lines as IR comments before lowering each
	// instruction, for translation debugging.
	AnnotateSource bool

	// VolatileGlobals records resolved global symbol names that represent mutable
	// Go package variables and must be loaded with LLVM volatile semantics.
	VolatileGlobals map[string]bool
}
