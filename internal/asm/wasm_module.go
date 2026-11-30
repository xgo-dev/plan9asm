package asm

// WASMRefType is a WebAssembly reference type, named by its binary type code.
type WASMRefType uint8

const (
	WASMFuncRef   WASMRefType = 0x70
	WASMExternRef WASMRefType = 0x6f
)

// WASMTableBinding maps a source table index to a linker table symbol.
type WASMTableBinding struct {
	Symbol string
	Ref    WASMRefType
}

// WASMImportBinding names a function import implemented by the embedder.
type WASMImportBinding struct {
	Module string
	Name   string
}

// WASMDataSegmentBinding supplies the native passive-segment operations for
// one data segment. Init takes three i32 arguments (dest, source, length) and
// Drop takes no arguments. Both return void. The provider uses memory 0 of
// the translated module and owns the segment's drop state.
type WASMDataSegmentBinding struct {
	Init WASMImportBinding
	Drop WASMImportBinding
}

// WASMElemSegmentBinding supplies native operations for one passive element
// segment. Each InitByTable entry takes three i32 arguments (dest, source,
// length) and operates on the corresponding table of the translated module.
// Drop takes no arguments. All operations return void.
type WASMElemSegmentBinding struct {
	InitByTable map[uint32]WASMImportBinding
	Drop        WASMImportBinding
}

// WASMModuleBindings defines the indices referenced by module-dependent Wasm
// instructions. Table definitions come from the link. Segment imports execute
// native Wasm operations in a companion instance sharing the bound resources.
type WASMModuleBindings struct {
	Tables       map[uint32]WASMTableBinding
	DataSegments map[uint32]WASMDataSegmentBinding
	ElemSegments map[uint32]WASMElemSegmentBinding
}
