package wasm

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// Module collects the extra declarations used by Wasm module instructions.
type Module struct {
	bindings *asm.WASMModuleBindings
	target   string
	decls    map[string]string
	tables   map[string]uint32
}

func NewModule(bindings *asm.WASMModuleBindings, triple string) *Module {
	if bindings == nil {
		bindings = &asm.WASMModuleBindings{}
	}
	target, _, _ := strings.Cut(strings.ToLower(triple), "-")
	return &Module{bindings: bindings, target: target}
}

func (m *Module) declare(name, decl string) error {
	if m.decls == nil {
		m.decls = make(map[string]string)
	}
	if previous, ok := m.decls[name]; ok && previous != decl {
		return fmt.Errorf("wasm: conflicting bindings for %q", name)
	}
	m.decls[name] = decl
	return nil
}

func (m *Module) EmitDeclarations(b *strings.Builder, occupied map[string]bool) error {
	names := make([]string, 0, len(m.decls))
	for name := range m.decls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if occupied[name] {
			return fmt.Errorf("wasm: module binding %q conflicts with a program symbol", name)
		}
		b.WriteString(m.decls[name])
		b.WriteByte('\n')
	}
	return nil
}

func refTypes(ref asm.WASMRefType) (asm.LLVMType, string, bool) {
	switch ref {
	case asm.WASMFuncRef:
		return "ptr addrspace(20)", "funcref", true
	case asm.WASMExternRef:
		return "ptr addrspace(10)", "externref", true
	default:
		return "", "", false
	}
}

func (m *Module) validateTable(index uint32) (asm.WASMTableBinding, asm.LLVMType, error) {
	binding, ok := m.bindings.Tables[index]
	if !ok {
		return binding, "", fmt.Errorf("%w: wasm table %d has no module binding", asm.ErrProbeNeedsContext, index)
	}
	typ, _, validRef := refTypes(binding.Ref)
	if !validRef || binding.Symbol == "" || !utf8.ValidString(binding.Symbol) ||
		strings.ContainsRune(binding.Symbol, 0) || strings.HasPrefix(binding.Symbol, "llvm.") {
		return binding, "", fmt.Errorf("wasm: invalid binding for table %d", index)
	}
	if m.tables == nil {
		m.tables = make(map[string]uint32)
	}
	if other, ok := m.tables[binding.Symbol]; ok && other != index {
		return binding, "", fmt.Errorf("wasm: tables %d and %d share linker symbol %q", other, index, binding.Symbol)
	}
	m.tables[binding.Symbol] = index
	return binding, typ, nil
}

func (m *Module) table(index uint32) (asm.WASMTableBinding, error) {
	binding, typ, err := m.validateTable(index)
	if err != nil {
		return binding, err
	}
	return binding, m.declare(binding.Symbol, fmt.Sprintf("%s = external addrspace(1) global [0 x %s]", llvmQuotedGlobal(binding.Symbol), typ))
}

// LLVM strings encode nonprinting and special bytes as two-digit hex escapes.
func llvmQuoted(text string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch < 32 || ch > 126 || ch == '\\' || ch == '"' {
			fmt.Fprintf(&b, "\\%02X", ch)
		} else {
			b.WriteByte(ch)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func llvmQuotedGlobal(name string) string { return "@" + llvmQuoted(name) }

func (m *Module) importFunc(binding asm.WASMImportBinding, init bool) (string, error) {
	if binding == (asm.WASMImportBinding{}) {
		return "", fmt.Errorf("%w: wasm passive segment operation has no module binding", asm.ErrProbeNeedsContext)
	}
	if binding.Module == "" || binding.Name == "" || !utf8.ValidString(binding.Module) ||
		!utf8.ValidString(binding.Name) || strings.ContainsRune(binding.Module, 0) || strings.ContainsRune(binding.Name, 0) {
		return "", fmt.Errorf("wasm: invalid passive segment import %q.%q", binding.Module, binding.Name)
	}
	name := fmt.Sprintf("__plan9asm_wasm_%x_%x", binding.Module, binding.Name)
	signature := ""
	if init {
		signature = "i32, i32, i32"
	}
	return asm.LLVMGlobal(name), m.declare(name, fmt.Sprintf("declare void %s(%s) \"wasm-import-module\"=%s \"wasm-import-name\"=%s",
		asm.LLVMGlobal(name), signature, llvmQuoted(binding.Module), llvmQuoted(binding.Name)))
}

func moduleIndices(op string, ins asm.Instr, min, max int) ([2]uint32, error) {
	var indices [2]uint32
	if len(ins.Args) < min || len(ins.Args) > max {
		return indices, fmt.Errorf("wasm: %s expects %d to %d index immediates", op, min, max)
	}
	for i, arg := range ins.Args {
		if arg.Kind != asm.OpImm || arg.ImmRaw != "" || arg.Imm < 0 || arg.Imm > 0xffffffff {
			return indices, fmt.Errorf("wasm: %s expects unsigned 32-bit index immediates", op)
		}
		indices[i] = uint32(arg.Imm)
	}
	return indices, nil
}

func (s *wasmExtState) modulePop(op string, ty asm.LLVMType) (wasmValue, error) {
	v, err := s.pop(op)
	if err != nil {
		return v, err
	}
	if v.typ != ty || v.stackAddr {
		return v, fmt.Errorf("wasm: %s expects %s, got %s", op, ty, v.typ)
	}
	return v, nil
}

func (s *wasmExtState) moduleCopyArgs(op string) ([]string, error) {
	args := make([]string, 3)
	// Stack order is destination, source, length.
	for i := len(args) - 1; i >= 0; i-- {
		v, err := s.modulePop(op, asm.I32)
		if err != nil {
			return nil, err
		}
		args[i] = "i32 " + v.val
	}
	return args, nil
}

func (s *wasmExtState) moduleCall(name string, ret asm.LLVMType, args ...string) {
	fmt.Fprint(s.b, "  ")
	if ret != asm.Void {
		v := "%" + s.newTmp()
		fmt.Fprintf(s.b, "%s = ", v)
		s.push(wasmValue{typ: ret, val: v})
	}
	fmt.Fprintf(s.b, "call %s %s(%s)\n", ret, name, strings.Join(args, ", "))
}

func (s *wasmExtState) moduleIntrinsic(name string, ret asm.LLVMType, params string, args ...string) error {
	symbol := asm.LLVMGlobal(name)
	if err := s.module.declare(name, fmt.Sprintf("declare %s %s(%s)", ret, symbol, params)); err != nil {
		return err
	}
	s.moduleCall(symbol, ret, args...)
	return nil
}

func (s *wasmExtState) nativeTableSize(table string) (wasmValue, error) {
	const name = "llvm.wasm.table.size"
	if err := s.module.declare(name, "declare i32 @llvm.wasm.table.size(ptr addrspace(1))"); err != nil {
		return wasmValue{}, err
	}
	result := "%" + s.newTmp()
	fmt.Fprintf(s.b, "  %s = call i32 @llvm.wasm.table.size(%s)\n", result, table)
	return wasmValue{typ: asm.I32, val: result}, nil
}

func (s *wasmExtState) lowerModuleInstruction(op string, ins asm.Instr) error {
	m := s.module
	if m == nil || (m.target != "wasm32" && m.target != "wasm64") {
		return fmt.Errorf("%w: wasm %s needs an explicit WebAssembly target", asm.ErrProbeNeedsContext, op)
	}
	switch op {
	case "MEMORYINIT", "DATADROP", "TABLEINIT", "ELEMDROP":
		return s.lowerPassive(op, ins)
	case "REFNULL":
		indices, err := moduleIndices(op, ins, 1, 1)
		if err != nil {
			return err
		}
		if indices[0] == uint32(asm.WASMFuncRef) {
			return s.moduleIntrinsic("llvm.wasm.ref.null.func", "ptr addrspace(20)", "")
		}
		if indices[0] == uint32(asm.WASMExternRef) {
			return s.moduleIntrinsic("llvm.wasm.ref.null.extern", "ptr addrspace(10)", "")
		}
		return fmt.Errorf("wasm: REFNULL requires a funcref ($0x70) or externref ($0x6f) type code")
	}

	min, max := 0, 1
	if op == "TABLECOPY" {
		max = 2
		if len(ins.Args) != 0 {
			min = 2
		}
	}
	indices, err := moduleIndices(op, ins, min, max)
	if err != nil {
		return err
	}
	table, err := m.table(indices[0])
	if err != nil {
		return err
	}
	const tablePtr = "ptr addrspace(1)"
	destination := tablePtr + " " + llvmQuotedGlobal(table.Symbol)
	refTy, suffix, _ := refTypes(table.Ref)
	switch op {
	case "TABLESIZE":
		size, err := s.nativeTableSize(destination)
		if err == nil {
			s.push(size)
		}
		return err
	case "TABLECOPY":
		source, err := m.table(indices[1])
		if err != nil {
			return err
		}
		if source.Ref != table.Ref {
			return fmt.Errorf("wasm: TABLECOPY needs source and destination tables of the same reference type")
		}
		args, err := s.moduleCopyArgs(op)
		if err != nil {
			return err
		}
		return s.moduleIntrinsic("llvm.wasm.table.copy", asm.Void, tablePtr+", "+tablePtr+", i32, i32, i32",
			destination, tablePtr+" "+llvmQuotedGlobal(source.Symbol), args[0], args[1], args[2])
	case "TABLEGET":
		index, err := s.modulePop(op, asm.I32)
		if err != nil {
			return err
		}
		size, err := s.nativeTableSize(destination)
		if err != nil {
			return err
		}
		// LLVM treats table.get as a pure load and can delete it if its
		// result is dropped. Wasm's bounds trap remains observable.
		bad := s.newTmp()
		fmt.Fprintf(s.b, "  %%%s = icmp uge i32 %s, %s\n", bad, index.val, size.val)
		emitTrapIf(s.b, s.newTmp, bad)
		return s.moduleIntrinsic("llvm.wasm.table.get."+suffix, refTy, tablePtr+", i32", destination, "i32 "+index.val)
	case "TABLEFILL", "TABLEGROW":
		count, err := s.modulePop(op, asm.I32)
		if err != nil {
			return err
		}
		ref, err := s.modulePop(op, refTy)
		if err != nil {
			return err
		}
		if op == "TABLEGROW" {
			return s.moduleIntrinsic("llvm.wasm.table.grow."+suffix, asm.I32, tablePtr+", "+string(refTy)+", i32",
				destination, string(refTy)+" "+ref.val, "i32 "+count.val)
		}
		index, err := s.modulePop(op, asm.I32)
		if err != nil {
			return err
		}
		return s.moduleIntrinsic("llvm.wasm.table.fill."+suffix, asm.Void, tablePtr+", i32, "+string(refTy)+", i32",
			destination, "i32 "+index.val, string(refTy)+" "+ref.val, "i32 "+count.val)
	}
	return fmt.Errorf("unsupported wasm module instruction %s", op)
}

func (s *wasmExtState) lowerPassive(op string, ins asm.Instr) error {
	m := s.module
	init := op == "MEMORYINIT" || op == "TABLEINIT"
	max := 1
	if init {
		max = 2
	}
	indices, err := moduleIndices(op, ins, 1, max)
	if err != nil {
		return err
	}
	var binding asm.WASMImportBinding
	switch op {
	case "MEMORYINIT":
		if m.target != "wasm32" || indices[1] != 0 {
			return fmt.Errorf("%w: wasm MEMORYINIT requires wasm32 memory 0", asm.ErrProbeNeedsContext)
		}
		binding = m.bindings.DataSegments[indices[0]].Init
	case "DATADROP":
		binding = m.bindings.DataSegments[indices[0]].Drop
	case "TABLEINIT":
		if _, _, err := m.validateTable(indices[1]); err != nil {
			return err
		}
		binding = m.bindings.ElemSegments[indices[0]].InitByTable[indices[1]]
	case "ELEMDROP":
		binding = m.bindings.ElemSegments[indices[0]].Drop
	}
	symbol, err := m.importFunc(binding, init)
	if err != nil {
		return fmt.Errorf("%s segment %d: %w", op, indices[0], err)
	}
	var args []string
	if init {
		args, err = s.moduleCopyArgs(op)
		if err != nil {
			return err
		}
	}
	s.moduleCall(symbol, asm.Void, args...)
	return nil
}
