package wasm

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

type wasmValue struct {
	typ       asm.LLVMType
	val       string
	stackAddr bool
}

// A direct-ABI result slot can be written on every path, no path, or some
// paths. The union at structured exits preserves that distinction.
type resultPaths uint8

const (
	resultUnset resultPaths = 1 << iota
	resultStored
)

type wasmControlFrame struct {
	kind                      string
	name                      string
	startLabel                string
	elseLabel                 string
	endLabel                  string
	baseStack                 []wasmValue
	resultType                asm.LLVMType
	resultSlot                string
	inElse                    bool
	entryResults, exitResults resultPaths
}

// TranslateFunc lowers WebAssembly Plan 9 stack instructions into ordinary
// LLVM SSA. The direct ABI maps FP operands through FuncSig.Frame. The Go ABI
// instead recreates the official compiler's linear-memory stack, register
// globals, resumable calls, and unwind return protocol.
func TranslateFunc(b *strings.Builder, fn asm.Func, sig asm.FuncSig, resolve func(string) string, sigs map[string]asm.FuncSig, wasmABI asm.WASMABI, annotateSource bool, module *Module) error {
	useGoStack := wasmABI == asm.WASMABIGo
	goABI := useGoStack && !sig.WASMNative
	physicalRet := sig.Ret
	if goABI {
		physicalRet = asm.I32
	}
	fmt.Fprintf(b, "define %s %s(", physicalRet, asm.LLVMGlobal(sig.Name))
	argIndex := 0
	if goABI {
		b.WriteString("i32 %pc_b")
		argIndex++
	} else if sig.WASMContext != "" {
		fmt.Fprintf(b, "%s %%wasm_context", sig.WASMContext)
		argIndex++
	}
	for i, typ := range sig.Args {
		if goABI {
			break
		}
		if argIndex > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(b, "%s %%arg%d", typ, i)
		argIndex++
	}
	b.WriteString(")")
	if sig.Attrs != "" {
		b.WriteString(" " + sig.Attrs)
	}
	b.WriteString(" null_pointer_is_valid {\nentry:\n")

	var (
		stack           []wasmValue
		regSlots        = make(map[asm.Reg]string)
		regInitialized  = make(map[asm.Reg]bool)
		resultState     = resultUnset
		tmp             int
		blockTerminated bool
	)
	if !useGoStack && len(sig.Frame.Results) == 1 {
		fmt.Fprintf(b, "  %%wasm_fp_result = alloca %s\n", sig.Frame.Results[0].Type)
	}
	newTmp := func() string {
		tmp++
		return fmt.Sprintf("wasm%d", tmp)
	}
	em := asm.NewIREmitter(b, newTmp)
	push := func(v wasmValue) { stack = append(stack, v) }
	pop := func(op string) (wasmValue, error) {
		if len(stack) == 0 {
			return wasmValue{}, fmt.Errorf("%s: operand stack underflow", op)
		}
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v, nil
	}
	intBits := func(t asm.LLVMType) int {
		switch t {
		case asm.I1:
			return 1
		case asm.I8:
			return 8
		case asm.I16:
			return 16
		case asm.I32:
			return 32
		case asm.I64:
			return 64
		}
		return 0
	}
	cast := func(v wasmValue, to asm.LLVMType, signed bool) (wasmValue, error) {
		if v.stackAddr {
			return wasmValue{}, fmt.Errorf("cannot cast stack-address marker to %s", to)
		}
		if v.typ == to {
			return v, nil
		}
		var out string
		fb, tb := intBits(v.typ), intBits(to)
		switch {
		case isWasmV128(v.typ) && isWasmV128(to):
			out = em.Bitcast(string(v.typ), v.val, string(to))
		case v.typ == asm.Ptr && (to == asm.I32 || to == asm.I64):
			out = em.PtrToInt(v.val, string(to))
		case (v.typ == asm.I32 || v.typ == asm.I64) && to == asm.Ptr:
			out = em.IntToPtr(string(v.typ), v.val)
		case fb > 0 && tb > 0 && fb < tb && (tb == 32 || tb == 64):
			op := "zext"
			if signed {
				op = "sext"
			}
			out = em.Cast(op, string(v.typ), v.val, string(to))
		case fb > 0 && tb > 0 && fb > tb:
			out = em.Trunc(string(v.typ), v.val, string(to))
		default:
			return wasmValue{}, fmt.Errorf("unsupported wasm cast %s to %s", v.typ, to)
		}
		return wasmValue{typ: to, val: out}, nil
	}
	popCast := func(op string, to asm.LLVMType) (wasmValue, error) {
		v, err := pop(op)
		if err != nil {
			return wasmValue{}, err
		}
		return cast(v, to, false)
	}
	wasmRType := asm.I64
	argRegTypes := make(map[asm.Reg]asm.LLVMType, len(sig.ArgRegs))
	for i, reg := range sig.ArgRegs {
		if i < len(sig.Args) {
			argRegTypes[reg] = sig.Args[i]
		}
		if i < len(sig.Args) && strings.HasPrefix(strings.ToUpper(string(reg)), "R") && (sig.Args[i] == asm.I32 || sig.Args[i] == asm.I64) {
			wasmRType = sig.Args[i]
			break
		}
	}
	registerType := func(reg asm.Reg) (asm.LLVMType, error) {
		name := strings.ToUpper(string(reg))
		switch {
		case argRegTypes[reg] != "":
			return argRegTypes[reg], nil
		case useGoStack && (name == "SP" || name == "PAUSE"):
			return asm.I32, nil
		case useGoStack && (name == "CTXT" || name == "G" || strings.HasPrefix(name, "RET")):
			return asm.I64, nil
		case name == "CTXT" && sig.WASMContext != "":
			return sig.WASMContext, nil
		case strings.HasPrefix(name, "R"), name == "CTXT", name == "G", strings.HasPrefix(name, "RET"), name == "PAUSE":
			return wasmRType, nil
		case name == "PC_B":
			return asm.I32, nil
		case strings.HasPrefix(name, "F"):
			n := 0
			if _, err := fmt.Sscanf(name, "F%d", &n); err != nil {
				return "", fmt.Errorf("invalid wasm register %s", reg)
			}
			if n < 16 {
				return "float", nil
			}
			return "double", nil
		case strings.HasPrefix(name, "V"):
			return "<4 x i32>", nil
		default:
			return "", fmt.Errorf("unsupported wasm register %s", reg)
		}
	}
	for i, ins := range fn.Instrs {
		switch asm.NormalizeInstructionOpcode(ins.Op) {
		case "IF", "LOOP", "BLOCK":
			if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm {
				if typ := wasmBlockResultType(ins.Args[0].Imm); typ != "" {
					fmt.Fprintf(b, "  %%wasm_control_result_%d = alloca %s\n", i, typ)
				}
			}
		}
	}
	for _, ins := range fn.Instrs {
		for _, arg := range ins.Args {
			var reg asm.Reg
			if arg.Kind == asm.OpReg {
				reg = arg.Reg
			} else if arg.Kind == asm.OpMem {
				reg = arg.Mem.Base
			} else {
				continue
			}
			if reg == "" || reg == asm.SP || useGoStack && wasmGoGlobalRegister(reg) {
				continue
			}
			if _, ok := regSlots[reg]; ok {
				continue
			}
			typ, err := registerType(reg)
			if err != nil {
				return err
			}
			slot := "wasm_reg_" + strings.ReplaceAll(string(reg), ".", "_")
			regSlots[reg] = slot
			fmt.Fprintf(b, "  %%%s = alloca %s\n", slot, typ)
			em.Store(string(typ), asm.LLVMZeroValue(typ), "%"+slot)
		}
	}
	for i, reg := range sig.ArgRegs {
		if goABI || i >= len(sig.Args) || reg == asm.SP {
			continue
		}
		slot, ok := regSlots[reg]
		if !ok {
			continue
		}
		typ, err := registerType(reg)
		if err != nil {
			return err
		}
		v, err := cast(wasmValue{typ: sig.Args[i], val: fmt.Sprintf("%%arg%d", i)}, typ, false)
		if err != nil {
			return fmt.Errorf("initialize %s from argument %d: %w", reg, i, err)
		}
		em.Store(string(typ), v.val, "%"+slot)
		regInitialized[reg] = true
	}
	if goABI {
		if slot, ok := regSlots["PC_B"]; ok {
			em.Store("i32", "%pc_b", "%"+slot)
			regInitialized["PC_B"] = true
		}
	}
	if !useGoStack && sig.WASMContext != "" {
		if slot, ok := regSlots["CTXT"]; ok {
			em.Store(string(sig.WASMContext), "%wasm_context", "%"+slot)
			regInitialized["CTXT"] = true
		}
	}
	loadRegister := func(reg asm.Reg) (wasmValue, error) {
		typ, err := registerType(reg)
		if err != nil {
			return wasmValue{}, err
		}
		if useGoStack && wasmGoGlobalRegister(reg) {
			name := newTmp()
			fmt.Fprintf(b, "  %%%s = load %s, ptr addrspace(1) %s\n", name, typ, asm.LLVMGlobal(GoGlobalName(reg)))
			return wasmValue{typ: typ, val: "%" + name}, nil
		}
		slot, ok := regSlots[reg]
		if !ok {
			return wasmValue{}, fmt.Errorf("register %s is not available", reg)
		}
		if reg == "CTXT" && !regInitialized[reg] {
			return wasmValue{}, fmt.Errorf("CTXT requires an explicit closure-environment ABI input")
		}
		return wasmValue{typ: typ, val: em.Load(string(typ), "%"+slot)}, nil
	}
	storeRegister := func(reg asm.Reg, value wasmValue) (wasmValue, error) {
		typ, err := registerType(reg)
		if err != nil {
			return wasmValue{}, err
		}
		if value, err = cast(value, typ, false); err != nil {
			return wasmValue{}, err
		}
		if useGoStack && wasmGoGlobalRegister(reg) {
			fmt.Fprintf(b, "  store %s %s, ptr addrspace(1) %s\n", typ, value.val, asm.LLVMGlobal(GoGlobalName(reg)))
			return value, nil
		}
		slot, ok := regSlots[reg]
		if !ok {
			return wasmValue{}, fmt.Errorf("register %s is not available", reg)
		}
		em.Store(string(typ), value.val, "%"+slot)
		regInitialized[reg] = true
		return value, nil
	}
	addressPtr := func(v wasmValue, offset int64) (wasmValue, error) {
		v, err := cast(v, asm.Ptr, false)
		if err != nil || offset == 0 {
			return v, err
		}
		return wasmValue{typ: asm.Ptr, val: em.GEP("i8", v.val, "i32", strconv.FormatInt(offset, 10))}, nil
	}
	// A Wasm memarg adds its unsigned offset without wrapping at 32 bits.
	memargPtr := func(base wasmValue, offset int64) (wasmValue, error) {
		if offset < 0 || offset > 0xffffffff {
			return wasmValue{}, fmt.Errorf("invalid wasm32 memory offset %d", offset)
		}
		if offset > 0 {
			integer, err := cast(base, asm.I32, false)
			if err != nil {
				return wasmValue{}, err
			}
			emitTrapIf(b, newTmp, em.ICmp("ugt", "i32", integer.val, strconv.FormatInt(0xffffffff-offset, 10)))
		}
		return addressPtr(base, offset)
	}
	goFrameAddress := func(offset int64) (wasmValue, error) {
		sp, err := loadRegister(asm.SP)
		if err != nil {
			return wasmValue{}, err
		}
		return addressPtr(sp, fn.FrameSize+8+offset)
	}
	loadVol := func(ty asm.LLVMType, ptr string) wasmValue {
		t := newTmp()
		fmt.Fprintf(b, "  %%%s = load volatile %s, ptr %s, align 1\n", t, ty, ptr)
		return wasmValue{typ: ty, val: "%" + t}
	}
	storeVol := func(ty asm.LLVMType, val, ptr string) {
		fmt.Fprintf(b, "  store volatile %s %s, ptr %s, align 1\n", ty, val, ptr)
	}
	frameParam := func(arg asm.Operand, width asm.LLVMType) (wasmValue, error) {
		for _, slot := range sig.Frame.Params {
			if slot.Offset != arg.FPOffset {
				continue
			}
			if useGoStack {
				address, err := goFrameAddress(arg.FPOffset)
				if err != nil {
					return wasmValue{}, err
				}
				return loadVol(width, address.val), nil
			}
			if slot.Index < 0 || slot.Index >= len(sig.Args) {
				return wasmValue{}, fmt.Errorf("FP parameter %s has invalid argument index %d", arg, slot.Index)
			}
			value := fmt.Sprintf("%%arg%d", slot.Index)
			if slot.Field >= 0 {
				value = em.ExtractValue(string(sig.Args[slot.Index]), value, slot.Field)
			}
			return wasmValue{typ: slot.Type, val: value}, nil
		}
		return wasmValue{}, fmt.Errorf("unknown FP parameter %s", arg)
	}
	storeResult := func(arg asm.Operand, value wasmValue, explicitBase *wasmValue) error {
		for _, slot := range sig.Frame.Results {
			if slot.Offset != arg.FPOffset {
				continue
			}
			if useGoStack {
				var address wasmValue
				var err error
				if explicitBase != nil {
					address, err = memargPtr(*explicitBase, fn.FrameSize+8+arg.FPOffset)
				} else {
					address, err = goFrameAddress(arg.FPOffset)
				}
				if err != nil {
					return err
				}
				storeVol(value.typ, value.val, address.val)
				return nil
			}
			if value.typ != slot.Type {
				fromType := value.typ
				var err error
				if value, err = cast(value, slot.Type, false); err != nil {
					return fmt.Errorf("FP result %s has type %s, want %s: %w", arg, fromType, slot.Type, err)
				}
			}
			if len(sig.Frame.Results) > 1 {
				return errors.New("multiple FP result slots are unsupported by the direct WebAssembly ABI")
			}
			em.Store(string(value.typ), value.val, "%wasm_fp_result")
			resultState = resultStored
			return nil
		}
		return fmt.Errorf("unknown FP result %s", arg)
	}
	storeStackResult := func(op string, arg asm.Operand, v wasmValue) error {
		if useGoStack {
			base, err := pop(op)
			if err != nil {
				return err
			}
			return storeResult(arg, v, &base)
		}
		if len(stack) != 0 && stack[len(stack)-1].stackAddr {
			stack = stack[:len(stack)-1]
		}
		return storeResult(arg, v, nil)
	}
	loadOperand := func(arg asm.Operand, width asm.LLVMType) (wasmValue, error) {
		var v wasmValue
		var err error
		switch arg.Kind {
		case asm.OpFP:
			v, err = frameParam(arg, width)
		case asm.OpFPAddr:
			if !useGoStack {
				return wasmValue{}, fmt.Errorf("linear-memory FP addresses require the Go WebAssembly ABI")
			}
			v, err = goFrameAddress(arg.FPOffset)
		case asm.OpReg:
			v, err = loadRegister(arg.Reg)
		case asm.OpImm:
			v = wasmValue{typ: width, val: strconv.FormatInt(arg.Imm, 10)}
		case asm.OpSym:
			isAddress := strings.HasPrefix(strings.TrimSpace(arg.Sym), "$")
			if isAddress {
				if mem, matched, memErr := asm.ParseWASMMem(strings.TrimSpace(strings.TrimPrefix(arg.Sym, "$"))); matched {
					if memErr != nil {
						return wasmValue{}, memErr
					}
					if mem.OffRaw != "" {
						return wasmValue{}, fmt.Errorf("unresolved wasm memory offset %q", mem.OffRaw)
					}
					base, loadErr := loadRegister(mem.Base)
					if loadErr != nil {
						return wasmValue{}, loadErr
					}
					if v, err = addressPtr(base, mem.Off); err != nil {
						return wasmValue{}, err
					}
					break
				}
			}
			if !strings.HasSuffix(arg.Sym, "(SB)") {
				return wasmValue{}, fmt.Errorf("unresolved wasm symbol %s", arg.Sym)
			}
			base, offset, ok := asm.ParseSBRef(arg.Sym)
			if !ok {
				return wasmValue{}, fmt.Errorf("unsupported wasm symbol address %s", arg)
			}
			base = strings.TrimPrefix(base, "$")
			resolved := resolve(base)
			if name := asm.SBDataSymbol(base); name != base {
				if _, foundFn := sigs[resolved]; !foundFn {
					resolved = resolve(name)
				}
			}
			v = wasmValue{typ: asm.Ptr, val: asm.LLVMGlobal(resolved)}
			if fsig, found := sigs[resolved]; found && isAddress && useGoStack {
				if offset != 0 {
					return wasmValue{}, fmt.Errorf("unsupported Go function PC addend %d", offset)
				}
				v.val = asm.LLVMGlobal(asm.FuncSigSymbol(resolved, fsig))
				v = wasmValue{typ: asm.I64, val: em.Bin("shl", "i64", fmt.Sprintf("ptrtoint (ptr %s to i64)", v.val), "16")}
				break
			}
			if offset != 0 {
				if v, err = addressPtr(v, offset); err != nil {
					return wasmValue{}, err
				}
			}
			if !isAddress {
				v = loadVol(width, v.val)
			}
		case asm.OpMem:
			if arg.Mem.Base == asm.SP && !useGoStack {
				return wasmValue{}, fmt.Errorf("linear-memory SP operands are not available in the direct Go ABI")
			}
			base, loadErr := loadRegister(arg.Mem.Base)
			if loadErr != nil {
				return wasmValue{}, fmt.Errorf("load %s: %w", arg, loadErr)
			}
			address, addressErr := memargPtr(base, arg.Mem.Off)
			if addressErr != nil {
				return wasmValue{}, addressErr
			}
			v = loadVol(width, address.val)
		default:
			return wasmValue{}, fmt.Errorf("unsupported wasm source operand %s", arg)
		}
		if err != nil {
			return wasmValue{}, err
		}
		if v.typ != width && width != "" {
			v, err = cast(v, width, false)
		}
		return v, err
	}
	storeOperand := func(arg asm.Operand, value wasmValue) error {
		switch arg.Kind {
		case asm.OpReg:
			_, err := storeRegister(arg.Reg, value)
			return err
		case asm.OpFP:
			return storeResult(arg, value, nil)
		case asm.OpMem:
			if arg.Mem.Base == asm.SP && !useGoStack {
				return fmt.Errorf("linear-memory SP operands are not available in the direct Go ABI")
			}
			base, err := loadRegister(arg.Mem.Base)
			if err != nil {
				return fmt.Errorf("store %s: %w", arg, err)
			}
			address, err := memargPtr(base, arg.Mem.Off)
			if err != nil {
				return err
			}
			storeVol(value.typ, value.val, address.val)
			return nil
		case asm.OpSym:
			base, offset, ok := asm.ParseSBRef(arg.Sym)
			if !ok {
				return fmt.Errorf("unsupported wasm symbol destination %s", arg)
			}
			address := wasmValue{typ: asm.Ptr, val: asm.LLVMGlobal(resolve(asm.SBDataSymbol(strings.TrimPrefix(base, "$"))))}
			if offset != 0 {
				var err error
				if address, err = addressPtr(address, offset); err != nil {
					return err
				}
			}
			storeVol(value.typ, value.val, address.val)
			return nil
		default:
			return fmt.Errorf("unsupported wasm destination operand %s", arg)
		}
	}
	adjustGoSP := func(delta int64) error {
		sp, err := loadRegister(asm.SP)
		if err != nil {
			return err
		}
		op, mag := "add", delta
		if delta < 0 {
			op, mag = "sub", -delta
		}
		_, err = storeRegister(asm.SP, wasmValue{typ: asm.I32, val: em.Bin(op, "i32", sp.val, strconv.FormatInt(mag, 10))})
		return err
	}
	popGoIndirectTarget := func(op string) (string, error) {
		target, err := popCast(op, asm.I64)
		if err != nil {
			return "", err
		}
		target32, err := cast(wasmValue{typ: asm.I64, val: em.Bin("lshr", "i64", target.val, "16")}, asm.I32, false)
		if err != nil {
			return "", err
		}
		targetPtr, err := cast(target32, asm.Ptr, false)
		return targetPtr.val, err
	}
	emitGoFrameReturn := func(retVal int) error {
		if err := adjustGoSP(fn.FrameSize + 8); err != nil {
			return err
		}
		fmt.Fprintf(b, "  ret i32 %d\n", retVal)
		blockTerminated = true
		return nil
	}
	emitReturn := func() error {
		if goABI {
			return emitGoFrameReturn(0)
		}
		if len(sig.Frame.Results) > 1 {
			return errors.New("multiple FP result slots are unsupported by the direct WebAssembly ABI")
		}
		if sig.Ret == asm.Void {
			b.WriteString("  ret void\n")
			blockTerminated = true
			return nil
		}
		if resultState == resultStored|resultUnset {
			return fmt.Errorf("FP result is only written on some paths to RET")
		}
		var value wasmValue
		if resultState == resultStored {
			typ := sig.Frame.Results[0].Type
			if typ != sig.Ret && !(isWasmV128(typ) && isWasmV128(sig.Ret)) {
				return fmt.Errorf("return type %s does not match stored result %s", sig.Ret, typ)
			}
			value = wasmValue{typ: typ, val: em.Load(string(typ), "%wasm_fp_result")}
		} else if len(stack) > 0 {
			value = stack[len(stack)-1]
		}
		if isWasmV128(value.typ) && isWasmV128(sig.Ret) {
			var err error
			if value, err = cast(value, sig.Ret, false); err != nil {
				return err
			}
		}
		if !value.stackAddr && value.typ == sig.Ret {
			fmt.Fprintf(b, "  ret %s %s\n", sig.Ret, value.val)
			blockTerminated = true
			return nil
		}
		return fmt.Errorf("missing %s return value", sig.Ret)
	}
	emitRawReturn := func() error {
		if physicalRet == asm.Void {
			b.WriteString("  ret void\n")
			blockTerminated = true
			return nil
		}
		v, err := popCast("Return", physicalRet)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "  ret %s %s\n", physicalRet, v.val)
		blockTerminated = true
		return nil
	}
	emitTailCall := func(arg asm.Operand) error {
		if goABI && arg.Kind == asm.OpInvalid {
			targetPtr, err := popGoIndirectTarget("JMP")
			if err != nil {
				return err
			}
			name := newTmp()
			fmt.Fprintf(b, "  %%%s = tail call i32 %s(i32 0)\n  ret i32 %%%s\n", name, targetPtr, name)
			blockTerminated = true
			return nil
		}
		if arg.Kind != asm.OpSym || !strings.HasSuffix(arg.Sym, "(SB)") {
			return fmt.Errorf("JMP expects a direct (SB) symbol")
		}
		callee := resolve(strings.TrimSuffix(arg.Sym, "(SB)"))
		calleeSig, ok := sigs[callee]
		if !ok {
			return fmt.Errorf("missing signature for tail target %q", callee)
		}
		if goABI {
			if calleeSig.WASMNative {
				return fmt.Errorf("Go ABI tail target %q uses a native WebAssembly signature", callee)
			}
			name := newTmp()
			fmt.Fprintf(b, "  %%%s = tail call i32 %s(i32 0)\n  ret i32 %%%s\n", name, asm.LLVMGlobal(asm.FuncSigSymbol(callee, calleeSig)), name)
			blockTerminated = true
			return nil
		}
		if len(calleeSig.Args) != len(sig.Args) {
			return fmt.Errorf("tail target %q needs %d arguments, caller has %d", callee, len(calleeSig.Args), len(sig.Args))
		}
		for i := range sig.Args {
			if sig.Args[i] != calleeSig.Args[i] {
				return fmt.Errorf("tail target %q argument %d has type %s, caller has %s", callee, i, calleeSig.Args[i], sig.Args[i])
			}
		}
		if sig.Ret != calleeSig.Ret {
			return fmt.Errorf("tail target %q returns %s, caller returns %s", callee, calleeSig.Ret, sig.Ret)
		}
		var args strings.Builder
		if calleeSig.WASMContext != "" {
			context, err := loadRegister("CTXT")
			if err != nil {
				return fmt.Errorf("tail target %q context: %w", callee, err)
			}
			if context, err = cast(context, calleeSig.WASMContext, false); err != nil {
				return fmt.Errorf("tail target %q context: %w", callee, err)
			}
			fmt.Fprintf(&args, "%s %s", context.typ, context.val)
		}
		for i, typ := range calleeSig.Args {
			if args.Len() != 0 {
				args.WriteString(", ")
			}
			fmt.Fprintf(&args, "%s %%arg%d", typ, i)
		}
		sym := asm.LLVMGlobal(asm.FuncSigSymbol(callee, calleeSig))
		if calleeSig.Ret == asm.Void {
			fmt.Fprintf(b, "  tail call void %s(%s)\n  ret void\n", sym, args.String())
		} else {
			name := newTmp()
			fmt.Fprintf(b, "  %%%s = tail call %s %s(%s)\n  ret %s %%%s\n", name, calleeSig.Ret, sym, args.String(), calleeSig.Ret, name)
		}
		blockTerminated = true
		return nil
	}
	emitLocalCall := func(arg asm.Operand) error {
		if arg.Kind != asm.OpSym || !strings.HasSuffix(arg.Sym, "(SB)") {
			return fmt.Errorf("Call expects a direct (SB) symbol")
		}
		if !useGoStack && !strings.HasSuffix(arg.Sym, "<>(SB)") {
			return fmt.Errorf("Call currently supports file-local wasm helpers only")
		}
		callee := resolve(strings.TrimSuffix(arg.Sym, "(SB)"))
		calleeSig, ok := sigs[callee]
		if !ok {
			return fmt.Errorf("missing signature for local call target %q", callee)
		}
		argTypes, retType := calleeSig.Args, calleeSig.Ret
		if useGoStack && !calleeSig.WASMNative {
			argTypes, retType = []asm.LLVMType{asm.I32}, asm.I32
		}
		if len(stack) < len(argTypes) {
			return fmt.Errorf("local call %q needs %d stack arguments, have %d", callee, len(argTypes), len(stack))
		}
		args := make([]wasmValue, len(argTypes))
		for i := len(args) - 1; i >= 0; i-- {
			v, _ := pop("Call")
			var err error
			if v, err = cast(v, argTypes[i], false); err != nil {
				return fmt.Errorf("local call %q argument %d: %w", callee, i, err)
			}
			args[i] = v
		}
		var argText strings.Builder
		if !useGoStack && calleeSig.WASMContext != "" {
			context, err := loadRegister("CTXT")
			if err != nil {
				return fmt.Errorf("local call %q context: %w", callee, err)
			}
			if context, err = cast(context, calleeSig.WASMContext, false); err != nil {
				return fmt.Errorf("local call %q context: %w", callee, err)
			}
			fmt.Fprintf(&argText, "%s %s", context.typ, context.val)
		}
		for _, v := range args {
			if argText.Len() != 0 {
				argText.WriteString(", ")
			}
			fmt.Fprintf(&argText, "%s %s", v.typ, v.val)
		}
		sym := asm.LLVMGlobal(asm.FuncSigSymbol(callee, calleeSig))
		if retType == asm.Void {
			em.CallVoid(sym, argText.String())
			return nil
		}
		push(wasmValue{typ: retType, val: em.Call(string(retType), sym, argText.String())})
		return nil
	}
	isSigpanic := func(arg asm.Operand) bool {
		if arg.Kind != asm.OpSym {
			return false
		}
		raw := strings.TrimSuffix(arg.Sym, "(SB)")
		return raw == "runtime·sigpanic" || raw == "runtime.sigpanic" || resolve(raw) == "runtime.sigpanic"
	}
	emitGoCall := func(arg asm.Operand, pcID int, resumeLabel string, canResume bool) error {
		if !useGoStack {
			return fmt.Errorf("Go ABI CALL requires the Go WebAssembly ABI")
		}
		if canResume && resumeLabel == "" {
			return errors.New("resumable Go ABI CALL is missing its resume label")
		}
		var callTarget string
		if arg.Kind == asm.OpInvalid {
			var err error
			if callTarget, err = popGoIndirectTarget("CALL"); err != nil {
				return err
			}
		} else {
			if arg.Kind != asm.OpSym || !strings.HasSuffix(arg.Sym, "(SB)") {
				return fmt.Errorf("Go ABI CALL expects a direct (SB) symbol or an operand-stack target")
			}
			callee := resolve(strings.TrimSuffix(arg.Sym, "(SB)"))
			calleeSig, ok := sigs[callee]
			if !ok {
				return fmt.Errorf("missing signature for Go ABI call target %q", callee)
			}
			if calleeSig.WASMNative {
				return fmt.Errorf("Go ABI CALL target %q uses a native WebAssembly signature", callee)
			}
			callTarget = asm.LLVMGlobal(asm.FuncSigSymbol(callee, calleeSig))
		}
		if len(stack) != 0 {
			return fmt.Errorf("Go ABI CALL requires an otherwise empty WebAssembly operand stack")
		}
		sp, err := loadRegister(asm.SP)
		if err != nil {
			return err
		}
		callerSP := em.Bin("sub", "i32", sp.val, "8")
		if _, err := storeRegister(asm.SP, wasmValue{typ: asm.I32, val: callerSP}); err != nil {
			return err
		}
		callerAddr, err := cast(wasmValue{typ: asm.I32, val: callerSP}, asm.Ptr, false)
		if err != nil {
			return err
		}
		pc := em.Bin("shl", "i64", em.PtrToInt(asm.LLVMGlobal(sig.Name), "i64"), "16")
		if pcID != 0 {
			pc = em.Bin("or", "i64", pc, strconv.Itoa(pcID))
		}
		em.StoreAlign("i64", pc, callerAddr.val, 1)
		isUnwind := em.ICmp("ne", "i32", em.Call("i32", callTarget, "i32 0"), "0")
		unwindLabel := "wasm_call_unwind_" + newTmp()
		if canResume {
			fmt.Fprintf(b, "  br i1 %s, label %%%s, label %%%s\n%s:\n  ret i32 1\n%s:\n", isUnwind, unwindLabel, resumeLabel, unwindLabel, resumeLabel)
		} else {
			continueLabel := "wasm_call_continue_" + newTmp()
			fmt.Fprintf(b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", isUnwind, unwindLabel, continueLabel, unwindLabel)
			if isSigpanic(arg) && goABI {
				b.WriteString("  ret i32 1\n")
			} else {
				b.WriteString("  call void @llvm.trap()\n  unreachable\n")
			}
			fmt.Fprintf(b, "%s:\n", continueLabel)
		}
		blockTerminated = false
		return nil
	}
	emitIntBinary := func(op string, typ asm.LLVMType, llvmOp string) error {
		rhs, err := popCast(op, typ)
		if err != nil {
			return err
		}
		lhs, err := popCast(op, typ)
		if err != nil {
			return err
		}
		width := 32
		if typ == asm.I64 {
			width = 64
		}
		switch llvmOp {
		case "shl", "ashr", "lshr":
			rhs.val = em.Bin("and", string(typ), rhs.val, strconv.Itoa(width-1))
		case "sdiv", "udiv", "srem", "urem":
			invalid := em.ICmp("eq", string(typ), rhs.val, "0")
			if llvmOp == "sdiv" {
				overflow := em.Bin("and", "i1", em.ICmp("eq", string(typ), lhs.val, strconv.FormatInt(int64(-1)<<(width-1), 10)), em.ICmp("eq", string(typ), rhs.val, "-1"))
				invalid = em.Bin("or", "i1", invalid, overflow)
			}
			emitTrapIf(b, newTmp, invalid)
			if llvmOp == "srem" {
				rhs.val = em.Select(em.ICmp("eq", string(typ), rhs.val, "-1"), string(typ), "1", rhs.val)
			}
		}
		push(wasmValue{typ: typ, val: em.Bin(llvmOp, string(typ), lhs.val, rhs.val)})
		return nil
	}
	emitIntCompare := func(op string, typ asm.LLVMType, pred string, unary bool) error {
		rhs := wasmValue{typ: typ, val: "0"}
		var err error
		if !unary {
			if rhs, err = popCast(op, typ); err != nil {
				return err
			}
		}
		lhs, err := popCast(op, typ)
		if err != nil {
			return err
		}
		push(wasmValue{typ: asm.I32, val: em.ZExt("i1", em.ICmp(pred, string(typ), lhs.val, rhs.val), "i32")})
		return nil
	}
	emitMemoryLoad := func(op string, offset int64, spec wasmMemoryLoadOp) error {
		address, err := pop(op)
		if err != nil {
			return err
		}
		if address, err = memargPtr(address, offset); err != nil {
			return err
		}
		v := loadVol(spec.loadType, address.val)
		if spec.loadType != spec.resultType {
			if v, err = cast(v, spec.resultType, spec.signed); err != nil {
				return err
			}
		}
		push(v)
		return nil
	}
	emitMemoryStore := func(op string, offset int64, spec wasmMemoryStoreOp) error {
		value, err := popCast(op, spec.storeType)
		if err != nil {
			return err
		}
		address, err := pop(op)
		if err != nil {
			return err
		}
		if address, err = memargPtr(address, offset); err != nil {
			return err
		}
		storeVol(spec.storeType, value.val, address.val)
		return nil
	}
	root := &wasmControlFrame{kind: "function", endLabel: "wasm_function_return"}
	if physicalRet != asm.Void {
		root.resultType, root.resultSlot = physicalRet, "wasm_function_result"
		fmt.Fprintf(b, "  %%%s = alloca %s\n", root.resultSlot, root.resultType)
	}
	var (
		controls       = []*wasmControlFrame{root}
		pendingName    string
		rootBranchUsed bool
	)
	copyStack := func(values []wasmValue) []wasmValue { return append([]wasmValue(nil), values...) }
	newLabel := func(prefix string) string { return prefix + "_" + newTmp() }
	emitLabel := func(label string) { fmt.Fprintf(b, "%s:\n", label); blockTerminated = false }
	conditionValue := func(op string) (string, error) {
		condition, err := popCast(op, asm.I32)
		if err != nil {
			return "", err
		}
		return em.ICmp("ne", "i32", condition.val, "0"), nil
	}
	storeBlockResult := func(frame *wasmControlFrame, popValue bool) error {
		if frame.resultType == "" {
			return nil
		}
		if len(stack) <= len(frame.baseStack) {
			return fmt.Errorf("%s block is missing its %s result", frame.kind, frame.resultType)
		}
		v := stack[len(stack)-1]
		if popValue {
			stack = stack[:len(stack)-1]
		}
		var err error
		if v, err = cast(v, frame.resultType, false); err != nil {
			return err
		}
		em.Store(string(frame.resultType), v.val, "%"+frame.resultSlot)
		return nil
	}
	finishControlPath := func(frame *wasmControlFrame) error {
		if blockTerminated {
			return nil
		}
		if err := storeBlockResult(frame, true); err != nil {
			return err
		}
		frame.exitResults |= resultState
		fmt.Fprintf(b, "  br label %%%s\n", frame.endLabel)
		blockTerminated = true
		return nil
	}
	controlTarget := func(arg asm.Operand) (*wasmControlFrame, error) {
		if arg.Kind == asm.OpImm {
			depth := int(arg.Imm)
			if depth < 0 || depth >= len(controls) {
				return nil, fmt.Errorf("branch depth %d exceeds %d active controls", depth, len(controls))
			}
			return controls[len(controls)-1-depth], nil
		}
		var name string
		switch arg.Kind {
		case asm.OpIdent:
			name = arg.Ident
		case asm.OpLabel, asm.OpSym:
			name = strings.TrimSuffix(arg.Sym, ":")
		default:
			return nil, fmt.Errorf("unsupported branch target %s", arg)
		}
		for i := len(controls) - 1; i >= 0; i-- {
			if controls[i].name == name {
				return controls[i], nil
			}
		}
		return nil, fmt.Errorf("unknown structured branch target %q", name)
	}
	emitBranch := func(op string, arg asm.Operand, conditional bool) error {
		target, err := controlTarget(arg)
		if err != nil {
			return err
		}
		var condition string
		if conditional {
			if condition, err = conditionValue(op); err != nil {
				return err
			}
		}
		if target.kind != "loop" && target.resultType != "" {
			if err := storeBlockResult(target, !conditional); err != nil {
				return err
			}
		}
		if target.kind == "function" {
			rootBranchUsed = true
		}
		if target.kind != "loop" {
			target.exitResults |= resultState
		}
		label := target.endLabel
		if target.kind == "loop" {
			label = target.startLabel
		}
		if conditional {
			continuation := newLabel("wasm_br_cont")
			fmt.Fprintf(b, "  br i1 %s, label %%%s, label %%%s\n", condition, label, continuation)
			emitLabel(continuation)
			return nil
		}
		fmt.Fprintf(b, "  br label %%%s\n", label)
		blockTerminated = true
		return nil
	}

	type resumePoint struct {
		pc    int
		label string
	}
	resumePoints := make(map[int]resumePoint)
	callPCs := make(map[int]int)
	if useGoStack {
		pcID, depth := 0, 0
		if fn.FrameSize != 0 {
			pcID++
		}
		addResumePoint := func(i int) {
			resumePoints[i] = resumePoint{pc: pcID, label: fmt.Sprintf("wasm_resume_%d", pcID)}
		}
		for i, ins := range fn.Instrs {
			op := asm.NormalizeInstructionOpcode(ins.Op)
			switch op {
			case "BLOCK", "IF", "LOOP":
				depth++
			case "END":
				depth--
			case "NOP":
				pcID++
			case "RESUMEPOINT":
				if !goABI {
					return fmt.Errorf("%w: RESUMEPOINT requires the resumable Go ABI", asm.ErrProbeNeedsContext)
				}
				if depth != 0 || len(ins.Args) != 0 {
					return errors.New("wasm: RESUMEPOINT must appear at top-level control flow with no operands")
				}
				pcID++
				addResumePoint(i)
			case "CALL", "CALLNORESUME":
				if op == "CALL" && depth != 0 {
					return errors.New("Go ABI CALL requires top-level control flow; use CALLNORESUME inside a block")
				}
				pcID++
				callPCs[i] = pcID
				if len(ins.Args) == 1 && isSigpanic(ins.Args[0]) {
					if op == "CALLNORESUME" {
						pcID++
					} else {
						callPCs[i]--
					}
				}
				if op == "CALLNORESUME" {
					next := i + 1
					for next < len(fn.Instrs) && fn.Instrs[next].Op == asm.OpLABEL {
						next++
					}
					if next < len(fn.Instrs) && asm.NormalizeInstructionOpcode(fn.Instrs[next].Op) == "RESUMEPOINT" {
						callPCs[i]++
					}
				}
				if goABI && op == "CALL" {
					addResumePoint(i)
				}
			}
			if pcID >= 1<<16 {
				return errors.New("Go WebAssembly function exceeds the 16-bit PC_B range")
			}
		}
	}
	if goABI {
		b.WriteString("  br label %wasm_dispatch\nwasm_entry_body:\n")
		if fn.FrameSize != 0 {
			if err := adjustGoSP(-fn.FrameSize); err != nil {
				return err
			}
		}
	}

	ext := wasmExtState{b: b, newTmp: newTmp, push: push, pop: pop, cast: cast, addressPtr: memargPtr, module: module}
	deadDepth := 0
	for insIndex, ins := range fn.Instrs {
		op := asm.NormalizeInstructionOpcode(ins.Op)
		if op == "TEXT" {
			continue
		}
		if annotateSource && ins.Raw != "" {
			fmt.Fprintf(b, "  ; %s\n", strings.ReplaceAll(ins.Raw, "\n", " "))
		}
		if op == "RESUMEPOINT" {
			point, ok := resumePoints[insIndex]
			if !ok {
				return fmt.Errorf("%w: RESUMEPOINT requires the resumable Go ABI", asm.ErrProbeNeedsContext)
			}
			if !blockTerminated {
				if len(stack) != 0 {
					return errors.New("RESUMEPOINT requires an empty WebAssembly operand stack")
				}
				fmt.Fprintf(b, "  br label %%%s\n", point.label)
			}
			stack = stack[:0]
			emitLabel(point.label)
			continue
		}
		if blockTerminated {
			if point, ok := resumePoints[insIndex]; ok {
				stack = stack[:0]
				emitLabel(point.label)
				continue
			}
			switch op {
			case "BLOCK", "IF", "LOOP":
				deadDepth++
				continue
			case "END":
				if deadDepth > 0 {
					deadDepth--
					continue
				}
			case "ELSE":
				if deadDepth > 0 {
					continue
				}
			default:
				continue
			}
		}
		for _, arg := range ins.Args {
			if arg.Kind == asm.OpImm && arg.ImmRaw != "" {
				return fmt.Errorf("%s: unresolved immediate %s", op, arg.ImmRaw)
			}
		}
		if spec, ok := wasmIntegerBinaryOps[op]; ok {
			if err := emitIntBinary(op, spec.typ, spec.op); err != nil {
				return err
			}
			continue
		}
		if spec, ok := wasmIntegerCompareOps[op]; ok {
			if err := emitIntCompare(op, spec.typ, spec.op, false); err != nil {
				return err
			}
			continue
		}
		if spec, ok := wasmMemoryLoadOps[op]; ok {
			if len(ins.Args) != 1 {
				return fmt.Errorf("%s expects one operand", ins.Op)
			}
			if ins.Args[0].Kind == asm.OpFP || ins.Args[0].Kind == asm.OpMem {
				v, err := loadOperand(ins.Args[0], spec.loadType)
				if err != nil {
					return err
				}
				if spec.loadType != spec.resultType {
					if v, err = cast(v, spec.resultType, spec.signed); err != nil {
						return err
					}
				}
				push(v)
				continue
			}
			if ins.Args[0].Kind != asm.OpImm {
				return fmt.Errorf("%s expects an FP slot or immediate memory offset, got %s", ins.Op, ins.Args[0])
			}
			if err := emitMemoryLoad(op, ins.Args[0].Imm, spec); err != nil {
				return err
			}
			continue
		}
		if spec, ok := wasmMemoryStoreOps[op]; ok {
			if len(ins.Args) != 1 {
				return fmt.Errorf("%s expects one operand", ins.Op)
			}
			if ins.Args[0].Kind != asm.OpFP {
				if ins.Args[0].Kind != asm.OpImm {
					return fmt.Errorf("%s expects an FP slot or immediate memory offset, got %s", ins.Op, ins.Args[0])
				}
				if err := emitMemoryStore(op, ins.Args[0].Imm, spec); err != nil {
					return err
				}
				continue
			}
			v, err := popCast(op, spec.storeType)
			if err != nil {
				return err
			}
			if err := storeStackResult(op, ins.Args[0], v); err != nil {
				return err
			}
			continue
		}
		switch op {
		case "NOP", "NO_LOCAL_POINTERS":
			continue
		case "LABEL":
			if len(ins.Args) != 1 {
				return fmt.Errorf("wasm label expects one name")
			}
			pendingName = strings.TrimSuffix(ins.Args[0].Sym, ":")
		case "BLOCK", "LOOP", "IF":
			resultType := asm.LLVMType("")
			if len(ins.Args) == 1 {
				if ins.Args[0].Kind != asm.OpImm {
					return fmt.Errorf("%s block type must be an immediate", ins.Op)
				}
				if resultType = wasmBlockResultType(ins.Args[0].Imm); resultType == "" {
					return fmt.Errorf("%s has unsupported block type $%d", ins.Op, ins.Args[0].Imm)
				}
			} else if len(ins.Args) != 0 {
				return fmt.Errorf("%s expects at most one block type", ins.Op)
			}
			frame := &wasmControlFrame{
				kind: strings.ToLower(op), entryResults: resultState, name: pendingName,
				endLabel: newLabel("wasm_control_end"), baseStack: copyStack(stack), resultType: resultType,
			}
			pendingName = ""
			if resultType != "" {
				frame.resultSlot = fmt.Sprintf("wasm_control_result_%d", insIndex)
			}
			if op == "LOOP" {
				frame.startLabel = newLabel("wasm_loop")
				fmt.Fprintf(b, "  br label %%%s\n", frame.startLabel)
				emitLabel(frame.startLabel)
			} else if op == "IF" {
				condition, err := conditionValue(op)
				if err != nil {
					return err
				}
				frame.baseStack = copyStack(stack)
				thenLabel := newLabel("wasm_if_then")
				frame.elseLabel = newLabel("wasm_if_else")
				fmt.Fprintf(b, "  br i1 %s, label %%%s, label %%%s\n", condition, thenLabel, frame.elseLabel)
				emitLabel(thenLabel)
			}
			controls = append(controls, frame)
		case "ELSE":
			if len(controls) == 0 || controls[len(controls)-1].kind != "if" {
				return fmt.Errorf("Else without matching If")
			}
			frame := controls[len(controls)-1]
			if frame.inElse {
				return fmt.Errorf("duplicate Else")
			}
			if err := finishControlPath(frame); err != nil {
				return err
			}
			stack = copyStack(frame.baseStack)
			emitLabel(frame.elseLabel)
			resultState, frame.inElse = frame.entryResults, true
		case "END":
			if len(controls) <= 1 {
				return fmt.Errorf("End without active control")
			}
			frame := controls[len(controls)-1]
			controls = controls[:len(controls)-1]
			if frame.kind == "if" && !frame.inElse {
				if err := finishControlPath(frame); err != nil {
					return err
				}
				stack = copyStack(frame.baseStack)
				emitLabel(frame.elseLabel)
				resultState = frame.entryResults
				if frame.resultType != "" {
					return fmt.Errorf("result-producing If requires Else")
				}
			}
			if err := finishControlPath(frame); err != nil {
				return err
			}
			stack = copyStack(frame.baseStack)
			emitLabel(frame.endLabel)
			resultState = frame.exitResults
			if resultState == 0 {
				b.WriteString("  unreachable\n")
				blockTerminated = true
				continue
			}
			if frame.resultType != "" {
				push(wasmValue{typ: frame.resultType, val: em.Load(string(frame.resultType), "%"+frame.resultSlot)})
			}
		case "BR", "BRIF":
			if len(ins.Args) != 1 {
				return fmt.Errorf("%s expects one target", ins.Op)
			}
			if err := emitBranch(op, ins.Args[0], op == "BRIF"); err != nil {
				return err
			}
		case "GET", "LOCALGET":
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
				return fmt.Errorf("Get expects one register")
			}
			if ins.Args[0].Reg == asm.SP && !useGoStack {
				push(wasmValue{typ: asm.I32, val: "0", stackAddr: true})
				continue
			}
			v, err := loadRegister(ins.Args[0].Reg)
			if err != nil {
				return err
			}
			push(v)
		case "SET", "TEE", "LOCALSET", "LOCALTEE":
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
				return fmt.Errorf("%s expects one register", ins.Op)
			}
			v, err := pop(op)
			if err != nil {
				return err
			}
			if v, err = storeRegister(ins.Args[0].Reg, v); err != nil {
				return err
			}
			if op == "TEE" || op == "LOCALTEE" {
				push(v)
			}
		case "GLOBALGET", "GLOBALSET":
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpReg {
				return fmt.Errorf("wasm: %s expects one modeled global register operand: %q", ins.Op, ins.Raw)
			}
			if op == "GLOBALGET" {
				v, err := loadRegister(ins.Args[0].Reg)
				if err != nil {
					return err
				}
				push(v)
			} else {
				v, err := pop(op)
				if err != nil {
					return err
				}
				if _, err := storeRegister(ins.Args[0].Reg, v); err != nil {
					return err
				}
			}
		case "BRTABLE":
			idx, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			if len(ins.Args) == 0 {
				return fmt.Errorf("BrTable expects at least one target")
			}
			labels := make([]string, len(ins.Args))
			var labelType asm.LLVMType
			for i, arg := range ins.Args {
				target, err := controlTarget(arg)
				if err != nil {
					return err
				}
				typ := target.resultType
				labels[i] = target.endLabel
				if target.kind == "loop" {
					typ, labels[i] = "", target.startLabel
				}
				if i != 0 && typ != labelType {
					return fmt.Errorf("BrTable target result types disagree: %s and %s", labelType, typ)
				}
				labelType = typ
				if typ != "" {
					if err := storeBlockResult(target, false); err != nil {
						return err
					}
				}
				if target.kind != "loop" {
					target.exitResults |= resultState
				}
				if target == root {
					rootBranchUsed = true
				}
			}
			fmt.Fprintf(b, "  switch i32 %s, label %%%s [", idx.val, labels[len(labels)-1])
			for ci, lbl := range labels[:len(labels)-1] {
				fmt.Fprintf(b, " i32 %d, label %%%s", ci, lbl)
			}
			b.WriteString(" ]\n")
			blockTerminated = true
		case "MOVB", "MOVH", "MOVW", "MOVD":
			if len(ins.Args) != 2 {
				return fmt.Errorf("%s expects source and destination", ins.Op)
			}
			width := map[string]asm.LLVMType{"MOVB": asm.I8, "MOVH": asm.I16, "MOVW": asm.I32, "MOVD": asm.I64}[op]
			v, err := loadOperand(ins.Args[0], width)
			if err != nil {
				return err
			}
			if err := storeOperand(ins.Args[1], v); err != nil {
				return err
			}
		case "I32CONST", "I64CONST":
			if len(ins.Args) != 1 {
				return fmt.Errorf("%s expects one integer immediate", ins.Op)
			}
			typ := asm.I32
			if op == "I64CONST" {
				typ = asm.I64
			}
			if useGoStack && ins.Args[0].Kind == asm.OpFPAddr {
				push(wasmValue{typ: typ, val: strconv.FormatInt(fn.FrameSize+8+ins.Args[0].FPOffset, 10)})
			} else if ins.Args[0].Kind == asm.OpImm {
				push(wasmValue{typ: typ, val: strconv.FormatInt(ins.Args[0].Imm, 10)})
			} else {
				v, err := loadOperand(ins.Args[0], typ)
				if err != nil {
					return fmt.Errorf("%s expects one integer immediate or symbol address: %w", ins.Op, err)
				}
				push(v)
			}
		case "F64CONST":
			if len(ins.Args) != 1 {
				return fmt.Errorf("F64Const expects one floating immediate")
			}
			switch ins.Args[0].Kind {
			case asm.OpImm:
				push(wasmValue{typ: "double", val: fmt.Sprintf("0x%016X", uint64(ins.Args[0].Imm))})
			case asm.OpSym:
				fv, err := strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(ins.Args[0].Sym), "$"), 64)
				if err != nil {
					return fmt.Errorf("F64Const expects one floating immediate: %w", err)
				}
				push(wasmValue{typ: "double", val: asm.FormatLLVMFloat64Literal(fv)})
			default:
				return fmt.Errorf("F64Const expects one floating immediate")
			}
		case "F64NE", "F64GT", "F64LT":
			rhs, err := pop(op)
			if err != nil {
				return err
			}
			lhs, err := pop(op)
			if err != nil {
				return err
			}
			if lhs.typ != "double" || rhs.typ != "double" {
				return fmt.Errorf("%s expects two f64 values", ins.Op)
			}
			push(wasmValue{typ: asm.I32, val: em.ZExt("i1", em.FCmp(wasmFPCmpPred[op[3:]], "double", lhs.val, rhs.val), "i32")})
		case "I64TRUNCF64S", "I64TRUNCF64U":
			v, err := pop(op)
			if err != nil {
				return err
			}
			if v.typ != "double" {
				return fmt.Errorf("%s expects an f64 value", ins.Op)
			}
			push(wasmValue{typ: asm.I64, val: emitWasmCheckedFloatTrunc(b, newTmp, "double", asm.I64, op == "I64TRUNCF64S", v.val)})
		case "F32LOAD", "F64LOAD":
			if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm {
				if _, err := ext.lowerExtOp(op, ins); err != nil {
					return err
				}
				continue
			}
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpFP {
				return fmt.Errorf("%s expects an FP slot or offset", ins.Op)
			}
			loadTy := asm.LLVMType("double")
			if op == "F32LOAD" {
				loadTy = "float"
			}
			v, err := loadOperand(ins.Args[0], loadTy)
			if err != nil {
				return err
			}
			push(v)
		case "I32WRAPI64":
			v, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			push(v)
		case "I64EXTENDI32U", "I64EXTENDI32S":
			v, err := pop(op)
			if err != nil {
				return err
			}
			if v, err = cast(v, asm.I64, op == "I64EXTENDI32S"); err != nil {
				return err
			}
			push(v)
		case "I32EQZ", "NOT":
			if err := emitIntCompare(op, asm.I32, "eq", true); err != nil {
				return err
			}
		case "I64EQZ":
			if err := emitIntCompare(op, asm.I64, "eq", true); err != nil {
				return err
			}
		case "SELECT":
			condition, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			ifFalse, err := pop(op)
			if err != nil {
				return err
			}
			ifTrue, err := pop(op)
			if err != nil {
				return err
			}
			if ifTrue.typ != ifFalse.typ && isWasmV128(ifTrue.typ) && isWasmV128(ifFalse.typ) {
				if ifFalse, err = cast(ifFalse, ifTrue.typ, false); err != nil {
					return err
				}
			}
			if ifTrue.typ != ifFalse.typ {
				return fmt.Errorf("Select value type mismatch: %s and %s", ifTrue.typ, ifFalse.typ)
			}
			push(wasmValue{typ: ifTrue.typ, val: em.Select(em.ICmp("ne", "i32", condition.val, "0"), string(ifTrue.typ), ifTrue.val, ifFalse.val)})
		case "DROP":
			if _, err := pop(op); err != nil {
				return err
			}
		case "F64FLOOR", "F64CEIL", "F64TRUNC":
			v, err := pop(op)
			if err != nil {
				return err
			}
			if v.typ != "double" || v.stackAddr {
				return fmt.Errorf("%s expects f64, got %s", op, v.typ)
			}
			push(wasmValue{typ: "double", val: em.Call("double", "@llvm."+strings.ToLower(strings.TrimPrefix(op, "F64"))+".f64", "double "+v.val)})
		case "F32STORE", "F64STORE":
			if len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm {
				if _, err := ext.lowerExtOp(op, ins); err != nil {
					return err
				}
				continue
			}
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpFP {
				return fmt.Errorf("%s expects an FP slot or offset", ins.Op)
			}
			v, err := pop(op)
			if err != nil {
				return err
			}
			want := asm.LLVMType("double")
			if op == "F32STORE" {
				want = "float"
			}
			if v.typ != want {
				return fmt.Errorf("%s expects %s, got %s", ins.Op, want, v.typ)
			}
			if err := storeStackResult(op, ins.Args[0], v); err != nil {
				return err
			}
		case "CURRENTMEMORY", "MEMORYSIZE":
			push(wasmValue{typ: asm.I32, val: em.Call("i32", "@llvm.wasm.memory.size.i32", "i32 0")})
		case "GROWMEMORY", "MEMORYGROW":
			pages, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			push(wasmValue{typ: asm.I32, val: em.Call("i32", "@llvm.wasm.memory.grow.i32", "i32 0, i32 "+pages.val)})
		case "MEMORYCOPY":
			length, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			src, err := popCast(op, asm.Ptr)
			if err != nil {
				return err
			}
			dst, err := popCast(op, asm.Ptr)
			if err != nil {
				return err
			}
			emitBulkBoundsCheck(b, newTmp, length.val, dst.val, src.val)
			em.CallVoid("@llvm.memmove.p0.p0.i32", fmt.Sprintf("ptr %s, ptr %s, i32 %s, i1 false", dst.val, src.val, length.val))
		case "MEMORYFILL":
			length, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			fill, err := popCast(op, asm.I8)
			if err != nil {
				return err
			}
			dst, err := popCast(op, asm.Ptr)
			if err != nil {
				return err
			}
			emitBulkBoundsCheck(b, newTmp, length.val, dst.val)
			em.CallVoid("@llvm.memset.p0.i32", fmt.Sprintf("ptr %s, i8 %s, i32 %s, i1 false", dst.val, fill.val, length.val))
		case "RET":
			if len(ins.Args) == 1 {
				if goABI && fn.FrameSize != 0 {
					if err := adjustGoSP(fn.FrameSize); err != nil {
						return err
					}
				}
				if err := emitTailCall(ins.Args[0]); err != nil {
					return err
				}
			} else if len(ins.Args) != 0 {
				return fmt.Errorf("RET expects at most one target")
			} else if err := emitReturn(); err != nil {
				return err
			}
		case "RETUNWIND":
			if !goABI {
				return fmt.Errorf("RETUNWIND requires the Go WebAssembly ABI")
			}
			if err := emitGoFrameReturn(1); err != nil {
				return err
			}
		case "WASMRETURN", "RETURN":
			if useGoStack {
				if err := emitRawReturn(); err != nil {
					return err
				}
			} else if err := emitReturn(); err != nil {
				return err
			}
		case "JMP":
			if len(ins.Args) > 1 || len(ins.Args) == 0 && !goABI {
				return fmt.Errorf("JMP expects one target")
			}
			var target asm.Operand
			if len(ins.Args) == 1 {
				target = ins.Args[0]
			}
			if err := emitTailCall(target); err != nil {
				return err
			}
		case "CALL", "CALLNORESUME":
			if len(ins.Args) > 1 {
				return fmt.Errorf("%s expects at most one target", ins.Op)
			}
			var target asm.Operand
			if len(ins.Args) == 1 {
				target = ins.Args[0]
			}
			if err := emitGoCall(target, callPCs[insIndex], resumePoints[insIndex].label, op == "CALL" && goABI); err != nil {
				return err
			}
		case "CALLINDIRECT":
			if !useGoStack {
				return fmt.Errorf("CallIndirect requires the Go WebAssembly ABI")
			}
			if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpImm || ins.Args[0].Imm != 0 {
				return fmt.Errorf("CallIndirect expects the Go function-table type $0")
			}
			target, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			pcB, err := popCast(op, asm.I32)
			if err != nil {
				return err
			}
			targetPtr, err := cast(target, asm.Ptr, false)
			if err != nil {
				return err
			}
			push(wasmValue{typ: asm.I32, val: em.Call("i32", targetPtr.val, "i32 "+pcB.val)})
		case "CALLIMPORT":
			if !useGoStack {
				return fmt.Errorf("CallImport requires the Go WebAssembly ABI")
			}
			sp, err := loadRegister(asm.SP)
			if err != nil {
				return err
			}
			em.CallVoid(asm.LLVMGlobal(resolve(fn.Sym)+"$wasmimport"), "i32 "+sp.val)
		case "WASMCALL":
			if len(ins.Args) != 1 {
				return fmt.Errorf("Call expects one target")
			}
			if err := emitLocalCall(ins.Args[0]); err != nil {
				return err
			}
		case "UNDEF", "UNREACHABLE":
			b.WriteString("  call void @llvm.trap()\n  unreachable\n")
			blockTerminated = true
		default:
			handled, err := ext.lowerExtOp(op, ins)
			if err != nil {
				return err
			}
			if !handled {
				return fmt.Errorf("unsupported wasm instruction %s", ins.Op)
			}
		}
	}
	if deadDepth != 0 || len(controls) != 1 {
		return fmt.Errorf("%d unterminated wasm control blocks", len(controls)-1+deadDepth)
	}
	if !blockTerminated {
		if useGoStack && sig.WASMNative && physicalRet != asm.Void {
			b.WriteString("  unreachable\n")
			blockTerminated = true
		} else if err := emitReturn(); err != nil {
			return err
		}
	}
	if rootBranchUsed {
		emitLabel(root.endLabel)
		if root.resultType == "" {
			b.WriteString("  ret void\n")
		} else {
			fmt.Fprintf(b, "  ret %s %s\n", root.resultType, em.Load(string(root.resultType), "%"+root.resultSlot))
		}
	}
	if goABI {
		section, begin := "wasm_entry_body", 0
		var cases strings.Builder
		for i := range fn.Instrs {
			if point, ok := resumePoints[i]; ok {
				for pc := begin; pc < point.pc; pc++ {
					fmt.Fprintf(&cases, " i32 %d, label %%%s", pc, section)
				}
				begin, section = point.pc, point.label
			}
		}
		fmt.Fprintf(b, "wasm_dispatch:\n  switch i32 %%pc_b, label %%%s [%s ]\n", section, cases.String())
	}
	b.WriteString("}\n")
	return nil
}

// NeedsIncomingContext reports whether fn reads CTXT before establishing a new value itself.
func NeedsIncomingContext(fn asm.Func) bool {
	initialized := false
	for _, ins := range fn.Instrs {
		op := strings.ToUpper(string(ins.Op))
		for i, arg := range ins.Args {
			writes := (op == "SET" || op == "TEE") && i == 0 && arg.Kind == asm.OpReg ||
				(op == "MOVB" || op == "MOVW" || op == "MOVD") && i == 1 && arg.Kind == asm.OpReg
			if writes && arg.Reg == "CTXT" {
				initialized = true
				continue
			}
			if (arg.Kind == asm.OpReg && arg.Reg == "CTXT") || (arg.Kind == asm.OpMem && arg.Mem.Base == "CTXT") {
				if !initialized {
					return true
				}
			}
		}
	}
	return false
}

func wasmGoGlobalRegister(reg asm.Reg) bool {
	name := strings.ToUpper(string(reg))
	return name == "SP" || name == "CTXT" || name == "G" || name == "PAUSE" || strings.HasPrefix(name, "RET")
}

func GoGlobalName(reg asm.Reg) string {
	if strings.EqualFold(string(reg), "g") {
		return "g"
	}
	return strings.ToUpper(string(reg))
}
