package wasm

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// Extended WebAssembly instruction lowering covering standard scalar bit/extend,
// FP32/FP64 arithmetic/unary/compare/convert, module ops, and full SIMD128 (V128)
// using 100% target-independent LLVM IR.

type wasmExtState struct {
	b          *strings.Builder
	newTmp     func() string
	push       func(wasmValue)
	pop        func(string) (wasmValue, error)
	cast       func(wasmValue, asm.LLVMType, bool) (wasmValue, error)
	addressPtr func(wasmValue, int64) (wasmValue, error)
	module     *Module
}

const wasmV128Ty = asm.LLVMType("<16 x i8>")

func (s *wasmExtState) em() asm.IREmitter { return asm.NewIREmitter(s.b, s.newTmp) }

func (s *wasmExtState) castV128(v wasmValue, vecTy asm.LLVMType) (string, error) {
	if v.typ == vecTy {
		return v.val, nil
	}
	if isWasmV128(v.typ) {
		return s.em().Bitcast(string(v.typ), v.val, string(vecTy)), nil
	}
	return "", fmt.Errorf("expected v128 vector value, got %s", v.typ)
}

func (s *wasmExtState) pushV128(vecTy asm.LLVMType, val string) {
	if vecTy != wasmV128Ty {
		val = s.em().Bitcast(string(vecTy), val, string(wasmV128Ty))
	}
	s.push(wasmValue{typ: wasmV128Ty, val: val})
}

func (s *wasmExtState) popV1(op string, vecTy asm.LLVMType) (string, error) {
	v, err := s.pop(op)
	if err != nil {
		return "", err
	}
	return s.castV128(v, vecTy)
}

func (s *wasmExtState) popV2(op string, vecTy asm.LLVMType) (string, string, error) {
	rhs, err := s.pop(op)
	if err != nil {
		return "", "", err
	}
	lhs, err := s.pop(op)
	if err != nil {
		return "", "", err
	}
	a, err := s.castV128(lhs, vecTy)
	if err != nil {
		return "", "", err
	}
	b, err := s.castV128(rhs, vecTy)
	return a, b, err
}

func (s *wasmExtState) popV3(op string, vecTy asm.LLVMType) (string, string, string, error) {
	c, err := s.pop(op)
	if err != nil {
		return "", "", "", err
	}
	b, err := s.pop(op)
	if err != nil {
		return "", "", "", err
	}
	a, err := s.pop(op)
	if err != nil {
		return "", "", "", err
	}
	av, err := s.castV128(a, vecTy)
	if err != nil {
		return "", "", "", err
	}
	bv, err := s.castV128(b, vecTy)
	if err != nil {
		return "", "", "", err
	}
	cv, err := s.castV128(c, vecTy)
	return av, bv, cv, err
}

func (s *wasmExtState) popScalar(op string, ty asm.LLVMType, isFloat bool) (wasmValue, error) {
	v, err := s.pop(op)
	if err != nil {
		return wasmValue{}, err
	}
	if isFloat {
		return wasmCastFloat(s, v, ty)
	}
	return s.cast(v, ty, false)
}

func (s *wasmExtState) popScalar2(op string, ty asm.LLVMType, isFloat bool) (wasmValue, wasmValue, error) {
	rhs, err := s.pop(op)
	if err != nil {
		return wasmValue{}, wasmValue{}, err
	}
	lhs, err := s.pop(op)
	if err != nil {
		return wasmValue{}, wasmValue{}, err
	}
	if isFloat {
		if lhs, err = wasmCastFloat(s, lhs, ty); err != nil {
			return wasmValue{}, wasmValue{}, err
		}
		rhs, err = wasmCastFloat(s, rhs, ty)
		return lhs, rhs, err
	}
	if lhs, err = s.cast(lhs, ty, false); err != nil {
		return wasmValue{}, wasmValue{}, err
	}
	rhs, err = s.cast(rhs, ty, false)
	return lhs, rhs, err
}

func wasmIntSplat(lanes, bits int, val int64) string {
	ps := make([]string, lanes)
	for i := range ps {
		ps[i] = fmt.Sprintf("i%d %d", bits, val)
	}
	return "<" + strings.Join(ps, ", ") + ">"
}

func wasmIdxMask(start, step, count int) string {
	ps := make([]string, count)
	for i := 0; i < count; i++ {
		ps[i] = fmt.Sprintf("i32 %d", start+i*step)
	}
	return "<" + strings.Join(ps, ", ") + ">"
}

// emitTrapIf keeps observable traps alive even when an instruction's value is dropped.
func emitTrapIf(b *strings.Builder, newTmp func() string, condition string) {
	if !strings.HasPrefix(condition, "%") {
		condition = "%" + condition
	}
	trap, ok := newTmp()+"_trap", newTmp()+"_ok"
	fmt.Fprintf(b, "  br i1 %s, label %%%s, label %%%s\n", condition, trap, ok)
	fmt.Fprintf(b, "%s:\n  call void @llvm.trap()\n  unreachable\n%s:\n", trap, ok)
}

// Bulk memory validates every range before any write, including zero-length
// operations. Use 64-bit arithmetic for the possible 4 GiB end address.
func emitBulkBoundsCheck(b *strings.Builder, newTmp func() string, length string, addresses ...string) {
	em := asm.NewIREmitter(b, newTmp)
	limit := em.Bin("shl", "i64", em.ZExt("i32", em.Call("i32", "@llvm.wasm.memory.size.i32", "i32 0"), "i64"), "16")
	size := em.ZExt("i32", length, "i64")
	for _, addr := range addresses {
		end := em.Bin("add", "i64", em.PtrToInt(addr, "i64"), size)
		emitTrapIf(b, newTmp, em.ICmp("ugt", "i64", end, limit))
	}
}

type wasmTruncBound struct {
	loPred string
	lo, hi float64
}

var wasmTruncBounds = map[string]wasmTruncBound{
	"i32:float:s":  {"ult", -2147483648.0, 2147483648.0},
	"i32:float:u":  {"ule", -1.0, 4294967296.0},
	"i32:double:s": {"ule", -2147483649.0, 2147483648.0},
	"i32:double:u": {"ule", -1.0, 4294967296.0},
	"i64:float:s":  {"ult", -9223372036854775808.0, 9223372036854775808.0},
	"i64:float:u":  {"ule", -1.0, 18446744073709551616.0},
	"i64:double:s": {"ult", -9223372036854775808.0, 9223372036854775808.0},
	"i64:double:u": {"ule", -1.0, 18446744073709551616.0},
}

// emitWasmCheckedFloatTrunc lowers non-saturating WebAssembly float-to-int
// truncation with mandatory trap checks for NaN, infinity, and out-of-range values.
func emitWasmCheckedFloatTrunc(b *strings.Builder, newTmp func() string, srcTy, dstTy asm.LLVMType, signed bool, val string) string {
	em, signTag := asm.NewIREmitter(b, newTmp), "u"
	if signed {
		signTag = "s"
	}
	bound := wasmTruncBounds[string(dstTy)+":"+string(srcTy)+":"+signTag]
	loBad := em.FCmp(bound.loPred, string(srcTy), val, asm.FormatLLVMFloat64Literal(bound.lo))
	hiBad := em.FCmp("uge", string(srcTy), val, asm.FormatLLVMFloat64Literal(bound.hi))
	emitTrapIf(b, newTmp, em.Bin("or", "i1", loBad, hiBad))
	conv := "fptoui"
	if signed {
		conv = "fptosi"
	}
	return em.Cast(conv, string(srcTy), val, string(dstTy))
}

func wasmCastFloat(s *wasmExtState, v wasmValue, to asm.LLVMType) (wasmValue, error) {
	if v.typ == to {
		return v, nil
	}
	if (to == "float" && v.typ == asm.I32) || (to == "double" && v.typ == asm.I64) {
		return wasmValue{typ: to, val: s.em().Bitcast(string(v.typ), v.val, string(to))}, nil
	}
	return wasmValue{}, fmt.Errorf("expected %s, got %s", to, v.typ)
}

var (
	wasmFPBinLLVM = map[string]string{"ADD": "fadd", "SUB": "fsub", "MUL": "fmul", "DIV": "fdiv"}
	wasmFPBinIntr = map[string]string{"MIN": "minimum", "MAX": "maximum", "COPYSIGN": "copysign"}
	wasmFPCmpPred = map[string]string{"EQ": "oeq", "NE": "une", "LT": "olt", "GT": "ogt", "LE": "ole", "GE": "oge"}
	wasmIntCmpMap = map[string]string{
		"EQ": "eq", "NE": "ne", "LTS": "slt", "LTU": "ult",
		"GTS": "sgt", "GTU": "ugt", "LES": "sle", "LEU": "ule", "GES": "sge", "GEU": "uge",
	}
	wasmVecIntBinIntr = map[string]string{
		"ADDSATS": "sadd.sat", "ADDSATU": "uadd.sat", "SUBSATS": "ssub.sat", "SUBSATU": "usub.sat",
		"MINS": "smin", "MINU": "umin", "MAXS": "smax", "MAXU": "umax",
	}
)

func (s *wasmExtState) lowerExtOp(op string, ins asm.Instr) (bool, error) {
	em := s.em()
	switch op {
	case "I32CLZ", "I64CLZ", "I32CTZ", "I64CTZ", "I32POPCNT", "I64POPCNT":
		ty := asm.I32
		if strings.HasPrefix(op, "I64") {
			ty = asm.I64
		}
		v, err := s.popScalar(op, ty, false)
		if err != nil {
			return true, err
		}
		var out string
		switch {
		case strings.HasSuffix(op, "CLZ"):
			out = em.Call(string(ty), "@llvm.ctlz."+string(ty), fmt.Sprintf("%s %s, i1 false", ty, v.val))
		case strings.HasSuffix(op, "CTZ"):
			out = em.Call(string(ty), "@llvm.cttz."+string(ty), fmt.Sprintf("%s %s, i1 false", ty, v.val))
		default:
			out = em.Call(string(ty), "@llvm.ctpop."+string(ty), fmt.Sprintf("%s %s", ty, v.val))
		}
		s.push(wasmValue{typ: ty, val: out})
		return true, nil

	case "I32ROTL", "I32ROTR", "I64ROTL", "I64ROTR":
		ty := asm.I32
		if strings.HasPrefix(op, "I64") {
			ty = asm.I64
		}
		lhs, rhs, err := s.popScalar2(op, ty, false)
		if err != nil {
			return true, err
		}
		intr := "fshl"
		if strings.HasSuffix(op, "ROTR") {
			intr = "fshr"
		}
		out := em.Call(string(ty), fmt.Sprintf("@llvm.%s.%s", intr, ty), fmt.Sprintf("%s %s, %s %s, %s %s", ty, lhs.val, ty, lhs.val, ty, rhs.val))
		s.push(wasmValue{typ: ty, val: out})
		return true, nil

	case "I32EXTEND8S", "I32EXTEND16S", "I64EXTEND8S", "I64EXTEND16S", "I64EXTEND32S":
		ty, narrow := asm.I32, asm.I8
		if strings.HasPrefix(op, "I64") {
			ty = asm.I64
		}
		if strings.Contains(op, "16S") {
			narrow = asm.I16
		} else if strings.Contains(op, "32S") {
			narrow = asm.I32
		}
		v, err := s.popScalar(op, ty, false)
		if err != nil {
			return true, err
		}
		s.push(wasmValue{typ: ty, val: em.SExt(string(narrow), em.Trunc(string(ty), v.val, string(narrow)), string(ty))})
		return true, nil

	case "F32CONST":
		if len(ins.Args) != 1 {
			return true, fmt.Errorf("F32Const expects one immediate")
		}
		var bits uint32
		switch arg := ins.Args[0]; arg.Kind {
		case asm.OpImm:
			if arg.ImmRaw != "" || arg.Imm < math.MinInt32 || arg.Imm > math.MaxUint32 {
				return true, fmt.Errorf("F32Const requires a 32-bit literal")
			}
			bits = uint32(arg.Imm)
		case asm.OpSym:
			v, err := strconv.ParseFloat(strings.TrimPrefix(strings.TrimSpace(arg.Sym), "$"), 32)
			if err != nil {
				return true, fmt.Errorf("F32Const expects one immediate: %w", err)
			}
			bits = math.Float32bits(float32(v))
		default:
			return true, fmt.Errorf("F32Const expects one immediate")
		}
		s.push(wasmValue{typ: "float", val: fmt.Sprintf("bitcast (i32 %d to float)", bits)})
		return true, nil

	case "F32LOAD", "F64LOAD":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpImm {
			return false, nil
		}
		ty := asm.LLVMType("float")
		if op == "F64LOAD" {
			ty = "double"
		}
		addr, err := s.pop(op)
		if err != nil {
			return true, err
		}
		if addr, err = s.addressPtr(addr, ins.Args[0].Imm); err != nil {
			return true, err
		}
		t := s.newTmp()
		fmt.Fprintf(s.b, "  %%%s = load volatile %s, ptr %s, align 1\n", t, ty, addr.val)
		s.push(wasmValue{typ: ty, val: "%" + t})
		return true, nil

	case "F32STORE", "F64STORE":
		if len(ins.Args) != 1 || ins.Args[0].Kind != asm.OpImm {
			return false, nil
		}
		ty := asm.LLVMType("float")
		if op == "F64STORE" {
			ty = "double"
		}
		val, err := s.popScalar(op, ty, true)
		if err != nil {
			return true, err
		}
		addr, err := s.pop(op)
		if err != nil {
			return true, err
		}
		if addr, err = s.addressPtr(addr, ins.Args[0].Imm); err != nil {
			return true, err
		}
		fmt.Fprintf(s.b, "  store volatile %s %s, ptr %s, align 1\n", ty, val.val, addr.val)
		return true, nil

	case "F32ADD", "F32SUB", "F32MUL", "F32DIV", "F32MIN", "F32MAX", "F32COPYSIGN",
		"F64ADD", "F64SUB", "F64MUL", "F64DIV", "F64MIN", "F64MAX", "F64COPYSIGN":
		ty, suf := asm.LLVMType("float"), "f32"
		if strings.HasPrefix(op, "F64") {
			ty, suf = "double", "f64"
		}
		lhs, rhs, err := s.popScalar2(op, ty, true)
		if err != nil {
			return true, err
		}
		var out string
		if ll, ok := wasmFPBinLLVM[op[3:]]; ok {
			out = em.Bin(ll, string(ty), lhs.val, rhs.val)
		} else {
			out = em.Call(string(ty), fmt.Sprintf("@llvm.%s.%s", wasmFPBinIntr[op[3:]], suf), fmt.Sprintf("%s %s, %s %s", ty, lhs.val, ty, rhs.val))
		}
		s.push(wasmValue{typ: ty, val: out})
		return true, nil

	case "F32ABS", "F32NEG", "F32CEIL", "F32FLOOR", "F32TRUNC", "F32NEAREST", "F32SQRT",
		"F64ABS", "F64NEG", "F64NEAREST", "F64SQRT":
		ty, suf := asm.LLVMType("float"), "f32"
		if strings.HasPrefix(op, "F64") {
			ty, suf = "double", "f64"
		}
		v, err := s.popScalar(op, ty, true)
		if err != nil {
			return true, err
		}
		var out string
		switch op[3:] {
		case "NEG":
			out = em.Unary("fneg", string(ty), v.val)
		case "ABS":
			out = em.Call(string(ty), "@llvm.fabs."+suf, fmt.Sprintf("%s %s", ty, v.val))
		case "NEAREST":
			out = em.Call(string(ty), "@llvm.roundeven."+suf, fmt.Sprintf("%s %s", ty, v.val))
		default:
			out = em.Call(string(ty), fmt.Sprintf("@llvm.%s.%s", strings.ToLower(op[3:]), suf), fmt.Sprintf("%s %s", ty, v.val))
		}
		s.push(wasmValue{typ: ty, val: out})
		return true, nil

	case "F32EQ", "F32NE", "F32LT", "F32GT", "F32LE", "F32GE", "F64EQ", "F64LE", "F64GE":
		ty := asm.LLVMType("float")
		if strings.HasPrefix(op, "F64") {
			ty = "double"
		}
		lhs, rhs, err := s.popScalar2(op, ty, true)
		if err != nil {
			return true, err
		}
		s.push(wasmValue{typ: asm.I32, val: em.ZExt("i1", em.FCmp(wasmFPCmpPred[op[3:]], string(ty), lhs.val, rhs.val), "i32")})
		return true, nil

	case "I32TRUNCF32S", "I32TRUNCF32U", "I32TRUNCF64S", "I32TRUNCF64U",
		"I64TRUNCF32S", "I64TRUNCF32U",
		"I32TRUNCSATF32S", "I32TRUNCSATF32U", "I32TRUNCSATF64S", "I32TRUNCSATF64U",
		"I64TRUNCSATF32S", "I64TRUNCSATF32U", "I64TRUNCSATF64S", "I64TRUNCSATF64U":
		dstTy, srcTy, srcSuf := asm.I32, asm.LLVMType("float"), "f32"
		if strings.HasPrefix(op, "I64") {
			dstTy = asm.I64
		}
		if strings.Contains(op, "F64") {
			srcTy, srcSuf = "double", "f64"
		}
		signed := strings.HasSuffix(op, "S")
		v, err := s.popScalar(op, srcTy, true)
		if err != nil {
			return true, err
		}
		if strings.Contains(op, "SAT") {
			fn := "fptoui.sat"
			if signed {
				fn = "fptosi.sat"
			}
			s.push(wasmValue{typ: dstTy, val: em.Call(string(dstTy), fmt.Sprintf("@llvm.%s.%s.%s", fn, dstTy, srcSuf), fmt.Sprintf("%s %s", srcTy, v.val))})
		} else {
			s.push(wasmValue{typ: dstTy, val: emitWasmCheckedFloatTrunc(s.b, s.newTmp, srcTy, dstTy, signed, v.val)})
		}
		return true, nil

	case "F32CONVERTI32S", "F32CONVERTI32U", "F32CONVERTI64S", "F32CONVERTI64U",
		"F64CONVERTI32S", "F64CONVERTI32U", "F64CONVERTI64S", "F64CONVERTI64U":
		dstTy, srcTy, fn := asm.LLVMType("float"), asm.I32, "uitofp"
		if strings.HasPrefix(op, "F64") {
			dstTy = "double"
		}
		if strings.Contains(op, "I64") {
			srcTy = asm.I64
		}
		if strings.HasSuffix(op, "S") {
			fn = "sitofp"
		}
		v, err := s.popScalar(op, srcTy, false)
		if err != nil {
			return true, err
		}
		s.push(wasmValue{typ: dstTy, val: em.Cast(fn, string(srcTy), v.val, string(dstTy))})
		return true, nil

	case "F32DEMOTEF64", "F64PROMOTEF32":
		srcTy, dstTy, castOp := asm.LLVMType("double"), asm.LLVMType("float"), "fptrunc"
		if op == "F64PROMOTEF32" {
			srcTy, dstTy, castOp = "float", "double", "fpext"
		}
		v, err := s.popScalar(op, srcTy, true)
		if err != nil {
			return true, err
		}
		s.push(wasmValue{typ: dstTy, val: em.Cast(castOp, string(srcTy), v.val, string(dstTy))})
		return true, nil

	case "I32REINTERPRETF32", "I64REINTERPRETF64", "F32REINTERPRETI32", "F64REINTERPRETI64":
		pairs := map[string][2]asm.LLVMType{
			"I32REINTERPRETF32": {"float", asm.I32}, "I64REINTERPRETF64": {"double", asm.I64},
			"F32REINTERPRETI32": {asm.I32, "float"}, "F64REINTERPRETI64": {asm.I64, "double"},
		}
		p := pairs[op]
		v, err := s.popScalar(op, p[0], p[0] == "float" || p[0] == "double")
		if err != nil {
			return true, err
		}
		s.push(wasmValue{typ: p[1], val: em.Bitcast(string(p[0]), v.val, string(p[1]))})
		return true, nil

	case "DATADROP", "ELEMDROP", "MEMORYINIT", "TABLEINIT", "TABLECOPY", "TABLEFILL", "TABLESIZE",
		"TABLEGROW", "TABLEGET", "REFNULL":
		return true, s.lowerModuleInstruction(op, ins)
	case "WORD":
		return true, fmt.Errorf("wasm: %s is not supported", ins.Op)
	}

	if strings.HasPrefix(op, "V128") || strings.HasPrefix(op, "I8X16") || strings.HasPrefix(op, "I16X8") ||
		strings.HasPrefix(op, "I32X4") || strings.HasPrefix(op, "I64X2") ||
		strings.HasPrefix(op, "F32X4") || strings.HasPrefix(op, "F64X2") {
		return true, s.lowerSIMD128(op, ins)
	}
	return false, nil
}

func wasmVecShape(op string) (vecTy asm.LLVMType, elemTy asm.LLVMType, lanes int, isFloat bool, suf string) {
	switch {
	case strings.HasPrefix(op, "I8X16"):
		return "<16 x i8>", asm.I8, 16, false, "v16i8"
	case strings.HasPrefix(op, "I16X8"):
		return "<8 x i16>", asm.I16, 8, false, "v8i16"
	case strings.HasPrefix(op, "I32X4"):
		return "<4 x i32>", asm.I32, 4, false, "v4i32"
	case strings.HasPrefix(op, "I64X2"):
		return "<2 x i64>", asm.I64, 2, false, "v2i64"
	case strings.HasPrefix(op, "F32X4"):
		return "<4 x float>", "float", 4, true, "v4f32"
	case strings.HasPrefix(op, "F64X2"):
		return "<2 x double>", "double", 2, true, "v2f64"
	default:
		return wasmV128Ty, asm.I8, 16, false, "v16i8"
	}
}

func wasmLane(arg asm.Operand, lanes int) (int, error) {
	if arg.Kind != asm.OpImm || arg.ImmRaw != "" || arg.Imm < 0 || arg.Imm >= int64(lanes) {
		return 0, fmt.Errorf("expected lane index in [0,%d), got %s", lanes, arg)
	}
	return int(arg.Imm), nil
}

func wasmVectorOffset(args []asm.Operand) (int64, error) {
	if len(args) == 0 {
		return 0, nil
	}
	if len(args) != 1 || args[0].Kind != asm.OpImm || args[0].ImmRaw != "" {
		return 0, fmt.Errorf("expected an unsigned wasm32 memory offset")
	}
	return args[0].Imm, nil
}

func (s *wasmExtState) lowerSIMD128(op string, ins asm.Instr) error {
	em := s.em()
	switch op {
	case "V128CONST":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpImm || ins.Args[0].ImmRaw != "" || ins.Args[1].ImmRaw != "" {
			return fmt.Errorf("V128Const requires two integer immediates")
		}
		v0 := em.InsertElem("<2 x i64>", "undef", "i64", strconv.FormatInt(ins.Args[0].Imm, 10), "i32", "0")
		v1 := em.InsertElem("<2 x i64>", v0, "i64", strconv.FormatInt(ins.Args[1].Imm, 10), "i32", "1")
		s.pushV128("<2 x i64>", v1)
		return nil

	case "V128LOAD", "V128LOAD32ZERO", "V128LOAD64ZERO",
		"V128LOAD8SPLAT", "V128LOAD16SPLAT", "V128LOAD32SPLAT", "V128LOAD64SPLAT",
		"V128LOAD8X8S", "V128LOAD8X8U", "V128LOAD16X4S", "V128LOAD16X4U", "V128LOAD32X2S", "V128LOAD32X2U":
		off, err := wasmVectorOffset(ins.Args)
		if err != nil {
			return err
		}
		addr, err := s.pop(op)
		if err != nil {
			return err
		}
		if addr, err = s.addressPtr(addr, off); err != nil {
			return err
		}
		size := map[string]string{
			"V128LOAD": "16", "V128LOAD8SPLAT": "1", "V128LOAD16SPLAT": "2",
			"V128LOAD32ZERO": "4", "V128LOAD32SPLAT": "4",
		}[op]
		if size == "" {
			size = "8"
		}
		emitBulkBoundsCheck(s.b, s.newTmp, size, addr.val)
		loadVol := func(ty string) string {
			t := s.newTmp()
			fmt.Fprintf(s.b, "  %%%s = load volatile %s, ptr %s, align 1\n", t, ty, addr.val)
			return "%" + t
		}
		switch op {
		case "V128LOAD":
			s.pushV128(wasmV128Ty, loadVol("<16 x i8>"))
		case "V128LOAD32ZERO", "V128LOAD64ZERO":
			elTy, vecTy := "i32", asm.LLVMType("<4 x i32>")
			if op == "V128LOAD64ZERO" {
				elTy, vecTy = "i64", "<2 x i64>"
			}
			s.pushV128(vecTy, em.InsertElem(string(vecTy), "zeroinitializer", elTy, loadVol(elTy), "i32", "0"))
		case "V128LOAD8SPLAT", "V128LOAD16SPLAT", "V128LOAD32SPLAT", "V128LOAD64SPLAT":
			bits := map[string]int{"V128LOAD8SPLAT": 8, "V128LOAD16SPLAT": 16, "V128LOAD32SPLAT": 32, "V128LOAD64SPLAT": 64}[op]
			lanes := 128 / bits
			elTy, vecTy := fmt.Sprintf("i%d", bits), asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes, bits))
			s.pushV128(vecTy, em.Splat(string(vecTy), elTy, loadVol(elTy), lanes))
		default:
			extOp, srcTy, dstTy := "zext", "<8 x i8>", asm.LLVMType("<8 x i16>")
			if strings.HasSuffix(op, "S") {
				extOp = "sext"
			}
			if strings.Contains(op, "16X4") {
				srcTy, dstTy = "<4 x i16>", "<4 x i32>"
			} else if strings.Contains(op, "32X2") {
				srcTy, dstTy = "<2 x i32>", "<2 x i64>"
			}
			s.pushV128(dstTy, em.Cast(extOp, srcTy, loadVol(srcTy), string(dstTy)))
		}
		return nil

	case "V128STORE":
		off, err := wasmVectorOffset(ins.Args)
		if err != nil {
			return err
		}
		vb, err := s.popV1(op, wasmV128Ty)
		if err != nil {
			return err
		}
		addr, err := s.pop(op)
		if err != nil {
			return err
		}
		if addr, err = s.addressPtr(addr, off); err != nil {
			return err
		}
		emitBulkBoundsCheck(s.b, s.newTmp, "16", addr.val)
		fmt.Fprintf(s.b, "  store volatile <16 x i8> %s, ptr %s, align 1\n", vb, addr.val)
		return nil

	case "V128LOAD8LANE", "V128LOAD16LANE", "V128LOAD32LANE", "V128LOAD64LANE",
		"V128STORE8LANE", "V128STORE16LANE", "V128STORE32LANE", "V128STORE64LANE":
		bits := 8
		for _, b := range []int{16, 32, 64} {
			if strings.Contains(op, strconv.Itoa(b)) {
				bits = b
			}
		}
		lanes := 128 / bits
		elTy, vecTy := fmt.Sprintf("i%d", bits), asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes, bits))
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[0].ImmRaw != "" {
			return fmt.Errorf("%s expects an offset and a lane", op)
		}
		lane, err := wasmLane(ins.Args[1], lanes)
		if err != nil {
			return err
		}
		vv, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		addr, err := s.pop(op)
		if err != nil {
			return err
		}
		if addr, err = s.addressPtr(addr, ins.Args[0].Imm); err != nil {
			return err
		}
		if strings.Contains(op, "LOAD") {
			ld := s.newTmp()
			fmt.Fprintf(s.b, "  %%%s = load volatile %s, ptr %s, align 1\n", ld, elTy, addr.val)
			s.pushV128(vecTy, em.InsertElem(string(vecTy), vv, elTy, "%"+ld, "i32", strconv.Itoa(lane)))
		} else {
			el := em.ExtractElem(string(vecTy), vv, "i32", strconv.Itoa(lane))
			fmt.Fprintf(s.b, "  store volatile %s %s, ptr %s, align 1\n", elTy, el, addr.val)
		}
		return nil

	case "V128NOT":
		vb, err := s.popV1(op, "<2 x i64>")
		if err != nil {
			return err
		}
		s.pushV128("<2 x i64>", em.Bin("xor", "<2 x i64>", vb, "<i64 -1, i64 -1>"))
		return nil

	case "V128AND", "V128ANDNOT", "V128OR", "V128XOR":
		a, b, err := s.popV2(op, "<2 x i64>")
		if err != nil {
			return err
		}
		if op == "V128ANDNOT" {
			b = em.Bin("xor", "<2 x i64>", b, "<i64 -1, i64 -1>")
			s.pushV128("<2 x i64>", em.Bin("and", "<2 x i64>", a, b))
		} else {
			llOp := strings.ToLower(strings.TrimPrefix(op, "V128"))
			s.pushV128("<2 x i64>", em.Bin(llOp, "<2 x i64>", a, b))
		}
		return nil

	case "V128BITSELECT":
		a, b, cv, err := s.popV3(op, "<2 x i64>")
		if err != nil {
			return err
		}
		nc := em.Bin("xor", "<2 x i64>", cv, "<i64 -1, i64 -1>")
		s.pushV128("<2 x i64>", em.Bin("or", "<2 x i64>", em.Bin("and", "<2 x i64>", a, cv), em.Bin("and", "<2 x i64>", b, nc)))
		return nil

	case "V128ANYTRUE":
		vb, err := s.popV1(op, "<2 x i64>")
		if err != nil {
			return err
		}
		orv := em.Bin("or", "i64", em.ExtractElem("<2 x i64>", vb, "i32", "0"), em.ExtractElem("<2 x i64>", vb, "i32", "1"))
		s.push(wasmValue{typ: asm.I32, val: em.ZExt("i1", em.ICmp("ne", "i64", orv, "0"), "i32")})
		return nil
	}

	if strings.HasPrefix(op, "V128") {
		return fmt.Errorf("unsupported wasm SIMD instruction %s", op)
	}
	vecTy, elemTy, lanes, isFloat, suf := wasmVecShape(op)
	suffix := op[5:]
	if !wasmVecSupports(suffix, lanes, isFloat) {
		return fmt.Errorf("unsupported wasm SIMD instruction %s", op)
	}
	vt := string(vecTy)

	switch suffix {
	case "SPLAT":
		v, err := s.popScalar(op, elemTy, isFloat)
		if err != nil {
			return err
		}
		s.pushV128(vecTy, em.Splat(vt, string(elemTy), v.val, lanes))
		return nil

	case "EXTRACTLANE", "EXTRACTLANES", "EXTRACTLANEU":
		if len(ins.Args) != 1 {
			return fmt.Errorf("%s expects one lane index", op)
		}
		lane, err := wasmLane(ins.Args[0], lanes)
		if err != nil {
			return err
		}
		vv, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		out := wasmValue{typ: elemTy, val: em.ExtractElem(vt, vv, "i32", strconv.Itoa(lane))}
		if elemTy == asm.I8 || elemTy == asm.I16 {
			if out, err = s.cast(out, asm.I32, strings.HasSuffix(suffix, "S")); err != nil {
				return err
			}
		}
		s.push(out)
		return nil

	case "REPLACELANE":
		if len(ins.Args) != 1 {
			return fmt.Errorf("%s expects one lane index", op)
		}
		lane, err := wasmLane(ins.Args[0], lanes)
		if err != nil {
			return err
		}
		sv, err := s.popScalar(op, elemTy, isFloat)
		if err != nil {
			return err
		}
		vb, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		s.pushV128(vecTy, em.InsertElem(vt, vb, string(elemTy), sv.val, "i32", strconv.Itoa(lane)))
		return nil

	case "ALLTRUE":
		vb, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		cmp := em.ICmp("ne", vt, vb, "zeroinitializer")
		rd := em.Call("i1", fmt.Sprintf("@llvm.vector.reduce.and.v%di1", lanes), fmt.Sprintf("<%d x i1> %s", lanes, cmp))
		s.push(wasmValue{typ: asm.I32, val: em.ZExt("i1", rd, "i32")})
		return nil

	case "BITMASK":
		vb, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		cmp := em.ICmp("slt", vt, vb, "zeroinitializer")
		iLanes := fmt.Sprintf("i%d", lanes)
		s.push(wasmValue{typ: asm.I32, val: em.ZExt(iLanes, em.Bitcast(fmt.Sprintf("<%d x i1>", lanes), cmp, iLanes), "i32")})
		return nil

	case "SHL", "SHRS", "SHRU":
		sh, err := s.popScalar(op, elemTy, false)
		if err != nil {
			return err
		}
		vb, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		llvmSh := map[string]string{"SHL": "shl", "SHRS": "ashr", "SHRU": "lshr"}[suffix]
		m := em.Bin("and", string(elemTy), sh.val, strconv.Itoa((128/lanes)-1))
		s.pushV128(vecTy, em.Bin(llvmSh, vt, vb, em.Splat(vt, string(elemTy), m, lanes)))
		return nil

	case "EQ", "NE", "LT", "GT", "LE", "GE", "LTS", "LTU", "GTS", "GTU", "LES", "LEU", "GES", "GEU":
		a, b, err := s.popV2(op, vecTy)
		if err != nil {
			return err
		}
		intVecTy := asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes, 128/lanes))
		var cmp string
		if isFloat {
			cmp = em.FCmp(wasmFPCmpPred[suffix], vt, a, b)
		} else {
			cmp = em.ICmp(wasmIntCmpMap[suffix], vt, a, b)
		}
		s.pushV128(intVecTy, em.SExt(fmt.Sprintf("<%d x i1>", lanes), cmp, string(intVecTy)))
		return nil

	case "ADD", "SUB", "MUL", "DIV", "ADDSATS", "ADDSATU", "SUBSATS", "SUBSATU",
		"MINS", "MINU", "MAXS", "MAXU", "MIN", "MAX", "PMIN", "PMAX", "RELAXEDMIN", "RELAXEDMAX", "AVGRU":
		a, b, err := s.popV2(op, vecTy)
		if err != nil {
			return err
		}
		var res string
		if isFloat {
			switch suffix {
			case "ADD", "SUB", "MUL", "DIV":
				res = em.Bin("f"+strings.ToLower(suffix), vt, a, b)
			case "PMIN", "PMAX":
				pred := "olt"
				if suffix == "PMAX" {
					pred = "ogt"
				}
				res = em.SelectVec(fmt.Sprintf("<%d x i1>", lanes), em.FCmp(pred, vt, b, a), vt, b, a)
			case "MIN", "RELAXEDMIN":
				res = em.Call(vt, "@llvm.minimum."+suf, fmt.Sprintf("%s %s, %s %s", vt, a, vt, b))
			default:
				res = em.Call(vt, "@llvm.maximum."+suf, fmt.Sprintf("%s %s, %s %s", vt, a, vt, b))
			}
		} else if suffix == "ADD" || suffix == "SUB" || suffix == "MUL" {
			res = em.Bin(strings.ToLower(suffix), vt, a, b)
		} else if intr, ok := wasmVecIntBinIntr[suffix]; ok {
			res = em.Call(vt, fmt.Sprintf("@llvm.%s.%s", intr, suf), fmt.Sprintf("%s %s, %s %s", vt, a, vt, b))
		} else { // AVGRU
			wideBits := (128 / lanes) * 2
			wideTy := fmt.Sprintf("<%d x i%d>", lanes, wideBits)
			one := wasmIntSplat(lanes, wideBits, 1)
			sm := em.Bin("add", wideTy, em.ZExt(vt, a, wideTy), em.ZExt(vt, b, wideTy))
			res = em.Trunc(wideTy, em.Bin("lshr", wideTy, em.Bin("add", wideTy, sm, one), one), vt)
		}
		s.pushV128(vecTy, res)
		return nil

	case "ABS", "NEG", "POPCNT", "SQRT", "CEIL", "FLOOR", "TRUNC", "NEAREST":
		a, err := s.popV1(op, vecTy)
		if err != nil {
			return err
		}
		var res string
		switch {
		case isFloat && suffix == "NEG":
			res = em.Unary("fneg", vt, a)
		case isFloat && suffix == "ABS":
			res = em.Call(vt, "@llvm.fabs."+suf, vt+" "+a)
		case isFloat && suffix == "NEAREST":
			res = em.Call(vt, "@llvm.roundeven."+suf, vt+" "+a)
		case isFloat:
			res = em.Call(vt, fmt.Sprintf("@llvm.%s.%s", strings.ToLower(suffix), suf), vt+" "+a)
		case suffix == "NEG":
			res = em.Bin("sub", vt, "zeroinitializer", a)
		case suffix == "ABS":
			res = em.Call(vt, "@llvm.abs."+suf, vt+" "+a+", i1 false")
		default:
			res = em.Call(vt, "@llvm.ctpop."+suf, vt+" "+a)
		}
		s.pushV128(vecTy, res)
		return nil

	case "RELAXEDMADD", "RELAXEDNMADD", "RELAXEDLANESELECT":
		av, bv, cv, err := s.popV3(op, vecTy)
		if err != nil {
			return err
		}
		var res string
		if suffix == "RELAXEDLANESELECT" {
			res = em.SelectVec(fmt.Sprintf("<%d x i1>", lanes), em.ICmp("slt", vt, cv, "zeroinitializer"), vt, av, bv)
		} else {
			if suffix == "RELAXEDNMADD" {
				av = em.Unary("fneg", vt, av)
			}
			res = em.Call(vt, "@llvm.fma."+suf, fmt.Sprintf("%s %s, %s %s, %s %s", vt, av, vt, bv, vt, cv))
		}
		s.pushV128(vecTy, res)
		return nil

	case "SHUFFLE", "SHUFFLE16":
		if op != "I8X16SHUFFLE" && op != "I8X16SHUFFLE16" {
			return fmt.Errorf("wasm: unsupported SIMD128 instruction %s", ins.Op)
		}
		a, b, err := s.popV2(op, wasmV128Ty)
		if err != nil {
			return err
		}
		if len(ins.Args) != 16 {
			return fmt.Errorf("%s expects 16 lane indices", op)
		}
		mask := make([]string, 16)
		for i, arg := range ins.Args {
			idx, err := wasmLane(arg, 32)
			if err != nil {
				return err
			}
			mask[i] = fmt.Sprintf("i32 %d", idx)
		}
		s.pushV128(wasmV128Ty, em.Shuffle("<16 x i8>", a, b, "<16 x i32>", "<"+strings.Join(mask, ", ")+">"))
		return nil

	case "SWIZZLE", "RELAXEDSWIZZLE":
		if op != "I8X16SWIZZLE" && op != "I8X16RELAXEDSWIZZLE" {
			return fmt.Errorf("wasm: unsupported SIMD128 instruction %s", ins.Op)
		}
		a, idxB, err := s.popV2(op, wasmV128Ty)
		if err != nil {
			return err
		}
		acc := "zeroinitializer"
		for i := 0; i < 16; i++ {
			is := strconv.Itoa(i)
			ix := em.ExtractElem("<16 x i8>", idxB, "i32", is)
			inR := em.ICmp("ult", "i8", ix, "16")
			el := em.ExtractElem("<16 x i8>", a, "i8", em.Select(inR, "i8", ix, "0"))
			acc = em.InsertElem("<16 x i8>", acc, "i8", em.Select(inR, "i8", el, "0"), "i32", is)
		}
		s.pushV128(wasmV128Ty, acc)
		return nil

	case "EXTENDLOWI8X16S", "EXTENDLOWI8X16U", "EXTENDHIGHI8X16S", "EXTENDHIGHI8X16U",
		"EXTENDLOWI16X8S", "EXTENDLOWI16X8U", "EXTENDHIGHI16X8S", "EXTENDHIGHI16X8U",
		"EXTENDLOWI32X4S", "EXTENDLOWI32X4U", "EXTENDHIGHI32X4S", "EXTENDHIGHI32X4U":
		srcBits := (128 / lanes) / 2
		srcFullTy, srcHalfTy := asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes*2, srcBits)), fmt.Sprintf("<%d x i%d>", lanes, srcBits)
		sv, err := s.popV1(op, srcFullTy)
		if err != nil {
			return err
		}
		start, extOp := 0, "zext"
		if strings.Contains(suffix, "HIGH") {
			start = lanes
		}
		if strings.HasSuffix(suffix, "S") {
			extOp = "sext"
		}
		half := em.Shuffle(string(srcFullTy), sv, "poison", fmt.Sprintf("<%d x i32>", lanes), wasmIdxMask(start, 1, lanes))
		s.pushV128(vecTy, em.Cast(extOp, srcHalfTy, half, vt))
		return nil

	case "EXTMULLOWI8X16S", "EXTMULLOWI8X16U", "EXTMULHIGHI8X16S", "EXTMULHIGHI8X16U",
		"EXTMULLOWI16X8S", "EXTMULLOWI16X8U", "EXTMULHIGHI16X8S", "EXTMULHIGHI16X8U",
		"EXTMULLOWI32X4S", "EXTMULLOWI32X4U", "EXTMULHIGHI32X4S", "EXTMULHIGHI32X4U":
		srcBits := (128 / lanes) / 2
		srcFullTy, srcHalfTy := asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes*2, srcBits)), fmt.Sprintf("<%d x i%d>", lanes, srcBits)
		av, bv, err := s.popV2(op, srcFullTy)
		if err != nil {
			return err
		}
		start, extOp := 0, "zext"
		if strings.Contains(suffix, "HIGH") {
			start = lanes
		}
		if strings.HasSuffix(suffix, "S") {
			extOp = "sext"
		}
		mTy, mask := fmt.Sprintf("<%d x i32>", lanes), wasmIdxMask(start, 1, lanes)
		ae := em.Cast(extOp, srcHalfTy, em.Shuffle(string(srcFullTy), av, "poison", mTy, mask), vt)
		be := em.Cast(extOp, srcHalfTy, em.Shuffle(string(srcFullTy), bv, "poison", mTy, mask), vt)
		s.pushV128(vecTy, em.Bin("mul", vt, ae, be))
		return nil

	case "EXTADDPAIRWISEI8X16S", "EXTADDPAIRWISEI8X16U", "EXTADDPAIRWISEI16X8S", "EXTADDPAIRWISEI16X8U":
		srcBits := (128 / lanes) / 2
		srcFullTy, srcHalfTy := asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes*2, srcBits)), fmt.Sprintf("<%d x i%d>", lanes, srcBits)
		sv, err := s.popV1(op, srcFullTy)
		if err != nil {
			return err
		}
		extOp, mTy := "zext", fmt.Sprintf("<%d x i32>", lanes)
		if strings.HasSuffix(suffix, "S") {
			extOp = "sext"
		}
		ee := em.Cast(extOp, srcHalfTy, em.Shuffle(string(srcFullTy), sv, "poison", mTy, wasmIdxMask(0, 2, lanes)), vt)
		oe := em.Cast(extOp, srcHalfTy, em.Shuffle(string(srcFullTy), sv, "poison", mTy, wasmIdxMask(1, 2, lanes)), vt)
		s.pushV128(vecTy, em.Bin("add", vt, ee, oe))
		return nil

	case "NARROWI16X8S", "NARROWI16X8U", "NARROWI32X4S", "NARROWI32X4U":
		dstBits, halfLanes := 128/lanes, lanes/2
		srcBits := dstBits * 2
		srcTy, halfDstTy := asm.LLVMType(fmt.Sprintf("<%d x i%d>", halfLanes, srcBits)), fmt.Sprintf("<%d x i%d>", halfLanes, dstBits)
		av, bv, err := s.popV2(op, srcTy)
		if err != nil {
			return err
		}
		loLim, hiLim := int64(0), (int64(1)<<uint(dstBits))-1
		if strings.HasSuffix(suffix, "S") {
			loLim, hiLim = -(int64(1) << uint(dstBits-1)), (int64(1)<<uint(dstBits-1))-1
		}
		loSplat, hiSplat, mTy := wasmIntSplat(halfLanes, srcBits, loLim), wasmIntSplat(halfLanes, srcBits, hiLim), fmt.Sprintf("<%d x i1>", halfLanes)
		clampTrunc := func(x string) string {
			s1 := em.SelectVec(mTy, em.ICmp("slt", string(srcTy), x, loSplat), string(srcTy), loSplat, x)
			s2 := em.SelectVec(mTy, em.ICmp("sgt", string(srcTy), s1, hiSplat), string(srcTy), hiSplat, s1)
			return em.Trunc(string(srcTy), s2, halfDstTy)
		}
		s.pushV128(vecTy, em.Shuffle(halfDstTy, clampTrunc(av), clampTrunc(bv), fmt.Sprintf("<%d x i32>", lanes), wasmIdxMask(0, 1, lanes)))
		return nil

	case "DOTI16X8S", "RELAXEDDOTI8X16I7X16S":
		srcBits := (128 / lanes) / 2
		srcFullTy, srcHalfTy := asm.LLVMType(fmt.Sprintf("<%d x i%d>", lanes*2, srcBits)), fmt.Sprintf("<%d x i%d>", lanes, srcBits)
		av, bv, err := s.popV2(op, srcFullTy)
		if err != nil {
			return err
		}
		mTy, evM, odM := fmt.Sprintf("<%d x i32>", lanes), wasmIdxMask(0, 2, lanes), wasmIdxMask(1, 2, lanes)
		p0 := em.Bin("mul", vt, em.SExt(srcHalfTy, em.Shuffle(string(srcFullTy), av, "poison", mTy, evM), vt), em.SExt(srcHalfTy, em.Shuffle(string(srcFullTy), bv, "poison", mTy, evM), vt))
		p1 := em.Bin("mul", vt, em.SExt(srcHalfTy, em.Shuffle(string(srcFullTy), av, "poison", mTy, odM), vt), em.SExt(srcHalfTy, em.Shuffle(string(srcFullTy), bv, "poison", mTy, odM), vt))
		s.pushV128(vecTy, em.Bin("add", vt, p0, p1))
		return nil

	case "RELAXEDDOTI8X16I7X16ADDS":
		accV, err := s.popV1(op, "<4 x i32>")
		if err != nil {
			return err
		}
		av, bv, err := s.popV2(op, wasmV128Ty)
		if err != nil {
			return err
		}
		cur := accV
		for k := 0; k < 4; k++ {
			m := wasmIdxMask(k, 4, 4)
			ae := em.SExt("<4 x i8>", em.Shuffle("<16 x i8>", av, "poison", "<4 x i32>", m), "<4 x i32>")
			be := em.SExt("<4 x i8>", em.Shuffle("<16 x i8>", bv, "poison", "<4 x i32>", m), "<4 x i32>")
			cur = em.Bin("add", "<4 x i32>", cur, em.Bin("mul", "<4 x i32>", ae, be))
		}
		s.pushV128("<4 x i32>", cur)
		return nil

	case "Q15MULRSATS", "RELAXEDQ15MULRS":
		av, bv, err := s.popV2(op, "<8 x i16>")
		if err != nil {
			return err
		}
		prod := em.Bin("mul", "<8 x i32>", em.SExt("<8 x i16>", av, "<8 x i32>"), em.SExt("<8 x i16>", bv, "<8 x i32>"))
		sh := em.Bin("ashr", "<8 x i32>", em.Bin("add", "<8 x i32>", prod, wasmIntSplat(8, 32, 16384)), wasmIntSplat(8, 32, 15))
		maxV := wasmIntSplat(8, 32, 32767)
		clamped := em.SelectVec("<8 x i1>", em.ICmp("sgt", "<8 x i32>", sh, maxV), "<8 x i32>", maxV, sh)
		s.pushV128("<8 x i16>", em.Trunc("<8 x i32>", clamped, "<8 x i16>"))
		return nil

	case "CONVERTI32X4S", "CONVERTI32X4U", "CONVERTLOWI32X4S", "CONVERTLOWI32X4U":
		iv, err := s.popV1(op, "<4 x i32>")
		if err != nil {
			return err
		}
		cvt := "uitofp"
		if strings.HasSuffix(suffix, "S") {
			cvt = "sitofp"
		}
		if strings.Contains(suffix, "LOW") {
			lo := em.Shuffle("<4 x i32>", iv, "poison", "<2 x i32>", "<i32 0, i32 1>")
			s.pushV128("<2 x double>", em.Cast(cvt, "<2 x i32>", lo, "<2 x double>"))
		} else {
			s.pushV128("<4 x float>", em.Cast(cvt, "<4 x i32>", iv, "<4 x float>"))
		}
		return nil

	case "DEMOTEF64X2ZERO":
		fv, err := s.popV1(op, "<2 x double>")
		if err != nil {
			return err
		}
		tr := em.Cast("fptrunc", "<2 x double>", fv, "<2 x float>")
		s.pushV128("<4 x float>", em.Shuffle("<2 x float>", tr, "zeroinitializer", "<4 x i32>", "<i32 0, i32 1, i32 2, i32 3>"))
		return nil

	case "PROMOTELOWF32X4":
		fv, err := s.popV1(op, "<4 x float>")
		if err != nil {
			return err
		}
		lo := em.Shuffle("<4 x float>", fv, "poison", "<2 x i32>", "<i32 0, i32 1>")
		s.pushV128("<2 x double>", em.Cast("fpext", "<2 x float>", lo, "<2 x double>"))
		return nil

	case "TRUNCSATF32X4S", "TRUNCSATF32X4U", "RELAXEDTRUNCF32X4S", "RELAXEDTRUNCF32X4U":
		fv, err := s.popV1(op, "<4 x float>")
		if err != nil {
			return err
		}
		fn := "fptoui.sat"
		if strings.HasSuffix(suffix, "S") {
			fn = "fptosi.sat"
		}
		s.pushV128("<4 x i32>", em.Call("<4 x i32>", "@llvm."+fn+".v4i32.v4f32", "<4 x float> "+fv))
		return nil

	case "TRUNCSATF64X2SZERO", "TRUNCSATF64X2UZERO", "RELAXEDTRUNCF64X2S", "RELAXEDTRUNCF64X2U", "RELAXEDTRUNCF64X2SZERO", "RELAXEDTRUNCF64X2UZERO":
		fv, err := s.popV1(op, "<2 x double>")
		if err != nil {
			return err
		}
		fn := "fptoui.sat"
		if strings.Contains(suffix, "64X2S") {
			fn = "fptosi.sat"
		}
		res := em.Call("<2 x i32>", "@llvm."+fn+".v2i32.v2f64", "<2 x double> "+fv)
		s.pushV128("<4 x i32>", em.Shuffle("<2 x i32>", res, "zeroinitializer", "<4 x i32>", "<i32 0, i32 1, i32 2, i32 3>"))
		return nil
	}

	return fmt.Errorf("wasm: unsupported SIMD128 instruction %s", ins.Op)
}
