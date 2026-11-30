package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

type avx512FPEncoding struct {
	immediate bool
	sae       bool
	rounding  bool
	dq        bool
	er        bool
}

func avx512FPEncodingFor(spec asm.OpSpec) (avx512FPEncoding, bool) {
	switch spec.LLVMOp {
	case "vrndscale", "vgetmant", "vfixupimm":
		return avx512FPEncoding{immediate: true, sae: true}, true
	case "vreduce", "vrange":
		return avx512FPEncoding{immediate: true, sae: true, dq: true}, true
	case "vgetexp":
		return avx512FPEncoding{sae: true}, true
	case "vscalef":
		return avx512FPEncoding{rounding: true}, true
	case "vexp2":
		return avx512FPEncoding{sae: true, er: true}, true
	case "vrcp", "vrsqrt":
		if strings.HasPrefix(string(spec.Op), "VRCP14") || strings.HasPrefix(string(spec.Op), "VRSQRT14") {
			return avx512FPEncoding{}, true
		}
		return avx512FPEncoding{sae: true, er: true}, true
	}
	return avx512FPEncoding{}, false
}

func avx512FPSpec(op asm.Op) (asm.OpSpec, avx512FPEncoding, bool) {
	base, _, _ := strings.Cut(string(op), ".")
	spec, _ := x86M3TailTable.Lookup(asm.Op(base))
	encoding, ok := avx512FPEncodingFor(spec)
	return spec, encoding, ok
}

// AVX512SpecialFPFeatures returns the target features needed by the native
// lowering of AVX-512 special floating-point instructions.
func AVX512SpecialFPFeatures(op asm.Op, args []asm.Operand) string {
	spec, encoding, ok := avx512FPSpec(op)
	if !ok || len(args) == 0 {
		return ""
	}
	features := "+avx512f"
	if encoding.dq {
		features += ",+avx512dq"
	}
	dst := args[len(args)-1]
	if spec.SubOp != 1 && dst.Kind == asm.OpReg && !isAMD64ZReg(dst.Reg) {
		features += ",+avx512vl"
	}
	return features
}

func (c *amd64Ctx) lowerAVX512SpecialFP(spec asm.OpSpec, encoding avx512FPEncoding, ins asm.Instr) error {
	if !c.isX86TargetTriple() {
		return fmt.Errorf("%w: %s requires an explicit x86 target triple", asm.ErrProbeNeedsContext, spec.Op)
	}

	var zeroMask, broadcast bool
	var embedded string
	seenSuffix := make(map[string]bool, 3)
	for _, suffix := range strings.Split(string(ins.Op), ".")[1:] {
		if seenSuffix[suffix] {
			return fmt.Errorf("amd64 %s: repeated EVEX suffix %q", spec.Op, suffix)
		}
		seenSuffix[suffix] = true
		switch suffix {
		case "Z":
			zeroMask = true
		case "BCST":
			broadcast = true
		case "SAE", "RN_SAE", "RD_SAE", "RU_SAE", "RZ_SAE":
			if embedded != "" {
				return fmt.Errorf("amd64 %s: conflicting EVEX rounding suffixes", spec.Op)
			}
			embedded = suffix
		default:
			return fmt.Errorf("amd64 %s: invalid EVEX suffix %q", spec.Op, suffix)
		}
	}
	args, mask, masked := x86StripEVEXMask(ins.Args)
	firstSource := 0
	if encoding.immediate {
		firstSource = 1
	}
	expected := firstSource + 2
	if spec.ThreeOp {
		expected++
	}
	if len(args) != expected || args[len(args)-1].Kind != asm.OpReg ||
		encoding.immediate && (args[0].Kind != asm.OpImm || args[0].ImmRaw != "" || args[0].Imm < -128 || args[0].Imm > 255) {
		return fmt.Errorf("amd64 %s: invalid immediate or operands: %q", spec.Op, ins.Raw)
	}

	dst := args[len(args)-1].Reg
	vi, ok := c.x86VecInfoForReg(dst)
	scalar := spec.SubOp == 1
	index, _ := anyVecRegIndex(dst)
	if !ok || vi.totalBits < 128 || scalar && vi.totalBits != 128 ||
		encoding.er && !scalar && vi.totalBits != 512 || c.goarch == "386" && index > 7 {
		return fmt.Errorf("amd64 %s: invalid EVEX destination %s", spec.Op, dst)
	}
	if masked && mask == "K0" || zeroMask && !masked {
		return fmt.Errorf("amd64 %s: zeroing or writemasking requires K1–K7", spec.Op)
	}
	if broadcast && (scalar || !isX86MemOp(args[firstSource])) {
		return fmt.Errorf("amd64 %s: invalid broadcast operand: %q", spec.Op, ins.Raw)
	}
	if embedded != "" && (args[firstSource].Kind != asm.OpReg || !scalar && vi.totalBits != 512 ||
		embedded == "SAE" && !encoding.sae || embedded != "SAE" && !encoding.rounding) {
		return fmt.Errorf("amd64 %s: invalid embedded rounding operand: %q", spec.Op, ins.Raw)
	}

	// Keep the operation side-effecting and issue the actual EVEX instruction.
	// LLVM's regular FP intrinsics can fold or delete MXCSR exception effects.
	// Use its memory operand directly so inactive lanes also suppress faults.
	var operands []string
	if encoding.immediate {
		operands = append(operands, fmt.Sprintf("$$%d", uint8(args[0].Imm)))
	}
	if embedded != "" {
		operands = append(operands, "{"+strings.ToLower(strings.ReplaceAll(embedded, "_", "-"))+"}")
	}
	var inputs []string
	constraints := []string{"=&v"}
	addInput := func(constraint, operand string) string {
		constraints = append(constraints, constraint)
		inputs = append(inputs, operand)
		return fmt.Sprintf("$%d", len(inputs))
	}
	for i, arg := range args[firstSource : len(args)-1] {
		if i == 0 && isX86MemOp(arg) {
			ptr, ptrType, err := c.resolveMemPtr(arg)
			if err != nil {
				return err
			}
			if ptrType != "ptr" {
				return fmt.Errorf("amd64 %s: segmented native EVEX memory operand is unsupported", spec.Op)
			}
			memTy := vi.byteVecTy
			if scalar || broadcast {
				memTy = fmt.Sprintf("i%d", spec.LaneBits)
			}
			op := addInput("*m", fmt.Sprintf("ptr elementtype(%s) %s", memTy, ptr))
			if broadcast {
				op += fmt.Sprintf("{1to%d}", vi.totalBits/int(spec.LaneBits))
			}
			operands = append(operands, op)
			continue
		}
		source, ok := c.x86VecInfoForReg(arg.Reg)
		index, _ := anyVecRegIndex(arg.Reg)
		if arg.Kind != asm.OpReg || !ok || source.totalBits != vi.totalBits || c.goarch == "386" && index > 7 {
			return fmt.Errorf("amd64 %s: EVEX register operand must match destination width: %q", spec.Op, ins.Raw)
		}
		v, err := vi.loadReg(arg.Reg)
		if err != nil {
			return err
		}
		operands = append(operands, addInput("v", vi.byteVecTy+" "+v))
	}

	out := "$0"
	if masked {
		m, err := c.loadK(mask)
		if err != nil {
			return err
		}
		n := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i16\n", n, m)
		out += "{" + addInput("{k1}", "i16 %"+n) + "}"
		if zeroMask {
			out += "{z}"
		}
	}
	// VFIXUPIMM uses the old destination as a response for active lanes,
	// including under zero masking.
	if spec.Effect == asm.EffectReadWrite || masked && !zeroMask {
		old, err := vi.loadReg(dst)
		if err != nil {
			return err
		}
		addInput("0", vi.byteVecTy+" "+old)
	}
	operands = append(operands, out)
	constraints = append(constraints, "~{memory}")
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, %q(%s)\n",
		result, vi.byteVecTy, strings.ToLower(string(spec.Op))+" "+strings.Join(operands, ", "),
		strings.Join(constraints, ","), strings.Join(inputs, ", "))
	return vi.storeVec(dst, "%"+result)
}
