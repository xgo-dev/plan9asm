package arm64

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerFP(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	return c.lowerFPDeclarative(op, strings.Contains(strings.ToUpper(string(ins.Op)), ".P"), ins)
}

func (c *arm64Ctx) evalFMOVDBits(op asm.Operand) (string, error) {
	if op.Kind == asm.OpSym && strings.HasPrefix(op.Sym, "$") {
		if fv, ok := arm64ParseDollarFloat(op.Sym); ok {
			return strconv.FormatInt(int64(math.Float64bits(fv)), 10), nil
		}
		if iv, ok := arm64ParseDollarInt64(op.Sym); ok {
			return strconv.FormatInt(iv, 10), nil
		}
	}
	return c.eval64(op, false)
}

func (c *arm64Ctx) evalF64(op asm.Operand) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op.Kind {
	case asm.OpReg:
		var bits string
		var err error
		if strings.Contains(string(op.Reg), "[") {
			bits, err = c.arm64ExtractVecLaneI64(op.Reg, 64)
		} else {
			bits, err = c.loadReg(op.Reg)
		}
		if err != nil {
			return "", err
		}
		return em.Bitcast("i64", bits, "double"), nil
	case asm.OpImm:
		return asm.FormatLLVMFloat64Literal(float64(op.Imm)), nil
	case asm.OpSym:
		if strings.HasPrefix(op.Sym, "$") {
			if fv, ok := arm64ParseDollarFloat(op.Sym); ok {
				return asm.FormatLLVMFloat64Literal(fv), nil
			}
			if iv, ok := arm64ParseDollarInt64(op.Sym); ok {
				return asm.FormatLLVMFloat64Literal(float64(iv)), nil
			}
		}
		return "", fmt.Errorf("arm64: unsupported f64 immediate %q", op.String())
	case asm.OpFP:
		slot, ok := c.fpParams[op.FPOffset]
		if !ok {
			return "", fmt.Errorf("arm64: unsupported FP param slot: %s", op.String())
		}
		bits, err := c.evalFPValue64(op)
		if err != nil {
			return "", err
		}
		if slot.Type == "float" {
			return em.Cast("fpext", "float", em.Bitcast("i32", em.Trunc("i64", bits, "i32"), "float"), "double"), nil
		}
		return em.Bitcast("i64", bits, "double"), nil
	default:
		return "", fmt.Errorf("arm64: unsupported f64 operand %s", op.String())
	}
}

func (c *arm64Ctx) storeF64(dst asm.Operand, v string) error {
	bits := asm.NewIREmitter(c.b, c.newTmp).Bitcast("double", v, "i64")
	switch dst.Kind {
	case asm.OpReg:
		return c.storeReg(dst.Reg, bits)
	case asm.OpFP:
		return c.storeFPResult64(dst.FPOffset, bits)
	default:
		return fmt.Errorf("arm64: unsupported f64 dst operand %s", dst.String())
	}
}

func arm64ParseDollarFloat(sym string) (float64, bool) {
	return arm64ParseDollarFloatFlex(sym)
}

func arm64ParseDollarInt64(sym string) (int64, bool) {
	if !strings.HasPrefix(sym, "$") {
		return 0, false
	}
	s := strings.TrimSpace(strings.TrimPrefix(sym, "$"))
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseInt(s, 0, 64); err == nil {
		return v, true
	}
	if uv, err := strconv.ParseUint(s, 0, 64); err == nil {
		return int64(uv), true
	}
	return 0, false
}
