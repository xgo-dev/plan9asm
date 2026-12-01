package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func sveStackRegister(reg asm.Reg) bool {
	return reg == "RSP" || reg == asm.SP
}

func sveScalarRegister(reg asm.Reg, allowSP bool) bool {
	if allowSP && sveStackRegister(reg) {
		return true
	}
	r, ok := strings.CutPrefix(string(reg), "R")
	if !ok {
		return false
	}
	n, err := strconv.Atoi(r)
	return err == nil && n >= 0 && n <= 30
}

func svePlainZ(reg string) (idx, bits int, ok bool) {
	_, suffix, _ := strings.Cut(strings.ToUpper(reg), ".")
	idx, bits, lane, ok := arm64ParseZReg(reg)
	return idx, bits, ok && lane == -1 && len(suffix) == 1 && strings.Contains("BHSDQ", suffix)
}

func (c *arm64Ctx) lowerSVEIndex(op asm.Op, ins asm.Instr) error {
	if len(ins.Args) != 3 {
		return fmt.Errorf("arm64 %s expects step, start, Zd: %q", op, ins.Raw)
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[2]))
	if !ok || bits == 128 || op == "ZINDEXW" && bits == 64 {
		return fmt.Errorf("arm64 %s has an invalid destination arrangement: %q", op, ins.Raw)
	}
	hasReg := ins.Args[0].Kind == asm.OpReg || ins.Args[1].Kind == asm.OpReg
	if op == "ZINDEXW" && !hasReg {
		return fmt.Errorf("arm64 %s requires a register operand: %q", op, ins.Raw)
	}
	// Go's register-operand ZINDEX encoding sets both size bits. In the
	// immediate-only encoding, the destination arrangement supplies them.
	if op == "ZINDEX" && hasReg {
		bits = 64
	}
	elem := fmt.Sprintf("i%d", bits)
	var values [2]string
	for i, arg := range ins.Args[:2] {
		switch {
		case arg.Kind == asm.OpImm && arg.ImmRaw == "" && arg.Imm >= -16 && arg.Imm <= 15:
			values[i] = strconv.FormatInt(arg.Imm, 10)
		case arg.Kind == asm.OpReg && (arg.Reg == asm.ZR || sveScalarRegister(arg.Reg, false)):
			val, err := c.loadReg(arg.Reg)
			if err != nil {
				return err
			}
			if bits < 64 {
				t := c.newTmp()
				fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to %s\n", t, val, elem)
				val = "%" + t
			}
			values[i] = val
		default:
			return fmt.Errorf("arm64 %s expects a general-purpose register or signed imm5: %q", op, ins.Raw)
		}
	}
	lanes := 128 / bits
	vec := fmt.Sprintf("<vscale x %d x %s>", lanes, elem)
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.index.nxv%di%d(%s %s, %s %s)\n",
		result, vec, lanes, bits, elem, values[1], elem, values[0])
	return c.sveStoreTypedZ(dst, vec, "%"+result)
}

func (c *arm64Ctx) lowerSVEPermute(op asm.Op, ins asm.Instr) error {
	if len(ins.Args) != 3 {
		return fmt.Errorf("arm64 %s expects Zm, Zn, Zd: %q", op, ins.Raw)
	}
	dst, bits, dstOK := svePlainZ(arm64OpText(ins.Args[2]))
	m, mBits, mOK := svePlainZ(arm64OpText(ins.Args[0]))
	n, nBits, nOK := svePlainZ(arm64OpText(ins.Args[1]))
	if !dstOK || !mOK || !nOK || mBits != bits || nBits != bits {
		return fmt.Errorf("arm64 %s expects three Z registers with matching element arrangements: %q", op, ins.Raw)
	}
	name := strings.ToLower(string(op[1:]))
	if bits == 128 {
		if strings.Contains(name, "q") {
			return fmt.Errorf("arm64 %s expects B/H/S/D elements within each quadword: %q", op, ins.Raw)
		}
		return c.lowerSVEQuadPermute(name, n, m, dst)
	}
	lanes := 128 / bits
	vec := fmt.Sprintf("<vscale x %d x i%d>", lanes, bits)
	left, err := c.sveLoadTypedZ(n, vec)
	if err != nil {
		return err
	}
	right, err := c.sveLoadTypedZ(m, vec)
	if err != nil {
		return err
	}
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.%s.nxv%di%d(%s %s, %s %s)\n",
		result, vec, name, lanes, bits, vec, left, vec, right)
	return c.sveStoreTypedZ(dst, vec, "%"+result)
}

func (c *arm64Ctx) lowerSVEQuadPermute(name string, n, m, dst int) error {
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: arm64 Z%s .Q requires a native AArch64 target", asm.ErrProbeNeedsContext, strings.ToUpper(name))
	}
	left, err := c.loadZIdx(n)
	if err != nil {
		return err
	}
	right, err := c.loadZIdx(m)
	if err != nil {
		return err
	}
	// The .Q form traps when VL is below 256 bits. Keep it in the
	// instruction's control flow even if the result is dead or a branch
	// guards it with a vector-length check.
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call <vscale x 16 x i8> asm sideeffect \"%s $0.q, $1.q, $2.q\", \"=w,w,w\"(<vscale x 16 x i8> %s, <vscale x 16 x i8> %s)\n",
		result, name, left, right)
	return c.storeZIdx(dst, "%"+result)
}
