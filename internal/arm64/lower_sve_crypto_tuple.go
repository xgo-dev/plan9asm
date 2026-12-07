package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func sveAlignedZTuple(op asm.Operand, width int) (int, int, bool) {
	count := len(op.RegList)
	if op.Kind != asm.OpRegList || count != 2 && count != 4 {
		return 0, 0, false
	}
	base, firstWidth, ok := svePlainZ(string(op.RegList[0]))
	if !ok || firstWidth != width || base%count != 0 {
		return 0, 0, false
	}
	for i, reg := range op.RegList[1:] {
		z, bits, ok := svePlainZ(string(reg))
		if !ok || bits != width || z != base+i+1 {
			return 0, 0, false
		}
	}
	return base, count, true
}

func (c *arm64Ctx) lowerSVECryptoTuple(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid crypto tuple or index lane: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	if ins.Op == "ZPMULL" || ins.Op == "ZPMLAL" {
		return c.lowerSVEPolynomialPair(ins, bad)
	}
	start, count, ok := sveAlignedZTuple(ins.Args[2], 8)
	src, srcCount, srcOK := sveAlignedZTuple(ins.Args[1], 8)
	keyText := arm64OpText(ins.Args[0])
	key, bits, lane, keyOK := arm64ParseZReg(keyText)
	if !ok || !srcOK || start != src || count != srcCount || !keyOK || bits != 128 ||
		lane < 0 || lane > 3 || !strings.EqualFold(keyText, fmt.Sprintf("Z%d.Q[%d]", key, lane)) {
		return bad
	}
	const ty = "<vscale x 16 x i8>"
	args, err := c.sveLoadCryptoTuple(start, count, ty)
	if err != nil {
		return err
	}
	value, err := c.sveLoadTypedZ(key, ty)
	if err != nil {
		return err
	}
	args = append(args, ty+" "+value, fmt.Sprintf("i32 %d", lane))
	name := fmt.Sprintf("%s.lane.x%d", strings.ToLower(string(ins.Op[1:])), count)
	return c.sveStoreCryptoTuple(start, count, ty, name, args)
}

func (c *arm64Ctx) lowerSVEPolynomialPair(ins asm.Instr, bad error) error {
	start, count, ok := sveAlignedZTuple(ins.Args[2], 128)
	left, leftOK := sveZOperand(ins.Args[1], 64)
	right, rightOK := sveZOperand(ins.Args[0], 64)
	if !ok || count != 2 || !leftOK || !rightOK {
		return bad
	}
	const ty = "<vscale x 2 x i64>"
	var args []string
	if ins.Op == "ZPMLAL" {
		var err error
		args, err = c.sveLoadCryptoTuple(start, count, ty)
		if err != nil {
			return err
		}
	}
	a, err := c.sveLoadTypedZ(left, ty)
	if err != nil {
		return err
	}
	b, err := c.sveLoadTypedZ(right, ty)
	if err != nil {
		return err
	}
	args = append(args, ty+" "+a, ty+" "+b)
	name := strings.ToLower(string(ins.Op[1:])) + ".pair.x2"
	return c.sveStoreCryptoTuple(start, count, ty, name, args)
}

func (c *arm64Ctx) sveLoadCryptoTuple(start, count int, ty string) ([]string, error) {
	args := make([]string, 0, count)
	for i := 0; i < count; i++ {
		v, err := c.sveLoadTypedZ(start+i, ty)
		if err != nil {
			return nil, err
		}
		args = append(args, ty+" "+v)
	}
	return args, nil
}

func (c *arm64Ctx) sveStoreCryptoTuple(start, count int, ty, name string, args []string) error {
	tupleType := "{ " + strings.Repeat(ty+", ", count-1) + ty + " }"
	tuple := c.sveIntrinsic(tupleType, name, args...)
	for i := 0; i < count; i++ {
		lane := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractvalue %s %s, %d\n", lane, tupleType, tuple, i)
		if err := c.sveStoreTypedZ(start+i, ty, "%"+lane); err != nil {
			return err
		}
	}
	return nil
}
