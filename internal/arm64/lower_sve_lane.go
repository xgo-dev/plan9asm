package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerSVELane(ins asm.Instr) error {
	switch ins.Op {
	case "ZEXT", "ZEXTQ":
		return c.lowerSVEExtract(ins)
	case "ZREV":
		if len(ins.Args) == 2 {
			dst, bits, ok := svePlainZ(arm64OpText(ins.Args[1]))
			if ok && bits <= 64 {
				shape := sveIntShape(bits)
				if src, ok := sveZOperand(ins.Args[0], shape); ok {
					vec, err := c.sveLoadTypedZ(src, shape.vec())
					if err != nil {
						return err
					}
					result := c.newTmp()
					fmt.Fprintf(c.b, "  %%%s = call %s @llvm.vector.reverse.%s(%s %s)\n", result, shape.vec(), shape.suffix(), shape.vec(), vec)
					return c.sveStoreTypedZ(dst, shape.vec(), "%"+result)
				}
			}
		}
	case "ZCOMPACT", "ZEXPAND", "ZSPLICE":
		return c.lowerSVEPredicatedPermutation(ins)
	default:
		return c.lowerSVEInsertScalar(ins)
	}
	return fmt.Errorf("arm64 %s invalid element arrangement or operands: %q", ins.Op, ins.Raw)
}

func sveZPair(op asm.Operand, shape sveIntShape) (int, int, bool) {
	if op.Kind != asm.OpRegList || len(op.RegList) != 2 {
		return 0, 0, false
	}
	first, firstBits, firstOK := svePlainZ(string(op.RegList[0]))
	second, secondBits, secondOK := svePlainZ(string(op.RegList[1]))
	return first, second, firstOK && secondOK && firstBits == int(shape) && secondBits == int(shape) && second == first+1
}

func (c *arm64Ctx) lowerSVEExtract(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects an in-range byte offset and .B vector operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 && len(ins.Args) != 4 {
		return bad
	}
	imm := ins.Args[0]
	max := int64(255)
	if ins.Op == "ZEXTQ" {
		max = 15
	}
	if imm.Kind != asm.OpImm || imm.ImmRaw != "" || imm.Imm < 0 || imm.Imm > max {
		return bad
	}
	const shape sveIntShape = 8
	dst, dstOK := sveZOperand(ins.Args[len(ins.Args)-1], shape)
	var first, second int
	var ok bool
	if len(ins.Args) == 3 {
		first, second, ok = sveZPair(ins.Args[1], shape)
		ok = ok && ins.Op == "ZEXT"
	} else {
		var firstOK, secondOK bool
		first, firstOK = sveZOperand(ins.Args[2], shape)
		second, secondOK = sveZOperand(ins.Args[1], shape)
		ok = firstOK && secondOK && first == dst
	}
	if !dstOK || !ok {
		return bad
	}
	left, err := c.sveLoadTypedZ(first, shape.vec())
	if err != nil {
		return err
	}
	right, err := c.sveLoadTypedZ(second, shape.vec())
	if err != nil {
		return err
	}
	name := strings.ToLower(string(ins.Op[1:]))
	result := c.sveIntrinsic(shape.vec(), name+"."+shape.suffix(), shape.vec()+" "+left, shape.vec()+" "+right, fmt.Sprintf("i32 %d", imm.Imm))
	return c.sveStoreTypedZ(dst, shape.vec(), result)
}

func (c *arm64Ctx) lowerSVEPredicatedPermutation(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid element arrangement or operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 && len(ins.Args) != 4 {
		return bad
	}
	dst, bits, dstOK := svePlainZ(arm64OpText(ins.Args[len(ins.Args)-1]))
	p, pOK := svePGOperand(ins.Args[len(ins.Args)-2], 0)
	if !dstOK || !pOK || bits > 64 {
		return bad
	}
	shape := sveIntShape(bits)
	name := strings.ToLower(string(ins.Op[1:]))
	var first, second int
	var ok bool
	if ins.Op != "ZSPLICE" {
		first, ok = sveZOperand(ins.Args[0], shape)
		ok = ok && len(ins.Args) == 3 && (ins.Op == "ZEXPAND" || bits >= 32)
	} else if len(ins.Args) == 3 {
		first, second, ok = sveZPair(ins.Args[0], shape)
	} else {
		var firstOK, secondOK bool
		first, firstOK = sveZOperand(ins.Args[1], shape)
		second, secondOK = sveZOperand(ins.Args[0], shape)
		ok = firstOK && secondOK && first == dst
	}
	if !ok {
		return bad
	}
	v, err := c.sveLoadTypedZ(first, shape.vec())
	if err != nil {
		return err
	}
	args := []string{shape.mask() + " " + c.svePredToI1Vec(p, shape.lanes()), shape.vec() + " " + v}
	if ins.Op == "ZSPLICE" {
		other, err := c.sveLoadTypedZ(second, shape.vec())
		if err != nil {
			return err
		}
		args = append(args, shape.vec()+" "+other)
	}
	result := c.sveIntrinsic(shape.vec(), name+"."+shape.suffix(), args...)
	return c.sveStoreTypedZ(dst, shape.vec(), result)
}

func sveScalarRegisterKind(op asm.Operand) (vector, ok bool) {
	if op.Kind != asm.OpReg {
		return false, false
	}
	if _, v := arm64ParseVReg(op.Reg); v && !strings.Contains(string(op.Reg), ".") {
		return true, true
	}
	return false, op.Reg == asm.ZR || sveScalarRegister(op.Reg, false)
}

func (c *arm64Ctx) sveLoadScalarBits(reg asm.Reg, bits int, vector bool) (string, error) {
	if vector {
		value, err := c.loadVReg(reg)
		if err != nil {
			return "", err
		}
		w, result := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast <16 x i8> %s to <%d x i%d>\n", w, value, 128/bits, bits)
		fmt.Fprintf(c.b, "  %%%s = extractelement <%d x i%d> %%%s, i64 0\n", result, 128/bits, bits, w)
		return "%" + result, nil
	}
	value, err := c.loadReg(reg)
	if err != nil || bits == 64 {
		return value, err
	}
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to i%d\n", result, value, bits)
	return "%" + result, nil
}

func (c *arm64Ctx) sveStoreScalarBits(reg asm.Reg, value string, bits int, vector bool) error {
	if vector {
		w, bytes := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = insertelement <%d x i%d> zeroinitializer, i%d %s, i64 0\n", w, 128/bits, bits, bits, value)
		fmt.Fprintf(c.b, "  %%%s = bitcast <%d x i%d> %%%s to <16 x i8>\n", bytes, 128/bits, bits, w)
		return c.storeVReg(reg, "%"+bytes)
	}
	if bits < 64 {
		result := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = zext i%d %s to i64\n", result, bits, value)
		value = "%" + result
	}
	return c.storeReg(reg, value)
}

func sveScalarSuffix(suffix string, bits int, vector bool) bool {
	if vector {
		return parseSVECountElement(suffix) == bits
	}
	return suffix == "" && bits == 64 || suffix == "W" && bits < 64
}

func (c *arm64Ctx) lowerSVEInsertScalar(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid scalar or Z register operand: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 2 {
		return bad
	}
	dst, bits, dstOK := svePlainZ(arm64OpText(ins.Args[1]))
	vector, srcOK := sveScalarRegisterKind(ins.Args[0])
	if !dstOK || bits > 64 || !srcOK || !sveScalarSuffix(string(ins.Op[len("ZINSR"):]), bits, vector) {
		return bad
	}
	shape := sveIntShape(bits)
	old, err := c.sveLoadTypedZ(dst, shape.vec())
	if err != nil {
		return err
	}
	value, err := c.sveLoadScalarBits(ins.Args[0].Reg, bits, vector)
	if err != nil {
		return err
	}
	result := c.sveIntrinsic(shape.vec(), "insr."+shape.suffix(), shape.vec()+" "+old, shape.elem()+" "+value)
	return c.sveStoreTypedZ(dst, shape.vec(), result)
}

func (c *arm64Ctx) lowerSVELast(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid predicate or destination operand: %q", ins.Op, ins.Raw)
	conditional := strings.HasPrefix(string(ins.Op), "ZCLAST")
	nameLen, numArgs := len("ZLASTA"), 3
	if conditional {
		nameLen, numArgs = len("ZCLASTA"), 4
	}
	if len(ins.Args) != numArgs {
		return bad
	}
	src, bits, srcOK := svePlainZ(arm64OpText(ins.Args[0]))
	p, pOK := svePGOperand(ins.Args[numArgs-2], 0)
	dst := ins.Args[numArgs-1]
	if !srcOK || bits > 64 || !pOK || conditional && arm64OpText(ins.Args[1]) != arm64OpText(dst) {
		return bad
	}
	shape := sveIntShape(bits)
	suffix := string(ins.Op[nameLen:])
	name := strings.ToLower(string(ins.Op[1:nameLen]))
	dstZ, scalable := sveZOperand(dst, shape)
	vector, regOK := sveScalarRegisterKind(dst)
	if !(scalable && conditional && suffix == "") && !(regOK && sveScalarSuffix(suffix, bits, vector)) {
		return bad
	}
	value, err := c.sveLoadTypedZ(src, shape.vec())
	if err != nil {
		return err
	}
	pred := shape.mask() + " " + c.svePredToI1Vec(p, shape.lanes())
	input := shape.vec() + " " + value
	if scalable {
		old, err := c.sveLoadTypedZ(dstZ, shape.vec())
		if err != nil {
			return err
		}
		res := c.sveIntrinsic(shape.vec(), name+"."+shape.suffix(), pred, shape.vec()+" "+old, input)
		return c.sveStoreTypedZ(dstZ, shape.vec(), res)
	}
	args := []string{pred}
	if conditional {
		old, err := c.sveLoadScalarBits(dst.Reg, bits, vector)
		if err != nil {
			return err
		}
		args = append(args, shape.elem()+" "+old)
		name += ".n"
	}
	res := c.sveIntrinsic(shape.elem(), name+"."+shape.suffix(), append(args, input)...)
	return c.sveStoreScalarBits(dst.Reg, res, bits, vector)
}

// MOVPRFX is only architecturally defined with a compatible destructive
// successor. Keep the reviewed ZADD pairing local to one basic block.
func (c *arm64Ctx) lowerSVEMovePrefix(ins, next asm.Instr) error {
	bad := fmt.Errorf("%w: arm64 ZMOVPRFX needs a compatible destructive successor in the same block: %q", asm.ErrProbeNeedsContext, ins.Raw)
	if next.Op != "ZADD" || len(next.Args) != 4 || (len(ins.Args) != 2 && len(ins.Args) != 3) {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(next.Args[3]))
	if !ok || bits > 64 {
		return bad
	}
	shape := sveIntShape(bits)
	tied, tiedOK := sveZOperand(next.Args[1], shape)
	other, otherOK := sveZOperand(next.Args[0], shape)
	p, pOK := svePGOperand(next.Args[2], 'M')
	if !tiedOK || !otherOK || !pOK || tied != dst || other == dst {
		return bad
	}
	src := 0
	if len(ins.Args) == 2 {
		d, dBits, dLane, dOK := arm64ParseZReg(arm64OpText(ins.Args[1]))
		s, sBits, sLane, sOK := arm64ParseZReg(arm64OpText(ins.Args[0]))
		if !dOK || !sOK || d != dst || dBits != 0 || sBits != 0 || dLane != -1 || sLane != -1 ||
			!strings.EqualFold(arm64OpText(ins.Args[1]), fmt.Sprintf("Z%d", d)) ||
			!strings.EqualFold(arm64OpText(ins.Args[0]), fmt.Sprintf("Z%d", s)) {
			return bad
		}
		src = s
	} else {
		d, dOK := sveZOperand(ins.Args[2], shape)
		s, sOK := sveZOperand(ins.Args[0], shape)
		prefixP, pgOK := svePGOperand(ins.Args[1], 'Z')
		if !dOK || !sOK || !pgOK || d != dst || prefixP != p {
			return bad
		}
		src = s
	}
	value, err := c.sveLoadTypedZ(src, shape.vec())
	if err != nil {
		return err
	}
	if len(ins.Args) == 3 {
		selected := c.newTmp()
		m := c.svePredToI1Vec(p, shape.lanes())
		fmt.Fprintf(c.b, "  %%%s = select %s %s, %s %s, %s zeroinitializer\n", selected, shape.mask(), m, shape.vec(), value, shape.vec())
		value = "%" + selected
	}
	return c.sveStoreTypedZ(dst, shape.vec(), value)
}
