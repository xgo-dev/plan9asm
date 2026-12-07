package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func svePlainPredicate(reg string) (index, bits int, ok bool) {
	name, arrangement, _ := strings.Cut(strings.ToUpper(reg), ".")
	p, _, mode, ok := arm64ParsePReg(name)
	bits = parseSVECountElement(arrangement)
	return p, bits, ok && mode == 0 && bits != 0
}

func (c *arm64Ctx) sveWhileGPRInputs(ins asm.Instr) (start, limit string, err error) {
	if len(ins.Args) != 3 {
		return "", "", fmt.Errorf("arm64 %s expects Rm, Rn and a predicate destination: %q", ins.Op, ins.Raw)
	}
	for _, a := range ins.Args[:2] {
		if a.Kind != asm.OpReg || (a.Reg != asm.ZR && !sveScalarRegister(a.Reg, false)) {
			return "", "", fmt.Errorf("arm64 %s expects 64-bit general-purpose inputs: %q", ins.Op, ins.Raw)
		}
	}
	limit, err = c.loadReg(ins.Args[0].Reg)
	if err != nil {
		return "", "", err
	}
	start, err = c.loadReg(ins.Args[1].Reg)
	return start, limit, err
}

func (c *arm64Ctx) lowerSVEWhilePair(name string, ins asm.Instr) error {
	regs := ins.Args[2].RegList
	if len(regs) != 2 || strings.HasSuffix(name, "W") {
		return fmt.Errorf("arm64 %s expects 64-bit inputs and a predicate pair: %q", ins.Op, ins.Raw)
	}
	first, bits, ok := svePlainPredicate(string(regs[0]))
	second, otherBits, secondOK := svePlainPredicate(string(regs[1]))
	if !ok || !secondOK || first%2 != 0 || second != first+1 || bits != otherBits {
		return fmt.Errorf("arm64 %s expects an even/odd predicate pair with matching B/H/S/D arrangements: %q", ins.Op, ins.Raw)
	}
	start, limit, err := c.sveWhileGPRInputs(ins)
	if err != nil {
		return err
	}
	lanes := 128 / bits
	maskTy := fmt.Sprintf("<vscale x %d x i1>", lanes)
	tupleTy := "{ " + maskTy + ", " + maskTy + " }"
	tmp := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.%s.x2.nxv%di1(i64 %s, i64 %s)\n",
		tmp, tupleTy, strings.ToLower(name[1:]), lanes, start, limit)
	var masks [2]string
	for i := range masks {
		result := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = extractvalue %s %%%s, %d\n", result, tupleTy, tmp, i)
		masks[i] = c.sveI1VecToPred("%"+result, lanes)
		c.storePIdx(first+i, masks[i])
	}
	c.sveSetPredSpanFlags(c.sveI1VecToPred(c.sveAllTruePred(lanes), lanes), masks[0], masks[1])
	return nil
}

func (c *arm64Ctx) lowerSVEWhileConflict(ins asm.Instr) error {
	start, limit, err := c.sveWhileGPRInputs(ins)
	if err != nil {
		return err
	}
	dest := arm64OpText(ins.Args[2])
	p, bits, ok := svePlainPredicate(dest)
	if !ok {
		return fmt.Errorf("arm64 %s expects one P register with B/H/S/D arrangement: %q", ins.Op, ins.Raw)
	}
	// These intrinsics compare byte addresses. Neither pointer is
	// dereferenced as part of the conflict check.
	base, other := c.newTmp(), c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", base, start)
	fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", other, limit)
	lanes := 128 / bits
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call <vscale x %d x i1> @llvm.aarch64.sve.%s.%s(ptr %%%s, ptr %%%s)\n",
		result, lanes, strings.ToLower(string(ins.Op[1:])), strings.ToLower(dest[len(dest)-1:]), base, other)
	mask := c.sveI1VecToPred("%"+result, lanes)
	c.storePIdx(p, mask)
	c.sveSetPredFlags(c.sveI1VecToPred(c.sveAllTruePred(lanes), lanes), mask)
	return nil
}

func (c *arm64Ctx) lowerSVEPredicateIteration(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects matching tied predicates and an unqualified governing predicate: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	pd, bits, ok := svePlainPredicate(arm64OpText(ins.Args[2]))
	if !ok || ins.Op == "PPFIRST" && bits != 8 || arm64OpText(ins.Args[0]) != arm64OpText(ins.Args[2]) {
		return bad
	}
	pg, _, _, ok := arm64ParsePReg(arm64OpText(ins.Args[1]))
	if !ok || !strings.EqualFold(arm64OpText(ins.Args[1]), fmt.Sprintf("P%d", pg)) {
		return bad
	}
	shape := sveIntShape(bits)
	lanes := shape.lanes()
	guard := c.svePredToI1Vec(pg, lanes)
	previous := c.svePredToI1Vec(pd, lanes)
	name := strings.ToLower(string(ins.Op[1:]))
	result := c.sveIntrinsic(shape.mask(), fmt.Sprintf("%s.nxv%di1", name, lanes), shape.mask()+" "+guard, shape.mask()+" "+previous)
	full := c.sveI1VecToPred(result, lanes)
	c.storePIdx(pd, full)
	c.sveSetPredFlags(c.sveI1VecToPred(guard, lanes), full)
	return nil
}

func (c *arm64Ctx) lowerSVEMatch(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects a zeroing predicate and matching byte or halfword elements: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 4 {
		return bad
	}
	dst, bits, zOK := svePlainPredicate(arm64OpText(ins.Args[3]))
	p, pOK := svePGOperand(ins.Args[2], 'Z')
	if !zOK || !pOK || (bits != 8 && bits != 16) {
		return bad
	}
	shape := sveIntShape(bits)
	left, _, err := c.sveTypedInput(ins.Args[1], shape, shape.vec())
	if err != nil {
		return bad
	}
	right, _, err := c.sveTypedInput(ins.Args[0], shape, shape.vec())
	if err != nil {
		return bad
	}
	guard := c.svePredToI1Vec(p, shape.lanes())
	name := strings.ToLower(string(ins.Op[1:]))
	res := c.sveIntrinsic(shape.mask(), name+"."+shape.suffix(), shape.mask()+" "+guard, left, right)
	full := c.sveI1VecToPred(res, shape.lanes())
	c.storePIdx(dst, full)
	c.sveSetPredFlags(c.sveI1VecToPred(guard, shape.lanes()), full)
	return nil
}

func (c *arm64Ctx) lowerSVEPredicateSelect(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 PSEL expects byte predicates and an unqualified governing predicate: %q", ins.Raw)
	if len(ins.Args) != 4 {
		return bad
	}
	right, rightBits, rightOK := svePlainPredicate(arm64OpText(ins.Args[0]))
	left, leftBits, leftOK := svePlainPredicate(arm64OpText(ins.Args[1]))
	pg, _, _, pOK := arm64ParsePReg(arm64OpText(ins.Args[2]))
	dst, dstBits, dstOK := svePlainPredicate(arm64OpText(ins.Args[3]))
	if !rightOK || !leftOK || !pOK || !dstOK || rightBits != 8 || leftBits != 8 || dstBits != 8 ||
		!strings.EqualFold(arm64OpText(ins.Args[2]), fmt.Sprintf("P%d", pg)) {
		return bad
	}
	// Go's PSEL Pm.B, Pn.B, Pg, Pd.B encodes predicate SEL. The A64
	// PSEL instruction with an indexed scalar operand has a different encoding.
	const ty = "<vscale x 16 x i1>"
	p, n, m := c.loadPIdx(pg), c.loadPIdx(left), c.loadPIdx(right)
	res := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = select %s %s, %s %s, %s %s\n", res, ty, p, ty, n, ty, m)
	c.storePIdx(dst, "%"+res)
	return nil
}
