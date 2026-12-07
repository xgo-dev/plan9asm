package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func sveExtendedOpSpecs() []asm.OpSpec {
	var specs []asm.OpSpec
	for _, group := range []struct {
		lowering string
		family   asm.OpFamily
		ops      string
	}{
		{"sve_ternary", asm.FamilyVecBinOp, "ZBCAX ZBSL ZBSL1N ZBSL2N ZEOR3 ZNBSL ZSCLAMP ZUCLAMP ZFCLAMP ZXAR"},
		{"sve_pred_fp_native", asm.FamilyFP, "ZFRINT32X ZFRINT32Z ZFRINT64X ZFRINT64Z ZFAMAX ZFAMIN"},
		{"sve_find_predicate", asm.FamilySystem, "PFIRSTP PLASTP"},
		{"sve_lookup_small", asm.FamilyVecBinOp, "ZLUTI2 ZLUTI4"},
		{"sve_crypto", asm.FamilyCrypto, "ZAESD ZAESE ZAESDIMC ZAESEMC ZAESIMC ZAESMC ZPMULL ZPMLAL ZPMULLB ZPMULLT ZRAX1 ZSM4E ZSM4EKEY"},
		{"sve_lookup", asm.FamilyVecShuffle, "ZTBLQ ZTBX ZTBXQ ZDUPQ"},
		{"sve_broadcast", asm.FamilyMove, "ZCPYB ZCPYH ZCPYS ZCPYD ZCPYW ZDUPW ZDUPM"},
		{"sve_count_vector", asm.FamilyVecBinOp, "ZINCP ZDECP ZSQINCP ZSQDECP ZUQINCP ZUQDECP"},
		{"sve_fp8_convert", asm.FamilyFP, "ZF1CVT ZF2CVT ZF1CVTLT ZF2CVTLT ZBF1CVT ZBF2CVT ZBF1CVTLT ZBF2CVTLT ZBFCVTN ZFCVTN ZFCVTNB"},
		{"sve_dot_matrix", asm.FamilyVecFMA, "ZSDOT ZUDOT ZUSDOT ZSUDOT ZSMMLA ZUMMLA ZUSMMLA ZBFDOT ZBFMMLA ZBFMLALB ZBFMLALT ZBFMLSLB ZBFMLSLT ZFMLALB ZFMLALT ZFMLSLB ZFMLSLT ZFMMLA ZFDOT ZFMLALLBB ZFMLALLBT ZFMLALLTB ZFMLALLTT"},
		{"sve_complex", asm.FamilyVecFMA, "ZCADD ZCDOT ZCMLA ZSQCADD ZSQRDCMLAH ZFCADD ZFCMLA ZFTMAD"},
		{"sve_bfloat", asm.FamilyFP, "ZBFADD ZBFSUB ZBFMUL ZBFMAX ZBFMAXNM ZBFMIN ZBFMINNM ZBFMLA ZBFMLS ZBFSCALE ZBFCLAMP ZBFCVT ZBFCVTNT"},
		{"sve_narrow_pair", asm.FamilyVecUnary, "ZSQCVTN ZSQCVTUN ZUQCVTN ZSQRSHRN ZSQRSHRUN ZUQRSHRN"},
		{"sve_revd", asm.FamilyVecShuffle, "ZREVD"},
	} {
		for _, name := range strings.Fields(group.ops) {
			specs = append(specs, asm.OpSpec{Op: asm.Op(name), Family: group.family, Effect: asm.EffectReadWrite, LLVMOp: group.lowering})
		}
	}
	return specs
}

func (c *arm64Ctx) sveTypedInput(op asm.Operand, shape sveIntShape, ty string) (string, int, error) {
	r, ok := sveZOperand(op, shape)
	if !ok {
		return "", 0, fmt.Errorf("%s is not a matching .%c Z register", op, sveLaneLetter(shape))
	}
	v, err := c.sveLoadTypedZ(r, ty)
	return ty + " " + v, r, err
}

func sveLaneLetter(shape sveIntShape) byte {
	switch shape {
	case 8:
		return 'b'
	case 16:
		return 'h'
	case 32:
		return 's'
	case 64:
		return 'd'
	case 128:
		return 'q'
	}
	return '?'
}

func (c *arm64Ctx) lowerSVETernary(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects matching vector arrangements: %q", ins.Op, ins.Raw)
	// The three-register clamp forms and the explicit tied operand forms
	// feed the old destination into the first input of the intrinsic.
	name := strings.ToLower(string(ins.Op[1:]))
	clamp := strings.HasSuffix(name, "clamp")
	count := 4
	if clamp {
		count = 3
	}
	if len(ins.Args) != count {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[count-1]))
	if !ok || bits > 64 || !clamp && ins.Op != "ZXAR" && bits != 64 {
		return bad
	}
	shape := sveIntShape(bits)
	number := sveNumberShape{bits: shape, fp: ins.Op == "ZFCLAMP"}
	if number.fp {
		if sveFloatTy(bits) == "" {
			return bad
		}
		if c.explicitFPEnvironment {
			return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, ins.Op)
		}
	}
	ty := number.vec()
	data := ins.Args[:count-1]
	var imm string
	if ins.Op == "ZXAR" {
		a := data[0]
		if a.Kind != asm.OpImm || a.ImmRaw != "" || a.Imm < 1 || a.Imm > int64(bits) {
			return bad
		}
		imm = fmt.Sprintf("i32 %d", a.Imm)
		data = data[1:]
	}
	if !clamp {
		if tied, ok := sveZOperand(data[len(data)-1], shape); !ok || tied != dst {
			return bad
		}
		data = data[:len(data)-1]
	}
	old, err := c.sveLoadTypedZ(dst, ty)
	if err != nil {
		return err
	}
	args := []string{ty + " " + old}
	for i := len(data) - 1; i >= 0; i-- {
		v, _, err := c.sveTypedInput(data[i], shape, ty)
		if err != nil {
			return err
		}
		args = append(args, v)
	}
	if imm != "" {
		args = append(args, imm)
	}
	result := c.sveIntrinsic(ty, name+"."+number.suffix(), args...)
	return c.sveStoreTypedZ(dst, ty, result)
}

func (c *arm64Ctx) lowerSVECrypto(ins asm.Instr) error {
	switch ins.Op {
	case "ZAESD", "ZAESE":
		if len(ins.Args) != 0 && ins.Args[len(ins.Args)-1].Kind == asm.OpRegList {
			return c.lowerSVECryptoTuple(ins)
		}
	case "ZAESDIMC", "ZAESEMC", "ZPMULL", "ZPMLAL":
		return c.lowerSVECryptoTuple(ins)
	}
	name := strings.ToLower(string(ins.Op[1:]))
	if ins.Op == "ZPMULLB" || ins.Op == "ZPMULLT" {
		return c.lowerSVEPolynomialMultiply(ins, name)
	}
	wantWidth, count, tied := 8, 3, true
	switch ins.Op {
	case "ZAESIMC", "ZAESMC":
		count = 2
	case "ZRAX1":
		wantWidth, tied = 64, false
	case "ZSM4E":
		wantWidth = 32
	case "ZSM4EKEY":
		wantWidth, tied = 32, false
	}
	bad := fmt.Errorf("arm64 %s invalid crypto operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) != count {
		return bad
	}
	shape := sveIntShape(wantWidth)
	dst, ok := sveZOperand(ins.Args[count-1], shape)
	if !ok {
		return bad
	}
	args := make([]string, 0, count-1)
	for i := count - 2; i >= 0; i-- {
		v, r, err := c.sveTypedInput(ins.Args[i], shape, shape.vec())
		if err != nil {
			return err
		}
		if tied && i == count-2 && r != dst {
			return bad
		}
		args = append(args, v)
	}
	return c.sveStoreTypedZ(dst, shape.vec(), c.sveIntrinsic(shape.vec(), name, args...))
}

// Inline assembly is used for the widening multiply forms whose LLVM SVE
// intrinsics do not expose the corresponding narrow input arrangement.
func (c *arm64Ctx) lowerSVEPolynomialMultiply(ins asm.Instr, name string) error {
	bad := fmt.Errorf("arm64 %s expects byte-to-halfword, word-to-doubleword or doubleword-to-quadword operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 3 {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[2]))
	if !ok || bits != 16 && bits != 64 && bits != 128 {
		return bad
	}
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: arm64 %s requires a native AArch64 target", asm.ErrProbeNeedsContext, ins.Op)
	}
	in := sveIntShape(bits / 2)
	left, _, err := c.sveTypedInput(ins.Args[1], in, in.vec())
	if err != nil {
		return err
	}
	right, _, err := c.sveTypedInput(ins.Args[0], in, in.vec())
	if err != nil {
		return err
	}
	ty := sveIntShape(bits).vec()
	if bits == 128 {
		ty = in.vec()
	}
	res := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm \"%s $0.%c, $1.%c, $2.%c\", \"=w,w,w\"(%s, %s)\n", res, ty, name, sveLaneLetter(sveIntShape(bits)), sveLaneLetter(in), sveLaneLetter(in), left, right)
	return c.sveStoreTypedZ(dst, ty, "%"+res)
}

func (c *arm64Ctx) lowerSVELookup(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid lookup operands: %q", ins.Op, ins.Raw)
	if len(ins.Args) < 2 {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[len(ins.Args)-1]))
	if !ok || bits > 64 {
		return bad
	}
	shape := sveIntShape(bits)
	name := strings.ToLower(string(ins.Op[1:]))
	ty := shape.vec()
	if ins.Op == "ZDUPQ" {
		if len(ins.Args) != 2 {
			return bad
		}
		z, width, lane, ok := arm64ParseZReg(arm64OpText(ins.Args[0]))
		if !ok || width != bits || lane < 0 || lane >= shape.lanes() || arm64OpText(ins.Args[0]) != fmt.Sprintf("Z%d.%c[%d]", z, strings.ToUpper(string(sveLaneLetter(shape)))[0], lane) {
			return bad
		}
		v, err := c.sveLoadTypedZ(z, ty)
		if err != nil {
			return err
		}
		res := c.sveIntrinsic(ty, "dup.laneq."+shape.suffix(), ty+" "+v, fmt.Sprintf("i32 %d", lane))
		return c.sveStoreTypedZ(dst, ty, res)
	}
	if len(ins.Args) != 3 {
		return bad
	}
	table := ins.Args[1]
	if ins.Op == "ZTBLQ" {
		if table.Kind != asm.OpRegList || len(table.RegList) != 1 {
			return bad
		}
		table = asm.Operand{Kind: asm.OpReg, Reg: table.RegList[0]}
	}
	v, _, err := c.sveTypedInput(table, shape, ty)
	if err != nil {
		return err
	}
	idx, _, err := c.sveTypedInput(ins.Args[0], shape, ty)
	if err != nil {
		return err
	}
	args := []string{v, idx}
	if ins.Op != "ZTBLQ" {
		old, err := c.sveLoadTypedZ(dst, ty)
		if err != nil {
			return err
		}
		args = append([]string{ty + " " + old}, args...)
	}
	return c.sveStoreTypedZ(dst, ty, c.sveIntrinsic(ty, name+"."+shape.suffix(), args...))
}

func (c *arm64Ctx) lowerSVEBroadcast(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid scalar or predicate operand: %q", ins.Op, ins.Raw)
	copy := strings.HasPrefix(string(ins.Op), "ZCPY")
	count := 2
	if copy {
		count = 3
	}
	if len(ins.Args) != count {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[count-1]))
	if !ok || bits > 64 {
		return bad
	}
	out := sveIntShape(bits)
	var scalar string
	source := ins.Args[0]
	if ins.Op == "ZDUPM" {
		mask := uint64(source.Imm)
		if source.Kind != asm.OpImm || source.ImmRaw != "" || !sveLogicalImmediate(mask, bits) {
			return bad
		}
		scalar = fmt.Sprintf("%d", mask)
	} else {
		if sveStackRegister(source.Reg) {
			return fmt.Errorf("%w: arm64 %s requires the original stack pointer: %q", asm.ErrProbeNeedsContext, ins.Op, ins.Raw)
		}
		vector, ok := sveScalarRegisterKind(source)
		suffix := "W"
		if copy {
			suffix = string(ins.Op[len("ZCPY"):])
		}
		if !ok || !sveScalarSuffix(suffix, bits, vector) {
			return bad
		}
		var err error
		scalar, err = c.sveLoadScalarBits(source.Reg, bits, vector)
		if err != nil {
			return err
		}
	}
	res := c.sveSplatVal(out.lanes(), out.elem(), scalar)
	if copy {
		p, ok := svePGOperand(ins.Args[1], 'M')
		if !ok {
			return bad
		}
		old, err := c.sveLoadTypedZ(dst, out.vec())
		if err != nil {
			return err
		}
		merged := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = select %s %s, %s %s, %s %s\n", merged, out.mask(), c.svePredToI1Vec(p, out.lanes()), out.vec(), res, out.vec(), old)
		res = "%" + merged
	}
	return c.sveStoreTypedZ(dst, out.vec(), res)
}

// A logical immediate is a repeated power-of-two-sized pattern of one
// contiguous, nonempty run of set bits, rotated within the pattern.
func sveLogicalImmediate(mask uint64, width int) bool {
	if width < 64 && mask>>width != 0 {
		return false
	}
	for n := 2; n <= width; n *= 2 {
		unit := uint64(1)<<n - 1
		pattern := mask & unit
		if pattern == 0 || pattern == unit {
			continue
		}
		for i := n; i < width; i += n {
			pattern |= (mask & unit) << i
		}
		if pattern != mask {
			continue
		}
		low := mask & unit
		rotated := ((low << 1) | (low >> (n - 1))) & unit
		if d := low ^ rotated; d&(d-1) != 0 && (d&(d-1))&(d&(d-1)-1) == 0 {
			return true
		}
	}
	return false
}

func (c *arm64Ctx) lowerSVECountVector(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects matching element arrangements on P and Z: %q", ins.Op, ins.Raw)
	if len(ins.Args) != 2 {
		return bad
	}
	p, bits, pOK := svePlainPredicate(arm64OpText(ins.Args[0]))
	shape := sveIntShape(bits)
	dst, zOK := sveZOperand(ins.Args[1], shape)
	if !pOK || !zOK || bits < 16 {
		return bad
	}
	pg := shape.mask()
	m := c.svePredToI1Vec(p, shape.lanes())
	active := c.sveIntrinsic("i64", "cntp.nxv"+fmt.Sprint(shape.lanes())+"i1", pg+" "+c.sveAllTruePred(shape.lanes()), pg+" "+m)
	if bits < 64 {
		trunc := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = trunc i64 %s to %s\n", trunc, active, shape.elem())
		active = "%" + trunc
	}
	delta := c.sveSplatVal(shape.lanes(), shape.elem(), active)
	old, err := c.sveLoadTypedZ(dst, shape.vec())
	if err != nil {
		return err
	}
	op := "add"
	if strings.Contains(string(ins.Op), "DECP") {
		op = "sub"
	}
	call := ""
	if strings.HasPrefix(string(ins.Op), "ZSQ") {
		call = "s" + op + ".sat"
	}
	if strings.HasPrefix(string(ins.Op), "ZUQ") {
		call = "u" + op + ".sat"
	}
	res := c.newTmp()
	if call != "" {
		fmt.Fprintf(c.b, "  %%%s = call %s @llvm.%s.%s(%s %s, %s %s)\n", res, shape.vec(), call, shape.suffix(), shape.vec(), old, shape.vec(), delta)
	} else {
		fmt.Fprintf(c.b, "  %%%s = %s %s %s, %s\n", res, op, shape.vec(), old, delta)
	}
	return c.sveStoreTypedZ(dst, shape.vec(), "%"+res)
}

func (c *arm64Ctx) lowerSVENarrowPair(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s expects a matching consecutive vector pair and narrow destination: %q", ins.Op, ins.Raw)
	rounded := strings.Contains(string(ins.Op), "RSHR")
	count := 2
	if rounded {
		count = 3
	}
	if len(ins.Args) != count {
		return bad
	}
	dst, bits, ok := svePlainZ(arm64OpText(ins.Args[count-1]))
	if !ok || bits > 32 {
		return bad
	}
	out := sveIntShape(bits)
	in := out * 2
	a, b, pairOK := sveZPair(ins.Args[count-2], in)
	if !pairOK {
		return bad
	}
	// The tuple instructions encode the start using four bits, in pairs.
	if a%2 != 0 {
		return bad
	}
	left, err := c.sveLoadTypedZ(a, in.vec())
	if err != nil {
		return err
	}
	right, err := c.sveLoadTypedZ(b, in.vec())
	if err != nil {
		return err
	}
	args := []string{in.vec() + " " + left, in.vec() + " " + right}
	if rounded {
		i := ins.Args[0]
		if i.Kind != asm.OpImm || i.ImmRaw != "" || i.Imm < 1 || i.Imm > int64(bits) {
			return bad
		}
		args = append(args, fmt.Sprintf("i32 %d", i.Imm))
	}
	name := strings.ToLower(string(ins.Op[1:]))
	value := c.sveIntrinsic(out.vec(), name+".x2."+in.suffix(), args...)
	return c.sveStoreTypedZ(dst, out.vec(), value)
}

func (c *arm64Ctx) lowerSVEReverseDoubles(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 ZREVD requires native AArch64, .Q vectors and a low predicate: %q", ins.Raw)
	if !c.nativeAArch64 || len(ins.Args) != 3 {
		return bad
	}
	dst, dOK := sveZOperand(ins.Args[2], 128)
	src, sOK := sveZOperand(ins.Args[0], 128)
	p, merge := svePGOperand(ins.Args[1], 'M')
	if !merge {
		var ok bool
		p, ok = svePGOperand(ins.Args[1], 'Z')
		if !ok {
			return bad
		}
	}
	if !dOK || !sOK {
		return bad
	}
	old := "zeroinitializer"
	if merge {
		var err error
		old, err = c.loadZIdx(dst)
		if err != nil {
			return err
		}
	}
	in, err := c.loadZIdx(src)
	if err != nil {
		return err
	}
	pred := c.loadPIdx(p)
	res := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call <vscale x 16 x i8> asm \"revd $0.q, p0/m, $3.q\", \"=w,0,{p0},w\"(<vscale x 16 x i8> %s, <vscale x 16 x i1> %s, <vscale x 16 x i8> %s)\n", res, old, pred, in)
	return c.storeZIdx(dst, "%"+res)
}
