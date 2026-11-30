package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func sveReduceOpSpecs() []asm.OpSpec {
	var specs []asm.OpSpec
	add := func(name string) {
		specs = append(specs, asm.OpSpec{Op: asm.Op("Z" + strings.ToUpper(name)), Family: asm.FamilyVecUnary, Effect: asm.EffectReadWrite, LLVMOp: "sve_reduce"})
	}
	for _, name := range strings.Fields("andv eorv orv smaxv sminv umaxv uminv") {
		for _, width := range "bhsd" {
			add(name + string(width))
		}
	}
	for _, name := range strings.Fields("fadda faddv fmaxv fmaxnmv fminv fminnmv") {
		for _, width := range "hsd" {
			add(name + string(width))
		}
	}
	add("saddvd")
	add("uaddvd")
	for _, name := range strings.Fields("addqv andqv eorqv orqv smaxqv sminqv umaxqv uminqv faddqv fmaxqv fmaxnmqv fminqv fminnmqv") {
		add(name)
	}
	return specs
}

func sveFloatTy(bits int) string {
	switch bits {
	case 16:
		return "half"
	case 32:
		return "float"
	case 64:
		return "double"
	}
	return ""
}

func (c *arm64Ctx) lowerSVEReduction(ins asm.Instr) error {
	bad := fmt.Errorf("arm64 %s invalid reduction width, predicate or V destination: %q", ins.Op, ins.Raw)
	name := strings.ToLower(string(ins.Op[1:]))
	quad := strings.HasSuffix(name, "qv")
	acc := strings.HasPrefix(name, "fadda")
	count := 3
	if acc {
		count = 4
	}
	if len(ins.Args) != count {
		return bad
	}
	src, bits, srcOK := svePlainZ(arm64OpText(ins.Args[0]))
	p, pOK := svePGOperand(ins.Args[count-2], 0)
	dst := ins.Args[count-1]
	if !srcOK || bits > 64 || !pOK || dst.Kind != asm.OpReg {
		return bad
	}
	if _, ok := arm64ParseVReg(dst.Reg); !ok {
		return bad
	}
	shape := sveIntShape(bits)
	resultBits := bits
	wideAdd := name == "saddvd" || name == "uaddvd"
	if quad {
		_, arrangement, _ := strings.Cut(string(dst.Reg), ".")
		if len(arrangement) < 2 || parseSVECountElement(arrangement[:1]) != bits || arrangement[1:] != strconv.Itoa(shape.lanes()) {
			return bad
		}
	} else {
		suffix := name[len(name)-1:]
		name = name[:len(name)-1]
		if wideAdd {
			if (name == "saddv" && bits == 64) || suffix != "d" {
				return bad
			}
			resultBits = 64
		} else if parseSVECountElement(strings.ToUpper(suffix)) != bits {
			return bad
		}
		if strings.Contains(string(dst.Reg), ".") || acc && ins.Args[1].Reg != dst.Reg {
			return bad
		}
	}
	integerVec, elem := shape.vec(), shape.elem()
	value, err := c.sveLoadTypedZ(src, integerVec)
	if err != nil {
		return err
	}
	vec, mangle := integerVec, shape.suffix()
	floating := strings.HasPrefix(name, "f")
	if floating {
		if c.explicitFPEnvironment {
			return fmt.Errorf("%w: arm64 %s with explicit FPCR/FPSR access requires ordered floating-point effects", asm.ErrProbeNeedsContext, ins.Op)
		}
		elem = sveFloatTy(bits)
		if elem == "" {
			return bad
		}
		vec = fmt.Sprintf("<vscale x %d x %s>", shape.lanes(), elem)
		mangle = fmt.Sprintf("nxv%df%d", shape.lanes(), bits)
		tmp := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast %s %s to %s\n", tmp, integerVec, value, vec)
		value = "%" + tmp
	}
	pred := shape.mask() + " " + c.svePredToI1Vec(p, shape.lanes())
	if quad {
		resultTy := fmt.Sprintf("<%d x %s>", shape.lanes(), elem)
		prefix := 'i'
		if floating {
			prefix = 'f'
		}
		mangle = fmt.Sprintf("v%d%c%d.%s", shape.lanes(), prefix, bits, mangle)
		res := c.sveIntrinsic(resultTy, name+"."+mangle, pred, vec+" "+value)
		bytes := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast %s %s to <16 x i8>\n", bytes, resultTy, res)
		return c.storeVReg(dst.Reg, "%"+bytes)
	}
	var args = []string{pred}
	if acc {
		old, err := c.sveLoadScalarBits(dst.Reg, bits, true)
		if err != nil {
			return err
		}
		init := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast %s %s to %s\n", init, shape.elem(), old, elem)
		args = append(args, elem+" %"+init)
	}
	if wideAdd {
		elem = "i64"
	}
	res := c.sveIntrinsic(elem, name+"."+mangle, append(args, vec+" "+value)...)
	if floating {
		raw := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = bitcast %s %s to %s\n", raw, elem, res, shape.elem())
		res = "%" + raw
	}
	return c.sveStoreScalarBits(dst.Reg, res, resultBits, true)
}
