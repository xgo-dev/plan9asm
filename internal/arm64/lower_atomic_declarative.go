package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

type arm64LSEKind uint8

const (
	lseNone arm64LSEKind = iota
	lseAdd
	lseClr
	lseEor
	lseOr
	lseSMax
	lseSMin
	lseUMax
	lseUMin
	lseSwp
	lseCas
	lseCasp
)

type arm64LSEDesc struct {
	kind  arm64LSEKind
	rmwOp string
	order string // monotonic, acquire, release, acq_rel
	ty    asm.LLVMType
	align int
	bits  int
}

var arm64LSEPrefixes = []struct {
	pfx   string
	kind  arm64LSEKind
	rmwOp string
}{
	{"LDADD", lseAdd, "add"}, {"LDCLR", lseClr, "and"}, {"LDEOR", lseEor, "xor"}, {"LDOR", lseOr, "or"},
	{"LDSMAX", lseSMax, "max"}, {"LDSMIN", lseSMin, "min"}, {"LDUMAX", lseUMax, "umax"}, {"LDUMIN", lseUMin, "umin"},
	{"SWP", lseSwp, "xchg"}, {"CASP", lseCasp, ""}, {"CAS", lseCas, ""},
}

func arm64LSEOpSpecs() []asm.OpSpec {
	orders := []string{"", "A", "L", "AL"}
	var out []asm.OpSpec
	for _, p := range arm64LSEPrefixes {
		widths := []asm.WidthVariant{
			{Suffix: "B", Width: 8}, {Suffix: "H", Width: 16}, {Suffix: "W", Width: 32}, {Suffix: "D", Width: 64},
		}
		if p.kind == lseCasp {
			widths = []asm.WidthVariant{{Suffix: "W", Width: 32}, {Suffix: "D", Width: 64}}
		}
		for _, ord := range orders {
			for _, w := range widths {
				eff := asm.EffectWriteOnly
				if p.kind == lseCas || p.kind == lseCasp {
					eff = asm.EffectReadWrite
				}
				out = append(out, asm.OpSpec{
					Op: asm.Op(p.pfx + ord + w.Suffix), Family: asm.FamilyAtomic,
					Width: w.Width, Effect: eff, ArchFeature: "+lse",
				})
			}
		}
	}
	return out
}

// parseARM64LSEOp decodes the entire AArch64 LSE atomic opcode matrix
// (LD{ADD,CLR,EOR,OR,SMAX,SMIN,UMAX,UMIN}, SWP, CAS, CASP x {"",A,L,AL} x {B,H,W,D}).
func parseARM64LSEOp(op asm.Op) (arm64LSEDesc, bool) {
	s := string(op)
	var kind arm64LSEKind
	var rmwOp, rest string
	for _, p := range arm64LSEPrefixes {
		if strings.HasPrefix(s, p.pfx) {
			kind, rmwOp, rest = p.kind, p.rmwOp, s[len(p.pfx):]
			break
		}
	}
	if kind == lseNone || len(rest) == 0 {
		return arm64LSEDesc{}, false
	}
	orderMap := map[string]string{"": "monotonic", "A": "acquire", "L": "release", "AL": "acq_rel"}
	order, ok := orderMap[rest[:len(rest)-1]]
	if !ok {
		return arm64LSEDesc{}, false
	}
	w := rest[len(rest)-1]
	if kind == lseCasp {
		switch w {
		case 'W':
			return arm64LSEDesc{kind: kind, order: order, ty: asm.I64, align: 8, bits: 32}, true
		case 'D':
			return arm64LSEDesc{kind: kind, order: order, ty: asm.LLVMType("i128"), align: 16, bits: 64}, true
		default:
			return arm64LSEDesc{}, false
		}
	}
	switch w {
	case 'B':
		return arm64LSEDesc{kind: kind, rmwOp: rmwOp, order: order, ty: asm.I8, align: 1, bits: 8}, true
	case 'H':
		return arm64LSEDesc{kind: kind, rmwOp: rmwOp, order: order, ty: asm.I16, align: 2, bits: 16}, true
	case 'W':
		return arm64LSEDesc{kind: kind, rmwOp: rmwOp, order: order, ty: asm.I32, align: 4, bits: 32}, true
	case 'D':
		return arm64LSEDesc{kind: kind, rmwOp: rmwOp, order: order, ty: asm.I64, align: 8, bits: 64}, true
	default:
		return arm64LSEDesc{}, false
	}
}

func arm64CmpxchgFailOrder(ord string) string {
	switch ord {
	case "release":
		return "monotonic"
	case "acq_rel":
		return "acquire"
	default:
		return ord
	}
}

func (c *arm64Ctx) lowerAtomicDeclarative(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	desc, found := parseARM64LSEOp(op)
	if !found {
		return false, false, nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch desc.kind {
	case lseCas:
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpMem || ins.Args[2].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects expectedReg, mem, newReg: %q", op, ins.Raw)
		}
		exp64, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		exp, err := c.atomicTruncFromI64(exp64, desc.ty)
		if err != nil {
			return true, false, err
		}
		new64, err := c.loadReg(ins.Args[2].Reg)
		if err != nil {
			return true, false, err
		}
		newv, err := c.atomicTruncFromI64(new64, desc.ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.atomicMemPtr(ins.Args[1].Mem)
		if err != nil {
			return true, false, err
		}
		cx := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = cmpxchg ptr %s, %s %s, %s %s %s %s, align %d\n", cx, ptr, desc.ty, exp, desc.ty, newv, desc.order, arm64CmpxchgFailOrder(desc.order), desc.align)
		old := em.ExtractValue(fmt.Sprintf("{%s, i1}", desc.ty), "%"+cx, 0)
		old64, err := c.atomicExtendToI64(old, desc.ty)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeReg(ins.Args[0].Reg, old64)

	case lseCasp:
		if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpRegList || len(ins.Args[0].RegList) != 2 || ins.Args[1].Kind != asm.OpMem || ins.Args[2].Kind != asm.OpRegList || len(ins.Args[2].RegList) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects (expLo,expHi), mem, (newLo,newHi): %q", op, ins.Raw)
		}
		elemTy, wideTy, shift := fmt.Sprintf("i%d", desc.bits), string(desc.ty), fmt.Sprintf("%d", desc.bits)
		packPair := func(regs []asm.Reg) (string, error) {
			lo, err := c.loadReg(regs[0])
			if err != nil {
				return "", err
			}
			hi, err := c.loadReg(regs[1])
			if err != nil {
				return "", err
			}
			if desc.bits == 32 {
				lo, hi = em.Trunc("i64", lo, "i32"), em.Trunc("i64", hi, "i32")
			}
			return em.Bin("or", wideTy, em.Bin("shl", wideTy, em.ZExt(elemTy, hi, wideTy), shift), em.ZExt(elemTy, lo, wideTy)), nil
		}
		expVal, err := packPair(ins.Args[0].RegList)
		if err != nil {
			return true, false, err
		}
		newVal, err := packPair(ins.Args[2].RegList)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.atomicMemPtr(ins.Args[1].Mem)
		if err != nil {
			return true, false, err
		}
		cx := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = cmpxchg ptr %s, %s %s, %s %s %s %s, align %d\n", cx, ptr, desc.ty, expVal, desc.ty, newVal, desc.order, arm64CmpxchgFailOrder(desc.order), desc.align)
		old := em.ExtractValue(fmt.Sprintf("{%s, i1}", desc.ty), "%"+cx, 0)
		lo := em.Trunc(wideTy, old, elemTy)
		hi := em.Trunc(wideTy, em.Bin("lshr", wideTy, old, shift), elemTy)
		if err := c.storeWidth(ins.Args[0].RegList[0], lo, uint16(desc.bits)); err != nil {
			return true, false, err
		}
		return true, false, c.storeWidth(ins.Args[0].RegList[1], hi, uint16(desc.bits))

	default:
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpMem || (len(ins.Args) == 3 && ins.Args[2].Kind != asm.OpReg) {
			return true, false, fmt.Errorf("arm64 %s expects srcReg, mem[, dstReg]: %q", op, ins.Raw)
		}
		src64, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		arg, err := c.atomicTruncFromI64(src64, desc.ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.atomicMemPtr(ins.Args[1].Mem)
		if err != nil {
			return true, false, err
		}
		if desc.kind == lseClr {
			arg = em.Bin("xor", string(desc.ty), arg, "-1")
		}
		old := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = atomicrmw %s ptr %s, %s %s %s\n", old, desc.rmwOp, ptr, desc.ty, arg, desc.order)
		if len(ins.Args) == 2 {
			return true, false, nil
		}
		old64, err := c.atomicExtendToI64("%"+old, desc.ty)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeReg(ins.Args[2].Reg, old64)
	}
}
