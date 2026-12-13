package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) lowerMov(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	switch op {
	case "MOVQ", "MOVD", "MOVL", "MOVQL", "MOVLQZX", "MOVLQSX", "MOVBQZX", "MOVBLZX", "MOVB", "MOVW", "MOVWLZX", "MOVWQZX", "MOVWQSX", "CMOVQLT":
	default:
		return false, false, nil
	}
	if len(ins.Args) != 2 {
		return true, false, fmt.Errorf("amd64 %s expects 2 operands: %q", op, ins.Raw)
	}
	src, dst := ins.Args[0], ins.Args[1]
	em := asm.NewIREmitter(c.b, c.newTmp)
	if spec, ok := nativeSegmentMove(ins); ok {
		ins.Args = ins.Args[1:]
		return true, false, c.lowerNativeStateRead(spec, ins)
	}
	if ReadsCallerPC(ins, c.goarch) {
		if !matchesX86Target(c.goarch, c.targetTriple) {
			return true, false, fmt.Errorf("%w: x86 caller return PC requires a matching explicit target", asm.ErrProbeNeedsContext)
		}
		ptr := em.Call("ptr", "@llvm.returnaddress", "i32 0")
		return true, false, c.storeReg(dst.Reg, em.PtrToInt(ptr, "i64"))
	}
	loadMovSrc := func(s asm.Operand, ty asm.LLVMType) (string, error) {
		switch s.Kind {
		case asm.OpSym:
			p, err := c.ptrFromSB(s.Sym)
			if err != nil {
				return "", err
			}
			return em.LoadAlign(string(ty), p, 1), nil
		case asm.OpMem:
			p, ptrType, err := c.ptrFromMem(s.Mem)
			if err != nil {
				return "", err
			}
			return em.LoadAddrAlign(string(ty), ptrType, p, 1), nil
		default:
			return c.evalIntSized(s, ty)
		}
	}
	zeroExtendSmallDst := false
	switch op {
	case "MOVLQZX", "MOVQL":
		op = "MOVL"
	case "MOVD":
		op = "MOVQ"
	case "MOVBQZX", "MOVBLZX":
		op, zeroExtendSmallDst = "MOVB", true
	case "MOVWQZX", "MOVWLZX":
		op, zeroExtendSmallDst = "MOVW", true
	case "MOVLQSX", "MOVWQSX":
		if dst.Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects dst reg: %q", op, ins.Raw)
		}
		srcTy := asm.I32
		if op == "MOVWQSX" {
			srcTy = asm.I16
		}
		sv, err := loadMovSrc(src, srcTy)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeReg(dst.Reg, em.SExt(string(srcTy), sv, "i64"))
	}

	// Vector moves are handled in lowerVec.
	for _, a := range []asm.Operand{dst, src} {
		if a.Kind == asm.OpReg && (isAMD64XReg(a.Reg) || isAMD64YReg(a.Reg)) {
			return false, false, nil
		}
	}

	storeMemOrSym := func(ty asm.LLVMType, val string, dst asm.Operand, allowAbsImm bool) (bool, error) {
		switch dst.Kind {
		case asm.OpFP:
			return true, c.storeFPResult(dst.FPOffset, ty, val)
		case asm.OpMem:
			p, ptrType, err := c.ptrFromMem(dst.Mem)
			if err != nil {
				return true, err
			}
			fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, val, ptrType, p)
			return true, nil
		case asm.OpSym:
			if !strings.HasSuffix(strings.TrimSpace(dst.Sym), "(SB)") {
				if allowAbsImm {
					if addr, ok := asm.ParseImmExpr(dst.Sym); ok {
						fmt.Fprintf(c.b, "  store volatile %s %s, ptr inttoptr (i64 %d to ptr), align 1\n", ty, val, addr)
						return true, nil
					}
				}
				if ty == asm.I64 || allowAbsImm {
					return true, fmt.Errorf("%w: unresolved store destination: %s", asm.ErrProbeNeedsContext, dst.Sym)
				}
				return true, fmt.Errorf("amd64 %s unsupported dst: %q", op, ins.Raw)
			}
			p, err := c.ptrFromSB(dst.Sym)
			if err != nil {
				return true, err
			}
			em.StoreAlign(string(ty), val, p, 1)
			return true, nil
		}
		return false, nil
	}

	switch op {
	case "CMOVQLT":
		if dst.Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 CMOVQLT expects src, reg: %q", ins.Raw)
		}
		cond, _ := c.x86CondValue("LT")
		sv, err := c.evalI64(src)
		if err != nil {
			return true, false, err
		}
		dv, err := c.loadReg(dst.Reg)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeReg(dst.Reg, em.Select(cond, "i64", sv, dv))

	case "MOVB", "MOVW":
		widthTy := asm.I8
		if op == "MOVW" {
			widthTy = asm.I16
		}
		if op == "MOVW" && ((src.Kind == asm.OpReg && isX86SystemOrSegIdent(string(src.Reg))) || (src.Kind == asm.OpIdent && isX86SystemOrSegIdent(src.Ident))) {
			name := string(src.Reg)
			if src.Kind == asm.OpIdent {
				name = src.Ident
			}
			return true, false, fmt.Errorf("%s: unsupported %s reading segment/system register %s: %q", c.goarch, op, name, ins.Raw)
		}
		small, err := loadMovSrc(src, widthTy)
		if err != nil {
			return true, false, err
		}
		if handled, err := storeMemOrSym(widthTy, small, dst, false); handled {
			return true, false, err
		}
		switch dst.Kind {
		case asm.OpReg:
			if op == "MOVW" && isX86SystemOrSegIdent(string(dst.Reg)) {
				if c.goarch == "386" && strings.EqualFold(string(dst.Reg), "GS") {
					fmt.Fprintf(c.b, "  call void asm sideeffect \"movw $0, %%gs\", \"r,~{memory}\"(i16 %s)\n", small)
					return true, false, nil
				}
				return true, false, fmt.Errorf("%s: unsupported %s writing segment/system register %s: %q", c.goarch, op, dst.Reg, ins.Raw)
			}
			if zeroExtendSmallDst {
				return true, false, c.storeReg(dst.Reg, em.ZExt(string(widthTy), small, "i64"))
			}
			return true, false, c.storeRegSized(dst.Reg, widthTy, small)
		case asm.OpIdent:
			if op == "MOVW" && isX86SystemOrSegIdent(dst.Ident) {
				if c.goarch == "386" && strings.EqualFold(dst.Ident, "GS") {
					fmt.Fprintf(c.b, "  call void asm sideeffect \"movw $0, %%gs\", \"r,~{memory}\"(i16 %s)\n", small)
					return true, false, nil
				}
				return true, false, fmt.Errorf("%s: unsupported %s writing segment/system register %s: %q", c.goarch, op, dst.Ident, ins.Raw)
			}
		}
		return true, false, fmt.Errorf("amd64 %s unsupported dst: %q", op, ins.Raw)

	case "MOVQ":
		if dst.Kind == asm.OpMem && ((src.Kind == asm.OpIdent && isX86SystemOrSegIdent(src.Ident)) || (src.Kind == asm.OpReg && isX86SystemOrSegIdent(string(src.Reg)))) {
			return true, false, fmt.Errorf("%s: unsupported MOVQ reading segment/system register: %q", c.goarch, ins.Raw)
		}
		if dst.Kind == asm.OpIdent {
			if isX86SystemOrSegIdent(dst.Ident) {
				return true, false, fmt.Errorf("%s: unsupported MOVQ writing segment/system register %s: %q", c.goarch, dst.Ident, ins.Raw)
			}
			return true, false, fmt.Errorf("amd64 MOVQ unsupported dst: %q", ins.Raw)
		}
		if dst.Kind == asm.OpSym && !strings.HasSuffix(strings.TrimSpace(dst.Sym), "(SB)") {
			return true, false, fmt.Errorf("%w: unresolved store destination: %s", asm.ErrProbeNeedsContext, dst.Sym)
		}
		v, err := c.evalI64(src)
		if err != nil {
			return true, false, err
		}
		if dst.Kind == asm.OpReg {
			return true, false, c.storeReg(dst.Reg, v)
		}
		if handled, err := storeMemOrSym(asm.I64, v, dst, false); handled {
			return true, false, err
		}
		return true, false, fmt.Errorf("amd64 MOVQ unsupported dst: %q", ins.Raw)

	case "MOVL":
		i32v, err := c.evalIntSized(src, asm.I32)
		if err != nil {
			if (src.Kind == asm.OpIdent && isX86SystemOrSegIdent(src.Ident)) || (src.Kind == asm.OpReg && isX86SystemOrSegIdent(string(src.Reg))) {
				return true, false, fmt.Errorf("%s: unsupported MOVL reading segment/system register: %q", c.goarch, ins.Raw)
			}
			return true, false, err
		}
		if dst.Kind == asm.OpReg {
			return true, false, c.storeReg(dst.Reg, em.ZExt("i32", i32v, "i64"))
		}
		if dst.Kind == asm.OpImm {
			if dst.ImmRaw != "" {
				return true, false, fmt.Errorf("unresolved MOVL destination %s", dst.ImmRaw)
			}
			fmt.Fprintf(c.b, "  store volatile i32 %s, ptr inttoptr (i64 %d to ptr), align 1\n", i32v, dst.Imm)
			return true, false, nil
		}
		if handled, err := storeMemOrSym(asm.I32, i32v, dst, true); handled {
			return true, false, err
		}
		if dst.Kind == asm.OpIdent && isX86SystemOrSegIdent(dst.Ident) {
			return true, false, fmt.Errorf("%s: unsupported MOVL writing segment/system register %s: %q", c.goarch, dst.Ident, ins.Raw)
		}
		return true, false, fmt.Errorf("amd64 MOVL unsupported dst: %q", ins.Raw)
	}
	return false, false, nil
}
