package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) lowerVec(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	if raw := string(op); strings.Contains(raw, ".") {
		if i := strings.IndexByte(raw, '.'); i >= 0 {
			op = asm.Op(raw[:i])
		}
	}
	if _, _, ok := x86PackedString(op); ok {
		return true, false, c.lowerX86PackedString(op, ins)
	}
	switch op {
	case "VZEROUPPER", "VZEROALL":
		// Affects registers 0-15, including their ZMM upper view.
		for i := 0; i < 16; i++ {
			c.clearVectorUpper(i, 16)
			if op == "VZEROALL" {
				if slot := c.xRegSlot[i]; slot != "" {
					fmt.Fprintf(c.b, "  store <16 x i8> zeroinitializer, ptr %s\n", slot)
				}
			}
		}
		return true, false, nil
	case "MOVL", "MOVD", "VMOVD":
		return c.lowerScalarXmmMove(op, 32, ins)
	case "MOVQ", "VMOVQ":
		return c.lowerScalarXmmMove(op, 64, ins)
	case "VPERM2I128", "VPERM2F128":
		return c.lowerVPerm2X128(ins)
	case "SHA256MSG1":
		return true, false, c.lowerSHA256Msg1(ins)
	case "SHA256MSG2":
		return true, false, c.lowerSHA256Msg2(ins)
	case "SHA256RNDS2":
		return true, false, c.lowerSHA256Rnds2(ins)
	case "SHA1NEXTE":
		return true, false, c.lowerSHA1NextE(ins)
	case "SHA1MSG1":
		return true, false, c.lowerSHA1Msg1(ins)
	case "SHA1MSG2":
		return true, false, c.lowerSHA1Msg2(ins)
	case "SHA1RNDS4":
		return true, false, c.lowerSHA1Rnds4(ins)
	default:
		if ok, term, err := c.lowerDeclarativeVecBinOp(op, ins); ok {
			return ok, term, err
		}
		if ok, term, err := c.lowerSIMDDeclarative(op, ins); ok {
			return ok, term, err
		}
		if ok, term, err := c.lowerM2VecExt(op, ins); ok {
			return ok, term, err
		}
		return false, false, nil
	}
}

func (c *amd64Ctx) lowerScalarXmmMove(op asm.Op, bits int, ins asm.Instr) (bool, bool, error) {
	if len(ins.Args) != 2 {
		return false, false, nil
	}
	srcIsX := ins.Args[0].Kind == asm.OpReg && isAMD64XReg(ins.Args[0].Reg)
	dstIsX := ins.Args[1].Kind == asm.OpReg && isAMD64XReg(ins.Args[1].Reg)
	if !srcIsX && !dstIsX {
		return false, false, nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty := asm.I64
	vecTy := "<2 x i64>"
	if bits == 32 {
		ty = asm.I32
		vecTy = "<4 x i32>"
	}
	if dstIsX {
		var low string
		var err error
		if srcIsX {
			xv, err := c.loadX(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			low = em.ExtractElem(vecTy, em.Bitcast("<16 x i8>", xv, vecTy), "i32", "0")
		} else if bits == 32 {
			if ins.Args[0].Kind == asm.OpReg {
				v64, err := c.loadReg(ins.Args[0].Reg)
				if err != nil {
					return true, false, err
				}
				low = em.Trunc("i64", v64, "i32")
			} else {
				low, err = c.evalIntSized(ins.Args[0], asm.I32)
				if err != nil {
					return true, false, err
				}
			}
		} else {
			low, err = c.evalIntSized(ins.Args[0], asm.I64)
			if err != nil {
				return true, false, err
			}
		}
		ins0 := em.InsertElem(vecTy, "zeroinitializer", string(ty), low, "i32", "0")
		bc := em.Bitcast(vecTy, ins0, "<16 x i8>")
		return true, false, c.storeX(ins.Args[1].Reg, bc)
	}

	xv, err := c.loadX(ins.Args[0].Reg)
	if err != nil {
		return true, false, err
	}
	low := em.ExtractElem(vecTy, em.Bitcast("<16 x i8>", xv, vecTy), "i32", "0")
	switch ins.Args[1].Kind {
	case asm.OpReg:
		if bits == 32 {
			return true, false, c.storeRegSized(ins.Args[1].Reg, asm.I32, low)
		}
		return true, false, c.storeReg(ins.Args[1].Reg, low)
	case asm.OpFP:
		return true, false, c.storeFPResult(ins.Args[1].FPOffset, ty, low)
	case asm.OpMem, asm.OpSym:
		p, ptrType, err := c.resolveMemPtr(ins.Args[1])
		if err != nil {
			return true, false, err
		}
		fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, low, ptrType, p)
		return true, false, nil
	default:
		return true, false, fmt.Errorf("amd64 %s from X reg unsupported dst: %q", op, ins.Raw)
	}
}

func (c *amd64Ctx) lowerVPerm2X128(ins asm.Instr) (bool, bool, error) {
	if len(ins.Args) != 4 || ins.Args[0].Kind != asm.OpImm || ins.Args[3].Kind != asm.OpReg {
		return true, false, fmt.Errorf("amd64 VPERM2I128 expects $imm, Ysrc1, Ysrc2, Ydst: %q", ins.Raw)
	}
	if _, ok := amd64ParseYReg(ins.Args[3].Reg); !ok {
		return false, false, nil
	}
	imm := uint64(ins.Args[0].Imm) & 0xff
	src1, err := c.loadYVecOperand(ins.Args[1])
	if err != nil {
		return true, false, err
	}
	src2, err := c.loadYVecOperand(ins.Args[2])
	if err != nil {
		return true, false, err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	lowSel := int(imm & 0x3)
	hiSel := int((imm >> 4) & 0x3)
	mask := fmt.Sprintf("<i32 %d, i32 %d, i32 %d, i32 %d>", lowSel, lowSel+4, hiSel, hiSel+4)
	b2 := em.Bitcast("<32 x i8>", src2, "<4 x i64>")
	b1 := em.Bitcast("<32 x i8>", src1, "<4 x i64>")
	cur := em.Shuffle("<4 x i64>", b2, b1, "<4 x i32>", mask)
	if (imm>>3)&1 == 1 {
		cur = em.InsertElem("<4 x i64>", cur, "i64", "0", "i32", "0")
		cur = em.InsertElem("<4 x i64>", cur, "i64", "0", "i32", "1")
	}
	if (imm>>7)&1 == 1 {
		cur = em.InsertElem("<4 x i64>", cur, "i64", "0", "i32", "2")
		cur = em.InsertElem("<4 x i64>", cur, "i64", "0", "i32", "3")
	}
	return true, false, c.storeY(ins.Args[3].Reg, em.Bitcast("<4 x i64>", cur, "<32 x i8>"))
}

func (c *amd64Ctx) loadFPVec(off int64, bytes int) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	n := bytes / 8
	vecTy := fmt.Sprintf("<%d x i64>", n)
	cur := "undef"
	for i := 0; i < n; i++ {
		w, err := c.evalFPToI64(off + int64(i*8))
		if err != nil {
			return "", err
		}
		cur = em.InsertElem(vecTy, cur, "i64", w, "i32", fmt.Sprintf("%d", i))
	}
	return em.Bitcast(vecTy, cur, fmt.Sprintf("<%d x i8>", bytes)), nil
}

func (c *amd64Ctx) storeFPVec(off int64, bytes int, vec string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	n := bytes / 8
	vecTy := fmt.Sprintf("<%d x i64>", n)
	bc := em.Bitcast(fmt.Sprintf("<%d x i8>", bytes), vec, vecTy)
	for i := 0; i < n; i++ {
		slotOff := off + int64(i*8)
		if i > 0 {
			if _, _, ok := c.fpResultAlloca(slotOff); !ok {
				continue
			}
		}
		ex := em.ExtractElem(vecTy, bc, "i32", fmt.Sprintf("%d", i))
		if err := c.storeFPResult(slotOff, asm.I64, ex); err != nil {
			return err
		}
	}
	return nil
}

func llvmShiftBytesMask(n int64, left bool) string {
	var sb strings.Builder
	sb.WriteByte('<')
	for i := 0; i < 16; i++ {
		if i != 0 {
			sb.WriteString(", ")
		}
		idx := int64(i) + n
		if left {
			idx = int64(i) - n
		}
		if idx >= 0 && idx < 16 {
			fmt.Fprintf(&sb, "i32 %d", idx)
		} else {
			sb.WriteString("i32 16")
		}
	}
	sb.WriteByte('>')
	return sb.String()
}

func llvmShiftRightBytesMask(n int64) string { return llvmShiftBytesMask(n, false) }
func llvmShiftLeftBytesMask(n int64) string  { return llvmShiftBytesMask(n, true) }

func (c *amd64Ctx) emitAlignRight16(lo16, hi16 string, n int64) string {
	if n >= 32 {
		return "zeroinitializer"
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	cat := em.Shuffle("<16 x i8>", lo16, hi16, "<32 x i32>", llvmI32RangeMask(0, 32))
	mask := make([]string, 16)
	for i := int64(0); i < 16; i++ {
		if n+i < 32 {
			mask[i] = fmt.Sprintf("i32 %d", n+i)
		} else {
			mask[i] = "i32 32"
		}
	}
	return em.Shuffle("<32 x i8>", cat, "zeroinitializer", "<16 x i32>", "<"+strings.Join(mask, ", ")+">")
}

func llvmAlignRightBytesMask(n int64) string {
	var sb strings.Builder
	sb.WriteByte('<')
	for i := 0; i < 16; i++ {
		if i != 0 {
			sb.WriteString(", ")
		}
		if idx := int64(i) + n; idx < 32 {
			fmt.Fprintf(&sb, "i32 %d", idx)
		} else {
			sb.WriteString("i32 16")
		}
	}
	sb.WriteByte('>')
	return sb.String()
}

func llvmRepeatI8Mask(chunk, width int) string {
	if chunk <= 0 {
		chunk = 1
	}
	var sb strings.Builder
	sb.WriteByte('<')
	for i := 0; i < width; i++ {
		if i != 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "i32 %d", i%chunk)
	}
	sb.WriteByte('>')
	return sb.String()
}

func llvmAllOnesI8Vec(n int) string {
	if n <= 0 {
		return "<>"
	}
	return x86IntSplat(n, 8, -1)
}

func isAMD64ZReg(r asm.Reg) bool { _, ok := amd64ParseZReg(r); return ok }

func llvmI32RangeMask(start int, n int) string {
	if n <= 0 {
		return "<>"
	}
	var b strings.Builder
	b.WriteByte('<')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "i32 %d", start+i)
	}
	b.WriteByte('>')
	return b.String()
}

func amd64SelectZByAnyMask(c *amd64Ctx, src, mask string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.Select(em.ICmp("ne", "i64", mask, "0"), "<64 x i8>", src, "zeroinitializer")
}

func amd64MaskBitI1(c *amd64Ctx, mask string, idx int) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	shifted := mask
	if idx > 0 {
		shifted = em.Bin("lshr", "i64", mask, fmt.Sprintf("%d", idx))
	}
	return em.ICmp("ne", "i64", em.Bin("and", "i64", shifted, "1"), "0")
}

func amd64PackI1x8ToI64(c *amd64Ctx, pred string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.ZExt("i8", em.Bitcast("<8 x i1>", pred, "i8"), "i64")
}

func amd64BytePopcountZ(c *amd64Ctx, src string) string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.Call("<64 x i8>", "@llvm.ctpop.v64i8", "<64 x i8> "+src)
}
