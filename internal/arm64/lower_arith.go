package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerArith(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "MRS_TPIDR_R0":
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call i64 asm sideeffect %q, %q()\n", t, "mrs $0, TPIDR_EL0", "=r,~{memory}")
		return true, false, c.storeReg(asm.Reg("R0"), "%"+t)

	case "MRS":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 MRS expects ident, reg: %q", ins.Raw)
		}
		sysreg, ok := SystemRegOperand(ins.Args[0])
		if !ok {
			return true, false, fmt.Errorf("arm64 MRS expects ident, reg: %q", ins.Raw)
		}
		dst := ins.Args[1].Reg
		if sysreg == "NZCV" {
			if err := c.requireFlags("MRS NZCV"); err != nil {
				return true, false, err
			}
			return true, false, c.storeReg(dst, c.packNZCV())
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call i64 asm sideeffect %q, %q()\n", t, "mrs $0, "+sysreg, "=r,~{memory}")
		return true, false, c.storeReg(dst, "%"+t)

	case "MSR":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpIdent {
			return true, false, fmt.Errorf("arm64 MSR expects src, ident: %q", ins.Raw)
		}
		sysreg := CanonicalSysReg(ins.Args[1].Ident)
		if sysreg == "NZCV" && ins.Args[0].Kind == asm.OpReg {
			val, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			c.unpackNZCV(val)
			return true, false, nil
		}
		switch ins.Args[0].Kind {
		case asm.OpImm:
			imm := ins.Args[0].Imm
			if ins.Args[0].ImmRaw != "" {
				return true, false, fmt.Errorf("unresolved MSR immediate")
			}
			if sysreg == "NZCV" {
				c.unpackNZCV(fmt.Sprint(imm))
				return true, false, nil
			}
			if strings.EqualFold(ins.Args[1].Ident, "DIT") {
				if imm < 0 || imm > 1 {
					return true, false, fmt.Errorf("invalid DIT immediate")
				}
				imm <<= 24
			}
			if strings.EqualFold(sysreg, "DAIFSet") || strings.EqualFold(sysreg, "DAIFClr") || strings.EqualFold(sysreg, "SPSel") {
				if imm < 0 || imm > 15 {
					return true, false, fmt.Errorf("invalid %s immediate", sysreg)
				}
				fmt.Fprintf(c.b, "  call void asm sideeffect %q, \"~{memory}\"()\n", fmt.Sprintf("msr %s, #%d", sysreg, imm))
				return true, false, nil
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i64 %d)\n", "msr "+sysreg+", $0", "r,~{memory}", imm)
			return true, false, nil
		case asm.OpReg:
			v, err := c.loadReg(ins.Args[0].Reg)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q(i64 %s)\n", "msr "+sysreg+", $0", "r,~{memory}", v)
			return true, false, nil
		default:
			return true, false, fmt.Errorf("arm64 MSR unsupported src operand: %q", ins.Raw)
		}

	case "BFI", "BFIW", "BFXIL", "BFXILW",
		"SBFIZ", "SBFIZW", "SBFX", "SBFXW",
		"UBFIZ", "UBFIZW", "UBFX", "UBFXW":
		return true, false, c.lowerBitfield(op, ins)

	case "CRC32B", "CRC32H", "CRC32W", "CRC32X", "CRC32CB", "CRC32CH", "CRC32CW", "CRC32CX":
		if (len(ins.Args) != 2 && len(ins.Args) != 3) || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg || (len(ins.Args) == 3 && ins.Args[2].Kind != asm.OpReg) {
			return true, false, fmt.Errorf("arm64 %s expects reg, [reg,] reg: %q", op, ins.Raw)
		}
		src64, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		crcReg, dstReg := ins.Args[1].Reg, ins.Args[len(ins.Args)-1].Reg
		crc64, err := c.loadReg(crcReg)
		if err != nil {
			return true, false, err
		}
		crc32t := em.Trunc("i64", crc64, "i32")
		s := string(op)
		intr := "llvm.aarch64." + strings.ToLower(s)
		dataTy, dataVal := "i32", src64
		switch s[len(s)-1] {
		case 'B':
			dataVal = em.ZExt("i8", em.Trunc("i64", src64, "i8"), "i32")
		case 'H':
			dataVal = em.ZExt("i16", em.Trunc("i64", src64, "i16"), "i32")
		case 'W':
			dataVal = em.Trunc("i64", src64, "i32")
		case 'X':
			dataTy = "i64"
		}
		rt := c.emitARM64CRC32Call(intr, crc32t, dataTy, dataVal)
		return true, false, c.storeReg(dstReg, em.ZExt("i32", rt, "i64"))

	case "CCMP", "CCMPW", "CCMN", "CCMNW":
		if len(ins.Args) != 4 || ins.Args[3].Kind != asm.OpImm {
			return true, false, fmt.Errorf("arm64 %s expects condition, lhs, rhs, $nzcv: %q", op, ins.Raw)
		}
		condName, condOK := arm64ConditionOperand(ins.Args[0])
		if !condOK {
			return true, false, fmt.Errorf("arm64 %s expects condition, lhs, rhs, $nzcv: %q", op, ins.Raw)
		}
		if ins.Args[3].Imm < 0 || ins.Args[3].Imm > 15 {
			return true, false, fmt.Errorf("arm64 %s NZCV immediate is outside 0..15: %q", op, ins.Raw)
		}
		w := uint16(64)
		if op == "CCMPW" || op == "CCMNW" {
			w = 32
		}
		lhs, err := c.evalWidth(ins.Args[1], w)
		if err != nil {
			return true, false, err
		}
		rhs, err := c.evalWidth(ins.Args[2], w)
		if err != nil {
			return true, false, err
		}
		return true, false, c.setConditionalCompareFlags(condName, lhs, rhs, ins.Args[3].Imm, w == 32, op == "CCMN" || op == "CCMNW")

	default:
		return c.lowerScalarDeclarative(op, false, ins)
	}
}

func (c *arm64Ctx) lowerBitfield(op asm.Op, ins asm.Instr) error {
	if len(ins.Args) != 4 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpImm || ins.Args[3].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects $lsb, srcReg, $width, dstReg: %q", op, ins.Raw)
	}
	em, bits, typeName := asm.NewIREmitter(c.b, c.newTmp), int64(64), "i64"
	if strings.HasSuffix(string(op), "W") {
		bits, typeName = 32, "i32"
	}
	lsb, width := ins.Args[0].Imm, ins.Args[2].Imm
	if lsb < 0 || width <= 0 || lsb >= bits || lsb+width > bits {
		return fmt.Errorf("arm64 %s invalid range lsb=%d width=%d for %d-bit form: %q", op, lsb, width, bits, ins.Raw)
	}
	src, err := c.loadReg(ins.Args[1].Reg)
	if err != nil {
		return err
	}
	dst, err := c.loadReg(ins.Args[3].Reg)
	if err != nil {
		return err
	}
	if bits == 32 {
		src, dst = em.Trunc("i64", src, "i32"), em.Trunc("i64", dst, "i32")
	}
	mask := ^uint64(0)
	if width < 64 {
		mask = (uint64(1) << uint(width)) - 1
	}
	if bits == 32 {
		mask &= uint64(^uint32(0))
	}

	var value string
	opStr := string(op)
	switch {
	case strings.HasPrefix(opStr, "BFI"):
		value, err = c.arm64InsertBits(typeName, bits, src, dst, lsb, width, 0)
	case strings.HasPrefix(opStr, "BFXIL"):
		value, err = c.arm64InsertBits(typeName, bits, src, dst, 0, width, lsb)
	case strings.HasPrefix(opStr, "UBFX"), strings.HasPrefix(opStr, "SBFX"):
		value = c.arm64ExtractBits(typeName, src, lsb, mask, opStr[0] == 'S', width)
	case strings.HasPrefix(opStr, "UBFIZ"), strings.HasPrefix(opStr, "SBFIZ"):
		value = c.arm64ExtractBits(typeName, src, 0, mask, opStr[0] == 'S', width)
		if lsb != 0 {
			value = em.Bin("shl", typeName, value, fmt.Sprintf("%d", lsb))
		}
	default:
		return fmt.Errorf("arm64: unhandled bitfield opcode %s", op)
	}
	if err != nil {
		return err
	}
	return c.storeWidth(ins.Args[3].Reg, value, uint16(bits))
}

func (c *arm64Ctx) arm64ExtractBits(typeName, src string, lsb int64, mask uint64, signed bool, width int64) string {
	em, value := asm.NewIREmitter(c.b, c.newTmp), src
	if lsb != 0 {
		value = em.Bin("lshr", typeName, value, fmt.Sprintf("%d", lsb))
	}
	value = em.Bin("and", typeName, value, fmt.Sprintf("%d", arm64IntConstant(typeName, mask)))
	if signed {
		bits := int64(64)
		if typeName == "i32" {
			bits = 32
		}
		if left := bits - width; left != 0 {
			value = em.Bin("ashr", typeName, em.Bin("shl", typeName, value, fmt.Sprintf("%d", left)), fmt.Sprintf("%d", left))
		}
	}
	return value
}

func (c *arm64Ctx) arm64InsertBits(typeName string, bits int64, src, dst string, dstLSB, width, srcLSB int64) (string, error) {
	if dstLSB < 0 || srcLSB < 0 || width <= 0 || dstLSB+width > bits || srcLSB+width > bits {
		return "", fmt.Errorf("arm64: invalid %s bit insertion", typeName)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	mask := ^uint64(0)
	if width < 64 {
		mask = (uint64(1) << uint(width)) - 1
	}
	if bits == 32 {
		mask &= uint64(^uint32(0))
	}
	value := src
	if srcLSB != 0 {
		value = em.Bin("lshr", typeName, value, fmt.Sprintf("%d", srcLSB))
	}
	value = em.Bin("and", typeName, value, fmt.Sprintf("%d", arm64IntConstant(typeName, mask)))
	if dstLSB != 0 {
		value = em.Bin("shl", typeName, value, fmt.Sprintf("%d", dstLSB))
	}
	fieldMask := mask << uint(dstLSB)
	if bits == 32 {
		fieldMask &= uint64(^uint32(0))
	}
	kept := em.Bin("and", typeName, dst, fmt.Sprintf("%d", arm64IntConstant(typeName, ^fieldMask)))
	return em.Bin("or", typeName, kept, value), nil
}

func arm64IntConstant(typeName string, value uint64) int64 {
	if typeName == "i32" {
		return int64(int32(value))
	}
	return int64(value)
}

// SystemRegOperand accepts both names and x/arch's packed 15-bit operand.
func SystemRegOperand(a asm.Operand) (string, bool) {
	if a.Kind == asm.OpIdent && a.Ident != "" {
		return CanonicalSysReg(a.Ident), true
	}
	if a.Kind != asm.OpImm || a.ImmRaw != "" || a.Imm < 0 || a.Imm > 0x7fff {
		return "", false
	}
	v := a.Imm
	return CanonicalSysReg(fmt.Sprintf("S%d_%d_C%d_C%d_%d", 2+(v>>14), v>>11&7, v>>7&15, v>>3&15, v&7)), true
}

func CanonicalSysReg(name string) string {
	switch strings.ToUpper(name) {
	case "S3_3_C4_C2_0":
		return "NZCV"
	case "ID_AA64ZFR0_EL1":
		return "S3_0_C0_C4_4"
	case "DIT":
		return "S3_3_C4_C2_5"
	default:
		return strings.ToUpper(name)
	}
}
