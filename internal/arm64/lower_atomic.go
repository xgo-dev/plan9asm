package arm64

import (
	"fmt"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerAtomic(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	switch op {
	case "LDARW", "LDARB", "LDAR", "LDARH":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpMem || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 %s expects mem, reg: %q", op, ins.Raw)
		}
		ty, align := arm64AtomicLoadStoreType(op)
		ptr, err := c.atomicMemPtr(ins.Args[0].Mem)
		if err != nil {
			return true, false, err
		}
		ld := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load atomic %s, ptr %s seq_cst, align %d\n", ld, ty, ptr, align)
		v, err := c.atomicExtendToI64("%"+ld, ty)
		if err != nil {
			return true, false, err
		}
		return true, false, c.storeReg(ins.Args[1].Reg, v)

	case "STLRW", "STLRB", "STLR", "STLRH":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpMem {
			return true, false, fmt.Errorf("arm64 %s expects reg, mem: %q", op, ins.Raw)
		}
		ty, align := arm64AtomicLoadStoreType(op)
		src, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return true, false, err
		}
		v, err := c.atomicTruncFromI64(src, ty)
		if err != nil {
			return true, false, err
		}
		ptr, err := c.atomicMemPtr(ins.Args[1].Mem)
		if err != nil {
			return true, false, err
		}
		ord := "seq_cst"
		if op == "STLRH" {
			ord = "release"
		}
		fmt.Fprintf(c.b, "  store atomic %s %s, ptr %s %s, align %d\n", ty, v, ptr, ord, align)
		return true, false, nil

	case "LDXR", "LDXRB", "LDXRH", "LDXRW", "LDAXR", "LDAXRB", "LDAXRH", "LDAXRW",
		"LDXP", "LDXPW", "LDAXP", "LDAXPW", "STXR", "STXRB", "STXRH", "STXRW",
		"STLXR", "STLXRB", "STLXRH", "STLXRW", "STXP", "STXPW", "STLXP", "STLXPW":
		return true, false, c.lowerExclusive(op, ins)

	default:
		return c.lowerAtomicDeclarative(op, ins)
	}
}

func (c *arm64Ctx) atomicMemPtr(mem asm.MemRef) (string, error) {
	addr, _, _, err := c.addrI64(mem, false)
	if err != nil {
		return "", err
	}
	return asm.NewIREmitter(c.b, c.newTmp).IntToPtr("i64", addr), nil
}

func arm64AtomicLoadStoreType(op asm.Op) (asm.LLVMType, int) {
	switch op {
	case "LDARB", "STLRB":
		return asm.I8, 1
	case "LDARH", "STLRH":
		return asm.I16, 2
	case "LDARW", "STLRW":
		return asm.I32, 4
	default:
		return asm.I64, 8
	}
}

func arm64AtomicRMWType(op asm.Op) (asm.LLVMType, error) {
	if desc, ok := parseARM64LSEOp(op); ok && desc.kind != lseCas && desc.kind != lseCasp {
		return desc.ty, nil
	}
	return "", fmt.Errorf("arm64: unsupported atomic rmw op %s", op)
}

func (c *arm64Ctx) atomicTruncFromI64(v64 string, ty asm.LLVMType) (string, error) {
	switch ty {
	case asm.I64:
		return v64, nil
	case asm.I32, asm.I16, asm.I8, asm.I1:
		return asm.NewIREmitter(c.b, c.newTmp).Trunc("i64", v64, string(ty)), nil
	default:
		return "", fmt.Errorf("arm64: unsupported trunc target %s", ty)
	}
}

func (c *arm64Ctx) atomicExtendToI64(v string, ty asm.LLVMType) (string, error) {
	switch ty {
	case asm.I64:
		return v, nil
	case asm.I32, asm.I16, asm.I8, asm.I1:
		return asm.NewIREmitter(c.b, c.newTmp).ZExt(string(ty), v, "i64"), nil
	default:
		return "", fmt.Errorf("arm64: unsupported extend source %s", ty)
	}
}
