package x86

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"strings"
)

func (c *amd64Ctx) fpAddress(off int64) (string, error) {
	ptrBytes := int64(8)
	if c.goarch == "386" {
		ptrBytes = 4
	}
	extent, err := c.sig.Frame.StorageSize(ptrBytes)
	if err != nil {
		return "", err
	}
	if c.classicFrame == "" || off < 0 || off >= extent {
		return "", fmt.Errorf("%w: x86 FP address %d requires a bound frame", asm.ErrProbeNeedsContext, off)
	}
	c.markFPResultAddrTaken(off)
	ptr := c.classicFramePtr(off)
	v := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = ptrtoint ptr %s to i64\n", v, ptr)
	return "%" + v, nil
}

func (c *amd64Ctx) evalI64(op asm.Operand) (string, error) {
	switch op.Kind {
	case asm.OpImm:
		return fmt.Sprintf("%d", op.Imm), nil
	case asm.OpReg:
		return c.loadReg(op.Reg)
	case asm.OpFPAddr:
		return c.fpAddress(op.FPOffset)
	case asm.OpFP:
		return c.evalFPToI64(op.FPOffset)
	case asm.OpMem:
		p, ptrType, err := c.ptrFromMem(op.Mem)
		if err != nil {
			return "", err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load i64, %s %s, align 1\n", t, ptrType, p)
		return "%" + t, nil
	case asm.OpSym:
		s := strings.TrimSpace(op.Sym)
		addrOnly := strings.HasPrefix(s, "$")
		if addrOnly {
			s = strings.TrimSpace(strings.TrimPrefix(s, "$"))
			if mem, ok := asm.ParseMem(s); ok {
				return c.addrFromMem(mem)
			}
			if !strings.HasSuffix(s, "(SB)") {
				return "", fmt.Errorf("%w: unresolved x86 immediate %s", asm.ErrProbeNeedsContext, op.Sym)
			}
		}
		p, err := c.ptrFromSB(s)
		if err != nil {
			return "", err
		}
		if addrOnly {
			t := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = ptrtoint ptr %s to i64\n", t, p)
			return "%" + t, nil
		}
		t := c.newTmp()
		loadKW := "load"
		if c.isVolatileSB(s) {
			loadKW = "load volatile"
		}
		fmt.Fprintf(c.b, "  %%%s = %s i64, ptr %s, align 1\n", t, loadKW, p)
		return "%" + t, nil
	case asm.OpIdent:
		if isX86SystemOrSegIdent(op.Ident) {
			return "", fmt.Errorf("amd64: unsupported system/segment register operand %s (hardware descriptor/control/segment register reads are not modeled)", op.Ident)
		}
		return "", fmt.Errorf("amd64: unsupported i64 operand: %s", op.String())
	default:
		return "", fmt.Errorf("amd64: unsupported i64 operand: %s", op.String())
	}
}

func isX86SystemOrSegIdent(ident string) bool {
	s := strings.ToUpper(strings.TrimSpace(ident))
	switch s {
	case "CS", "DS", "ES", "FS", "GS", "SS", "GDTR", "IDTR", "LDTR", "TR", "TASK", "MSW":
		return true
	}
	if len(s) >= 3 && (strings.HasPrefix(s, "CR") || strings.HasPrefix(s, "DR") || strings.HasPrefix(s, "TR")) {
		for i := 2; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func (c *amd64Ctx) isVolatileSB(sym string) bool {
	if len(c.volatileGlobals) == 0 {
		return false
	}
	base, _, ok := asm.ParseSBRef(sym)
	if !ok {
		return false
	}
	base = strings.TrimPrefix(base, "$")
	res := base
	if c.resolve != nil {
		if strings.Contains(base, "·") || strings.Contains(base, "/") || strings.Contains(base, ".") {
			res = c.resolve(base)
		} else {
			res = c.resolve("·" + base)
		}
	}
	return c.volatileGlobals[res]
}

func isX86MemOp(op asm.Operand) bool {
	if op.Kind == asm.OpMem {
		return true
	}
	if op.Kind == asm.OpSym {
		s := strings.TrimSpace(op.Sym)
		return s != "" && !strings.HasPrefix(s, "$")
	}
	return false
}

func (c *amd64Ctx) resolveMemPtr(op asm.Operand) (ptr string, ptrType string, err error) {
	switch op.Kind {
	case asm.OpMem:
		return c.ptrFromMem(op.Mem)
	case asm.OpSym:
		s := strings.TrimSpace(op.Sym)
		if strings.HasPrefix(s, "$") {
			return "", "", fmt.Errorf("amd64: address literal %s is not a memory operand", op.Sym)
		}
		p, err := c.ptrFromSB(s)
		if err != nil {
			return "", "", err
		}
		return p, "ptr", nil
	default:
		return "", "", fmt.Errorf("amd64: expected memory operand, got %s", op.String())
	}
}

func (c *amd64Ctx) resolveMemAddrI64(op asm.Operand) (string, error) {
	switch op.Kind {
	case asm.OpMem:
		return c.addrFromMem(op.Mem)
	case asm.OpSym:
		s := strings.TrimSpace(op.Sym)
		if strings.HasPrefix(s, "$") {
			return "", fmt.Errorf("amd64: address literal %s is not a memory operand", op.Sym)
		}
		p, err := c.ptrFromSB(s)
		if err != nil {
			return "", err
		}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = ptrtoint ptr %s to i64\n", t, p)
		return "%" + t, nil
	default:
		return "", fmt.Errorf("amd64: expected memory operand, got %s", op.String())
	}
}

func (c *amd64Ctx) hasSPMem() bool {
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			switch strings.ToUpper(string(ins.Op)) {
			case "PUSHQ", "POPQ", "PUSHFQ", "POPFQ",
				"PUSHW", "POPW", "PUSHFW", "POPFW",
				"LEAVEQ", "LEAVEL", "LEAVEW", "ADJSP":
				return true
			}
			for _, arg := range ins.Args {
				if arg.Kind == asm.OpMem && arg.Mem.Base == asm.SP {
					return true
				}
			}
		}
	}
	return false
}

func (c *amd64Ctx) hasOutgoingSPArgs() bool {
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			for _, arg := range ins.Args {
				if arg.Kind == asm.OpMem && arg.Mem.Base == asm.SP && arg.Mem.Off >= 0 {
					return true
				}
			}
		}
	}
	return false
}
