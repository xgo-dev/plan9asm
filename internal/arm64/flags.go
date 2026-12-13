package arm64

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) storeFlag(slot string, v string) {
	asm.NewIREmitter(c.b, c.newTmp).Store("i1", v, slot)
}

func (c *arm64Ctx) setFlagsArith(ty, dst, src, res string, isAdd bool) {
	c.flagsDefined = flagAll
	em := asm.NewIREmitter(c.b, c.newTmp)
	z := em.ICmp("eq", ty, res, "0")
	n := em.ICmp("slt", ty, res, "0")
	var carry, x1 string
	if isAdd {
		carry = em.ICmp("ult", ty, res, dst)
		x1 = em.Bin("xor", ty, em.Bin("xor", ty, dst, src), "-1")
	} else {
		carry = em.ICmp("uge", ty, dst, src)
		x1 = em.Bin("xor", ty, dst, src)
	}
	ov := em.ICmp("slt", ty, em.Bin("and", ty, x1, em.Bin("xor", ty, dst, res)), "0")
	c.storeFlag(c.flagsZSlot, z)
	c.storeFlag(c.flagsNSlot, n)
	c.storeFlag(c.flagsCSlot, carry)
	c.storeFlag(c.flagsVSlot, ov)
}

func (c *arm64Ctx) setFlagsSub(dst, src, res string)   { c.setFlagsArith("i64", dst, src, res, false) }
func (c *arm64Ctx) setFlagsSub32(dst, src, res string) { c.setFlagsArith("i32", dst, src, res, false) }
func (c *arm64Ctx) setFlagsAdd(dst, src, res string)   { c.setFlagsArith("i64", dst, src, res, true) }
func (c *arm64Ctx) setFlagsAdd32(dst, src, res string) { c.setFlagsArith("i32", dst, src, res, true) }

// setFlagsAddWithCarry computes exact AArch64 AddWithCarry(x, y, cIn) NZCV flags
// for ADCS/ADCSW (y=src), SBCS/SBCSW (y=~src), and NGCS/NGCSW (x=0, y=~src).
func (c *arm64Ctx) setFlagsAddWithCarry(width uint16, x, y, cIn, res string) {
	c.flagsDefined = flagAll
	ty, wideTy, shift := "i64", "i128", "64"
	if width == 32 {
		ty, wideTy, shift = "i32", "i64", "32"
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	cu := em.ZExt("i1", cIn, wideTy)
	u2 := em.Bin("add", wideTy, em.Bin("add", wideTy, em.ZExt(ty, x, wideTy), em.ZExt(ty, y, wideTy)), cu)
	carry := em.ICmp("ne", wideTy, em.Bin("lshr", wideTy, u2, shift), "0")
	s2 := em.Bin("add", wideTy, em.Bin("add", wideTy, em.SExt(ty, x, wideTy), em.SExt(ty, y, wideTy)), cu)
	ov := em.ICmp("ne", wideTy, s2, em.SExt(ty, res, wideTy))
	c.storeFlag(c.flagsZSlot, em.ICmp("eq", ty, res, "0"))
	c.storeFlag(c.flagsNSlot, em.ICmp("slt", ty, res, "0"))
	c.storeFlag(c.flagsCSlot, carry)
	c.storeFlag(c.flagsVSlot, ov)
}

func (c *arm64Ctx) setConditionalCompareFlags(cond, lhs, rhs string, nzcv int64, word, add bool) error {
	predicate, err := c.condValue(cond)
	if err != nil {
		return err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty := "i64"
	if word {
		ty = "i32"
	}
	op, carryPred := "sub", "uge"
	if add {
		op, carryPred = "add", "ult"
	}
	res := em.Bin(op, ty, lhs, rhs)
	z := em.ICmp("eq", ty, res, "0")
	n := em.ICmp("slt", ty, res, "0")
	var carry string
	if add {
		carry = em.ICmp(carryPred, ty, res, lhs)
	} else {
		carry = em.ICmp(carryPred, ty, lhs, rhs)
	}
	x1 := em.Bin("xor", ty, lhs, rhs)
	if add {
		x1 = em.Bin("xor", ty, x1, "-1")
	}
	v := em.ICmp("slt", ty, em.Bin("and", ty, x1, em.Bin("xor", ty, lhs, res)), "0")
	sel := func(computed string, fallback bool) string {
		return em.Select(predicate, "i1", computed, fmt.Sprintf("%t", fallback))
	}
	c.flagsDefined = flagAll
	c.storeFlag(c.flagsNSlot, sel(n, nzcv&8 != 0))
	c.storeFlag(c.flagsZSlot, sel(z, nzcv&4 != 0))
	c.storeFlag(c.flagsCSlot, sel(carry, nzcv&2 != 0))
	c.storeFlag(c.flagsVSlot, sel(v, nzcv&1 != 0))
	return nil
}

func (c *arm64Ctx) setFlagsLogicTy(ty, res string) {
	c.flagsDefined = flagAll
	em := asm.NewIREmitter(c.b, c.newTmp)
	c.storeFlag(c.flagsZSlot, em.ICmp("eq", ty, res, "0"))
	c.storeFlag(c.flagsNSlot, em.ICmp("slt", ty, res, "0"))
	c.storeFlag(c.flagsCSlot, "false")
	c.storeFlag(c.flagsVSlot, "false")
}

func (c *arm64Ctx) setFlagsLogic(res string)   { c.setFlagsLogicTy("i64", res) }
func (c *arm64Ctx) setFlagsLogic32(res string) { c.setFlagsLogicTy("i32", res) }

func (c *arm64Ctx) condValue(cond string) (string, error) {
	if cond == "AL" || cond == "NV" {
		return "true", nil
	}
	if err := c.requireFlags(cond); err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	n := em.Load("i1", c.flagsNSlot)
	z := em.Load("i1", c.flagsZSlot)
	carry := em.Load("i1", c.flagsCSlot)
	v := em.Load("i1", c.flagsVSlot)
	not := func(x string) string { return em.Bin("xor", "i1", x, "true") }

	switch strings.ToUpper(cond) {
	case "EQ":
		return z, nil
	case "NE":
		return not(z), nil
	case "CS", "HS":
		return carry, nil
	case "LO", "CC":
		return not(carry), nil
	case "HI":
		return em.Bin("and", "i1", carry, not(z)), nil
	case "LS":
		return em.Bin("or", "i1", not(carry), z), nil
	case "LT":
		return em.Bin("xor", "i1", n, v), nil
	case "GE":
		return em.ICmp("eq", "i1", n, v), nil
	case "GT":
		return em.Bin("and", "i1", not(z), em.ICmp("eq", "i1", n, v)), nil
	case "LE":
		return em.Bin("or", "i1", z, em.Bin("xor", "i1", n, v)), nil
	case "MI":
		return n, nil
	case "PL":
		return not(n), nil
	case "VS":
		return v, nil
	case "VC":
		return not(v), nil
	default:
		return "", fmt.Errorf("arm64: unsupported condition %q", cond)
	}
}

// Carry has a separate definition state because some operating systems
// return it from SVC. Ordinary arithmetic defines NZCV together.
type flagMask uint8

const (
	flagC   flagMask = 1
	flagNZV flagMask = 2
	flagAll          = flagC | flagNZV
)

type flagBlock struct {
	rawErr                   error
	successors               [2]string
	requiresInput            flagMask
	readName, readsClobbered string
	defines                  flagMask
	fallDefines              flagMask // NZCV written only on the exclusive region fallthrough.
	clobbers                 bool
}

func (c *arm64Ctx) requireFlags(op string) error {
	need := flagC
	switch op {
	case "MRS NZCV", "HI", "LS":
		need = flagAll
	case "EQ", "NE", "MI", "PL", "VS", "VC", "GE", "LT", "GT", "LE":
		need = flagNZV
	}
	missing := need &^ c.flagsDefined
	if missing == 0 {
		return nil
	}
	if c.flagFlow == nil {
		return fmt.Errorf("%w: arm64 %s has no prior flags write", asm.ErrProbeNeedsContext, op)
	}
	if c.flagFlow.clobbers {
		c.flagFlow.readsClobbered = op
	} else {
		c.flagFlow.requiresInput |= missing
		c.flagFlow.readName = op
	}
	return nil
}

func (c *arm64Ctx) branchIf(value, target, fall string) {
	if c.flagFlow != nil {
		c.flagFlow.successors = [2]string{target, fall}
	}
	fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n", value, c.targetLabel(target), c.targetLabel(fall))
}

func (c *arm64Ctx) validateFlagInputs(flows []flagBlock) error {
	byName := make(map[string]int, len(c.blocks))
	for i, b := range c.blocks {
		byName[b.name] = i
		for _, alias := range b.aliases {
			byName[alias] = i
		}
	}
	type state struct {
		index   int
		defined flagMask
	}
	work := []state{{0, 0}}
	visited := make(map[state]bool)
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if visited[at] {
			continue
		}
		visited[at] = true
		f := flows[at.index]
		if f.rawErr != nil {
			return f.rawErr
		}
		read := f.readsClobbered
		if f.requiresInput&^at.defined != 0 {
			read = f.readName
		}
		if read != "" {
			return fmt.Errorf("%w: arm64 %s has no prior flags write on a path to %s", asm.ErrProbeNeedsContext, read, c.blocks[at.index].name)
		}
		defined := f.defines
		if !f.clobbers {
			defined |= at.defined
		}
		for edge, name := range f.successors {
			if name == "" {
				continue
			}
			i, ok := byName[name]
			if !ok {
				return fmt.Errorf("%w: arm64 branch to unknown label %q", asm.ErrProbeNeedsContext, name)
			}
			edgeDefined := defined
			if edge == 1 {
				edgeDefined |= f.fallDefines
			}
			work = append(work, state{i, edgeDefined})
		}
	}
	return nil
}

func (c *arm64Ctx) packNZCV() string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	out := "0"
	for i, slot := range []string{c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot} {
		sh := em.Bin("shl", "i64", em.ZExt("i1", em.Load("i1", slot), "i64"), fmt.Sprintf("%d", 31-i))
		out = em.Bin("or", "i64", out, sh)
	}
	return out
}

func (c *arm64Ctx) unpackNZCV(value string) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	for i, slot := range []string{c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot} {
		c.storeFlag(slot, em.Trunc("i64", em.Bin("lshr", "i64", value, fmt.Sprintf("%d", 31-i)), "i1"))
	}
	c.flagsDefined = flagAll
}
