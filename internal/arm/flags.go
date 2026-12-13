package arm

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
	"github.com/xgo-dev/plan9asm/internal/exclusive"
)

type armFlagMask uint8

const (
	armFlagN   armFlagMask = 1 << 0
	armFlagZ   armFlagMask = 1 << 1
	armFlagC   armFlagMask = 1 << 2
	armFlagV   armFlagMask = 1 << 3
	armFlagAll armFlagMask = armFlagN | armFlagZ | armFlagC | armFlagV
)

var armCondReqMap = map[string]armFlagMask{
	"EQ": armFlagZ, "NE": armFlagZ,
	"CS": armFlagC, "HS": armFlagC, "CC": armFlagC, "LO": armFlagC,
	"MI": armFlagN, "PL": armFlagN, "VS": armFlagV, "VC": armFlagV,
	"HI": armFlagC | armFlagZ, "LS": armFlagC | armFlagZ,
	"GE": armFlagN | armFlagV, "LT": armFlagN | armFlagV,
	"GT": armFlagZ | armFlagN | armFlagV, "LE": armFlagZ | armFlagN | armFlagV,
	"AL": 0, "": 0,
}

func armCondRequiredFlags(cond string) (armFlagMask, bool) {
	m, ok := armCondReqMap[strings.ToUpper(cond)]
	return m, ok
}

func (c *armCtx) requireFlags(req armFlagMask, context string) error {
	if c.flagsDef&req != req {
		return fmt.Errorf("%w: arm %s requires undefined flags (defined=%04b need=%04b)", asm.ErrProbeNeedsContext, context, c.flagsDef, req)
	}
	return nil
}

func (c *armCtx) storeFlag(slot string, v string) { c.em().Store("i1", v, slot) }

func (c *armCtx) storeFlagsFromStatus(status string) {
	em := c.em()
	slots := [4]string{c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot}
	for i, slot := range slots {
		c.storeFlag(slot, em.Trunc("i32", em.Bin("lshr", "i32", status, strconv.Itoa(31-i)), "i1"))
	}
	c.flagsDef = armFlagAll
	c.flagsTouched |= armFlagAll
}

func (c *armCtx) readCPSR() (string, error) {
	if c.flagsDef == armFlagAll {
		em := c.em()
		raw := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call i32 asm sideeffect %q, %q()\n", raw, "mrs $0, cpsr", "=r,~{memory}")
		cur := em.Bin("and", "i32", "%"+raw, "268435455")
		slots := [4]string{c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot}
		for i, slot := range slots {
			bit := em.Bin("shl", "i32", em.ZExt("i1", em.Load("i1", slot), "i32"), strconv.Itoa(31-i))
			cur = em.Bin("or", "i32", cur, bit)
		}
		return cur, nil
	}
	if c.flagsTouched == 0 && c.needsEntryCPSR {
		return "%entry_cpsr", nil
	}
	return "", fmt.Errorf("%w: arm CPSR read requires all NZCV flags defined (defined=%04b)", asm.ErrProbeNeedsContext, c.flagsDef)
}

func (c *armCtx) storeFlagPred(pred, slot, v string) {
	if pred == "" {
		c.storeFlag(slot, v)
		return
	}
	em := c.em()
	c.storeFlag(slot, em.Select(pred, "i1", v, em.Load("i1", slot)))
}

func (c *armCtx) evalFlagPred(cond string) (string, error) {
	if cond == "" || strings.EqualFold(cond, "AL") {
		return "", nil
	}
	return c.condValue(cond)
}

func (c *armCtx) storeFlagCond(cond, slot, v string) error {
	pred, err := c.evalFlagPred(cond)
	if err != nil {
		return err
	}
	c.storeFlagPred(pred, slot, v)
	return nil
}

func (c *armCtx) setFlagsArithWithCarry(isSub bool, cond, dst, src, res, carryOverride string) error {
	pred, err := c.evalFlagPred(cond)
	if err != nil {
		return err
	}
	c.flagsTouched |= armFlagAll
	if pred == "" {
		c.flagsDef |= armFlagAll
	}
	em := c.em()
	z, n := em.ICmp("eq", "i32", res, "0"), em.ICmp("slt", "i32", res, "0")
	carryVal := carryOverride
	if carryVal == "" {
		if isSub {
			carryVal = em.ICmp("uge", "i32", dst, src)
		} else {
			carryVal = em.ICmp("ult", "i32", res, dst)
		}
	}
	x1 := em.Bin("xor", "i32", dst, src)
	if !isSub {
		x1 = em.Bin("xor", "i32", x1, "-1")
	}
	ov := em.ICmp("slt", "i32", em.Bin("and", "i32", x1, em.Bin("xor", "i32", dst, res)), "0")
	c.storeFlagPred(pred, c.flagsZSlot, z)
	c.storeFlagPred(pred, c.flagsNSlot, n)
	c.storeFlagPred(pred, c.flagsCSlot, carryVal)
	c.storeFlagPred(pred, c.flagsVSlot, ov)
	return nil
}

func (c *armCtx) setFlagsSub(cond, dst, src, res string) error {
	return c.setFlagsArithWithCarry(true, cond, dst, src, res, "")
}

func (c *armCtx) setFlagsSubWithCarry(cond, dst, src, res, carryOverride string) error {
	return c.setFlagsArithWithCarry(true, cond, dst, src, res, carryOverride)
}

func (c *armCtx) setFlagsAdd(cond, dst, src, res string) error {
	return c.setFlagsArithWithCarry(false, cond, dst, src, res, "")
}

func (c *armCtx) setFlagsAddWithCarry(cond, dst, src, res, carryOverride string) error {
	return c.setFlagsArithWithCarry(false, cond, dst, src, res, carryOverride)
}

func (c *armCtx) setFlagsNZCV(cond, n, z, carry, v string) error {
	pred, err := c.evalFlagPred(cond)
	if err != nil {
		return err
	}
	c.flagsTouched |= armFlagAll
	if pred == "" {
		c.flagsDef |= armFlagAll
	}
	c.storeFlagPred(pred, c.flagsNSlot, n)
	c.storeFlagPred(pred, c.flagsZSlot, z)
	c.storeFlagPred(pred, c.flagsCSlot, carry)
	c.storeFlagPred(pred, c.flagsVSlot, v)
	return nil
}

func (c *armCtx) setFlagsLogic(cond, res string) error {
	return c.setFlagsLogicCarry(cond, res, "", false)
}

func (c *armCtx) setFlagsLogicCarry(cond, res, carryOut string, carryDefined bool) error {
	pred, err := c.evalFlagPred(cond)
	if err != nil {
		return err
	}
	c.flagsTouched |= armFlagN | armFlagZ
	if carryOut != "" {
		c.flagsTouched |= armFlagC
	}
	if pred == "" {
		c.flagsDef |= armFlagN | armFlagZ
		if carryDefined {
			c.flagsDef |= armFlagC
		}
	}
	em := c.em()
	c.storeFlagPred(pred, c.flagsZSlot, em.ICmp("eq", "i32", res, "0"))
	c.storeFlagPred(pred, c.flagsNSlot, em.ICmp("slt", "i32", res, "0"))
	if carryOut != "" {
		c.storeFlagPred(pred, c.flagsCSlot, carryOut)
	}
	return nil
}

func (c *armCtx) setFlagsLogic64(cond, res64 string) error {
	pred, err := c.evalFlagPred(cond)
	if err != nil {
		return err
	}
	c.flagsTouched |= armFlagN | armFlagZ
	if pred == "" {
		c.flagsDef |= armFlagN | armFlagZ
	}
	em := c.em()
	c.storeFlagPred(pred, c.flagsZSlot, em.ICmp("eq", "i64", res64, "0"))
	c.storeFlagPred(pred, c.flagsNSlot, em.ICmp("slt", "i64", res64, "0"))
	return nil
}

func (c *armCtx) condValue(cond string) (string, error) {
	req, ok := armCondRequiredFlags(cond)
	if !ok {
		return "", fmt.Errorf("arm: unsupported condition %q", cond)
	}
	if err := c.requireFlags(req, "condition "+cond); err != nil {
		return "", err
	}
	em := c.em()
	n, z, carry, v := em.Load("i1", c.flagsNSlot), em.Load("i1", c.flagsZSlot), em.Load("i1", c.flagsCSlot), em.Load("i1", c.flagsVSlot)
	not := func(x string) string { return em.Bin("xor", "i1", x, "true") }
	switch strings.ToUpper(cond) {
	case "EQ":
		return z, nil
	case "NE":
		return not(z), nil
	case "CS", "HS":
		return carry, nil
	case "CC", "LO":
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
	case "AL":
		return "true", nil
	default:
		return "", fmt.Errorf("arm: unsupported condition %q", cond)
	}
}

func armRegShiftDefinesCarry(arg asm.Operand) bool {
	return arg.Kind == asm.OpRegShift && arg.ShiftReg == "" && arg.ShiftAmount != 0
}

func armImmShiftEffAmount(op string, raw int64) int64 {
	imm5 := raw & 31
	if raw == 0 {
		return 0
	}
	if imm5 == 0 {
		if op == "SLL" {
			return 0
		}
		return 32
	}
	return imm5
}

func (c *armCtx) armInstrUpdateFlags(cur, touched armFlagMask, baseOp, cond string, setFlags bool, ins asm.Instr) (armFlagMask, armFlagMask) {
	if ins.Op == exclusive.Opcode && c.exclusive[ins.Args[0].Imm].Flags {
		return armFlagAll, touched | armFlagAll
	}
	uncond := cond == "" || strings.EqualFold(cond, "AL")
	applyMask := func(defM, touchM armFlagMask) (armFlagMask, armFlagMask) {
		touched |= touchM
		if uncond {
			cur |= defM
		}
		return cur, touched
	}
	logicCarry := func(arg asm.Operand, allowImm bool) (armFlagMask, armFlagMask) {
		m, t := armFlagN|armFlagZ, armFlagN|armFlagZ
		if arg.Kind == asm.OpRegShift {
			t |= armFlagC
			if armRegShiftDefinesCarry(arg) {
				m |= armFlagC
			}
		} else if allowImm && arg.Kind == asm.OpImm && arg.ImmRaw == "" {
			if _, ok := armImmLogicalCarry(baseOp, arg.Imm); ok {
				m |= armFlagC
				t |= armFlagC
			}
		}
		return applyMask(m, t)
	}
	switch baseOp {
	case "BL", "CALL":
		if len(ins.Args) >= 1 {
			if tgt := ins.Args[len(ins.Args)-1]; tgt.Kind == asm.OpSym {
				if s := strings.TrimSpace(tgt.Sym); strings.HasSuffix(s, "(SB)") {
					callee := c.resolve(strings.TrimSuffix(s, "(SB)"))
					if callee == "runtime.entersyscall" || callee == "runtime.exitsyscall" {
						return cur, touched
					}
					if c.kuserCAS[callee] {
						touched |= armFlagAll
						if uncond {
							return armFlagC, touched
						}
						return cur & armFlagC, touched
					}
				}
			}
		}
		return 0, touched | armFlagAll
	case "CMP", "CMN", "CMPF", "CMPD":
		return applyMask(armFlagAll, armFlagAll)
	case "ADD", "SUB", "RSB", "ADC", "SBC", "RSC":
		if setFlags {
			return applyMask(armFlagAll, armFlagAll)
		}
	case "MUL", "MULU", "MULA", "MULL", "MULLU", "MULAL", "MULALU":
		if setFlags {
			return applyMask(armFlagN|armFlagZ, armFlagN|armFlagZ)
		}
	case "DIV", "DIVU", "MOD", "MODU":
		touched |= armFlagAll
	case "TST", "TEQ", "AND", "ORR", "EOR", "BIC":
		if (baseOp == "TST" || baseOp == "TEQ" || setFlags) && len(ins.Args) >= 1 {
			return logicCarry(ins.Args[0], true)
		}
		if baseOp == "TST" || baseOp == "TEQ" || setFlags {
			return applyMask(armFlagN|armFlagZ, armFlagN|armFlagZ)
		}
	case "MVN":
		if setFlags {
			if len(ins.Args) == 2 || len(ins.Args) == 3 {
				return logicCarry(ins.Args[len(ins.Args)-2], false)
			}
			return applyMask(armFlagN|armFlagZ, armFlagN|armFlagZ)
		}
	case "MOVW":
		if len(ins.Args) == 2 && ins.Args[1].Kind == asm.OpIdent && strings.EqualFold(ins.Args[1].Ident, "CPSR") {
			return applyMask(armFlagAll, armFlagAll)
		}
		if setFlags && len(ins.Args) == 2 && ins.Args[1].Kind == asm.OpReg {
			return logicCarry(ins.Args[0], false)
		}
	case "SLL", "SRL", "SRA":
		if setFlags {
			m := armFlagN | armFlagZ
			if len(ins.Args) >= 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" && armImmShiftEffAmount(baseOp, ins.Args[0].Imm) != 0 {
				m |= armFlagC
			}
			return applyMask(m, armFlagN|armFlagZ|armFlagC)
		}
	}
	return cur, touched
}

func (c *armCtx) computeBlockFlagsDefIn() ([]armFlagMask, []armFlagMask, []bool, [][]int) {
	n := len(c.blocks)
	in, touched, reachable, edges := make([]armFlagMask, n), make([]armFlagMask, n), make([]bool, n), make([][]int, n)
	if n == 0 {
		return in, touched, reachable, edges
	}
	blockIdx := make(map[string]int, n)
	for i, blk := range c.blocks {
		blockIdx[blk.name] = i
	}
	reachable[0] = true
	queue, inQueue := []int{0}, make([]bool, n)
	inQueue[0] = true

	var bi int
	enqueue := func(s int, outDef, outTouched armFlagMask) {
		if s < 0 || s >= n {
			return
		}
		edges[bi] = append(edges[bi], s)
		if !reachable[s] {
			reachable[s], in[s], touched[s] = true, outDef, outTouched
			if !inQueue[s] {
				queue, inQueue[s] = append(queue, s), true
			}
			return
		}
		if mergedDef, mergedTouched := in[s]&outDef, touched[s]|outTouched; mergedDef != in[s] || mergedTouched != touched[s] {
			in[s], touched[s] = mergedDef, mergedTouched
			if !inQueue[s] {
				queue, inQueue[s] = append(queue, s), true
			}
		}
	}
	enqueueTarget := func(arg asm.Operand, cur, curTouched armFlagMask) {
		if tgt, ok := c.resolveBranchTarget(bi, arg); ok {
			if ti, ok := blockIdx[tgt]; ok {
				enqueue(ti, cur, curTouched)
			}
		}
	}

	for len(queue) > 0 {
		bi = queue[0]
		edges[bi], queue, inQueue[bi] = edges[bi][:0], queue[1:], false
		cur, curTouched, terminated := in[bi], touched[bi], false
		for _, ins := range c.blocks[bi].instrs {
			baseOp, cond, _, setFlags := armDecodeOp(strings.ToUpper(string(ins.Op)))
			if curTouched == 0 && baseOp == "MOVW" && len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpIdent && strings.EqualFold(ins.Args[0].Ident, "CPSR") {
				c.needsEntryCPSR = true
			}
			cur, curTouched = c.armInstrUpdateFlags(cur, curTouched, baseOp, cond, setFlags, ins)
			op := baseOp
			if op == "JMP" {
				op = "B"
			}
			switch op {
			case string(asm.OpRET):
				terminated = cond == "" || cond == "AL"
			case "UNDEF", "RFE":
				terminated = true
			case "BX", "BXRET":
				terminated = cond == ""
			case "B":
				if len(ins.Args) == 1 {
					if cond != "" && cond != "AL" {
						enqueueTarget(ins.Args[0], cur, curTouched)
						if bi+1 < n {
							enqueue(bi+1, cur, curTouched)
						}
					} else if !(ins.Args[0].Kind == asm.OpSym && strings.HasSuffix(ins.Args[0].Sym, "(SB)")) &&
						!(ins.Args[0].Kind == asm.OpMem && ins.Args[0].Mem.Base != asm.PC) {
						enqueueTarget(ins.Args[0], cur, curTouched)
					}
					terminated = true
				}
			case "BEQ", "BNE", "BLT", "BGE", "BGT", "BLE", "BHS", "BHI", "BLS", "BLO", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC":
				if len(ins.Args) == 1 {
					enqueueTarget(ins.Args[0], cur, curTouched)
					if bi+1 < n {
						enqueue(bi+1, cur, curTouched)
					}
					terminated = true
				}
			}
			if terminated {
				break
			}
		}
		if !terminated && bi+1 < n {
			enqueue(bi+1, cur, curTouched)
		}
	}
	return in, touched, reachable, edges
}
