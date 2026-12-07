package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

const sveCountType = `target("aarch64.svcount")`

func parseSVECountReg(text string) (idx int, suffix string, ok bool) {
	name, suffix, _ := strings.Cut(strings.ToUpper(text), ".")
	digits, ok := strings.CutPrefix(name, "PN")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.Atoi(digits)
	return n, suffix, err == nil && n >= 0 && n < 16 && digits == strconv.Itoa(n)
}

func parseSVECountElement(s string) int {
	if len(s) == 1 && strings.Contains("BHSD", s) {
		return sveLaneBitsFromSuffix(s)
	}
	return 0
}

func sveCountVectors(op asm.Operand) int {
	switch strings.ToUpper(arm64OpText(op)) {
	case "VLX2":
		return 2
	case "VLX4":
		return 4
	default:
		return 0
	}
}

// PN names the counter encoding of the same physical register as P.
func (c *arm64Ctx) loadPN(idx int) string {
	val, tmp := c.loadPIdx(idx), c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.convert.from.svbool.taarch64.svcountt(<vscale x 16 x i1> %s)\n",
		tmp, sveCountType, val)
	return "%" + tmp
}

func (c *arm64Ctx) storePN(idx int, val string) {
	tmp := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call <vscale x 16 x i1> @llvm.aarch64.sve.convert.to.svbool.taarch64.svcountt(%s %s)\n",
		tmp, sveCountType, val)
	c.storePIdx(idx, "%"+tmp)
}

func (c *arm64Ctx) lowerSVECountTrue(ins asm.Instr, index int, suffix string) error {
	width := parseSVECountElement(suffix)
	if len(ins.Args) != 1 || index < 8 || width == 0 {
		return fmt.Errorf("arm64 PPTRUE expects PN8..PN15 with an element arrangement: %q", ins.Raw)
	}
	tmp := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.ptrue.c%d()\n", tmp, sveCountType, width)
	c.storePN(index, "%"+tmp)
	return nil
}

func (c *arm64Ctx) sveCountActive(pn string, width, count int) string {
	tmp := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call i64 @llvm.aarch64.sve.cntp.c%d(%s %s, i32 %d)\n",
		tmp, width, sveCountType, pn, count)
	return "%" + tmp
}

func (c *arm64Ctx) lowerSVECountActive(ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 PCNTP expects VLx2 or VLx4, PNg and Xd: %q", ins.Raw)
	}
	count := sveCountVectors(ins.Args[0])
	pn, suffix, ok := parseSVECountReg(arm64OpText(ins.Args[1]))
	width, dst := parseSVECountElement(suffix), ins.Args[2].Reg
	if !ok || pn < 8 || width == 0 || count == 0 || (dst != asm.ZR && !sveScalarRegister(dst, false)) {
		return fmt.Errorf("arm64 PCNTP has invalid predicate count operands: %q", ins.Raw)
	}
	return c.storeReg(dst, c.sveCountActive(c.loadPN(pn), width, count))
}

func (c *arm64Ctx) lowerSVECountWhile(name string, ins asm.Instr) error {
	if len(ins.Args) != 4 || ins.Args[1].Kind != asm.OpReg || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("arm64 %s expects VLx2 or VLx4, Rm, Rn and PNd: %q", name, ins.Raw)
	}
	cond := strings.ToLower(strings.TrimPrefix(name, "PWHILE"))
	rm, rn := ins.Args[1].Reg, ins.Args[2].Reg
	count := sveCountVectors(ins.Args[0])
	pn, suffix, ok := parseSVECountReg(arm64OpText(ins.Args[3]))
	width := parseSVECountElement(suffix)
	if !ok || pn < 8 || width == 0 || count == 0 || strings.HasSuffix(name, "W") ||
		(rm != asm.ZR && !sveScalarRegister(rm, false)) || (rn != asm.ZR && !sveScalarRegister(rn, false)) {
		return fmt.Errorf("arm64 %s has invalid predicate count operands: %q", name, ins.Raw)
	}
	limit, err := c.loadReg(rm)
	if err != nil {
		return err
	}
	start, err := c.loadReg(rn)
	if err != nil {
		return err
	}
	tmp := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.while%s.c%d(i64 %s, i64 %s, i32 %d)\n",
		tmp, sveCountType, cond, width, start, limit, count)
	pred := "%" + tmp
	c.storePN(pn, pred)
	active := c.sveCountActive(pred, width, count)
	capacity := c.sveScaledVLBytes(int64(count), int64(128/width))
	empty, full := c.newTmp(), c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = icmp eq i64 %s, 0\n", empty, active)
	fmt.Fprintf(c.b, "  %%%s = icmp eq i64 %s, %s\n", full, active, capacity)
	n, carry := "%"+full, "%"+empty
	// The descending comparisons form a suffix of active lanes.
	if cond == "lo" || cond == "ls" || cond == "lt" || cond == "le" {
		any, notFull := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = xor i1 %%%s, true\n", any, empty)
		fmt.Fprintf(c.b, "  %%%s = xor i1 %%%s, true\n", notFull, full)
		n, carry = "%"+any, "%"+notFull
	}
	fmt.Fprintf(c.b, "  store i1 %s, ptr %s\n", n, c.flagsNSlot)
	fmt.Fprintf(c.b, "  store i1 %%%s, ptr %s\n", empty, c.flagsZSlot)
	fmt.Fprintf(c.b, "  store i1 %s, ptr %s\n", carry, c.flagsCSlot)
	fmt.Fprintf(c.b, "  store i1 false, ptr %s\n", c.flagsVSlot)
	c.flagsDefined = flagAll
	return nil
}

func sveExtractCounterSource(text string) (index, part int, ok bool) {
	reg, lane, found := strings.Cut(text, "[")
	if !found || !strings.HasSuffix(lane, "]") {
		return 0, 0, false
	}
	pn, suffix, ok := parseSVECountReg(reg)
	part, err := strconv.Atoi(strings.TrimSuffix(lane, "]"))
	return pn, part, ok && suffix == "" && err == nil && part >= 0 && part < 4
}

func (c *arm64Ctx) lowerSVECountExtract(ins asm.Instr) error {
	if len(ins.Args) != 2 {
		return fmt.Errorf("arm64 PPEXT expects PN[index] and one or two P registers: %q", ins.Raw)
	}
	pn, part, ok := sveExtractCounterSource(arm64OpText(ins.Args[0]))
	if !ok {
		return fmt.Errorf("arm64 PPEXT invalid predicate counter index: %q", ins.Raw)
	}
	dst := ins.Args[1]
	dsts := []asm.Reg{asm.Reg(arm64OpText(dst))}
	if dst.Kind == asm.OpRegList {
		dsts = dst.RegList
		if len(dsts) != 2 || part > 1 {
			return fmt.Errorf("arm64 PPEXT invalid predicate pair or pair index: %q", ins.Raw)
		}
	}
	var regs [2]int
	width := 0
	for i, d := range dsts {
		reg, bits, ok := svePlainPredicate(string(d))
		if !ok || (i == 1 && (reg != (regs[0]+1)%16 || bits != width)) {
			return fmt.Errorf("arm64 PPEXT invalid predicate destination: %q", ins.Raw)
		}
		regs[i], width = reg, bits
	}
	pred, lanes := c.loadPN(pn), 128/width
	ty := fmt.Sprintf("<vscale x %d x i1>", lanes)
	name, ret := "pext", ty
	if len(dsts) == 2 {
		name, ret = "pext.x2", "{ "+ty+", "+ty+" }"
	}
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.%s.nxv%di1(%s %s, i32 %d)\n",
		result, ret, name, lanes, sveCountType, pred, part)
	for i, p := range regs[:len(dsts)] {
		value := "%" + result
		if len(dsts) == 2 {
			extract := c.newTmp()
			fmt.Fprintf(c.b, "  %%%s = extractvalue %s %%%s, %d\n", extract, ret, result, i)
			value = "%" + extract
		}
		c.storePIdx(p, c.sveI1VecToPred(value, lanes))
	}
	return nil
}

func (c *arm64Ctx) lowerSVECountMemory(name string, ins asm.Instr, isStore bool, width, pn int, suffix string) error {
	mode := "Z"
	address, tuple := ins.Args[0], ins.Args[2]
	intrinsic := "ld1"
	if isStore {
		mode = ""
		intrinsic = "st1"
		address, tuple = tuple, address
	}
	if strings.Contains(name, "NT") {
		intrinsic = strings.Replace(intrinsic, "1", "nt1", 1)
	}
	count := len(tuple.RegList)
	if pn < 8 || suffix != mode || tuple.Kind != asm.OpRegList || (count != 2 && count != 4) {
		return fmt.Errorf("arm64 %s expects PN8..PN15 and a tuple of two or four Z registers: %q", name, ins.Raw)
	}
	var regs [4]int
	for i, r := range tuple.RegList {
		reg, bits, ok := svePlainZ(string(r))
		if !ok || bits != width || (i == 0 && reg%count != 0) || (i != 0 && reg != regs[i-1]+1) {
			return fmt.Errorf("arm64 %s invalid aligned register tuple: %q", name, ins.Raw)
		}
		regs[i] = reg
	}
	if !sveStructureAddress(address, count, width) {
		return fmt.Errorf("arm64 %s invalid scalar address: %q", name, ins.Raw)
	}
	mem, err := c.sveEvalMemPtr(address, 16)
	if err != nil {
		return err
	}
	op := fmt.Sprintf("%s.pn.x%d", intrinsic, count)
	return c.sveMemoryTuple(op, regs[:count], width, sveCountType+" "+c.loadPN(pn), mem.ptr, isStore)
}
