package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerSVEPredicateMove(ins asm.Instr) error {
	if len(ins.Args) != 2 {
		return fmt.Errorf("arm64 ZPMOV expects one predicate and one Z register: %q", ins.Raw)
	}
	first, second := arm64OpText(ins.Args[0]), arm64OpText(ins.Args[1])
	p, bits, toVector := svePlainPredicate(first)
	vector := second
	if !toVector {
		var ok bool
		p, bits, ok = svePlainPredicate(second)
		if !ok {
			return fmt.Errorf("arm64 ZPMOV requires a predicate with a B/H/S/D arrangement: %q", ins.Raw)
		}
		vector = first
	}
	z, lane, ok := svePMOVVector(vector, bits)
	if !ok {
		return fmt.Errorf("arm64 ZPMOV requires a bare Z register for .B or a Z register with an in-range lane for .H/.S/.D: %q", ins.Raw)
	}

	lanes := 128 / bits
	ty := fmt.Sprintf("<vscale x %d x i%d>", lanes, bits)
	mask := fmt.Sprintf("<vscale x %d x i1>", lanes)
	result := c.newTmp()
	if toVector {
		pred := c.svePredToI1Vec(p, lanes)
		// Lane zero clears the rest of the register. Higher lanes merge
		// into the previous vector, including when the predicate is empty.
		if lane == 0 {
			fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.pmov.to.vector.lane.zeroing.nxv%di%d(%s %s)\n",
				result, ty, lanes, bits, mask, pred)
		} else {
			prev, err := c.sveLoadTypedZ(z, ty)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.pmov.to.vector.lane.merging.nxv%di%d(%s %s, %s %s, i32 %d)\n",
				result, ty, lanes, bits, ty, prev, mask, pred, lane)
		}
		return c.sveStoreTypedZ(z, ty, "%"+result)
	}
	vec, err := c.sveLoadTypedZ(z, ty)
	if err != nil {
		return err
	}
	if lane == 0 {
		fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.pmov.to.pred.lane.zero.nxv%di%d(%s %s)\n",
			result, mask, lanes, bits, ty, vec)
	} else {
		fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.pmov.to.pred.lane.nxv%di%d(%s %s, i32 %d)\n",
			result, mask, lanes, bits, ty, vec, lane)
	}
	c.storePIdx(p, c.sveI1VecToPred("%"+result, lanes))
	return nil
}

func svePMOVVector(reg string, bits int) (z, lane int, ok bool) {
	name, index, indexed := strings.Cut(strings.ToUpper(reg), "[")
	digits, prefixed := strings.CutPrefix(name, "Z")
	z, err := strconv.Atoi(digits)
	if !prefixed || err != nil || z < 0 || z > 31 || digits != strconv.Itoa(z) || indexed != (bits != 8) {
		return 0, 0, false
	}
	if !indexed {
		return z, 0, true
	}
	index, closed := strings.CutSuffix(index, "]")
	lane, err = strconv.Atoi(index)
	return z, lane, closed && err == nil && lane >= 0 && lane < bits/8
}
