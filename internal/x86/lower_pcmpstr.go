package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func x86PackedString(op asm.Op) (explicit, mask, ok bool) {
	switch strings.TrimPrefix(string(op), "V") {
	case "PCMPESTRI":
		return true, false, true
	case "PCMPESTRM":
		return true, true, true
	case "PCMPISTRI":
		return false, false, true
	case "PCMPISTRM":
		return false, true, true
	default:
		return false, false, false
	}
}

func (c *amd64Ctx) lowerX86PackedString(op asm.Op, ins asm.Instr) error {
	explicit, mask, _ := x86PackedString(op)
	if strings.Contains(string(ins.Op), ".") {
		return fmt.Errorf("amd64 %s does not accept EVEX suffixes: %q", op, ins.Raw)
	}
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[0].ImmRaw != "" ||
		ins.Args[0].Imm < -128 || ins.Args[0].Imm > 255 || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects an imm8, an XMM or memory source, and an XMM source: %q", op, ins.Raw)
	}
	maxReg := 15
	if c.goarch == "386" {
		maxReg = 7
	}
	for _, operand := range ins.Args[1:] {
		if operand.Kind == asm.OpReg {
			idx, ok := amd64ParseXReg(operand.Reg)
			if !ok || idx > maxReg {
				return fmt.Errorf("amd64 %s: XMM register unavailable in this encoding: %s", op, operand.Reg)
			}
		}
	}
	a, err := c.loadX(ins.Args[2].Reg)
	if err != nil {
		return err
	}
	var b string
	if isX86MemOp(ins.Args[1]) {
		p, ptrType, err := c.resolveMemPtr(ins.Args[1])
		if err != nil {
			return err
		}
		b = "%" + c.newTmp()
		fmt.Fprintf(c.b, "  %s = load <16 x i8>, %s %s, align 1\n", b, ptrType, p)
	} else {
		b, err = c.loadXVecOperand(ins.Args[1])
		if err != nil {
			return err
		}
	}

	imm := uint8(ins.Args[0].Imm)
	lanes, elem := 16, "i8"
	if imm&1 != 0 {
		lanes, elem = 8, "i16"
	}
	vec := fmt.Sprintf("<%d x %s>", lanes, elem)
	pred := fmt.Sprintf("<%d x i1>", lanes)
	packed := fmt.Sprintf("i%d", lanes)
	emit := func(format string, args ...any) string {
		result := "%" + c.newTmp()
		fmt.Fprintf(c.b, "  %s = ", result)
		fmt.Fprintf(c.b, format, args...)
		c.b.WriteByte('\n')
		return result
	}
	if lanes == 8 {
		a = emit("bitcast <16 x i8> %s to %s", a, vec)
		b = emit("bitcast <16 x i8> %s to %s", b, vec)
	}
	toBits := func(v string) string {
		bits := emit("bitcast %s %s to %s", pred, v, packed)
		return emit("zext %s %s to i32", packed, bits)
	}
	length := func(v string, reg asm.Reg) (string, error) {
		if !explicit {
			zero := toBits(emit("icmp eq %s %s, zeroinitializer", vec, v))
			// The sentinel yields the full capacity when no terminator is found.
			zero = emit("or i32 %s, %d", zero, 1<<lanes)
			return emit("call i32 @llvm.cttz.i32(i32 %s, i1 true)", zero), nil
		}
		reg64, err := c.loadReg(reg)
		if err != nil {
			return "", err
		}
		n := emit("trunc i64 %s to i32", reg64)
		neg := emit("sub i32 0, %s", n)
		isNeg := emit("icmp slt i32 %s, 0", n)
		abs := emit("select i1 %s, i32 %s, i32 %s", isNeg, neg, n)
		// Compare unsigned so abs(INT_MIN) also saturates.
		wide := emit("icmp ugt i32 %s, %d", abs, lanes)
		return emit("select i1 %s, i32 %d, i32 %s", wide, lanes, abs), nil
	}
	la, err := length(a, asm.AX)
	if err != nil {
		return err
	}
	lb, err := length(b, asm.DX)
	if err != nil {
		return err
	}
	lowBits := func(length string) string {
		hi := emit("shl i32 1, %s", length)
		return emit("sub i32 %s, 1", hi)
	}
	validA, validB := lowBits(la), lowBits(lb)
	all := 1<<lanes - 1

	shuffle := func(v string, index func(int) int) string {
		mask := make([]string, lanes)
		for i := range mask {
			mask[i] = fmt.Sprintf("i32 %d", index(i))
		}
		return emit("shufflevector %s %s, %s zeroinitializer, <%d x i32> <%s>",
			vec, v, vec, lanes, strings.Join(mask, ", "))
	}
	var bits string
	mode := (imm >> 2) & 3
	if mode == 2 {
		// Equal each treats two invalid elements as equal.
		eq := toBits(emit("icmp eq %s %s, %s", vec, a, b))
		both := emit("and i32 %s, %s", validA, validB)
		eq = emit("and i32 %s, %s", eq, both)
		either := emit("or i32 %s, %s", validA, validB)
		neither := emit("xor i32 %s, %d", either, all)
		bits = emit("or i32 %s, %s", eq, neither)
	} else {
		bits = "0"
		sign := "u"
		if imm&2 != 0 {
			sign = "s"
		}
		for j := 0; j < lanes; j++ {
			var match string
			switch mode {
			case 0, 1:
				splat := shuffle(b, func(int) int { return j })
				var have string
				if mode == 0 {
					eq := toBits(emit("icmp eq %s %s, %s", vec, a, splat))
					have = emit("and i32 %s, %s", eq, validA)
				} else {
					lo := toBits(emit("icmp %sle %s %s, %s", sign, vec, a, splat))
					hi := toBits(emit("icmp %sge %s %s, %s", sign, vec, a, splat))
					hi = emit("and i32 %s, %s", hi, validA)
					hi = emit("lshr i32 %s, 1", hi)
					pairs := emit("and i32 %s, %s", lo, hi)
					have = emit("and i32 %s, %d", pairs, all&0x5555)
				}
				match = emit("icmp ne i32 %s, 0", have)
			case 3:
				// Equal ordered ignores comparisons beyond the physical vector,
				// but an invalid B element inside the vector cannot match valid A.
				window := shuffle(b, func(i int) int {
					if j+i >= lanes {
						return lanes
					}
					return j + i
				})
				eq := toBits(emit("icmp eq %s %s, %s", vec, a, window))
				bWindow := emit("lshr i32 %s, %d", validB, j)
				have := emit("and i32 %s, %s", eq, bWindow)
				need := emit("and i32 %s, %d", validA, (1<<(lanes-j))-1)
				have = emit("and i32 %s, %s", have, need)
				match = emit("icmp eq i32 %s, %s", have, need)
			}
			bit := emit("select i1 %s, i32 %d, i32 0", match, 1<<j)
			bits = emit("or i32 %s, %s", bits, bit)
		}
		if mode != 3 {
			bits = emit("and i32 %s, %s", bits, validB)
		}
	}
	switch (imm >> 4) & 3 {
	case 1:
		bits = emit("xor i32 %s, %d", bits, all)
	case 3:
		bits = emit("xor i32 %s, %s", bits, validB)
	}

	cf := emit("icmp ne i32 %s, 0", bits)
	zf := emit("icmp ult i32 %s, %d", lb, lanes)
	sf := emit("icmp ult i32 %s, %d", la, lanes)
	of := emit("trunc i32 %s to i1", bits)
	fmt.Fprintf(c.b, "  store i1 %s, ptr %s\n", cf, c.flagsCFSlot)
	fmt.Fprintf(c.b, "  store i1 %s, ptr %s\n", zf, c.flagsZSlot)
	fmt.Fprintf(c.b, "  store i1 %s, ptr %s\n", sf, c.flagsSltSlot)
	fmt.Fprintf(c.b, "  store i1 %s, ptr %s\n", of, c.flagsOFSlot)
	fmt.Fprintf(c.b, "  store i1 false, ptr %s\n", c.flagsPFSlot)
	c.clearAuxCarryFlag()

	if mask {
		var result string
		if imm&0x40 == 0 {
			wide := emit("zext i32 %s to i128", bits)
			result = emit("bitcast i128 %s to <16 x i8>", wide)
		} else {
			narrow := emit("trunc i32 %s to %s", bits, packed)
			unit := emit("bitcast %s %s to %s", packed, narrow, pred)
			result = emit("sext %s %s to %s", pred, unit, vec)
			if lanes == 8 {
				result = emit("bitcast %s %s to <16 x i8>", vec, result)
			}
		}
		return c.storeX(asm.Reg("X0"), result)
	}
	var index string
	if imm&0x40 == 0 {
		nonzero := emit("or i32 %s, %d", bits, 1<<lanes)
		index = emit("call i32 @llvm.cttz.i32(i32 %s, i1 true)", nonzero)
	} else {
		leading := emit("call i32 @llvm.ctlz.i32(i32 %s, i1 false)", bits)
		highest := emit("sub i32 31, %s", leading)
		index = emit("select i1 %s, i32 %s, i32 %d", cf, highest, lanes)
	}
	return c.storeReg(asm.CX, emit("zext i32 %s to i64", index))
}
