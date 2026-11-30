package arm64

import (
	"fmt"
	"math/bits"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

const (
	sveFirstFault uint16 = iota
	sveNonFault
	sveReplicateQuad
	sveReplicateOcta
)

func (c *arm64Ctx) lowerSVESpecialLoad(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[2].Kind != asm.OpRegList || len(ins.Args[2].RegList) != 1 {
		return fmt.Errorf("arm64 %s expects an address, zeroing predicate and one Z register: %q", spec.Op, ins.Raw)
	}
	z, laneBits, ok := svePlainZ(string(ins.Args[2].RegList[0]))
	memBits, kind := int(spec.Width), spec.SubOp
	replicates := kind == sveReplicateQuad || kind == sveReplicateOcta
	if !ok || laneBits > 64 || laneBits < memBits || (spec.Signed && laneBits == memBits) || (replicates && laneBits != memBits) {
		return fmt.Errorf("arm64 %s invalid destination arrangement: %q", spec.Op, ins.Raw)
	}
	p, ok := sveMemoryPredicate(ins.Args[1], true)
	if !ok {
		return fmt.Errorf("arm64 %s expects P0.Z through P7.Z: %q", spec.Op, ins.Raw)
	}
	lanes := 128 / laneBits
	pred := fmt.Sprintf("<vscale x %d x i1> %s", lanes, c.svePredToI1Vec(p, lanes))
	loadTy := fmt.Sprintf("<vscale x %d x i%d>", lanes, memBits)
	loadSuffix := fmt.Sprintf("nxv%di%d", lanes, memBits)
	addr := ins.Args[0]
	var intrinsic, args string
	if kind == sveFirstFault && sveVectorAddress(addr) {
		var err error
		intrinsic, args, err = c.sveFirstFaultGather(addr, pred, lanes, laneBits, memBits)
		if err != nil {
			return fmt.Errorf("arm64 %s: %w: %q", spec.Op, err, ins.Raw)
		}
		// The vector-base intrinsic has a second overloaded type for the
		// vector of addresses. Its suffix follows the result's suffix.
		if intrinsic == "ldff1.gather.scalar.offset" {
			loadSuffix += fmt.Sprintf(".nxv%di%d", lanes, laneBits)
		}
	} else {
		if !sveSpecialScalarAddress(addr, kind, memBits) {
			return fmt.Errorf("arm64 %s invalid scalar address: %q", spec.Op, ins.Raw)
		}
		addr, err := c.sveEvalMemPtr(addr, int64(lanes*(memBits/8)))
		if err != nil {
			return err
		}
		intrinsic = [...]string{"ldff1", "ldnf1", "ld1rq", "ld1ro"}[kind]
		args = pred + ", ptr " + addr.ptr
	}
	raw := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.%s.%s(%s)\n", raw, loadTy, intrinsic, loadSuffix, args)
	value, ty := "%"+raw, loadTy
	if laneBits > memBits {
		ty = fmt.Sprintf("<vscale x %d x i%d>", lanes, laneBits)
		ext, op := c.newTmp(), "zext"
		if spec.Signed {
			op = "sext"
		}
		fmt.Fprintf(c.b, "  %%%s = %s %s %s to %s\n", ext, op, loadTy, value, ty)
		value = "%" + ext
	}
	return c.sveStoreTypedZ(z, ty, value)
}

func sveVectorAddress(addr asm.Operand) bool {
	if addr.Kind != asm.OpMem {
		return false
	}
	_, _, _, _, base := arm64ParseZRegMod(string(addr.Mem.Base))
	_, _, _, _, index := arm64ParseZRegMod(string(addr.Mem.Index))
	return base || index
}

func sveSpecialScalarAddress(addr asm.Operand, kind uint16, memBits int) bool {
	m := addr.Mem
	firstFault := kind == sveFirstFault
	// Unshifted (index)(base) pairs may be stored in source order by ParseMem.
	// The first-fault register encoding permits ZR as the zero index.
	base, index := m.Base, m.Index
	if firstFault && base == asm.ZR && m.Scale == 1 {
		base, index = index, base
	}
	if addr.Kind != asm.OpMem || m.Sym != "" || m.IndexExt != "" || m.Segment != "" ||
		m.GoTLSOffset || !sveScalarRegister(base, true) {
		return false
	}
	if index != "" {
		return kind != sveNonFault && m.Off == 0 && m.OffRaw == "" && m.Scale == int64(memBits/8) &&
			((firstFault && index == asm.ZR) || sveScalarRegister(index, m.Scale == 1)) &&
			!(sveStackRegister(base) && sveStackRegister(index))
	}
	switch kind {
	case sveFirstFault:
		return m.Off == 0 && m.OffRaw == ""
	case sveNonFault:
		vl, ok := sveParseVLMult(m.OffRaw)
		return m.Off == 0 && (m.OffRaw == "" || (ok && vl >= -8 && vl <= 7))
	default:
		block := int64(16)
		if kind == sveReplicateOcta {
			block = 32
		}
		return m.OffRaw == "" && m.Off%block == 0 && m.Off/block >= -8 && m.Off/block <= 7
	}
}

// First-fault gathers must update FFR and retain the architectural ordering
// of faults. Ordinary masked gathers do neither.
func (c *arm64Ctx) sveFirstFaultGather(addr asm.Operand, pred string, lanes, laneBits, memBits int) (string, string, error) {
	m := addr.Mem
	if m.Sym != "" || m.OffRaw != "" || m.Segment != "" || m.GoTLSOffset {
		return "", "", fmt.Errorf("invalid vector address")
	}
	mem, err := c.sveEvalMemPtr(addr, 0)
	if err != nil {
		return "", "", err
	}
	if (laneBits != 32 && laneBits != 64) || mem.zLaneBits != laneBits {
		return "", "", fmt.Errorf("vector address and result must have matching 32- or 64-bit elements")
	}
	ty := fmt.Sprintf("<vscale x %d x i%d>", lanes, laneBits)
	if mem.zIsVectorBase {
		scale := int64(memBits / 8)
		if mem.zExt != "" || mem.zShift != 0 || m.Off < 0 || m.Off%scale != 0 || m.Off/scale > 31 {
			return "", "", fmt.Errorf("invalid vector-base immediate")
		}
		base, err := c.sveLoadTypedZ(mem.zIdx, ty)
		return "ldff1.gather.scalar.offset", fmt.Sprintf("%s, %s %s, i64 %d", pred, ty, base, m.Off), err
	}

	base := m.Base
	if _, _, _, _, ok := arm64ParseZRegMod(string(base)); ok {
		base = m.Index
	}
	scaleShift := uint(bits.TrailingZeros(uint(memBits / 8)))
	if !sveScalarRegister(base, true) || m.Off != 0 ||
		(mem.zShift != 0 && mem.zShift != scaleShift) {
		return "", "", fmt.Errorf("invalid scalar base or vector index scale")
	}
	switch mem.zExt {
	case "":
		if laneBits != 64 {
			return "", "", fmt.Errorf("32-bit vector indices require SXTW or UXTW")
		}
	case asm.ExtendSXTW, asm.ExtendUXTW:
	default:
		return "", "", fmt.Errorf("invalid vector index extension")
	}
	index, err := c.sveLoadTypedZ(mem.zIdx, ty)
	if err != nil {
		return "", "", err
	}
	intrinsic := "ldff1.gather"
	if mem.zExt != "" {
		intrinsic += "." + strings.ToLower(string(mem.zExt))
		if laneBits == 64 {
			narrow, indexTy := c.newTmp(), "<vscale x 2 x i32>"
			fmt.Fprintf(c.b, "  %%%s = trunc %s %s to %s\n", narrow, ty, index, indexTy)
			index, ty = "%"+narrow, indexTy
		}
	}
	if mem.zShift != 0 {
		intrinsic += ".index"
	}
	ptr := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = inttoptr i64 %s to ptr\n", ptr, mem.baseAddr)
	return intrinsic, fmt.Sprintf("%s, ptr %%%s, %s %s", pred, ptr, ty, index), nil
}
