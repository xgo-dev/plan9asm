package arm64

import (
	"fmt"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// In the Plan 9 (Xm)(Zn.D) operand, Xm contains an unscaled byte offset.
// The low doubleword of each quadword of Zn contains the base address.
func (c *arm64Ctx) lowerSVEQuadMemory(spec asm.OpSpec, ins asm.Instr) error {
	if len(ins.Args) != 3 {
		return fmt.Errorf("arm64 %s expects an address, predicate and one Z.Q register: %q", spec.Op, ins.Raw)
	}
	isStore := spec.Effect == asm.EffectReadOnly
	addr, dst := ins.Args[0], ins.Args[2]
	if isStore {
		addr, dst = dst, addr
	}
	if dst.Kind != asm.OpRegList || len(dst.RegList) != 1 {
		return fmt.Errorf("arm64 %s expects one Z.Q register: %q", spec.Op, ins.Raw)
	}
	data, width, ok := svePlainZ(string(dst.RegList[0]))
	if !ok || width != 128 {
		return fmt.Errorf("arm64 %s expects one Z.Q register: %q", spec.Op, ins.Raw)
	}
	p, ok := sveMemoryPredicate(ins.Args[1], !isStore)
	if !ok {
		return fmt.Errorf("arm64 %s has invalid governing predicate: %q", spec.Op, ins.Raw)
	}

	mem := addr.Mem
	base, width, ok := svePlainZ(string(mem.Index))
	if addr.Kind != asm.OpMem || !ok || width != 64 ||
		(mem.Base != asm.ZR && !sveScalarRegister(mem.Base, false)) ||
		mem.Scale != 1 || mem.Off != 0 || mem.OffRaw != "" ||
		mem.IndexExt != "" || mem.Sym != "" || mem.Segment != "" || mem.GoTLSOffset {
		return fmt.Errorf("arm64 %s expects an unscaled (Xm)(Zn.D) address: %q", spec.Op, ins.Raw)
	}

	const ty = "<vscale x 2 x i64>"
	addresses, err := c.sveLoadTypedZ(base, ty)
	if err != nil {
		return err
	}
	offset, err := c.loadReg(mem.Base)
	if err != nil {
		return err
	}
	mask := c.svePredToI1Vec(p, 1)
	args := fmt.Sprintf("<vscale x 1 x i1> %s, %s %s, i64 %s", mask, ty, addresses, offset)
	if isStore {
		value, err := c.sveLoadTypedZ(data, ty)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.b, "  call void @llvm.aarch64.sve.st1q.scatter.scalar.offset.nxv2i64.nxv2i64(%s %s, %s)\n",
			ty, value, args)
		return nil
	}
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s @llvm.aarch64.sve.ld1q.gather.scalar.offset.nxv2i64.nxv2i64(%s)\n",
		result, ty, args)
	return c.sveStoreTypedZ(data, ty, "%"+result)
}
