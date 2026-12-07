package arm64

import (
	"fmt"
	"strconv"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *arm64Ctx) lowerSVEAddress(ins asm.Instr) error {
	if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpMem {
		return fmt.Errorf("arm64 ZADR expects (index)(base), Zd: %q", ins.Raw)
	}
	addr := ins.Args[0].Mem
	index, indexBits, indexOK := svePlainZ(string(addr.Index))
	base, baseBits, baseOK := svePlainZ(string(addr.Base))
	dst, bits, dstOK := svePlainZ(arm64OpText(ins.Args[1]))
	if !indexOK || !baseOK || !dstOK || (bits != 32 && bits != 64) || indexBits != bits || baseBits != bits ||
		addr.Off != 0 || addr.OffRaw != "" || addr.Sym != "" || addr.Segment != "" || addr.GoTLSOffset {
		return fmt.Errorf("arm64 ZADR expects matching .S or .D vector registers and no displacement: %q", ins.Raw)
	}
	shift, ok := sveScaleToShift(addr.Scale)
	if !ok || shift > 3 {
		return fmt.Errorf("arm64 ZADR index shift must be 0 through 3: %q", ins.Raw)
	}
	var extend string
	switch addr.IndexExt {
	case "":
	case asm.ExtendSXTW:
		extend = "sext"
	case asm.ExtendUXTW:
		extend = "zext"
	default:
		return fmt.Errorf("arm64 ZADR index extension must be SXTW or UXTW: %q", ins.Raw)
	}
	if extend != "" && bits != 64 {
		return fmt.Errorf("arm64 ZADR index extension requires .D registers: %q", ins.Raw)
	}
	lanes := 128 / bits
	elem := fmt.Sprintf("i%d", bits)
	ty := fmt.Sprintf("<vscale x %d x %s>", lanes, elem)
	b, err := c.sveLoadTypedZ(base, ty)
	if err != nil {
		return err
	}
	i, err := c.sveLoadTypedZ(index, ty)
	if err != nil {
		return err
	}
	if extend != "" {
		low, extended := c.newTmp(), c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = trunc %s %s to <vscale x 2 x i32>\n", low, ty, i)
		fmt.Fprintf(c.b, "  %%%s = %s <vscale x 2 x i32> %%%s to %s\n", extended, extend, low, ty)
		i = "%" + extended
	}
	if shift != 0 {
		count := c.sveSplatVal(lanes, elem, strconv.Itoa(int(shift)))
		scaled := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = shl %s %s, %s\n", scaled, ty, i, count)
		i = "%" + scaled
	}
	result := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = add %s %s, %s\n", result, ty, b, i)
	return c.sveStoreTypedZ(dst, ty, "%"+result)
}
