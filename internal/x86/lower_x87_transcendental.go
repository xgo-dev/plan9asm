package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) lowerX87Transcendental(op asm.Op, spec x87TranscendentalSpec, ins asm.Instr) error {
	if len(ins.Args) != 0 {
		return fmt.Errorf("%s %s takes no operands: %q", c.goarch, op, ins.Raw)
	}
	if !c.useHardwareX87() || c.targetTriple != "" && !c.isX86TargetTriple() {
		return fmt.Errorf("%s: unsupported instruction %s without native x87 hardware lowering", c.goarch, op)
	}
	name := strings.ToLower(string(op))
	top := c.loadX87Value(0)
	if spec.conditionalPush {
		return c.lowerX87TranscendentalPush(name, top)
	}
	values := []x87Value{top}
	if spec.pop {
		values = append(values, c.loadX87Value(1))
	}
	out, _, status := c.evaluateX87Native(name, values, 1, 1)
	c.mergeX87ArithStatus(status)
	if spec.writesC2 {
		c.projectX87Status(status, 0x0400)
	}
	if spec.pop {
		c.storeX87Value(1, out)
		c.popX87Value()
	} else {
		c.storeX87Value(0, out)
	}
	return nil
}

func (c *amd64Ctx) lowerX87TranscendentalPush(name string, top x87Value) error {
	outPush, outTop := c.x87ValueScratch[0], c.x87ValueScratch[1]
	in := c.x87ValueScratch[2]
	fmt.Fprintf(c.b, "  store %s %s, ptr %s\n", x87ValueType, top, in)
	fmt.Fprintln(c.b, `  call void asm sideeffect "fnclex", "~{fpsr}"()`)
	// Detect the hardware stack effect from TOP. The condition codes on
	// exceptional inputs need not describe the actual push, and pending
	// condition codes in the scratch stack are unrelated to the source.
	before := c.x87ScalarScratch
	c.emitX87NativeAsm("fldt $4; fnstsw $3; "+name+
		"; fnstsw %ax; movw %ax, $2; xorw $3, %ax; testw $$14336, %ax; jz 1f; fstpt $0; 1: fstpt $1",
		[]x87NativeOperand{{outPush, x87ValueType}, {outTop, x87ValueType}, {c.x87NativeStatus, "i16"}, {before, "i16"}},
		[]x87NativeOperand{{in, x87ValueType}}, "~{ax}", "~{flags}")
	status := c.x87IR("load i16, ptr %s", c.x87NativeStatus)
	c.mergeX87ArithStatus(status)
	c.projectX87Status(status, 0x0400)
	c.storeX87Value(0, x87Value(c.x87IR("load %s, ptr %s", x87ValueType, outTop)))
	changed := c.x87IR("xor i16 %s, %s", status, c.x87IR("load i16, ptr %s", before))
	didPush := c.x87IR("icmp ne i16 %s, 0", c.x87IR("and i16 %s, 14336", changed))
	push, done := c.newTmp(), c.newTmp()
	fmt.Fprintf(c.b, "  br i1 %s, label %%%s, label %%%s\n%s:\n", didPush, push, done, push)
	if err := c.pushX87Value(x87Value(c.x87IR("load %s, ptr %s", x87ValueType, outPush))); err != nil {
		return err
	}
	fmt.Fprintf(c.b, "  br label %%%s\n%s:\n", done, done)
	return nil
}
