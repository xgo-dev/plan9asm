package x86

import (
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) call386Stack(fptr string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	args, err := c.appendStackCallArgs(nil, "i32")
	if err != nil {
		return err
	}
	argList := strings.Join(args, ", ")
	// Capture both result registers when a wide result or DX is observable.
	if _, usesDX := c.regSlot[asm.DX]; usesDX {
		return c.store386WideResult(em.Call("i64", fptr, argList))
	}
	return c.storeRegSized(asm.AX, asm.I32, em.Call("i32", fptr, argList))
}

func (c *amd64Ctx) store386WideResult(result string) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	if _, usesDX := c.regSlot[asm.DX]; usesDX {
		if err := c.storeReg(asm.DX, em.Bin("lshr", "i64", result, "32")); err != nil {
			return err
		}
	}
	return c.storeRegSized(asm.AX, asm.I32, em.Trunc("i64", result, "i32"))
}

func (c *amd64Ctx) load386WideResult(ax string) (string, error) {
	dx, err := c.loadReg(asm.DX)
	if err != nil {
		return "", err
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.Bin("or", "i64", em.Bin("shl", "i64", dx, "32"), em.Bin("and", "i64", ax, "4294967295")), nil
}
