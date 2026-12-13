package x86

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func (c *amd64Ctx) loadIntDestination(dst asm.Operand, ty asm.LLVMType) (string, func(string) error, error) {
	switch dst.Kind {
	case asm.OpReg:
		v, err := c.evalIntSized(dst, ty)
		if err != nil {
			return "", nil, err
		}
		return v, func(out string) error { return c.storeRegSized(dst.Reg, ty, out) }, nil
	case asm.OpMem, asm.OpSym:
		p, ptrType, err := c.resolveMemPtr(dst)
		if err != nil {
			return "", nil, err
		}
		v := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load %s, %s %s, align 1\n", v, ty, ptrType, p)
		return "%" + v, func(out string) error {
			fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, out, ptrType, p)
			return nil
		}, nil
	case asm.OpFP:
		v, err := c.evalIntSized(dst, ty)
		if err != nil {
			return "", nil, err
		}
		return v, func(out string) error {
			return c.storeFPResult(dst.FPOffset, ty, out)
		}, nil
	default:
		return "", nil, fmt.Errorf("expected register or memory destination, got %s", dst.String())
	}
}

type x86FlagSlot struct {
	slot string
	bit  uint
}

func (c *amd64Ctx) x86FlagSlots() []x86FlagSlot {
	flags := []x86FlagSlot{{c.flagsCFSlot, 0}, {c.flagsPFSlot, 2}}
	if c.flagsAFSlot != "" {
		flags = append(flags, x86FlagSlot{c.flagsAFSlot, 4})
	}
	flags = append(flags, x86FlagSlot{c.flagsZSlot, 6}, x86FlagSlot{c.flagsSltSlot, 7})
	if c.directionSlot != "" {
		flags = append(flags, x86FlagSlot{c.directionSlot, 10})
	}
	flags = append(flags, x86FlagSlot{c.flagsOFSlot, 11})
	if c.flagsIDSlot != "" {
		flags = append(flags, x86FlagSlot{c.flagsIDSlot, 21})
	}
	return flags
}

func (c *amd64Ctx) packX86Flags() string {
	em := asm.NewIREmitter(c.b, c.newTmp)
	// Architectural reserved bit 1 (0x002) and ring-3 user-mode IF bit 9 (0x200).
	packed := "514"
	for _, flag := range c.x86FlagSlots() {
		part := em.ZExt("i1", c.loadFlag(flag.slot), "i64")
		if flag.bit != 0 {
			part = em.Bin("shl", "i64", part, fmt.Sprintf("%d", flag.bit))
		}
		packed = em.Bin("or", "i64", packed, part)
	}
	return packed
}

func (c *amd64Ctx) unpackX86Flags(packed string, maxBit uint) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	for _, flag := range c.x86FlagSlots() {
		if flag.bit >= maxBit {
			continue
		}
		shifted := packed
		if flag.bit != 0 {
			shifted = em.Bin("lshr", "i64", packed, fmt.Sprintf("%d", flag.bit))
		}
		em.Store("i1", em.Trunc("i64", shifted, "i1"), flag.slot)
	}
}

func (c *amd64Ctx) truncI64(v string, ty asm.LLVMType) string {
	return asm.NewIREmitter(c.b, c.newTmp).Trunc("i64", v, string(ty))
}

var x86RegisterSaveOrder = [...]asm.Reg{asm.AX, asm.CX, asm.DX, asm.BX, asm.SP, asm.BP, asm.SI, asm.DI}

func (c *amd64Ctx) lower386RegisterSave(op asm.Op, ins asm.Instr) error {
	if c.goarch != "386" {
		return fmt.Errorf("amd64 %s requires GOARCH=386", op)
	}
	if len(ins.Args) != 0 {
		return fmt.Errorf("386 %s takes no operands: %q", op, ins.Raw)
	}
	ty, width, push, pop := asm.I32, 4, c.pushI32, c.popI32
	if op == "PUSHAW" || op == "POPAW" {
		ty, width, push, pop = asm.I16, 2, c.pushI16, c.popI16
	}
	if op == "PUSHAL" || op == "PUSHAW" {
		originalSP, err := c.loadReg(asm.SP)
		if err != nil {
			return err
		}
		for _, reg := range x86RegisterSaveOrder {
			value := originalSP
			if reg != asm.SP {
				value, err = c.loadReg(reg)
				if err != nil {
					return err
				}
			}
			if err := push(c.truncI64(value, ty)); err != nil {
				return err
			}
		}
		return nil
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	for i := len(x86RegisterSaveOrder) - 1; i >= 0; i-- {
		reg := x86RegisterSaveOrder[i]
		if reg == asm.SP {
			sp, err := c.loadReg(asm.SP)
			if err != nil {
				return err
			}
			if err := c.storeRegUnchecked(asm.SP, em.Bin("add", "i64", sp, fmt.Sprintf("%d", width))); err != nil {
				return err
			}
			continue
		}
		value, err := pop()
		if err != nil {
			return err
		}
		if err := c.storeRegSized(reg, ty, value); err != nil {
			return err
		}
	}
	return nil
}

func (c *amd64Ctx) lowerArith(op asm.Op, ins asm.Instr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "PUSHL", "PUSHQ":
		is32 := op == "PUSHL"
		if is32 && c.goarch != "386" {
			return true, false, fmt.Errorf("amd64 PUSHL requires GOARCH=386")
		}
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("amd64 %s expects src: %q", op, ins.Raw)
		}
		if segment := nativeSegmentName(ins.Args[0]); segment != "" {
			return true, false, c.lowerNativeSegmentPush(string(op), segment)
		}
		if is32 {
			v32, err := c.evalIntSized(ins.Args[0], asm.I32)
			if err != nil {
				return true, false, err
			}
			return true, false, c.pushI32(v32)
		}
		v, err := c.evalI64(ins.Args[0])
		if err != nil {
			return true, false, err
		}
		c.pushI64(v)
		return true, false, nil

	case "POPL", "POPQ":
		is32 := op == "POPL"
		if is32 && c.goarch != "386" {
			return true, false, fmt.Errorf("amd64 POPL requires GOARCH=386")
		}
		if len(ins.Args) != 1 {
			return true, false, fmt.Errorf("amd64 %s expects dst: %q", op, ins.Raw)
		}
		ty := asm.I64
		var v string
		if is32 {
			ty = asm.I32
			v, err = c.popI32()
			if err != nil {
				return true, false, err
			}
		} else {
			v = c.popI64()
		}
		switch ins.Args[0].Kind {
		case asm.OpReg:
			if is32 {
				return true, false, c.storeRegSized(ins.Args[0].Reg, asm.I32, v)
			}
			return true, false, c.storeReg(ins.Args[0].Reg, v)
		case asm.OpMem, asm.OpSym:
			p, ptrType, err := c.resolveMemPtr(ins.Args[0])
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  store %s %s, %s %s, align 1\n", ty, v, ptrType, p)
			return true, false, nil
		case asm.OpIdent:
			if is32 && isX86SystemOrSegIdent(ins.Args[0].Ident) {
				return true, false, fmt.Errorf("386: unsupported POPL into segment/system register %s: %q", ins.Args[0].Ident, ins.Raw)
			}
			return true, false, fmt.Errorf("amd64 %s expects reg/mem dst: %q", op, ins.Raw)
		default:
			return true, false, fmt.Errorf("amd64 %s expects reg/mem dst: %q", op, ins.Raw)
		}

	case "PUSHFL", "PUSHFQ":
		if op == "PUSHFL" && c.goarch != "386" {
			return true, false, fmt.Errorf("amd64 PUSHFL requires GOARCH=386")
		}
		if len(ins.Args) != 0 {
			return true, false, fmt.Errorf("amd64 %s takes no operands: %q", op, ins.Raw)
		}
		if op == "PUSHFL" {
			return true, false, c.pushI32(c.truncI64(c.packX86Flags(), asm.I32))
		}
		c.pushI64(c.packX86Flags())
		return true, false, nil

	case "POPFL", "POPFQ":
		if op == "POPFL" && c.goarch != "386" {
			return true, false, fmt.Errorf("amd64 POPFL requires GOARCH=386")
		}
		if len(ins.Args) != 0 {
			return true, false, fmt.Errorf("amd64 %s takes no operands: %q", op, ins.Raw)
		}
		if op == "POPFL" {
			flags32, err := c.popI32()
			if err != nil {
				return true, false, err
			}
			c.unpackX86Flags(em.ZExt("i32", flags32, "i64"), 32)
			return true, false, nil
		}
		c.unpackX86Flags(c.popI64(), 64)
		return true, false, nil

	case "PUSHAL", "PUSHAW", "POPAL", "POPAW":
		return true, false, c.lower386RegisterSave(op, ins)

	case "LFENCE", "MFENCE", "SFENCE", "PAUSE":
		if c.goarch == "386" {
			fmt.Fprintf(c.b, "  call void asm sideeffect %q, %q()\n", strings.ToLower(string(op)), "~{memory}")
		}
		return true, false, nil
	case "PREFETCHNTA":
		return true, false, nil
	case "EMMS":
		c.resetX87Tags(0)
		if c.usedX87 && c.useHardwareX87() {
			fmt.Fprintln(c.b, `  call void asm sideeffect "emms", "~{st},~{st(1)},~{st(2)},~{st(3)},~{st(4)},~{st(5)},~{st(6)},~{st(7)},~{fpsr}"()`)
		}
		return true, false, nil
	case "UNDEF":
		c.emitX86Trap()
		return true, true, nil
	case "RDTSC", "RDTSCP":
		if len(ins.Args) != 0 {
			return true, false, fmt.Errorf("%s %s takes no operands: %q", c.goarch, op, ins.Raw)
		}
		return true, false, c.lower386Timestamp(op == "RDTSCP")

	case asm.OpCPUID, asm.OpXGETBV:
		return true, false, c.lowerCPUIDOrXGETBV(op)

	case "MOVSB", "MOVSQ", "STOSQ":
		if c.repeatPrefix != "" || c.directionSlot != "" {
			return false, false, nil
		}
		return true, false, c.lowerSimpleStringStep(op)

	case "LEAQ", "LEAL":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects srcAddr, dstReg: %q", op, ins.Raw)
		}
		var addr string
		switch ins.Args[0].Kind {
		case asm.OpMem:
			addr, err = c.addrFromMem(ins.Args[0].Mem)
		case asm.OpFP, asm.OpFPAddr:
			addr, err = c.fpAddress(ins.Args[0].FPOffset)
		case asm.OpSym:
			var p string
			p, err = c.ptrFromSB(ins.Args[0].Sym)
			if err == nil {
				addr = em.PtrToInt(p, "i64")
			}
		default:
			return true, false, fmt.Errorf("amd64 %s unsupported src: %q", op, ins.Raw)
		}
		if err != nil {
			return true, false, err
		}
		if op == "LEAL" {
			addr = em.ZExt("i32", em.Trunc("i64", addr, "i32"), "i64")
		}
		return true, false, c.storeReg(ins.Args[1].Reg, addr)

	case "POPCNTL", "POPCNTQ":
		if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("amd64 %s expects src, dstReg: %q", op, ins.Raw)
		}
		if !isValidPopcntOperands(ins.Args[0], ins.Args[1].Reg) {
			return false, false, nil
		}
		return c.lowerScalarDeclarative(op, ins)

	case "SHLDW", "SHLDL", "SHLDQ", "SHRDW", "SHRDL", "SHRDQ":
		return true, false, c.lowerDoubleShift(op, ins)

	default:
		return c.lowerScalarDeclarative(op, ins)
	}
}

func isValidPopcntOperands(src asm.Operand, dst asm.Reg) bool {
	validFullReg := func(r asm.Reg) bool {
		if _, _, ok := amd64ByteAlias(r); ok || r == asm.FS || r == asm.GS {
			return false
		}
		_, ok := amd64FullRegBase(r)
		return ok
	}
	if !validFullReg(dst) {
		return false
	}
	switch src.Kind {
	case asm.OpReg:
		return validFullReg(src.Reg)
	case asm.OpMem, asm.OpFP:
		return true
	case asm.OpSym:
		return !strings.HasPrefix(strings.TrimSpace(src.Sym), "$")
	default:
		return false
	}
}

func (c *amd64Ctx) lowerCPUIDOrXGETBV(op asm.Op) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	ecx64, err := c.loadReg(asm.CX)
	if err != nil {
		return err
	}
	ecx32 := em.Trunc("i64", ecx64, "i32")
	var retTy, call string
	var regs []asm.Reg
	if op == asm.OpCPUID {
		eax64, err := c.loadReg(asm.AX)
		if err != nil {
			return err
		}
		eax32 := em.Trunc("i64", eax64, "i32")
		retTy = "{ i32, i32, i32, i32 }"
		regs = []asm.Reg{asm.AX, asm.BX, asm.CX, asm.DX}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect \"cpuid\", \"={ax},={bx},={cx},={dx},{ax},{cx},~{dirflag},~{fpsr},~{flags}\"(i32 %s, i32 %s)\n", t, retTy, eax32, ecx32)
		call = "%" + t
	} else {
		retTy = "{ i32, i32 }"
		regs = []asm.Reg{asm.AX, asm.DX}
		t := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect \"xgetbv\", \"={ax},={dx},{cx},~{dirflag},~{fpsr},~{flags}\"(i32 %s)\n", t, retTy, ecx32)
		call = "%" + t
	}
	for i, reg := range regs {
		part := em.ExtractValue(retTy, call, i)
		if err := c.storeReg(reg, em.ZExt("i32", part, "i64")); err != nil {
			return err
		}
	}
	return nil
}

func (c *amd64Ctx) lowerSimpleStringStep(op asm.Op) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	di, err := c.loadReg(asm.DI)
	if err != nil {
		return err
	}
	pd := c.ptrFromAddrI64(di)
	if op == "STOSQ" {
		ax, err := c.loadReg(asm.AX)
		if err != nil {
			return err
		}
		em.StoreAlign("i64", ax, pd, 1)
		return c.storeReg(asm.DI, em.Bin("add", "i64", di, "8"))
	}
	si, err := c.loadReg(asm.SI)
	if err != nil {
		return err
	}
	ty, step := "i64", "8"
	if op == "MOVSB" {
		ty, step = "i8", "1"
	}
	v := em.LoadAlign(ty, c.ptrFromAddrI64(si), 1)
	em.StoreAlign(ty, v, pd, 1)
	if err := c.storeReg(asm.SI, em.Bin("add", "i64", si, step)); err != nil {
		return err
	}
	return c.storeReg(asm.DI, em.Bin("add", "i64", di, step))
}

func (c *amd64Ctx) lowerDoubleShift(op asm.Op, ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[1].Kind != asm.OpReg {
		return fmt.Errorf("amd64 %s expects amt, srcReg, dst: %q", op, ins.Raw)
	}
	em := asm.NewIREmitter(c.b, c.newTmp)
	ty, width, mask := asm.I64, 64, int64(63)
	left := op == "SHLQ" || op == "SHLDQ"
	switch op {
	case "SHLW", "SHRW", "SHLDW", "SHRDW":
		ty, width, mask = asm.I16, 16, 31
		left = op == "SHLW" || op == "SHLDW"
	case "SHLL", "SHRL", "SHLDL", "SHRDL":
		ty, width, mask = asm.I32, 32, 31
		left = op == "SHLL" || op == "SHLDL"
	}
	src, err := c.evalIntSized(ins.Args[1], ty)
	if err != nil {
		return err
	}
	dst, storeDst, err := c.loadIntDestination(ins.Args[2], ty)
	if err != nil {
		return err
	}
	count64, immCount := "", int64(-1)
	switch ins.Args[0].Kind {
	case asm.OpImm:
		immCount = ins.Args[0].Imm & mask
		count64 = fmt.Sprintf("%d", immCount)
	case asm.OpReg:
		value, err := c.loadReg(ins.Args[0].Reg)
		if err != nil {
			return err
		}
		count64 = em.Bin("and", "i64", value, fmt.Sprintf("%d", mask))
	default:
		return fmt.Errorf("amd64 %s unsupported shift amount: %q", op, ins.Raw)
	}
	var outVal string
	if width == 16 {
		cnt16 := count64
		if immCount < 0 {
			cnt16 = em.Trunc("i64", count64, "i16")
		}
		rem := em.Bin("and", "i16", cnt16, "15")
		var fsh string
		if left {
			fsh = em.Call("i16", "@llvm.fshl.i16", fmt.Sprintf("i16 %s, i16 %s, i16 %s", dst, src, rem))
		} else {
			fsh = em.Call("i16", "@llvm.fshr.i16", fmt.Sprintf("i16 %s, i16 %s, i16 %s", src, dst, rem))
		}
		outVal = em.Select(em.ICmp("eq", "i16", cnt16, "16"), "i16", src, fsh)
	} else {
		count := count64
		if ty == asm.I32 {
			if immCount >= 0 {
				count = fmt.Sprintf("%d", immCount)
			} else {
				count = em.Trunc("i64", count64, "i32")
			}
		}
		inverse := em.Bin("and", string(ty), em.Bin("sub", string(ty), "0", count), fmt.Sprintf("%d", mask))
		zero := em.ICmp("eq", string(ty), count, "0")
		var dstPart, srcPart string
		if left {
			dstPart = em.Bin("shl", string(ty), dst, count)
			srcPart = em.Bin("lshr", string(ty), src, inverse)
		} else {
			dstPart = em.Bin("lshr", string(ty), dst, count)
			srcPart = em.Bin("shl", string(ty), src, inverse)
		}
		outVal = em.Select(zero, string(ty), dst, em.Bin("or", string(ty), dstPart, srcPart))
	}
	if err := storeDst(outVal); err != nil {
		return err
	}
	c.setDoubleShiftFlagsSized(ty, width, left, dst, outVal, count64, immCount)
	return nil
}

func (c *amd64Ctx) lower386Timestamp(serialized bool) error {
	em := asm.NewIREmitter(c.b, c.newTmp)
	asmOp, resultType, constraints := "rdtsc", "{ i32, i32 }", "={ax},={dx},~{dirflag},~{fpsr},~{flags},~{memory}"
	regs := []asm.Reg{asm.AX, asm.DX}
	if serialized {
		asmOp, resultType, constraints = "rdtscp", "{ i32, i32, i32 }", "={ax},={dx},={cx},~{dirflag},~{fpsr},~{flags},~{memory}"
		regs = append(regs, asm.CX)
	}
	call := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call %s asm sideeffect %q, %q()\n", call, resultType, asmOp, constraints)
	for i, reg := range regs {
		if err := c.storeRegSized(reg, asm.I32, em.ExtractValue(resultType, "%"+call, i)); err != nil {
			return err
		}
	}
	return nil
}
