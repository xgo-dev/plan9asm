package arm64

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func arm64ParseVRegLane(r asm.Reg) (kind byte, lane int, ok bool) {
	s := strings.ToUpper(strings.TrimSpace(string(r)))
	dot := strings.IndexByte(s, '.')
	if dot < 0 || dot+1 >= len(s) {
		return 0, 0, false
	}
	rest := s[dot+1:]
	if len(rest) < 4 || rest[1] != '[' || rest[len(rest)-1] != ']' {
		return 0, 0, false
	}
	k := rest[0]
	n, err := strconv.Atoi(rest[2 : len(rest)-1])
	if err != nil {
		return 0, 0, false
	}
	max := map[byte]int{'B': 16, 'H': 8, 'S': 4, 'D': 2}[k]
	if max == 0 || n < 0 || n >= max {
		return 0, 0, false
	}
	return k, n, true
}

func arm64LaneGeom(k byte) (elemBytes int64, elemTy, vecTy string) {
	switch k {
	case 'D':
		return 8, "i64", "<2 x i64>"
	case 'S':
		return 4, "i32", "<4 x i32>"
	case 'H':
		return 2, "i16", "<8 x i16>"
	default:
		return 1, "i8", "<16 x i8>"
	}
}

func (c *arm64Ctx) emitVInsertLane(em asm.IREmitter, v string, k byte, lane int, elemVal string) string {
	_, elemTy, vecTy := arm64LaneGeom(k)
	cur := v
	if vecTy != "<16 x i8>" {
		cur = em.Bitcast("<16 x i8>", v, vecTy)
	}
	cur = em.InsertElem(vecTy, cur, elemTy, elemVal, "i32", fmt.Sprintf("%d", lane))
	if vecTy != "<16 x i8>" {
		cur = em.Bitcast(vecTy, cur, "<16 x i8>")
	}
	return cur
}

func (c *arm64Ctx) emitVExtractLane(em asm.IREmitter, v string, k byte, lane int) (string, string) {
	_, elemTy, vecTy := arm64LaneGeom(k)
	cur := v
	if vecTy != "<16 x i8>" {
		cur = em.Bitcast("<16 x i8>", v, vecTy)
	}
	return em.ExtractElem(vecTy, cur, "i32", fmt.Sprintf("%d", lane)), elemTy
}

// Vector/NEON lowering. Models V0..V31 as <16 x i8>.
func (c *arm64Ctx) lowerVec(op asm.Op, postInc bool, ins asm.Instr) (ok bool, terminated bool, err error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	switch op {
	case "FMOVQ":
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 FMOVQ expects 2 operands: %q", ins.Raw)
		}
		src, dst := ins.Args[0], ins.Args[1]
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		switch {
		case (src.Kind == asm.OpMem || src.Kind == asm.OpSym) && dst.Kind == asm.OpReg:
			if _, ok := arm64ParseFReg(dst.Reg); !ok {
				return true, false, fmt.Errorf("arm64 FMOVQ expects an F register destination: %q", ins.Raw)
			}
			ptr, base, inc, update, err := c.arm64VectorMemoryPointer(src, preInc, postInc)
			if err != nil {
				return true, false, err
			}
			if err := c.storeVReg(dst.Reg, em.LoadAlign("<16 x i8>", ptr, 1)); err != nil {
				return true, false, err
			}
			if update {
				return true, false, c.updatePostInc(base, inc)
			}
			return true, false, nil
		case src.Kind == asm.OpReg && (dst.Kind == asm.OpMem || dst.Kind == asm.OpSym):
			if _, ok := arm64ParseFReg(src.Reg); !ok {
				return true, false, fmt.Errorf("arm64 FMOVQ expects an F register source: %q", ins.Raw)
			}
			value, err := c.loadVReg(src.Reg)
			if err != nil {
				return true, false, err
			}
			ptr, base, inc, update, err := c.arm64VectorMemoryPointer(dst, preInc, postInc)
			if err != nil {
				return true, false, err
			}
			fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %s, align 1\n", value, ptr)
			if update {
				return true, false, c.updatePostInc(base, inc)
			}
			return true, false, nil
		case src.Kind == asm.OpFP && dst.Kind == asm.OpReg:
			if _, ok := arm64ParseFReg(dst.Reg); !ok {
				return true, false, fmt.Errorf("arm64 FMOVQ expects an F register destination: %q", ins.Raw)
			}
			lo, err := c.eval64(src, false)
			if err != nil {
				return true, false, err
			}
			hi := "0"
			if _, ok := c.fpParams[src.FPOffset+8]; ok {
				if hi, err = c.eval64(asm.Operand{Kind: asm.OpFP, FPOffset: src.FPOffset + 8}, false); err != nil {
					return true, false, err
				}
			}
			v1 := em.InsertElem("<2 x i64>", em.InsertElem("<2 x i64>", "undef", "i64", lo, "i32", "0"), "i64", hi, "i32", "1")
			return true, false, c.storeVReg(dst.Reg, em.Bitcast("<2 x i64>", v1, "<16 x i8>"))
		case src.Kind == asm.OpReg && dst.Kind == asm.OpFP:
			if _, ok := arm64ParseFReg(src.Reg); !ok {
				return true, false, fmt.Errorf("arm64 FMOVQ expects an F register source: %q", ins.Raw)
			}
			value, err := c.loadVReg(src.Reg)
			if err != nil {
				return true, false, err
			}
			bc := em.Bitcast("<16 x i8>", value, "<2 x i64>")
			if err := c.storeFPResult64(dst.FPOffset, em.ExtractElem("<2 x i64>", bc, "i32", "0")); err != nil {
				return true, false, err
			}
			if _, ok := c.fpResAllocaOff[dst.FPOffset+8]; ok {
				return true, false, c.storeFPResult64(dst.FPOffset+8, em.ExtractElem("<2 x i64>", bc, "i32", "1"))
			}
			return true, false, nil
		default:
			return true, false, fmt.Errorf("arm64 FMOVQ expects memory and F register operands: %q", ins.Raw)
		}

	case "FSTPQ", "FLDPQ":
		isLoad := op == "FLDPQ"
		if len(ins.Args) != 2 {
			return true, false, fmt.Errorf("arm64 %s expects mem and FP register pair: %q", op, ins.Raw)
		}
		pairArg, memArg := ins.Args[0], ins.Args[1]
		if isLoad {
			memArg, pairArg = pairArg, memArg
		}
		if pairArg.Kind != asm.OpRegList || len(pairArg.RegList) != 2 || (memArg.Kind != asm.OpMem && memArg.Kind != asm.OpSym) {
			return true, false, fmt.Errorf("arm64 %s expects FP register pair and mem: %q", op, ins.Raw)
		}
		preInc := strings.Contains(strings.ToUpper(string(ins.Op)), ".W")
		var ptr string
		var base asm.Reg
		var inc int64
		var update bool
		if isLoad {
			ptr, base, inc, update, err = c.arm64PairPtr(memArg, preInc, postInc)
		} else {
			for _, f := range pairArg.RegList {
				if _, ok := arm64ParseFReg(f); !ok {
					return true, false, fmt.Errorf("arm64 FSTPQ expects FP register pair: %q", ins.Raw)
				}
			}
			ptr, base, inc, update, err = c.arm64VectorMemoryPointer(memArg, preInc, postInc)
		}
		if err != nil {
			return true, false, err
		}
		for i, f := range pairArg.RegList {
			p := ptr
			if i != 0 {
				p = em.GEP("i8", ptr, "i64", "16")
			}
			if isLoad {
				idx, ok := arm64ParseFReg(f)
				if !ok {
					return true, false, fmt.Errorf("arm64 FLDPQ expects FP register pair: %q", ins.Raw)
				}
				if err := c.storeVReg(asm.Reg(fmt.Sprintf("V%d", idx)), em.LoadAlign("<16 x i8>", p, 1)); err != nil {
					return true, false, err
				}
			} else {
				val, err := c.loadVReg(f)
				if err != nil {
					return true, false, err
				}
				fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %s, align 1\n", val, p)
			}
		}
		if update {
			return true, false, c.updatePostInc(base, inc)
		}
		return true, false, nil

	case "VMOVI":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpImm || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 VMOVI expects $imm, Vreg.B8/B16/H4/H8/S2/S4/D1/D2: %q", ins.Raw)
		}
		imm, dst := ins.Args[0].Imm, strings.ToUpper(string(ins.Args[1].Reg))
		switch {
		case strings.Contains(dst, ".B8"), strings.Contains(dst, ".B16"):
			if imm < 0 || imm > 255 {
				return true, false, fmt.Errorf("arm64 VMOVI byte immediate out of range: %q", ins.Raw)
			}
			active := 16
			if strings.Contains(dst, ".B8") {
				active = 8
			}
			elems := make([]string, 16)
			for i := range elems {
				if i < active {
					elems[i] = fmt.Sprintf("i8 %d", imm)
				} else {
					elems[i] = "i8 0"
				}
			}
			return true, false, c.storeVReg(ins.Args[1].Reg, "<"+strings.Join(elems, ", ")+">")
		case strings.Contains(dst, ".H4"), strings.Contains(dst, ".H8"),
			strings.Contains(dst, ".S2"), strings.Contains(dst, ".S4"),
			strings.Contains(dst, ".D1"), strings.Contains(dst, ".D2"):
			sh := parseNEONShape(ins.Args[1].Reg, false)
			return true, false, c.storeVShape(ins.Args[1].Reg, arm64IntSplat(sh.lanes, sh.elemBits, imm), sh)
		case !strings.Contains(dst, "."):
			if _, ok := arm64ParseVReg(ins.Args[1].Reg); ok {
				return true, false, c.storeVShape(ins.Args[1].Reg, arm64IntSplat(1, 64, imm), neonShape{lanes: 1, elemBits: 64, half64: true})
			}
		}
		return true, false, fmt.Errorf("arm64 VMOVI unsupported vector arrangement: %q", ins.Raw)

	case "AESE", "AESD", "AESMC", "AESIMC",
		"SHA1C", "SHA1H", "SHA1M", "SHA1P", "SHA1SU0", "SHA1SU1",
		"SHA256H", "SHA256H2", "SHA256SU0", "SHA256SU1", "SHA512H", "SHA512H2", "SHA512SU0", "SHA512SU1",
		"VEOR3", "VBCAX", "VRAX1", "VXAR", "VPMULL", "VPMULL2":
		return true, false, c.lowerCrypto(op, ins)
	case "VSHL", "VSRI", "VUSHR", "VEXT", "VDUP":
		return true, false, c.lowerVecImmediate(op, ins)

	case "VMOV":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 VMOV expects reg, reg: %q", ins.Raw)
		}
		src, dst := ins.Args[0].Reg, ins.Args[1].Reg
		if _, ok := arm64ParseVReg(dst); ok {
			if _, ok2 := arm64ParseVReg(src); ok2 {
				v, err := c.loadVReg(src)
				if err != nil {
					return true, false, err
				}
				return true, false, c.storeVReg(dst, v)
			}
			rv, err := c.loadReg(src)
			if err != nil {
				return true, false, err
			}
			if k, lane, laneOK := arm64ParseVRegLane(dst); laneOK {
				v, err := c.loadVReg(dst)
				if err != nil {
					return true, false, err
				}
				_, elemTy, _ := arm64LaneGeom(k)
				val := rv
				if elemTy != "i64" {
					val = em.Trunc("i64", rv, elemTy)
				}
				return true, false, c.storeVReg(dst, c.emitVInsertLane(em, v, k, lane, val))
			}
			if strings.Contains(strings.ToUpper(string(dst)), ".S4") {
				v, err := c.broadcastI32ToV16(em.Trunc("i64", rv, "i32"))
				if err != nil {
					return true, false, err
				}
				return true, false, c.storeVReg(dst, v)
			}
			v, err := c.broadcastI8ToV16(em.Trunc("i64", rv, "i8"))
			if err != nil {
				return true, false, err
			}
			return true, false, c.storeVReg(dst, v)
		}
		if _, ok := arm64ParseVReg(src); ok {
			v, err := c.loadVReg(src)
			if err != nil {
				return true, false, err
			}
			if k, lane, laneOK := arm64ParseVRegLane(src); laneOK {
				el, elemTy := c.emitVExtractLane(em, v, k, lane)
				if elemTy != "i64" {
					el = em.ZExt(elemTy, el, "i64")
				}
				return true, false, c.storeReg(dst, el)
			}
			if !strings.Contains(strings.ToUpper(string(src)), ".") {
				el, _ := c.emitVExtractLane(em, v, 'D', 0)
				return true, false, c.storeReg(dst, el)
			}
			return true, false, fmt.Errorf("arm64 VMOV unsupported vreg lane: %q", ins.Raw)
		}
		return true, false, fmt.Errorf("arm64 VMOV unsupported: %q", ins.Raw)

	case "VLD1":
		if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpMem && ins.Args[1].Kind == asm.OpReg {
			k, lane, ok := arm64ParseVRegLane(ins.Args[1].Reg)
			if !ok {
				return true, false, fmt.Errorf("arm64 VLD1 expects mem, lane or [v,...]: %q", ins.Raw)
			}
			addr, err := c.neonStructureAddress(ins.Args[0].Mem, postInc)
			if err != nil {
				return true, false, err
			}
			v, err := c.loadVReg(ins.Args[1].Reg)
			if err != nil {
				return true, false, err
			}
			width, elemTy, _ := arm64LaneGeom(k)
			el := em.LoadAlign(elemTy, em.IntToPtr("i64", addr), 1)
			if err := c.storeVReg(ins.Args[1].Reg, c.emitVInsertLane(em, v, k, lane, el)); err != nil {
				return true, false, err
			}
			return true, false, c.neonStructureWriteback(ins.Args[0].Mem, postInc, width)
		}
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpMem || ins.Args[1].Kind != asm.OpRegList {
			return true, false, fmt.Errorf("arm64 VLD1 expects mem, lane or [v,...]: %q", ins.Raw)
		}
		if n := len(ins.Args[1].RegList); n < 1 || n > 4 {
			return true, false, fmt.Errorf("arm64 VLD1 unsupported reglist len=%d: %q", n, ins.Raw)
		}
		return true, false, c.vectorListMemory(ins.Args[0].Mem, ins.Args[1].RegList, postInc, true)

	case "VST1":
		if len(ins.Args) == 2 && ins.Args[0].Kind == asm.OpReg && ins.Args[1].Kind == asm.OpMem {
			if k, lane, ok := arm64ParseVRegLane(ins.Args[0].Reg); ok {
				v, err := c.loadVReg(ins.Args[0].Reg)
				if err != nil {
					return true, false, err
				}
				addr, err := c.neonStructureAddress(ins.Args[1].Mem, postInc)
				if err != nil {
					return true, false, err
				}
				width, elemTy, _ := arm64LaneGeom(k)
				el, _ := c.emitVExtractLane(em, v, k, lane)
				fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", elemTy, el, em.IntToPtr("i64", addr))
				return true, false, c.neonStructureWriteback(ins.Args[1].Mem, postInc, width)
			}
		}
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpRegList || ins.Args[1].Kind != asm.OpMem {
			return true, false, fmt.Errorf("arm64 VST1 expects [v,...], mem: %q", ins.Raw)
		}
		if n := len(ins.Args[0].RegList); n < 1 || n > 4 {
			return true, false, fmt.Errorf("arm64 VST1 unsupported reglist len=%d: %q", n, ins.Raw)
		}
		return true, false, c.vectorListMemory(ins.Args[1].Mem, ins.Args[0].RegList, postInc, false)

	case "VUADDLV":
		if len(ins.Args) != 2 || ins.Args[0].Kind != asm.OpReg || ins.Args[1].Kind != asm.OpReg {
			return true, false, fmt.Errorf("arm64 VUADDLV expects reg, reg: %q", ins.Raw)
		}
		sh := parseNEONShape(ins.Args[0].Reg, false)
		v, err := c.loadVShape(ins.Args[0].Reg, sh)
		if err != nil {
			return true, false, err
		}
		zTy := fmt.Sprintf("<%d x i64>", sh.lanes)
		z := v
		if sh.elemBits < 64 {
			z = em.ZExt(sh.vecTy(), v, zTy)
		}
		sum := "0"
		for i := 0; i < sh.lanes; i++ {
			sum = em.Bin("add", "i64", sum, em.ExtractElem(zTy, z, "i32", fmt.Sprintf("%d", i)))
		}
		v2 := em.InsertElem("<2 x i64>", em.InsertElem("<2 x i64>", "undef", "i64", sum, "i32", "0"), "i64", "0", "i32", "1")
		return true, false, c.storeVReg(ins.Args[1].Reg, em.Bitcast("<2 x i64>", v2, "<16 x i8>"))

	default:
		return c.lowerVecDeclarative(op, postInc, ins)
	}
}

func (c *arm64Ctx) arm64VectorMemoryPointer(op asm.Operand, preInc, postInc bool) (ptr string, base asm.Reg, inc int64, update bool, err error) {
	if preInc && postInc {
		return "", "", 0, false, fmt.Errorf("arm64: memory operand cannot be both pre- and post-indexed")
	}
	if op.Kind == asm.OpSym {
		if preInc || postInc {
			return "", "", 0, false, fmt.Errorf("arm64: symbol operand cannot be pre- or post-indexed")
		}
		ptr, err := c.ptrFromSB(op.Sym)
		return ptr, "", 0, false, err
	}
	if op.Kind != asm.OpMem {
		return "", "", 0, false, fmt.Errorf("arm64: expected memory operand")
	}
	if err := validateARM64MemoryIndex(op.Mem, 128); err != nil {
		return "", "", 0, false, err
	}
	addr, base, inc, err := c.addrI64(op.Mem, postInc)
	if err != nil {
		return "", "", 0, false, err
	}
	if preInc {
		if err := c.storeReg(base, addr); err != nil {
			return "", "", 0, false, err
		}
	}
	return asm.NewIREmitter(c.b, c.newTmp).IntToPtr("i64", addr), base, inc, postInc, nil
}

func (c *arm64Ctx) broadcastI8ToV16(v8 string) (string, error) {
	return asm.NewIREmitter(c.b, c.newTmp).Splat("<16 x i8>", "i8", v8, 16), nil
}

func (c *arm64Ctx) broadcastI32ToV16(v32 string) (string, error) {
	em := asm.NewIREmitter(c.b, c.newTmp)
	return em.Bitcast("<4 x i32>", em.Splat("<4 x i32>", "i32", v32, 4), "<16 x i8>"), nil
}

func (c *arm64Ctx) neonStructureAddress(mem asm.MemRef, post bool) (string, error) {
	if post {
		return c.loadReg(mem.Base)
	}
	addr, _, _, err := c.addrI64(mem, false)
	return addr, err
}

func (c *arm64Ctx) neonStructureWriteback(mem asm.MemRef, post bool, transferBytes int64) error {
	if !post {
		return nil
	}
	if mem.Index != "" {
		addr, _, _, err := c.addrI64(mem, false)
		if err != nil {
			return err
		}
		return c.storeReg(mem.Base, addr)
	}
	if mem.Off != 0 {
		transferBytes = mem.Off
	}
	return c.updatePostInc(mem.Base, transferBytes)
}

func (c *arm64Ctx) vectorListMemory(mem asm.MemRef, regs []asm.Reg, post, load bool) error {
	em, sh := asm.NewIREmitter(c.b, c.newTmp), parseNEONShape(regs[0], false)
	size := sh.elemBits * sh.lanes / 8
	addr, err := c.neonStructureAddress(mem, post)
	if err != nil {
		return err
	}
	for i, r := range regs {
		if parseNEONShape(r, false) != sh {
			return fmt.Errorf("arm64 LD1/ST1 inconsistent arrangements")
		}
		ptr := em.IntToPtr("i64", addr)
		if i != 0 {
			ptr = em.GEP("i8", ptr, "i64", fmt.Sprintf("%d", i*size))
		}
		if load {
			if err := c.storeVShape(r, em.LoadAlign(sh.vecTy(), ptr, 1), sh); err != nil {
				return err
			}
		} else {
			v, err := c.loadVShape(r, sh)
			if err != nil {
				return err
			}
			fmt.Fprintf(c.b, "  store %s %s, ptr %s, align 1\n", sh.vecTy(), v, ptr)
		}
	}
	return c.neonStructureWriteback(mem, post, int64(size*len(regs)))
}
