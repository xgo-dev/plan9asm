package x86

import (
	"fmt"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

// Intel SHA-NI lowerers:
//   - SHA256MSG1, SHA256MSG2, SHA256RNDS2
//   - SHA1MSG1, SHA1MSG2, SHA1NEXTE, SHA1RNDS4
//
// When targeting native x86 with +sha enabled on the outer function (the common
// path for Go's CPUID-guarded SHA-NI assembly), lower directly to native
// @llvm.x86.sha* hardware intrinsics. For cross-target or target-agnostic IR,
// fall back to bit-exact target-independent FIPS 180-4 software LLVM IR.

func (c *amd64Ctx) useNativeSHA() bool {
	return matchesX86Target(c.goarch, c.targetTriple) && c.hasOuterFeatures("+sha")
}

func (c *amd64Ctx) shaIR(format string, args ...any) string {
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = "+format+"\n", append([]any{t}, args...)...)
	return "%" + t
}

func (c *amd64Ctx) shaRotL32(x string, n int) string {
	return c.shaIR("call i32 @llvm.fshl.i32(i32 %s, i32 %s, i32 %d)", x, x, n)
}

func (c *amd64Ctx) shaRotR32(x string, n int) string {
	return c.shaIR("call i32 @llvm.fshr.i32(i32 %s, i32 %s, i32 %d)", x, x, n)
}

func (c *amd64Ctx) sha256Sigma0(a string) string {
	r2 := c.shaRotR32(a, 2)
	r13 := c.shaRotR32(a, 13)
	r22 := c.shaRotR32(a, 22)
	return c.shaIR("xor i32 %s, %s", c.shaIR("xor i32 %s, %s", r2, r13), r22)
}

func (c *amd64Ctx) sha256Sigma1(e string) string {
	r6 := c.shaRotR32(e, 6)
	r11 := c.shaRotR32(e, 11)
	r25 := c.shaRotR32(e, 25)
	return c.shaIR("xor i32 %s, %s", c.shaIR("xor i32 %s, %s", r6, r11), r25)
}

func (c *amd64Ctx) sha256LowerSigma1(x string) string {
	r17 := c.shaRotR32(x, 17)
	r19 := c.shaRotR32(x, 19)
	s10 := c.shaIR("lshr i32 %s, 10", x)
	return c.shaIR("xor i32 %s, %s", c.shaIR("xor i32 %s, %s", r17, r19), s10)
}

func (c *amd64Ctx) shaCh32(e, f, g string) string {
	ef := c.shaIR("and i32 %s, %s", e, f)
	ne := c.shaIR("xor i32 %s, -1", e)
	neg := c.shaIR("and i32 %s, %s", ne, g)
	return c.shaIR("xor i32 %s, %s", ef, neg)
}

func (c *amd64Ctx) shaMaj32(a, b, cv string) string {
	ab := c.shaIR("and i32 %s, %s", a, b)
	ac := c.shaIR("and i32 %s, %s", a, cv)
	bc := c.shaIR("and i32 %s, %s", b, cv)
	return c.shaIR("xor i32 %s, %s", c.shaIR("xor i32 %s, %s", ab, ac), bc)
}

func (c *amd64Ctx) shaExtract4(vec string) [4]string {
	var lanes [4]string
	for i := 0; i < 4; i++ {
		lanes[i] = c.shaIR("extractelement <4 x i32> %s, i32 %d", vec, i)
	}
	return lanes
}

func (c *amd64Ctx) shaPack4(lanes [4]string) string {
	cur := "poison"
	for i := 0; i < 4; i++ {
		cur = c.shaIR("insertelement <4 x i32> %s, i32 %s, i32 %d", cur, lanes[i], i)
	}
	return cur
}

func (c *amd64Ctx) loadSHA2Op(name string, ins asm.Instr) (src32, dst32 string, dstReg asm.Reg, err error) {
	if len(ins.Args) != 2 || ins.Args[1].Kind != asm.OpReg {
		return "", "", "", fmt.Errorf("amd64 %s expects Xsrc, Xdst: %q", name, ins.Raw)
	}
	if _, ok := amd64ParseXReg(ins.Args[1].Reg); !ok {
		return "", "", "", fmt.Errorf("amd64 %s dst must be Xreg: %q", name, ins.Raw)
	}
	src, err := c.loadXVecOperand(ins.Args[0])
	if err != nil {
		return "", "", "", err
	}
	dst, err := c.loadX(ins.Args[1].Reg)
	if err != nil {
		return "", "", "", err
	}
	return c.shaIR("bitcast <16 x i8> %s to <4 x i32>", src), c.shaIR("bitcast <16 x i8> %s to <4 x i32>", dst), ins.Args[1].Reg, nil
}

func (c *amd64Ctx) storeSHA32(dst asm.Reg, res string) error {
	return c.storeX(dst, c.shaIR("bitcast <4 x i32> %s to <16 x i8>", res))
}

func (c *amd64Ctx) lowerSHA2Op(name, nativeIntr string, ins asm.Instr, soft func(s32, d32 string) string) error {
	s32, d32, dstReg, err := c.loadSHA2Op(name, ins)
	if err != nil {
		return err
	}
	if c.useNativeSHA() {
		return c.storeSHA32(dstReg, c.shaIR("call <4 x i32> %s(<4 x i32> %s, <4 x i32> %s)", nativeIntr, d32, s32))
	}
	return c.storeSHA32(dstReg, soft(s32, d32))
}

func (c *amd64Ctx) lowerSHA256Msg1(ins asm.Instr) error {
	return c.lowerSHA2Op("SHA256MSG1", "@llvm.x86.sha256msg1", ins, func(s32, d32 string) string {
		// [W1, W2, W3, W4] where W0..W3 = dst[0..3], W4 = src[0].
		w1234 := c.shaIR("shufflevector <4 x i32> %s, <4 x i32> %s, <4 x i32> <i32 1, i32 2, i32 3, i32 4>", d32, s32)
		r7 := c.shaIR("call <4 x i32> @llvm.fshr.v4i32(<4 x i32> %s, <4 x i32> %s, <4 x i32> <i32 7, i32 7, i32 7, i32 7>)", w1234, w1234)
		r18 := c.shaIR("call <4 x i32> @llvm.fshr.v4i32(<4 x i32> %s, <4 x i32> %s, <4 x i32> <i32 18, i32 18, i32 18, i32 18>)", w1234, w1234)
		s3 := c.shaIR("lshr <4 x i32> %s, <i32 3, i32 3, i32 3, i32 3>", w1234)
		return c.shaIR("add <4 x i32> %s, %s", d32, c.shaIR("xor <4 x i32> %s, %s", c.shaIR("xor <4 x i32> %s, %s", r7, r18), s3))
	})
}

func (c *amd64Ctx) lowerSHA256Msg2(ins asm.Instr) error {
	return c.lowerSHA2Op("SHA256MSG2", "@llvm.x86.sha256msg2", ins, func(s32, d32 string) string {
		sl, dl := c.shaExtract4(s32), c.shaExtract4(d32)
		// W14 = src[2], W15 = src[3]
		w16 := c.shaIR("add i32 %s, %s", dl[0], c.sha256LowerSigma1(sl[2]))
		w17 := c.shaIR("add i32 %s, %s", dl[1], c.sha256LowerSigma1(sl[3]))
		w18 := c.shaIR("add i32 %s, %s", dl[2], c.sha256LowerSigma1(w16))
		w19 := c.shaIR("add i32 %s, %s", dl[3], c.sha256LowerSigma1(w17))
		return c.shaPack4([4]string{w16, w17, w18, w19})
	})
}

func (c *amd64Ctx) lowerSHA256Rnds2(ins asm.Instr) error {
	var wkOp, srcOp, dstOp asm.Operand
	switch len(ins.Args) {
	case 3:
		wkOp, srcOp, dstOp = ins.Args[0], ins.Args[1], ins.Args[2]
	case 2:
		wkOp, srcOp, dstOp = asm.Operand{Kind: asm.OpReg, Reg: asm.Reg("X0")}, ins.Args[0], ins.Args[1]
	default:
		return fmt.Errorf("amd64 SHA256RNDS2 expects [X0,] Xsrc, Xdst: %q", ins.Raw)
	}
	if dstOp.Kind != asm.OpReg {
		return fmt.Errorf("amd64 SHA256RNDS2 dst must be Xreg: %q", ins.Raw)
	}
	if _, ok := amd64ParseXReg(dstOp.Reg); !ok {
		return fmt.Errorf("amd64 SHA256RNDS2 dst must be Xreg: %q", ins.Raw)
	}
	wkBytes, err := c.loadXVecOperand(wkOp)
	if err != nil {
		return err
	}
	srcBytes, err := c.loadXVecOperand(srcOp)
	if err != nil {
		return err
	}
	dstBytes, err := c.loadX(dstOp.Reg)
	if err != nil {
		return err
	}
	wk32 := c.shaIR("bitcast <16 x i8> %s to <4 x i32>", wkBytes)
	src32 := c.shaIR("bitcast <16 x i8> %s to <4 x i32>", srcBytes)
	dst32 := c.shaIR("bitcast <16 x i8> %s to <4 x i32>", dstBytes)
	if c.useNativeSHA() {
		return c.storeSHA32(dstOp.Reg, c.shaIR("call <4 x i32> @llvm.x86.sha256rnds2(<4 x i32> %s, <4 x i32> %s, <4 x i32> %s)", dst32, src32, wk32))
	}
	wl, sl, dl := c.shaExtract4(wk32), c.shaExtract4(src32), c.shaExtract4(dst32)
	a, b, cv, d := sl[3], sl[2], dl[3], dl[2]
	e, f, g, h := sl[1], sl[0], dl[1], dl[0]
	for round := 0; round < 2; round++ {
		t1 := c.shaIR("add i32 %s, %s", c.shaIR("add i32 %s, %s", c.shaIR("add i32 %s, %s", h, c.sha256Sigma1(e)), c.shaCh32(e, f, g)), wl[round])
		t2 := c.shaIR("add i32 %s, %s", c.sha256Sigma0(a), c.shaMaj32(a, b, cv))
		h, g, f, e = g, f, e, c.shaIR("add i32 %s, %s", d, t1)
		d, cv, b, a = cv, b, a, c.shaIR("add i32 %s, %s", t1, t2)
	}
	return c.storeSHA32(dstOp.Reg, c.shaPack4([4]string{f, e, b, a}))
}

func (c *amd64Ctx) lowerSHA1NextE(ins asm.Instr) error {
	return c.lowerSHA2Op("SHA1NEXTE", "@llvm.x86.sha1nexte", ins, func(s32, d32 string) string {
		dHi := c.shaIR("extractelement <4 x i32> %s, i32 3", d32)
		sHi := c.shaIR("extractelement <4 x i32> %s, i32 3", s32)
		return c.shaIR("insertelement <4 x i32> %s, i32 %s, i32 3", s32, c.shaIR("add i32 %s, %s", sHi, c.shaRotL32(dHi, 30)))
	})
}

func (c *amd64Ctx) lowerSHA1Msg1(ins asm.Instr) error {
	return c.lowerSHA2Op("SHA1MSG1", "@llvm.x86.sha1msg1", ins, func(s32, d32 string) string {
		partner := c.shaIR("shufflevector <4 x i32> %s, <4 x i32> %s, <4 x i32> <i32 6, i32 7, i32 0, i32 1>", d32, s32)
		return c.shaIR("xor <4 x i32> %s, %s", d32, partner)
	})
}

func (c *amd64Ctx) lowerSHA1Msg2(ins asm.Instr) error {
	return c.lowerSHA2Op("SHA1MSG2", "@llvm.x86.sha1msg2", ins, func(s32, d32 string) string {
		sl, dl := c.shaExtract4(s32), c.shaExtract4(d32)
		w16 := c.shaRotL32(c.shaIR("xor i32 %s, %s", dl[3], sl[2]), 1)
		w17 := c.shaRotL32(c.shaIR("xor i32 %s, %s", dl[2], sl[1]), 1)
		w18 := c.shaRotL32(c.shaIR("xor i32 %s, %s", dl[1], sl[0]), 1)
		w19 := c.shaRotL32(c.shaIR("xor i32 %s, %s", dl[0], w16), 1)
		return c.shaPack4([4]string{w19, w18, w17, w16})
	})
}

func (c *amd64Ctx) lowerSHA1Rnds4(ins asm.Instr) error {
	if len(ins.Args) != 3 || ins.Args[0].Kind != asm.OpImm || ins.Args[2].Kind != asm.OpReg {
		return fmt.Errorf("amd64 SHA1RNDS4 expects $imm, Xsrc, Xdst: %q", ins.Raw)
	}
	if _, ok := amd64ParseXReg(ins.Args[2].Reg); !ok {
		return fmt.Errorf("amd64 SHA1RNDS4 dst must be Xreg: %q", ins.Raw)
	}
	src, err := c.loadXVecOperand(ins.Args[1])
	if err != nil {
		return err
	}
	dst, err := c.loadX(ins.Args[2].Reg)
	if err != nil {
		return err
	}
	s32, d32 := c.shaIR("bitcast <16 x i8> %s to <4 x i32>", src), c.shaIR("bitcast <16 x i8> %s to <4 x i32>", dst)
	funcSel := ins.Args[0].Imm & 3
	if c.useNativeSHA() {
		return c.storeSHA32(ins.Args[2].Reg, c.shaIR("call <4 x i32> @llvm.x86.sha1rnds4(<4 x i32> %s, <4 x i32> %s, i8 %d)", d32, s32, funcSel))
	}
	sl, dl := c.shaExtract4(s32), c.shaExtract4(d32)
	kConst := [4]int32{0x5a827999, 0x6ed9eba1, -1894007588, -899497514}[funcSel]
	words := [4]string{sl[3], sl[2], sl[1], sl[0]}
	a, b, cv, d, e := dl[3], dl[2], dl[1], dl[0], ""
	for r := 0; r < 4; r++ {
		var f string
		switch funcSel {
		case 0:
			f = c.shaCh32(b, cv, d)
		case 2:
			f = c.shaMaj32(b, cv, d)
		default:
			f = c.shaIR("xor i32 %s, %s", c.shaIR("xor i32 %s, %s", b, cv), d)
		}
		sum := c.shaIR("add i32 %s, %d", c.shaIR("add i32 %s, %s", c.shaIR("add i32 %s, %s", f, c.shaRotL32(a, 5)), words[r]), kConst)
		if r > 0 {
			sum = c.shaIR("add i32 %s, %s", sum, e)
		}
		e, d, cv, b, a = d, cv, c.shaRotL32(b, 30), a, sum
	}
	return c.storeSHA32(ins.Args[2].Reg, c.shaPack4([4]string{d, cv, b, a}))
}
