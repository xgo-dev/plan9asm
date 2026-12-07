package arm64

import (
	"fmt"
	"github.com/xgo-dev/plan9asm/internal/asm"
	"strings"
)

// cryptoEncoding is the fallback table used only when an optional crypto
// feature (e.g. conditional +sha3 on non-Apple AArch64) is intentionally not
// enabled on the outer function. When the required feature is present on the
// outer function (the common path for +aes, +sha2, baseline NEON 8-bit VPMULL,
// always-executed +sha3, and Apple Silicon), lowerCrypto emits native LLVM
// intrinsics instead so LLVM gets full 32-register allocation and AESE+AESMC
// macro-op fusion with zero fixed-register {v0}..{v3} shuffles.
var cryptoEncoding = map[asm.Op]struct {
	word     uint32
	sources  int
	readsDst bool
}{
	"AESE":      {0x4e284820, 1, true},  // aese v0.16b,v1.16b
	"AESD":      {0x4e285820, 1, true},  // aesd v0.16b,v1.16b
	"AESMC":     {0x4e286820, 1, false}, // aesmc v0.16b,v1.16b
	"AESIMC":    {0x4e287820, 1, false}, // aesimc v0.16b,v1.16b
	"SHA1C":     {0x5e020020, 2, true},  // sha1c q0,s1,v2.4s
	"SHA1M":     {0x5e022020, 2, true},  // sha1m q0,s1,v2.4s
	"SHA1P":     {0x5e021020, 2, true},  // sha1p q0,s1,v2.4s
	"SHA1H":     {0x5e280820, 1, false}, // sha1h s0,s1
	"SHA1SU0":   {0x5e023020, 2, true},  // sha1su0 v0.4s,v1.4s,v2.4s
	"SHA1SU1":   {0x5e281820, 1, true},  // sha1su1 v0.4s,v1.4s
	"SHA256H":   {0x5e024020, 2, true},  // sha256h q0,q1,v2.4s
	"SHA256H2":  {0x5e025020, 2, true},  // sha256h2 q0,q1,v2.4s
	"SHA256SU0": {0x5e282820, 1, true},  // sha256su0 v0.4s,v1.4s
	"SHA256SU1": {0x5e026020, 2, true},  // sha256su1 v0.4s,v1.4s,v2.4s
	"SHA512H":   {0xce628020, 2, true},  // sha512h q0,q1,v2.2d
	"SHA512H2":  {0xce628420, 2, true},  // sha512h2 q0,q1,v2.2d
	"SHA512SU0": {0xcec08020, 1, true},  // sha512su0 v0.2d,v1.2d
	"SHA512SU1": {0xce628820, 2, true},  // sha512su1 v0.2d,v1.2d,v2.2d
	"VEOR3":     {0xce020c20, 3, false}, // eor3 v0.16b,v1.16b,v2.16b,v3.16b
	"VBCAX":     {0xce220c20, 3, false}, // bcax v0.16b,v1.16b,v2.16b,v3.16b
	"VRAX1":     {0xce628c20, 2, false}, // rax1 v0.2d,v1.2d,v2.2d
	"VXAR":      {0xce820020, 2, false}, // xar v0.2d,v1.2d,v2.2d,#0
	"VPMULL":    {0x0ee2e020, 2, false}, // pmull v0.1q,v1.1d,v2.1d
	"VPMULL2":   {0x4ee2e020, 2, false}, // pmull2 v0.1q,v1.2d,v2.2d
	"VPMULLB":   {0x0e22e020, 2, false}, // pmull v0.8h,v1.8b,v2.8b
	"VPMULL2B":  {0x4e22e020, 2, false}, // pmull2 v0.8h,v1.16b,v2.16b
}

func cryptoIntrinsicFeature(op asm.Op) string {
	switch op {
	case "AESE", "AESD", "AESMC", "AESIMC", "VPMULL", "VPMULL2":
		return "+aes"
	case "VPMULLB", "VPMULL2B":
		return ""
	case "SHA1C", "SHA1M", "SHA1P", "SHA1H", "SHA1SU0", "SHA1SU1",
		"SHA256H", "SHA256H2", "SHA256SU0", "SHA256SU1":
		return "+sha2"
	case "SHA512H", "SHA512H2", "SHA512SU0", "SHA512SU1",
		"VEOR3", "VBCAX", "VRAX1", "VXAR":
		return "+sha3"
	default:
		return ""
	}
}

func (c *arm64Ctx) cryptoEmit(format string, args ...any) string {
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = "+format+"\n", append([]any{t}, args...)...)
	return "%" + t
}

func (c *arm64Ctx) lowerCryptoIntrinsic(op asm.Op, rotImm int64, dst asm.Reg, srcs []string, dstVal string) (string, bool) {
	// srcs[0] = V1 (native 1st source), srcs[1] = V2 (native 2nd source), srcs[2] = V3 (native 3rd source).
	cast32 := func(v string) string { return c.cryptoEmit("bitcast <16 x i8> %s to <4 x i32>", v) }
	cast64 := func(v string) string { return c.cryptoEmit("bitcast <16 x i8> %s to <2 x i64>", v) }
	toBytes := func(ty, v string) string { return c.cryptoEmit("bitcast %s %s to <16 x i8>", ty, v) }

	switch op {
	case "AESE":
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.crypto.aese(<16 x i8> %s, <16 x i8> %s)", dstVal, srcs[0]), true
	case "AESD":
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.crypto.aesd(<16 x i8> %s, <16 x i8> %s)", dstVal, srcs[0]), true
	case "AESMC":
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.crypto.aesmc(<16 x i8> %s)", srcs[0]), true
	case "AESIMC":
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.crypto.aesimc(<16 x i8> %s)", srcs[0]), true

	case "SHA1C", "SHA1M", "SHA1P":
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		s1 := c.cryptoEmit("extractelement <4 x i32> %s, i32 0", cast32(srcs[0]))
		r := c.cryptoEmit("call <4 x i32> @%s(<4 x i32> %s, i32 %s, <4 x i32> %s)", intr, cast32(dstVal), s1, cast32(srcs[1]))
		return toBytes("<4 x i32>", r), true
	case "SHA1H":
		s1 := c.cryptoEmit("extractelement <4 x i32> %s, i32 0", cast32(srcs[0]))
		r := c.cryptoEmit("call i32 @llvm.aarch64.crypto.sha1h(i32 %s)", s1)
		v := c.cryptoEmit("insertelement <4 x i32> zeroinitializer, i32 %s, i32 0", r)
		return toBytes("<4 x i32>", v), true
	case "SHA1SU0":
		r := c.cryptoEmit("call <4 x i32> @llvm.aarch64.crypto.sha1su0(<4 x i32> %s, <4 x i32> %s, <4 x i32> %s)", cast32(dstVal), cast32(srcs[0]), cast32(srcs[1]))
		return toBytes("<4 x i32>", r), true
	case "SHA1SU1":
		r := c.cryptoEmit("call <4 x i32> @llvm.aarch64.crypto.sha1su1(<4 x i32> %s, <4 x i32> %s)", cast32(dstVal), cast32(srcs[0]))
		return toBytes("<4 x i32>", r), true

	case "SHA256H", "SHA256H2", "SHA256SU1":
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		r := c.cryptoEmit("call <4 x i32> @%s(<4 x i32> %s, <4 x i32> %s, <4 x i32> %s)", intr, cast32(dstVal), cast32(srcs[0]), cast32(srcs[1]))
		return toBytes("<4 x i32>", r), true
	case "SHA256SU0":
		r := c.cryptoEmit("call <4 x i32> @llvm.aarch64.crypto.sha256su0(<4 x i32> %s, <4 x i32> %s)", cast32(dstVal), cast32(srcs[0]))
		return toBytes("<4 x i32>", r), true

	case "SHA512H", "SHA512H2", "SHA512SU1":
		intr := "llvm.aarch64.crypto." + strings.ToLower(string(op))
		r := c.cryptoEmit("call <2 x i64> @%s(<2 x i64> %s, <2 x i64> %s, <2 x i64> %s)", intr, cast64(dstVal), cast64(srcs[0]), cast64(srcs[1]))
		return toBytes("<2 x i64>", r), true
	case "SHA512SU0":
		r := c.cryptoEmit("call <2 x i64> @llvm.aarch64.crypto.sha512su0(<2 x i64> %s, <2 x i64> %s)", cast64(dstVal), cast64(srcs[0]))
		return toBytes("<2 x i64>", r), true

	case "VEOR3":
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.crypto.eor3u.v16i8(<16 x i8> %s, <16 x i8> %s, <16 x i8> %s)", srcs[0], srcs[1], srcs[2]), true
	case "VBCAX":
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.crypto.bcaxu.v16i8(<16 x i8> %s, <16 x i8> %s, <16 x i8> %s)", srcs[0], srcs[1], srcs[2]), true
	case "VRAX1":
		r := c.cryptoEmit("call <2 x i64> @llvm.aarch64.crypto.rax1(<2 x i64> %s, <2 x i64> %s)", cast64(srcs[0]), cast64(srcs[1]))
		return toBytes("<2 x i64>", r), true
	case "VXAR":
		r := c.cryptoEmit("call <2 x i64> @llvm.aarch64.crypto.xar(<2 x i64> %s, <2 x i64> %s, i64 %d)", cast64(srcs[0]), cast64(srcs[1]), rotImm)
		return toBytes("<2 x i64>", r), true

	case "VPMULL", "VPMULL2":
		lane := 0
		if op == "VPMULL2" {
			lane = 1
		}
		e1 := c.cryptoEmit("extractelement <2 x i64> %s, i32 %d", cast64(srcs[0]), lane)
		e2 := c.cryptoEmit("extractelement <2 x i64> %s, i32 %d", cast64(srcs[1]), lane)
		return c.cryptoEmit("call <16 x i8> @llvm.aarch64.neon.pmull64(i64 %s, i64 %s)", e1, e2), true
	case "VPMULLB", "VPMULL2B":
		mask := "<i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>"
		if op == "VPMULL2B" {
			mask = "<i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15>"
		}
		h1 := c.cryptoEmit("shufflevector <16 x i8> %s, <16 x i8> poison, <8 x i32> %s", srcs[0], mask)
		h2 := c.cryptoEmit("shufflevector <16 x i8> %s, <16 x i8> poison, <8 x i32> %s", srcs[1], mask)
		r := c.cryptoEmit("call <8 x i16> @llvm.aarch64.neon.pmull.v8i16(<8 x i8> %s, <8 x i8> %s)", h1, h2)
		return toBytes("<8 x i16>", r), true
	}
	return "", false
}

func (c *arm64Ctx) lowerCrypto(op asm.Op, ins asm.Instr) error {
	if !c.nativeAArch64 {
		return fmt.Errorf("%w: %s needs an AArch64 target", asm.ErrProbeNeedsContext, op)
	}
	args := ins.Args
	var rotImm int64
	var imm uint32
	if op == "VXAR" {
		if len(args) < 1 || args[0].Kind != asm.OpImm || args[0].ImmRaw != "" || args[0].Imm < 0 || args[0].Imm > 63 {
			return fmt.Errorf("invalid VXAR rotation: %s", ins.Raw)
		}
		rotImm = args[0].Imm
		imm = uint32(rotImm) << 10
		args = args[1:]
	}
	if (op == "VPMULL" || op == "VPMULL2") && len(args) > 0 && strings.Contains(strings.ToUpper(string(args[0].Reg)), ".B") {
		op += "B"
	}
	d := cryptoEncoding[op]
	if len(args) != 1+d.sources {
		return fmt.Errorf("invalid %s operand count: %s", op, ins.Raw)
	}
	for _, a := range args {
		if _, ok := arm64ParseVReg(a.Reg); a.Kind != asm.OpReg || !ok {
			return fmt.Errorf("invalid %s vector register: %s", op, ins.Raw)
		}
	}
	dst := args[len(args)-1].Reg
	srcs := make([]string, d.sources)
	for i := 1; i <= d.sources; i++ {
		v, err := c.loadVReg(args[len(args)-i-1].Reg)
		if err != nil {
			return err
		}
		srcs[i-1] = v
	}
	var dstVal string
	if d.readsDst {
		v, err := c.loadVReg(dst)
		if err != nil {
			return err
		}
		dstVal = v
	}
	needFeat := cryptoIntrinsicFeature(op)
	if needFeat == "" || c.hasOuterFeatures(needFeat) {
		if res, ok := c.lowerCryptoIntrinsic(op, rotImm, dst, srcs, dstVal); ok {
			return c.storeVReg(dst, res)
		}
	}
	constraints := []string{"={v0}"}
	var inputs []string
	for i, v := range srcs {
		constraints = append(constraints, fmt.Sprintf("{v%d}", i+1))
		inputs = append(inputs, "<16 x i8> "+v)
	}
	if d.readsDst {
		constraints = append(constraints, "0")
		inputs = append(inputs, "<16 x i8> "+dstVal)
	}
	t := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call <16 x i8> asm \".inst 0x%08x\", %q(%s)\n", t, d.word|imm, strings.Join(constraints, ","), strings.Join(inputs, ", "))
	return c.storeVReg(dst, "%"+t)
}
