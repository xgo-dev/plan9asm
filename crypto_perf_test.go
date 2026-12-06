//go:build !llgo
// +build !llgo

package plan9asm

import (
	"os/exec"
	"strings"
	"testing"
)

func TestARM64CryptoNativeIntrinsicsAndZeroNoinlineHelpers(t *testing.T) {
	const linuxTriple = "aarch64-unknown-linux-gnu"
	const darwinTriple = "arm64-apple-darwin"

	// Conditional early-return AES, SHA256, PMULL64, and CRC32 must emit direct
	// LLVM intrinsics with zero fixed-register .inst shuffles and zero noinline helpers.
	const condSrc = `
TEXT condCrypto(SB),NOSPLIT,$0-0
	CBZ R2, done
	AESE V1.B16, V0.B16
	AESMC V0.B16, V0.B16
	SHA256H V2.S4, V1, V0
	SHA256SU0 V1.S4, V0.S4
	VPMULL V2.D1, V1.D1, V0.Q1
	VPMULL2 V2.D2, V1.D2, V0.Q1
	VPMULL V2.B8, V1.B8, V0.H8
	CRC32X R1, R0
done:
	RET
`
	f, err := Parse(ArchARM64, condSrc)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(f, Options{
		Goarch:       "arm64",
		TargetTriple: linuxTriple,
		Sigs: map[string]FuncSig{
			"condCrypto": {Name: "condCrypto", Args: []LLVMType{I64, I64, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(condCrypto): %v", err)
	}
	for _, want := range []string{
		"@llvm.aarch64.crypto.aese(",
		"@llvm.aarch64.crypto.aesmc(",
		"@llvm.aarch64.crypto.sha256h(",
		"@llvm.aarch64.crypto.sha256su0(",
		"@llvm.aarch64.neon.pmull64(",
		"@llvm.aarch64.neon.pmull.v8i16(",
		"@llvm.aarch64.crc32x(",
		`"target-features"="+aes,+crc,+sha2"`,
	} {
		if !strings.Contains(ir, want) {
			t.Fatalf("condCrypto IR missing %q:\n%s", want, ir)
		}
	}
	for _, forbidden := range []string{".inst", "__plan9asm_arm64_", "noinline"} {
		if strings.Contains(ir, forbidden) {
			t.Fatalf("condCrypto IR unexpectedly contains %q:\n%s", forbidden, ir)
		}
	}
	verifyLLVMWithTargetLLC(t, runOptO2(t, ir), linuxTriple)

	// Conditional SHA3/SHA512:
	// - On generic Linux ARM64, +sha3 must NOT leak onto the outer function
	//   (LLVM ISel would auto-select EOR3 for baseline 3-way NEON XORs); the
	//   conditional VEOR3 falls back cleanly to .inst.
	// - On Apple Silicon macOS/Darwin, +sha3 is architectural baseline, so
	//   conditional VEOR3 lowers directly to @llvm.aarch64.crypto.eor3u.v16i8.
	const condSHA3Src = `
TEXT condSHA3(SB),NOSPLIT,$0-0
	CBZ R2, base
	VEOR3 V3.B16, V2.B16, V1.B16, V0.B16
	VXAR $51, V2.D2, V1.D2, V0.D2
	RET
base:
	VEOR V1.B16, V0.B16, V0.B16
	VEOR V2.B16, V0.B16, V0.B16
	RET
`
	f3, err := Parse(ArchARM64, condSHA3Src)
	if err != nil {
		t.Fatal(err)
	}
	linuxIR, err := Translate(f3, Options{
		Goarch:       "arm64",
		TargetTriple: linuxTriple,
		Sigs: map[string]FuncSig{
			"condSHA3": {Name: "condSHA3", Args: []LLVMType{I64, I64, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(condSHA3 linux): %v", err)
	}
	if strings.Contains(linuxIR, "+sha3") {
		t.Fatalf("conditional Linux SHA3 must not enable +sha3 on outer function:\n%s", linuxIR)
	}
	if !strings.Contains(linuxIR, ".inst") {
		t.Fatalf("conditional Linux SHA3 expected .inst fallback:\n%s", linuxIR)
	}
	verifyLLVMWithTargetLLC(t, runOptO2(t, linuxIR), linuxTriple)

	darwinIR, err := Translate(f3, Options{
		Goarch:       "arm64",
		TargetTriple: darwinTriple,
		Sigs: map[string]FuncSig{
			"condSHA3": {Name: "condSHA3", Args: []LLVMType{I64, I64, I64}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(condSHA3 darwin): %v", err)
	}
	if !strings.Contains(darwinIR, "@llvm.aarch64.crypto.eor3u.v16i8(") || !strings.Contains(darwinIR, "@llvm.aarch64.crypto.xar(") {
		t.Fatalf("Darwin SHA3 did not emit native intrinsics:\n%s", darwinIR)
	}
	if strings.Contains(darwinIR, ".inst") {
		t.Fatalf("Darwin SHA3 unexpectedly emitted .inst:\n%s", darwinIR)
	}
	verifyLLVMWithTargetLLC(t, runOptO2(t, darwinIR), darwinTriple)

	// Unconditional (always-executed) SHA512/SHA3 on Linux ARM64 MUST use native
	// intrinsics with zero .inst!
	const alwaysSHA3Src = `
TEXT alwaysSHA512(SB),NOSPLIT,$0-0
	SHA512H V2.D2, V1, V0
	SHA512H2 V2.D2, V1, V0
	SHA512SU0 V1.D2, V0.D2
	SHA512SU1 V2.D2, V1.D2, V0.D2
	VRAX1 V2.D2, V1.D2, V0.D2
	VBCAX V3.B16, V2.B16, V1.B16, V0.B16
	RET
`
	fa, err := Parse(ArchARM64, alwaysSHA3Src)
	if err != nil {
		t.Fatal(err)
	}
	alwaysIR, err := Translate(fa, Options{
		Goarch:       "arm64",
		TargetTriple: linuxTriple,
		Sigs:         map[string]FuncSig{"alwaysSHA512": {Name: "alwaysSHA512", Ret: Void}},
	})
	if err != nil {
		t.Fatalf("Translate(alwaysSHA512): %v", err)
	}
	for _, want := range []string{
		"@llvm.aarch64.crypto.sha512h(",
		"@llvm.aarch64.crypto.sha512h2(",
		"@llvm.aarch64.crypto.sha512su0(",
		"@llvm.aarch64.crypto.sha512su1(",
		"@llvm.aarch64.crypto.rax1(",
		"@llvm.aarch64.crypto.bcaxu.v16i8(",
		`"target-features"="+sha3"`,
	} {
		if !strings.Contains(alwaysIR, want) {
			t.Fatalf("alwaysSHA512 IR missing %q:\n%s", want, alwaysIR)
		}
	}
	if strings.Contains(alwaysIR, ".inst") {
		t.Fatalf("alwaysSHA512 IR unexpectedly contains .inst:\n%s", alwaysIR)
	}
	verifyLLVMWithTargetLLC(t, runOptO2(t, alwaysIR), linuxTriple)
}

func TestAMD64SHANIAndIntrinsicOnlyOuterFeatures(t *testing.T) {
	const x86Triple = "x86_64-unknown-linux-gnu"
	const src = `
TEXT condFastCrypto(SB),NOSPLIT,$0-0
	TESTQ CX, CX
	JE done
	MOVOU (DI), X0
	MOVOU 16(DI), X1
	MOVOU 32(DI), X2
	CRC32Q BX, AX
	PCLMULQDQ $0x11, X1, X0
	AESENC X1, X0
	SHA256RNDS2 X0, X1, X2
	SHA256MSG1 X1, X2
	SHA256MSG2 X1, X2
	SHA1RNDS4 $2, X1, X2
	SHA1NEXTE X1, X2
	SHA1MSG1 X1, X2
	SHA1MSG2 X1, X2
	MOVOU X0, (DI)
	MOVOU X2, 16(DI)
	MOVQ AX, 32(DI)
done:
	RET
`
	f, err := Parse(ArchAMD64, src)
	if err != nil {
		t.Fatal(err)
	}
	ir, err := Translate(f, Options{
		Goarch:       "amd64",
		TargetTriple: x86Triple,
		Sigs: map[string]FuncSig{
			"condFastCrypto": {Name: "condFastCrypto", Args: []LLVMType{Ptr, I64, I64, I64}, ArgRegs: []Reg{"DI", "AX", "BX", "CX"}, Ret: Void},
		},
	})
	if err != nil {
		t.Fatalf("Translate(condFastCrypto): %v", err)
	}
	for _, want := range []string{
		"@llvm.x86.sse42.crc32.64.64(",
		"@llvm.x86.pclmulqdq(",
		"@llvm.x86.aesni.aesenc(",
		"@llvm.x86.sha256rnds2(",
		"@llvm.x86.sha256msg1(",
		"@llvm.x86.sha256msg2(",
		"@llvm.x86.sha1rnds4(",
		"@llvm.x86.sha1nexte(",
		"@llvm.x86.sha1msg1(",
		"@llvm.x86.sha1msg2(",
		`"target-features"="+aes,+crc32,+pclmul,+sha"`,
	} {
		if !strings.Contains(ir, want) {
			t.Fatalf("condFastCrypto IR missing %q:\n%s", want, ir)
		}
	}
	for _, forbidden := range []string{"__plan9asm_x86_", "%x86_feat_arg0", "+sse4.1", "+sse4.2", "+ssse3", "noinline"} {
		if strings.Contains(ir, forbidden) {
			t.Fatalf("condFastCrypto IR unexpectedly contains %q:\n%s", forbidden, ir)
		}
	}
	optIR := runOptO2(t, ir)
	verifyLLVMWithTargetLLC(t, optIR, x86Triple)

	// Verify real x86_64 machine instructions are selected with zero -mattr.
	llc := requireLLVM22Tool(t, "llc")
	cmd := exec.Command(llc, "-mtriple="+x86Triple, "-O2", "-filetype=asm", "-o", "-", "-")
	cmd.Stdin = strings.NewReader(optIR)
	asmOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("llc asm failed: %v\n%s", err, asmOut)
	}
	asmText := string(asmOut)
	for _, wantAsm := range []string{"crc32q", "pclmulqdq", "aesenc", "sha256rnds2", "sha1rnds4"} {
		if !strings.Contains(asmText, wantAsm) {
			t.Fatalf("llc x86_64 asm missing %q:\n%s", wantAsm, asmText)
		}
	}

	// Cross-target / target-agnostic SHA-NI must still fall back to portable software IR.
	const shaOnlySrc = `
TEXT shaPortable(SB),NOSPLIT,$0-0
	SHA256RNDS2 X0, X1, X2
	SHA256MSG1 X1, X2
	SHA256MSG2 X1, X2
	SHA1RNDS4 $1, X1, X2
	SHA1NEXTE X1, X2
	SHA1MSG1 X1, X2
	SHA1MSG2 X1, X2
	RET
`
	fp, err := Parse(ArchAMD64, shaOnlySrc)
	if err != nil {
		t.Fatal(err)
	}
	portableIR, err := Translate(fp, Options{
		Goarch:       "amd64",
		TargetTriple: "aarch64-unknown-linux-gnu",
		Sigs:         map[string]FuncSig{"shaPortable": {Name: "shaPortable", Ret: Void}},
	})
	if err != nil {
		t.Fatalf("Translate(shaPortable arm64): %v", err)
	}
	if strings.Contains(portableIR, "@llvm.x86.sha") || strings.Contains(portableIR, "+sha") {
		t.Fatalf("cross-target SHA unexpectedly emitted x86 SHA-NI:\n%s", portableIR)
	}
	verifyLLVMWithTargetLLC(t, runOptO2(t, portableIR), "aarch64-unknown-linux-gnu")
}
