package arm64

import (
	"regexp"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

func TestARM64AllOpSpecsNonEmpty(t *testing.T) {
	if len(AllOpSpecs()) == 0 {
		t.Fatalf("AllOpSpecs() returned empty slice")
	}
}

func translateARM64UnitIR(t *testing.T, body string) string {
	t.Helper()
	return translateARM64UnitIRForTarget(t, body, "aarch64-unknown-linux-gnu")
}

func translateARM64UnitIRForTarget(t *testing.T, body, triple string) string {
	t.Helper()
	src := "TEXT ·unit(SB),NOSPLIT,$0-16\n" +
		"\tMOVD\tin+0(FP), R0\n" +
		"\tMOVD\tout+8(FP), R1\n" +
		body +
		"\tRET\n"
	file, err := asm.Parse(asm.ArchARM64, src)
	if err != nil {
		t.Fatalf("Parse error = %v", err)
	}
	sig := asm.FuncSig{
		Name: "example.unit",
		Args: []asm.LLVMType{asm.Ptr, asm.Ptr},
		Ret:  asm.Void,
		Frame: asm.FrameLayout{
			Params: []asm.FrameSlot{
				{Offset: 0, Type: asm.Ptr, Index: 0, Field: -1},
				{Offset: 8, Type: asm.Ptr, Index: 1, Field: -1},
			},
		},
	}
	var b strings.Builder
	if err := TranslateFunc(&b, file.Funcs[0], sig, func(s string) string { return s }, nil, false, triple); err != nil {
		t.Fatalf("TranslateFunc error = %v", err)
	}
	return b.String()
}

func firstLoadOfSlot(t *testing.T, ir, slot string) string {
	t.Helper()
	re := regexp.MustCompile(`(%[A-Za-z0-9_]+)\s*=\s*load\s+[^,]+,\s*ptr\s+` + regexp.QuoteMeta(slot) + `\b`)
	matches := re.FindAllStringSubmatch(ir, -1)
	if len(matches) == 0 {
		t.Fatalf("expected load from %s in IR:\n%s", slot, ir)
	}
	return matches[0][1]
}

func TestNEONNarrowRejectsMismatchedWidths(t *testing.T) {
	for _, op := range []string{
		"VXTN V0.B16, V1.H4",
		"VSHRN $3, V0.B16, V1.H4",
		"VSQXTN V0.B16, V1.H4",
		"VFCVTN V0.S4, V1.S2",
	} {
		t.Run(op, func(t *testing.T) {
			f, err := asm.Parse(asm.ArchARM64, "TEXT ·narrow(SB),NOSPLIT,$0-0\n"+op+"\nRET\n")
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			sig := asm.FuncSig{Name: "narrow", Ret: asm.Void}
			err = TranslateFunc(&out, f.Funcs[0], sig, func(s string) string { return s }, nil, false, "aarch64-unknown-linux-gnu")
			if err == nil || !strings.Contains(err.Error(), "invalid narrowing widths") {
				t.Fatalf("TranslateFunc(%s) = %v", op, err)
			}
		})
	}
}

func TestARM64OpDiffFixesUnit(t *testing.T) {
	// 1. VBSL / VBIT / VBIF exact mask and operand pairing (reverts immediately fail).
	t.Run("vbsl_vbit_vbif_operand_order", func(t *testing.T) {
		// Plan 9: op V1(Vm/rhs), V0(Vn/lhs), V2(Vd/dst)
		//   VBSL: (V2 & V0) | (~V2 & V1)  => mask=V2, onOne=V0, onZero=V1
		//   VBIT: (V1 & V0) | (~V1 & V2)  => mask=V1, onOne=V0, onZero=V2
		//   VBIF: (V1 & V2) | (~V1 & V0)  => mask=V1, onOne=V2, onZero=V0
		cases := []struct {
			op       string
			maskSlot string
			oneSlot  string
			zeroSlot string
		}{
			{"VBSL", "%v2", "%v0", "%v1"},
			{"VBIT", "%v1", "%v0", "%v2"},
			{"VBIF", "%v1", "%v2", "%v0"},
		}
		for _, tc := range cases {
			t.Run(tc.op, func(t *testing.T) {
				ir := translateARM64UnitIR(t,
					"\tVLD1\t(R0), [V0.B16, V1.B16, V2.B16]\n"+
						"\t"+tc.op+"\tV1.B16, V0.B16, V2.B16\n"+
						"\tVST1\t[V2.B16], (R1)\n")
				maskV := firstLoadOfSlot(t, ir, tc.maskSlot)
				oneV := firstLoadOfSlot(t, ir, tc.oneSlot)
				zeroV := firstLoadOfSlot(t, ir, tc.zeroSlot)

				wantOnOne := "and <16 x i8> " + oneV + ", " + maskV
				if !strings.Contains(ir, wantOnOne) {
					t.Fatalf("%s: expected onOne&mask %q, got:\n%s", tc.op, wantOnOne, ir)
				}
				reInv := regexp.MustCompile(`(%[A-Za-z0-9_]+)\s*=\s*xor\s+<16 x i8>\s+` + regexp.QuoteMeta(maskV) + `,\s*<i8 -1,`)
				invM := reInv.FindStringSubmatch(ir)
				if invM == nil {
					t.Fatalf("%s: expected inverted mask xor %s, -1 in IR:\n%s", tc.op, maskV, ir)
				}
				wantOnZero := "and <16 x i8> " + zeroV + ", " + invM[1]
				if !strings.Contains(ir, wantOnZero) {
					t.Fatalf("%s: expected onZero&~mask %q, got:\n%s", tc.op, wantOnZero, ir)
				}
			})
		}
	})

	// 2. VADDP.D2 lane order: lane 0 sums Vn (V0), lane 1 sums Vm (V1).
	t.Run("vaddp_d2_lane_order", func(t *testing.T) {
		ir := translateARM64UnitIR(t,
			"\tVLD1\t(R0), [V0.B16, V1.B16]\n"+
				"\tVADDP\tV1.D2, V0.D2, V2.D2\n"+
				"\tVST1\t[V2.B16], (R1)\n")
		v0Raw := firstLoadOfSlot(t, ir, "%v0")
		v1Raw := firstLoadOfSlot(t, ir, "%v1")
		findBitcast := func(src string) string {
			re := regexp.MustCompile(`(%[A-Za-z0-9_]+)\s*=\s*bitcast\s+<16 x i8>\s+` + regexp.QuoteMeta(src) + `\s+to\s+<2 x i64>`)
			m := re.FindStringSubmatch(ir)
			if m == nil {
				t.Fatalf("missing bitcast of %s to <2 x i64>:\n%s", src, ir)
			}
			return m[1]
		}
		v0 := findBitcast(v0Raw)
		v1 := findBitcast(v1Raw)
		findExtract := func(vec string, lane string) string {
			re := regexp.MustCompile(`(%[A-Za-z0-9_]+)\s*=\s*extractelement\s+<2 x i64>\s+` + regexp.QuoteMeta(vec) + `,\s*i32\s+` + lane + `\b`)
			m := re.FindStringSubmatch(ir)
			if m == nil {
				t.Fatalf("missing extractelement %s lane %s:\n%s", vec, lane, ir)
			}
			return m[1]
		}
		v0e0, v0e1 := findExtract(v0, "0"), findExtract(v0, "1")
		v1e0, v1e1 := findExtract(v1, "0"), findExtract(v1, "1")
		findAdd := func(a, b string) string {
			re := regexp.MustCompile(`(%[A-Za-z0-9_]+)\s*=\s*add\s+i64\s+` + regexp.QuoteMeta(a) + `,\s*` + regexp.QuoteMeta(b) + `\b`)
			m := re.FindStringSubmatch(ir)
			if m == nil {
				t.Fatalf("missing add i64 %s, %s:\n%s", a, b, ir)
			}
			return m[1]
		}
		sum0 := findAdd(v0e0, v0e1)
		sum1 := findAdd(v1e0, v1e1)
		if !strings.Contains(ir, "insertelement <2 x i64> undef, i64 "+sum0+", i32 0") {
			t.Fatalf("VADDP.D2 lane 0 must be sum of Vn (V0, %s), got:\n%s", sum0, ir)
		}
		if !strings.Contains(ir, ", i64 "+sum1+", i32 1") {
			t.Fatalf("VADDP.D2 lane 1 must be sum of Vm (V1, %s), got:\n%s", sum1, ir)
		}
	})

	// 3. VSQXTN / VSQXTUN / VUQXTN saturating clamping bounds tested individually.
	t.Run("vsqxtn_signed_to_signed", func(t *testing.T) {
		ir := translateARM64UnitIRForTarget(t, "\tVLD1\t(R0), [V0.B16]\n\tVSQXTN\tV0.S4, V2.H4\n\tVST1\t[V2.B16], (R1)\n", "x86_64-unknown-linux-gnu")
		for _, want := range []string{
			"icmp slt <4 x i32>", "<i32 -32768, i32 -32768, i32 -32768, i32 -32768>",
			"icmp sgt <4 x i32>", "<i32 32767, i32 32767, i32 32767, i32 32767>",
			"trunc <4 x i32>", "to <4 x i16>",
		} {
			if !strings.Contains(ir, want) {
				t.Fatalf("VSQXTN missing %q:\n%s", want, ir)
			}
		}
	})

	t.Run("vsqxtun_signed_to_unsigned", func(t *testing.T) {
		ir := translateARM64UnitIRForTarget(t, "\tVLD1\t(R0), [V0.B16]\n\tVSQXTUN\tV0.S4, V2.H4\n\tVST1\t[V2.B16], (R1)\n", "x86_64-unknown-linux-gnu")
		for _, want := range []string{
			"icmp slt <4 x i32>", "<i32 0, i32 0, i32 0, i32 0>",
			"icmp sgt <4 x i32>", "<i32 65535, i32 65535, i32 65535, i32 65535>",
			"trunc <4 x i32>", "to <4 x i16>",
		} {
			if !strings.Contains(ir, want) {
				t.Fatalf("VSQXTUN missing %q:\n%s", want, ir)
			}
		}
	})

	t.Run("vuqxtn_unsigned_to_unsigned", func(t *testing.T) {
		ir := translateARM64UnitIRForTarget(t, "\tVLD1\t(R0), [V0.B16]\n\tVUQXTN\tV0.S4, V2.H4\n\tVST1\t[V2.B16], (R1)\n", "x86_64-unknown-linux-gnu")
		for _, want := range []string{
			"icmp ugt <4 x i32>", "<i32 65535, i32 65535, i32 65535, i32 65535>",
			"trunc <4 x i32>", "to <4 x i16>",
		} {
			if !strings.Contains(ir, want) {
				t.Fatalf("VUQXTN missing %q:\n%s", want, ir)
			}
		}
		if strings.Contains(ir, "icmp slt") {
			t.Fatalf("VUQXTN must use unsigned clamp (ugt), not signed slt:\n%s", ir)
		}
	})

	// 4. FMAXD / FMIND use NaN-propagating @llvm.maximum / @llvm.minimum (never maxnum/minnum).
	t.Run("fmaxd_fmind_nan_propagating", func(t *testing.T) {
		ir := translateARM64UnitIR(t,
			"\tFMOVD\t0(R0), F0\n\tFMOVD\t8(R0), F1\n"+
				"\tFMAXD\tF1, F0, F2\n\tFMIND\tF1, F0, F3\n"+
				"\tFMOVD\tF2, 0(R1)\n\tFMOVD\tF3, 8(R1)\n")
		if !strings.Contains(ir, "@llvm.maximum.f64") || !strings.Contains(ir, "@llvm.minimum.f64") {
			t.Fatalf("expected @llvm.maximum.f64 and @llvm.minimum.f64:\n%s", ir)
		}
		if strings.Contains(ir, "@llvm.maxnum.f64") || strings.Contains(ir, "@llvm.minnum.f64") {
			t.Fatalf("FMAXD/FMIND must not lower to maxnum/minnum:\n%s", ir)
		}
	})
}
