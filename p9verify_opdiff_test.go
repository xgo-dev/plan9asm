package plan9asm

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/xgo-dev/plan9asm/internal/arm"
	"github.com/xgo-dev/plan9asm/internal/arm64"
	"github.com/xgo-dev/plan9asm/internal/x86"
)

type opDiffCase struct {
	name    string
	opName  string
	body    string // Plan 9 instructions between TEXT header and RET
	vecKind int    // 0 = int/shift/vec64, 1 = fp64, 2 = fp32, 3 = div_safe_nonzero
	canonF  int    // 0 = exact uint64, 1 = canonicalize f64 NaN on out[0], 2 = canonicalize f32 NaN on low 32 of out[0], 3 = canonicalize f64x2 NaN, 4 = canonicalize f32x4 NaN
}

type opDiffTarget struct {
	name      string
	goos      string
	goarch    string
	arch      Arch
	triple    string
	llcMattr  string
	ccCmd     []string
	runPrefix []string
	ptrSize   int64
	cases     []opDiffCase
}

// buildOpDiffSFile generates one Plan 9 .s file and matching plan9asm FuncSigs for
// all synthesized cases on a target architecture.
func buildOpDiffSFile(t *testing.T, tgt opDiffTarget) (string, map[string]FuncSig) {
	t.Helper()
	var sb strings.Builder
	sb.WriteString("#include \"textflag.h\"\n\n")
	sigs := make(map[string]FuncSig, len(tgt.cases))
	frameArgs := tgt.ptrSize * 2
	for _, tc := range tgt.cases {
		fmt.Fprintf(&sb, "TEXT ·%s(SB), NOSPLIT, $0-%d\n%s\tRET\n\n", tc.name, frameArgs, tc.body)
		sigs[tc.name] = FuncSig{
			Name: tc.name,
			Args: []LLVMType{Ptr, Ptr},
			Ret:  Void,
			Frame: FrameLayout{
				Params: []FrameSlot{
					{Offset: 0, Type: Ptr, Index: 0, Field: -1},
					{Offset: tgt.ptrSize, Type: Ptr, Index: 1, Field: -1},
				},
			},
		}
	}
	return sb.String(), sigs
}

// generateOpDiffGoDriver emits the official-Go oracle program compiled by
// `go build` (which assembles ops_asm.s with official `go tool asm`).
func generateOpDiffGoDriver(cases []opDiffCase) (decls, mainSrc string) {
	var d strings.Builder
	d.WriteString("package main\n\n")
	for _, tc := range cases {
		fmt.Fprintf(&d, "//go:noescape\nfunc %s(in, out *uint64)\n", tc.name)
	}

	var m strings.Builder
	m.WriteString(`package main

import (
	"fmt"
	"math"
)

func splitmix64(x *uint64) uint64 {
	*x += 0x9e3779b97f4a7c15
	z := *x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func makeIntVecs() [][4]uint64 {
	vecs := [][4]uint64{
		{0, 0, 0, 0},
		{1, 1, 1, 1},
		{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)},
		{0x8000000000000000, ^uint64(0), 0x7fffffffffffffff, 0x80000000},
		{0x7fffffffffffffff, 1, 0x8000000000000000, 1},
		{0x80000000, 0xffffffff, 0x7fffffff, 0x00008000},
		{0xe000000380000000, 0xfffffffffffffff9, 0x03ffffff, 0x80000200},
		{0x0123456789abcdef, 0xfedcba9876543210, 0x00ff00ff00ff00ff, 0x55aa55aa55aa55aa},
		{0x8000000180000001, 0, 0x7fff80007fff8000, 0},
		{0x8000000180000001, 1, 0x7fff80007fff8000, 1},
		{0x8000000180000001, 7, 0x7fff80007fff8000, 7},
		{0x8000000180000001, 8, 0x7fff80007fff8000, 8},
		{0x8000000180000001, 15, 0x7fff80007fff8000, 15},
		{0x8000000180000001, 16, 0x7fff80007fff8000, 16},
		{0x8000000180000001, 31, 0x7fff80007fff8000, 31},
		{0x8000000180000001, 32, 0x7fff80007fff8000, 32},
		{0x8000000180000001, 33, 0x7fff80007fff8000, 33},
		{0x8000000180000001, 63, 0x7fff80007fff8000, 63},
		{0x8000000180000001, 64, 0x7fff80007fff8000, 64},
		{0x8000000180000001, 65, 0x7fff80007fff8000, 65},
		{0x8000000180000001, 255, 0x7fff80007fff8000, 255},
		{0x8000000180000001, 256, 0x7fff80007fff8000, 256},
		{0x8000000180000001, 257, 0x7fff80007fff8000, 257},
		{0x00000000000000ff, 0x000000000000ff00, 0x00000000ffff0000, 0x0000ffff00000000},
	}
	seed := uint64(0x123456789abcdef0)
	for i := 0; i < 16; i++ {
		vecs = append(vecs, [4]uint64{
			splitmix64(&seed), splitmix64(&seed), splitmix64(&seed), splitmix64(&seed),
		})
	}
	return vecs
}

func makeFP64Vecs() [][4]uint64 {
	vals := []uint64{
		0x0000000000000000, // +0.0
		0x8000000000000000, // -0.0
		0x3ff0000000000000, // +1.0
		0xbff0000000000000, // -1.0
		0x3ff8000000000000, // +1.5
		0xbff8000000000000, // -1.5
		0x4004000000000000, // +2.5
		0xc004000000000000, // -2.5
		0x3fe0000000000000, // +0.5
		0xbfe0000000000000, // -0.5
		0x4045200000000000, // +42.25
		0xc045200000000000, // -42.25
		0x7ff0000000000000, // +Inf
		0xfff0000000000000, // -Inf
		0x7ff8000000000000, // qNaN
		0x0000000000000001, // smallest subnormal
	}
	var out [][4]uint64
	for i := 0; i < len(vals); i++ {
		a := vals[i]
		b := vals[(i*5+3)%len(vals)]
		c := vals[(i*7+5)%len(vals)]
		d := vals[(i*11+1)%len(vals)]
		out = append(out, [4]uint64{a, b, c, d})
	}
	return out
}

func makeFP32Vecs() [][4]uint64 {
	vals := []uint32{
		0x00000000, // +0.0
		0x80000000, // -0.0
		0x3f800000, // +1.0
		0xbf800000, // -1.0
		0x3fc00000, // +1.5
		0xbfc00000, // -1.5
		0x40200000, // +2.5
		0xc0200000, // -2.5
		0x3f000000, // +0.5
		0xbf000000, // -0.5
		0x42290000, // +42.25
		0xc2290000, // -42.25
		0x7f800000, // +Inf
		0xff800000, // -Inf
		0x7fc00000, // qNaN
		0x00000001, // smallest subnormal
	}
	pack := func(lo, hi uint32) uint64 { return uint64(lo) | (uint64(hi) << 32) }
	var out [][4]uint64
	for i := 0; i < len(vals); i++ {
		a := pack(vals[i], vals[(i+1)%len(vals)])
		b := pack(vals[(i*5+3)%len(vals)], vals[(i*5+4)%len(vals)])
		c := pack(vals[(i*7+5)%len(vals)], vals[(i*7+6)%len(vals)])
		d := pack(vals[(i*11+1)%len(vals)], vals[(i*11+2)%len(vals)])
		out = append(out, [4]uint64{a, b, c, d})
	}
	return out
}

func canonF64(u uint64) uint64 {
	if math.IsNaN(math.Float64frombits(u)) {
		return 0x7ff8000000000000
	}
	return u
}

func canonF32(u uint32) uint32 {
	if math.IsNaN(float64(math.Float32frombits(u))) {
		return 0x7fc00000
	}
	return u
}

func canonOut(out *[2]uint64, mode int) {
	switch mode {
	case 1:
		out[0] = canonF64(out[0])
	case 2:
		out[0] = uint64(canonF32(uint32(out[0])))
	case 3:
		out[0] = canonF64(out[0])
		out[1] = canonF64(out[1])
	case 4:
		lo0, hi0 := canonF32(uint32(out[0])), canonF32(uint32(out[0]>>32))
		lo1, hi1 := canonF32(uint32(out[1])), canonF32(uint32(out[1]>>32))
		out[0] = uint64(lo0) | (uint64(hi0) << 32)
		out[1] = uint64(lo1) | (uint64(hi1) << 32)
	}
}

func main() {
	intVecs := makeIntVecs()
	fp64Vecs := makeFP64Vecs()
	fp32Vecs := makeFP32Vecs()
	type entry struct {
		name    string
		fn      func(*uint64, *uint64)
		vecKind int
		canonF  int
	}
	entries := []entry{
`)
	for _, tc := range cases {
		fmt.Fprintf(&m, "\t\t{%q, %s, %d, %d},\n", tc.name, tc.name, tc.vecKind, tc.canonF)
	}
	m.WriteString(`	}
	for _, e := range entries {
		vecs := intVecs
		if e.vecKind == 1 {
			vecs = fp64Vecs
		} else if e.vecKind == 2 {
			vecs = fp32Vecs
		}
		for vi, v := range vecs {
			in := v
			var out [2]uint64
			e.fn(&in[0], &out[0])
			canonOut(&out, e.canonF)
			fmt.Printf("%s %d %016x %016x\n", e.name, vi, out[0], out[1])
		}
	}
}
`)
	return d.String(), m.String()
}

// generateOpDiffCDriver emits the matching C driver linked with plan9asm's lowered
// object file, executing the exact same vectors in identical order.
func generateOpDiffCDriver(cases []opDiffCase) string {
	var c strings.Builder
	c.WriteString(`#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t splitmix64(uint64_t *x) {
	*x += 0x9e3779b97f4a7c15ULL;
	uint64_t z = *x;
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

static uint64_t canon_f64(uint64_t u) {
	if (((u >> 52) & 0x7ffULL) == 0x7ffULL && (u & 0x000fffffffffffffULL) != 0) {
		return 0x7ff8000000000000ULL;
	}
	return u;
}

static uint32_t canon_f32(uint32_t u) {
	if (((u >> 23) & 0xffU) == 0xffU && (u & 0x007fffffU) != 0) {
		return 0x7fc00000U;
	}
	return u;
}

static void canon_out(uint64_t out[2], int mode) {
	if (mode == 1) {
		out[0] = canon_f64(out[0]);
	} else if (mode == 2) {
		out[0] = (uint64_t)canon_f32((uint32_t)out[0]);
	} else if (mode == 3) {
		out[0] = canon_f64(out[0]);
		out[1] = canon_f64(out[1]);
	} else if (mode == 4) {
		uint32_t lo0 = canon_f32((uint32_t)out[0]);
		uint32_t hi0 = canon_f32((uint32_t)(out[0] >> 32));
		uint32_t lo1 = canon_f32((uint32_t)out[1]);
		uint32_t hi1 = canon_f32((uint32_t)(out[1] >> 32));
		out[0] = (uint64_t)lo0 | ((uint64_t)hi0 << 32);
		out[1] = (uint64_t)lo1 | ((uint64_t)hi1 << 32);
	}
}

`)
	for _, tc := range cases {
		fmt.Fprintf(&c, "extern void %s(uint64_t *in, uint64_t *out);\n", tc.name)
	}
	c.WriteString(`
typedef struct {
	const char *name;
	void (*fn)(uint64_t *, uint64_t *);
	int vecKind;
	int canonF;
} entry_t;

int main(void) {
	uint64_t intVecs[40][4] = {
		{0, 0, 0, 0},
		{1, 1, 1, 1},
		{~0ULL, ~0ULL, ~0ULL, ~0ULL},
		{0x8000000000000000ULL, ~0ULL, 0x7fffffffffffffffULL, 0x80000000ULL},
		{0x7fffffffffffffffULL, 1, 0x8000000000000000ULL, 1},
		{0x80000000ULL, 0xffffffffULL, 0x7fffffffULL, 0x00008000ULL},
		{0xe000000380000000ULL, 0xfffffffffffffff9ULL, 0x03ffffffULL, 0x80000200ULL},
		{0x0123456789abcdefULL, 0xfedcba9876543210ULL, 0x00ff00ff00ff00ffULL, 0x55aa55aa55aa55aaULL},
		{0x8000000180000001ULL, 0, 0x7fff80007fff8000ULL, 0},
		{0x8000000180000001ULL, 1, 0x7fff80007fff8000ULL, 1},
		{0x8000000180000001ULL, 7, 0x7fff80007fff8000ULL, 7},
		{0x8000000180000001ULL, 8, 0x7fff80007fff8000ULL, 8},
		{0x8000000180000001ULL, 15, 0x7fff80007fff8000ULL, 15},
		{0x8000000180000001ULL, 16, 0x7fff80007fff8000ULL, 16},
		{0x8000000180000001ULL, 31, 0x7fff80007fff8000ULL, 31},
		{0x8000000180000001ULL, 32, 0x7fff80007fff8000ULL, 32},
		{0x8000000180000001ULL, 33, 0x7fff80007fff8000ULL, 33},
		{0x8000000180000001ULL, 63, 0x7fff80007fff8000ULL, 63},
		{0x8000000180000001ULL, 64, 0x7fff80007fff8000ULL, 64},
		{0x8000000180000001ULL, 65, 0x7fff80007fff8000ULL, 65},
		{0x8000000180000001ULL, 255, 0x7fff80007fff8000ULL, 255},
		{0x8000000180000001ULL, 256, 0x7fff80007fff8000ULL, 256},
		{0x8000000180000001ULL, 257, 0x7fff80007fff8000ULL, 257},
		{0x00000000000000ffULL, 0x000000000000ff00ULL, 0x00000000ffff0000ULL, 0x0000ffff00000000ULL},
	};
	uint64_t seed = 0x123456789abcdef0ULL;
	for (int i = 24; i < 40; i++) {
		for (int j = 0; j < 4; j++) intVecs[i][j] = splitmix64(&seed);
	}

	uint64_t f64vals[16] = {
		0x0000000000000000ULL, 0x8000000000000000ULL, 0x3ff0000000000000ULL, 0xbff0000000000000ULL,
		0x3ff8000000000000ULL, 0xbff8000000000000ULL, 0x4004000000000000ULL, 0xc004000000000000ULL,
		0x3fe0000000000000ULL, 0xbfe0000000000000ULL, 0x4045200000000000ULL, 0xc045200000000000ULL,
		0x7ff0000000000000ULL, 0xfff0000000000000ULL, 0x7ff8000000000000ULL, 0x0000000000000001ULL,
	};
	uint64_t fp64Vecs[16][4];
	for (int i = 0; i < 16; i++) {
		fp64Vecs[i][0] = f64vals[i];
		fp64Vecs[i][1] = f64vals[(i*5+3)%16];
		fp64Vecs[i][2] = f64vals[(i*7+5)%16];
		fp64Vecs[i][3] = f64vals[(i*11+1)%16];
	}

	uint32_t f32vals[16] = {
		0x00000000U, 0x80000000U, 0x3f800000U, 0xbf800000U,
		0x3fc00000U, 0xbfc00000U, 0x40200000U, 0xc0200000U,
		0x3f000000U, 0xbf000000U, 0x42290000U, 0xc2290000U,
		0x7f800000U, 0xff800000U, 0x7fc00000U, 0x00000001U,
	};
	uint64_t fp32Vecs[16][4];
	for (int i = 0; i < 16; i++) {
		fp32Vecs[i][0] = (uint64_t)f32vals[i] | ((uint64_t)f32vals[(i+1)%16] << 32);
		fp32Vecs[i][1] = (uint64_t)f32vals[(i*5+3)%16] | ((uint64_t)f32vals[(i*5+4)%16] << 32);
		fp32Vecs[i][2] = (uint64_t)f32vals[(i*7+5)%16] | ((uint64_t)f32vals[(i*7+6)%16] << 32);
		fp32Vecs[i][3] = (uint64_t)f32vals[(i*11+1)%16] | ((uint64_t)f32vals[(i*11+2)%16] << 32);
	}

	entry_t entries[] = {
`)
	for _, tc := range cases {
		fmt.Fprintf(&c, "\t\t{%q, %s, %d, %d},\n", tc.name, tc.name, tc.vecKind, tc.canonF)
	}
	c.WriteString(`	};
	int n = (int)(sizeof(entries) / sizeof(entries[0]));
	for (int ei = 0; ei < n; ei++) {
		int nv = (entries[ei].vecKind == 0) ? 40 : 16;
		for (int vi = 0; vi < nv; vi++) {
			uint64_t in[4];
			if (entries[ei].vecKind == 1) memcpy(in, fp64Vecs[vi], sizeof(in));
			else if (entries[ei].vecKind == 2) memcpy(in, fp32Vecs[vi], sizeof(in));
			else memcpy(in, intVecs[vi], sizeof(in));
			uint64_t out[2] = {0, 0};
			entries[ei].fn(in, out);
			canon_out(out, entries[ei].canonF);
			printf("%s %d %016llx %016llx\n", entries[ei].name, vi, (unsigned long long)out[0], (unsigned long long)out[1]);
		}
	}
	return 0;
}
`)
	return c.String()
}

func runOpTableDifferentialTarget(t *testing.T, tgt opDiffTarget) {
	t.Helper()
	if len(tgt.cases) == 0 {
		t.Fatalf("%s: synthesized 0 cases", tgt.name)
	}
	llc := findLLVM22Tool("llc")
	if llc == "" {
		t.Skip("llc not found in PATH")
	}
	opt := findLLVM22Tool("opt")
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not found in PATH")
	}
	if _, err := exec.LookPath(tgt.ccCmd[0]); err != nil {
		t.Skipf("C compiler %q not found in PATH", tgt.ccCmd[0])
	}
	if len(tgt.runPrefix) > 0 {
		if _, err := exec.LookPath(tgt.runPrefix[0]); err != nil {
			t.Skipf("emulator %q not found in PATH", tgt.runPrefix[0])
		}
	}

	sSrc, sigs := buildOpDiffSFile(t, tgt)
	dir := t.TempDir()

	// 1. Ground truth: official `go build` (`go tool asm`).
	oracleDir := filepath.Join(dir, "oracle")
	if err := os.MkdirAll(oracleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oracleDir, "go.mod"), []byte("module p9verify_oracle\n\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	decls, mainGo := generateOpDiffGoDriver(tgt.cases)
	if err := os.WriteFile(filepath.Join(oracleDir, "ops_decl.go"), []byte(decls), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oracleDir, "main.go"), []byte(mainGo), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oracleDir, "ops_"+tgt.goarch+".s"), []byte(sSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	oracleBin := filepath.Join(dir, "oracle_bin")
	goBuild := exec.Command(goBin, "build", "-o", oracleBin, ".")
	goBuild.Dir = oracleDir
	goBuild.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+tgt.goos, "GOARCH="+tgt.goarch)
	if out, err := goBuild.CombinedOutput(); err != nil {
		t.Fatalf("[%s] official go tool asm build failed: %v\n%s", tgt.name, err, out)
	}

	// 2. Subject under test: plan9asm -> (opt -passes=verify,mem2reg) -> llc -O2 -> C link.
	parsed, err := Parse(tgt.arch, sSrc)
	if err != nil {
		t.Fatalf("[%s] plan9asm Parse failed: %v", tgt.name, err)
	}
	ll, err := Translate(parsed, Options{
		TargetTriple: tgt.triple,
		Goarch:       tgt.goarch,
		Sigs:         sigs,
		ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
	})
	if err != nil {
		t.Fatalf("[%s] plan9asm Translate failed: %v", tgt.name, err)
	}
	llPath := filepath.Join(dir, "lowered.ll")
	if err := os.WriteFile(llPath, []byte(ll), 0o644); err != nil {
		t.Fatal(err)
	}
	llcInput := llPath
	if opt != "" {
		promotedPath := filepath.Join(dir, "lowered.mem2reg.ll")
		cmd := exec.Command(opt, "-S", "-passes=verify,mem2reg", llPath, "-o", promotedPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("[%s] opt -passes=verify,mem2reg failed: %v\n%s", tgt.name, err, out)
		}
		promotedBytes, err := os.ReadFile(promotedPath)
		if err != nil {
			t.Fatalf("[%s] read promoted IR %s: %v", tgt.name, promotedPath, err)
		}
		if leaks := auditMem2RegUndefPoison(string(promotedBytes)); len(leaks) > 0 {
			if len(leaks) > 20 {
				leaks = leaks[:20]
			}
			t.Fatalf("[%s] Layer 1 undef/poison leak after mem2reg:\n%s", tgt.name, strings.Join(leaks, "\n"))
		}
		llcInput = promotedPath
	}

	objPath := filepath.Join(dir, "lowered.o")
	llcArgs := []string{"-mtriple=" + tgt.triple, "-O2", "-filetype=obj"}
	if tgt.llcMattr != "" {
		llcArgs = append(llcArgs, "-mattr="+tgt.llcMattr)
	}
	llcArgs = append(llcArgs, "-o", objPath, llcInput)
	if out, err := exec.Command(llc, llcArgs...).CombinedOutput(); err != nil {
		t.Fatalf("[%s] llc failed: %v\n%s", tgt.name, err, out)
	}

	mainC := generateOpDiffCDriver(tgt.cases)
	cPath := filepath.Join(dir, "main.c")
	if err := os.WriteFile(cPath, []byte(mainC), 0o644); err != nil {
		t.Fatal(err)
	}
	plan9asmBin := filepath.Join(dir, "plan9asm_bin")
	ccArgs := append([]string{}, tgt.ccCmd[1:]...)
	ccArgs = append(ccArgs, "-O2", cPath, objPath, "-o", plan9asmBin)
	if out, err := exec.Command(tgt.ccCmd[0], ccArgs...).CombinedOutput(); err != nil {
		t.Fatalf("[%s] C link failed: %v\n%s", tgt.name, err, out)
	}

	// 3. Execute BOTH binaries and compare every single (fn, vector) output bit-for-bit!
	runBin := func(bin string) string {
		var cmd *exec.Cmd
		if len(tgt.runPrefix) > 0 {
			args := append([]string{}, tgt.runPrefix[1:]...)
			args = append(args, bin)
			cmd = exec.Command(tgt.runPrefix[0], args...)
		} else {
			cmd = exec.Command(bin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("[%s] running %s failed: %v\n%s", tgt.name, filepath.Base(bin), err, out)
		}
		return string(out)
	}

	gotOracle := strings.Split(strings.TrimSpace(runBin(oracleBin)), "\n")
	gotPlan9Asm := strings.Split(strings.TrimSpace(runBin(plan9asmBin)), "\n")
	if len(gotOracle) != len(gotPlan9Asm) {
		t.Fatalf("[%s] line count mismatch: go-asm=%d plan9asm=%d", tgt.name, len(gotOracle), len(gotPlan9Asm))
	}

	opByName := make(map[string]opDiffCase, len(tgt.cases))
	for _, tc := range tgt.cases {
		opByName[tc.name] = tc
	}
	var mismatches []string
	seenBadOp := make(map[string]bool)
	for i := range gotOracle {
		if gotOracle[i] == gotPlan9Asm[i] {
			continue
		}
		fields := strings.Fields(gotOracle[i])
		fnName := ""
		if len(fields) > 0 {
			fnName = fields[0]
		}
		if seenBadOp[fnName] {
			continue
		}
		seenBadOp[fnName] = true
		tc := opByName[fnName]
		mismatches = append(mismatches, fmt.Sprintf("MISMATCH [%s] %s (op=%s):\n  go_asm: %s\n  plan9asm  : %s\n  asm:\n%s",
			tgt.name, fnName, tc.opName, gotOracle[i], gotPlan9Asm[i], tc.body))
	}
	t.Logf("[%s] Layer 2 OpTable Differential: %d ops synthesized, %d vector evaluations verified against official `go tool asm` (%d op mismatches)",
		tgt.name, len(tgt.cases), len(gotOracle), len(mismatches))
	if len(mismatches) > 0 {
		t.Fatalf("[%s] %d ops diverged from official `go tool asm`:\n\n%s", tgt.name, len(mismatches), strings.Join(mismatches, "\n\n"))
	}
	verifyNonConstantFlagCoverage(t, tgt, gotOracle)
}

// verifyNonConstantFlagCoverage guards against vacuous flag-packing harnesses
// (e.g., flag-clobbering instructions before SETcc) by asserting that every
// tracked flag bit is observed as both 0 and 1 across the oracle vectors.
func verifyNonConstantFlagCoverage(t *testing.T, tgt opDiffTarget, lines []string) {
	t.Helper()
	var watch map[string]bool
	var wantMask uint64
	switch tgt.goarch {
	case "amd64":
		watch = map[string]bool{"amd64_alu_ADDQ": true, "amd64_alu_SUBQ": true}
		wantMask = 0x1f // CF(0), ZF(1), SF(2), OF(3), PF(4)
	case "386":
		watch = map[string]bool{"x86_32_alu_ADDL": true, "x86_32_alu_SUBL": true}
		wantMask = 0x0f // CF(0), ZF(1), SF(2), OF(3)
	case "arm64":
		watch = map[string]bool{"arm64_alu_ADDS": true, "arm64_alu_SUBS": true}
		wantMask = 0x0f // N(0), Z(1), C(2), V(3)
	case "arm":
		watch = map[string]bool{"arm_cur_alu_flags": true}
		wantMask = 0x0f // N(0), Z(1), C(2), V(3)
	default:
		return
	}
	var seenOne, seenZero uint64
	seenLines := 0
	for _, ln := range lines {
		fields := strings.Fields(ln)
		if len(fields) != 4 || !watch[fields[0]] {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 64)
		if err != nil {
			t.Fatalf("[%s] invalid flag hex %q in %q: %v", tgt.name, fields[3], ln, err)
		}
		seenOne |= flags
		seenZero |= ^flags
		seenLines++
	}
	if seenLines == 0 {
		t.Fatalf("[%s] flag coverage sanity check found 0 oracle rows for %v", tgt.name, watch)
	}
	if (seenOne&wantMask) != wantMask || (seenZero&wantMask) != wantMask {
		t.Fatalf("[%s] vacuous flag harness detected: seenOne=%#x seenZero=%#x wantMask=%#x (expected every flag bit observed as both 0 and 1)",
			tgt.name, seenOne&wantMask, seenZero&wantMask, wantMask)
	}
}

func hostHasX86Feature(feat string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(ln, "flags") {
			for _, f := range strings.Fields(ln) {
				if f == feat {
					return true
				}
			}
			return false
		}
	}
	return false
}

func goToolMinorVersion() int {
	v := strings.TrimPrefix(runtime.Version(), "go")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return 0
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i := 0; i < len(minStr); i++ {
		if minStr[i] < '0' || minStr[i] > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil || maj != 1 {
		return 0
	}
	return min
}

// TestP9VerifyOpTableDifferentialNative runs Layer 2 ground-truth differential
// verification natively on the current host (Apple Silicon arm64 or Linux amd64).
func TestP9VerifyOpTableDifferentialNative(t *testing.T) {
	if goToolMinorVersion() < 27 {
		t.Skipf("requires Go >= 1.27 go tool asm for full NEON/AVX2 mnemonic oracle (have %s)", runtime.Version())
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell/C driver target; native Linux/macOS + cross-exec QEMU cover all 4 arches")
	}
	switch runtime.GOARCH {
	case "arm64":
		cc := "clang"
		if runtime.GOOS == "linux" {
			cc = "cc"
		}
		tgt := opDiffTarget{
			name:    runtime.GOOS + "/arm64",
			goos:    runtime.GOOS,
			goarch:  "arm64",
			arch:    ArchARM64,
			triple:  testTargetTriple(runtime.GOOS, "arm64"),
			ccCmd:   []string{cc},
			ptrSize: 8,
			cases:   synthesizeARM64OpDiffCases(arm64.AllOpSpecs()),
		}
		runOpTableDifferentialTarget(t, tgt)
	case "amd64":
		cc := "cc"
		if runtime.GOOS == "darwin" {
			cc = "clang"
		}
		useSSE42 := hostHasX86Feature("sse4_2")
		useBMI := hostHasX86Feature("bmi1") && hostHasX86Feature("bmi2")
		useAVX2 := hostHasX86Feature("avx2")
		var mattr []string
		if useSSE42 {
			mattr = append(mattr, "+sse4.2", "+popcnt")
		}
		if useBMI {
			mattr = append(mattr, "+bmi", "+bmi2", "+lzcnt")
		}
		if useAVX2 {
			mattr = append(mattr, "+avx2")
		}
		tgt := opDiffTarget{
			name:     runtime.GOOS + "/amd64",
			goos:     runtime.GOOS,
			goarch:   "amd64",
			arch:     ArchAMD64,
			triple:   testTargetTriple(runtime.GOOS, "amd64"),
			llcMattr: strings.Join(mattr, ","),
			ccCmd:    []string{cc},
			ptrSize:  8,
			cases:    synthesizeAMD64OpDiffCases(x86.AllOpSpecs(), useSSE42, useBMI, useAVX2),
		}
		runOpTableDifferentialTarget(t, tgt)
	default:
		t.Skipf("no native op-diff target configured for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

// TestP9VerifyOpTableDifferentialCrossExec runs Layer 2 ground-truth `go tool asm`
// differential verification across ALL FOUR native Go architectures
// (linux/amd64 native, linux/386 QEMU, linux/arm QEMU, linux/arm64 QEMU).
func TestP9VerifyOpTableDifferentialCrossExec(t *testing.T) {
	if os.Getenv("PLAN9ASM_CROSS_EXEC") != "1" {
		t.Skip("set PLAN9ASM_CROSS_EXEC=1 to run 4-arch Linux QEMU OpTable differential verification")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Fatalf("cross-exec requires linux/amd64 host, got %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	useSSE42 := hostHasX86Feature("sse4_2")
	useBMI := hostHasX86Feature("bmi1") && hostHasX86Feature("bmi2")
	useAVX2 := hostHasX86Feature("avx2")
	var amdMattr []string
	if useSSE42 {
		amdMattr = append(amdMattr, "+sse4.2", "+popcnt")
	}
	if useBMI {
		amdMattr = append(amdMattr, "+bmi", "+bmi2", "+lzcnt")
	}
	if useAVX2 {
		amdMattr = append(amdMattr, "+avx2")
	}

	targets := []opDiffTarget{
		{
			name:     "linux/amd64",
			goos:     "linux",
			goarch:   "amd64",
			arch:     ArchAMD64,
			triple:   "x86_64-unknown-linux-gnu",
			llcMattr: strings.Join(amdMattr, ","),
			ccCmd:    []string{"cc"},
			ptrSize:  8,
			cases:    synthesizeAMD64OpDiffCases(x86.AllOpSpecs(), useSSE42, useBMI, useAVX2),
		},
		{
			name:      "linux/386",
			goos:      "linux",
			goarch:    "386",
			arch:      ArchAMD64,
			triple:    "i386-unknown-linux-gnu",
			llcMattr:  "+sse2",
			ccCmd:     []string{"i686-linux-gnu-gcc"},
			runPrefix: []string{"qemu-i386", "-L", "/usr/i686-linux-gnu"},
			ptrSize:   4,
			cases:     synthesize386OpDiffCases(x86.AllOpSpecs()),
		},
		{
			name:      "linux/arm",
			goos:      "linux",
			goarch:    "arm",
			arch:      ArchARM,
			triple:    "armv7-unknown-linux-gnueabihf",
			llcMattr:  "+v7,+vfp3,+d16",
			ccCmd:     []string{"arm-linux-gnueabihf-gcc"},
			runPrefix: []string{"qemu-arm", "-L", "/usr/arm-linux-gnueabihf"},
			ptrSize:   4,
			cases:     synthesizeARM32OpDiffCases(arm.AllOpSpecs()),
		},
		{
			name:      "linux/arm64",
			goos:      "linux",
			goarch:    "arm64",
			arch:      ArchARM64,
			triple:    "aarch64-unknown-linux-gnu",
			llcMattr:  "+crc,+lse",
			ccCmd:     []string{"aarch64-linux-gnu-gcc"},
			runPrefix: []string{"qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"},
			ptrSize:   8,
			cases:     synthesizeARM64OpDiffCases(arm64.AllOpSpecs()),
		},
	}
	for _, tgt := range targets {
		tgt := tgt
		t.Run(tgt.name, func(t *testing.T) {
			runOpTableDifferentialTarget(t, tgt)
		})
	}
}

// TestP9VerifyOpTableSynthesizerCompileAll4Arches cross-compiles all four
// synthesized OpTable suites (amd64, 386, arm, arm64) through official
// `go build` (`go tool asm`), plan9asm Translate, `opt -passes=verify,mem2reg`
// (with Layer 1 undef/poison leak audit), and `llc -filetype=obj`.
func TestP9VerifyOpTableSynthesizerCompileAll4Arches(t *testing.T) {
	if goToolMinorVersion() < 27 {
		t.Skipf("requires Go >= 1.27 go tool asm for full NEON/AVX2 mnemonic oracle (have %s)", runtime.Version())
	}
	llc := findLLVM22Tool("llc")
	if llc == "" {
		t.Skip("llc not found in PATH")
	}
	opt := findLLVM22Tool("opt")
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not found in PATH")
	}
	targets := []opDiffTarget{
		{name: "linux/amd64", goos: "linux", goarch: "amd64", arch: ArchAMD64, triple: "x86_64-unknown-linux-gnu", llcMattr: "+sse4.2,+popcnt,+bmi,+bmi2,+lzcnt,+avx2", ptrSize: 8, cases: synthesizeAMD64OpDiffCases(x86.AllOpSpecs(), true, true, true)},
		{name: "linux/386", goos: "linux", goarch: "386", arch: ArchAMD64, triple: "i386-unknown-linux-gnu", llcMattr: "+sse2", ptrSize: 4, cases: synthesize386OpDiffCases(x86.AllOpSpecs())},
		{name: "linux/arm", goos: "linux", goarch: "arm", arch: ArchARM, triple: "armv7-unknown-linux-gnueabihf", llcMattr: "+v7,+vfp3,+d16", ptrSize: 4, cases: synthesizeARM32OpDiffCases(arm.AllOpSpecs())},
		{name: "linux/arm64", goos: "linux", goarch: "arm64", arch: ArchARM64, triple: "aarch64-unknown-linux-gnu", llcMattr: "+crc,+lse", ptrSize: 8, cases: synthesizeARM64OpDiffCases(arm64.AllOpSpecs())},
	}
	for _, tgt := range targets {
		tgt := tgt
		t.Run(tgt.name, func(t *testing.T) {
			sSrc, sigs := buildOpDiffSFile(t, tgt)
			dir := t.TempDir()
			oracleDir := filepath.Join(dir, "oracle")
			if err := os.MkdirAll(oracleDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(oracleDir, "go.mod"), []byte("module p9verify_oracle\n\ngo 1.20\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			decls, mainGo := generateOpDiffGoDriver(tgt.cases)
			if err := os.WriteFile(filepath.Join(oracleDir, "ops_decl.go"), []byte(decls), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(oracleDir, "main.go"), []byte(mainGo), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(oracleDir, "ops_"+tgt.goarch+".s"), []byte(sSrc), 0o644); err != nil {
				t.Fatal(err)
			}
			goBuild := exec.Command(goBin, "build", "-o", filepath.Join(dir, "oracle_bin"), ".")
			goBuild.Dir = oracleDir
			goBuild.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+tgt.goos, "GOARCH="+tgt.goarch)
			if out, err := goBuild.CombinedOutput(); err != nil {
				t.Fatalf("[%s] official go tool asm build failed: %v\n%s", tgt.name, err, out)
			}
			parsed, err := Parse(tgt.arch, sSrc)
			if err != nil {
				t.Fatalf("[%s] plan9asm Parse failed: %v", tgt.name, err)
			}
			ll, err := Translate(parsed, Options{
				TargetTriple: tgt.triple,
				Goarch:       tgt.goarch,
				Sigs:         sigs,
				ResolveSym:   func(s string) string { return strings.TrimPrefix(s, "·") },
			})
			if err != nil {
				t.Fatalf("[%s] plan9asm Translate failed: %v", tgt.name, err)
			}
			llPath := filepath.Join(dir, "lowered.ll")
			if err := os.WriteFile(llPath, []byte(ll), 0o644); err != nil {
				t.Fatal(err)
			}
			llcInput := llPath
			if opt != "" {
				promotedPath := filepath.Join(dir, "lowered.mem2reg.ll")
				if out, err := exec.Command(opt, "-S", "-passes=verify,mem2reg", llPath, "-o", promotedPath).CombinedOutput(); err != nil {
					t.Fatalf("[%s] opt -passes=verify,mem2reg failed: %v\n%s", tgt.name, err, out)
				}
				promotedBytes, err := os.ReadFile(promotedPath)
				if err != nil {
					t.Fatalf("[%s] read promoted IR %s: %v", tgt.name, promotedPath, err)
				}
				if leaks := auditMem2RegUndefPoison(string(promotedBytes)); len(leaks) > 0 {
					if len(leaks) > 20 {
						leaks = leaks[:20]
					}
					t.Fatalf("[%s] Layer 1 undef/poison leak after mem2reg:\n%s", tgt.name, strings.Join(leaks, "\n"))
				}
				llcInput = promotedPath
			}
			llcArgs := []string{"-mtriple=" + tgt.triple, "-O2", "-filetype=obj", "-mattr=" + tgt.llcMattr, "-o", filepath.Join(dir, "lowered.o"), llcInput}
			if out, err := exec.Command(llc, llcArgs...).CombinedOutput(); err != nil {
				t.Fatalf("[%s] llc failed: %v\n%s", tgt.name, err, out)
			}
			t.Logf("[%s] compiled %d synthesized ops cleanly through official go tool asm + plan9asm + mem2reg + llc", tgt.name, len(tgt.cases))
		})
	}
}

// sanitizeOpDiffIdent converts a Plan 9 mnemonic into a valid Go/C identifier.
func sanitizeOpDiffIdent(prefix, s string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
			b.WriteByte(ch)
		} else {
			b.WriteString("_" + strconv.Itoa(int(ch)))
		}
	}
	return b.String()
}
