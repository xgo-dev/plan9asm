package x86

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
)

var x86TargetFeaturesAttr = regexp.MustCompile(`"target-features"\s*=\s*"([^"]*)"`)

// RequiredInstrFeatures returns the sorted, deduplicated LLVM x86 target
// features needed to lower ins without extra global -mattr flags.
func RequiredInstrFeatures(goarch string, ins asm.Instr) []string {
	var out []string
	add := func(feats ...string) {
		for _, f := range feats {
			if f == "" {
				continue
			}
			found := false
			for _, cur := range out {
				if cur == f {
					found = true
					break
				}
			}
			if !found {
				out = append(out, f)
			}
		}
	}

	if f := AVX512SpecialFPFeatures(ins.Op, ins.Args); f != "" {
		add(strings.Split(f, ",")...)
	}

	op := strings.ToUpper(string(ins.Op))
	baseOp, _, _ := strings.Cut(op, ".")

	switch {
	case strings.HasPrefix(baseOp, "CRC32"):
		add("+crc32", "+sse4.2")
	case baseOp == "PCLMULQDQ" || baseOp == "VPCLMULQDQ":
		add("+pclmul", "+sse4.1")
	case baseOp == "PSHUFB" || baseOp == "VPSHUFB":
		add("+ssse3")
	case baseOp == "AESENC" || baseOp == "AESENCLAST" || baseOp == "AESDEC" || baseOp == "AESDECLAST" ||
		baseOp == "AESIMC" || baseOp == "AESKEYGENASSIST" ||
		baseOp == "VAESIMC" || baseOp == "VAESKEYGENASSIST":
		add("+aes")
	case baseOp == "VAESENC" || baseOp == "VAESENCLAST" || baseOp == "VAESDEC" || baseOp == "VAESDECLAST":
		if len(ins.Args) == 3 && ins.Args[2].Kind == asm.OpReg {
			switch {
			case isAMD64ZReg(ins.Args[2].Reg):
				add("+avx512f", "+vaes")
			case isAMD64YReg(ins.Args[2].Reg):
				add("+avx", "+vaes")
			default:
				add("+aes")
			}
		} else {
			add("+aes")
		}
	case baseOp == "RDRANDW" || baseOp == "RDRANDL" || baseOp == "RDRANDQ":
		add("+rdrnd")
	case baseOp == "RDSEEDW" || baseOp == "RDSEEDL" || baseOp == "RDSEEDQ":
		add("+rdseed")
	case baseOp == "SHA256MSG1" || baseOp == "SHA256MSG2" || baseOp == "SHA256RNDS2" ||
		baseOp == "SHA1NEXTE" || baseOp == "SHA1MSG1" || baseOp == "SHA1MSG2" || baseOp == "SHA1RNDS4":
		add("+sha")
	}

	if goarch == "386" {
		switch baseOp {
		case "STMXCSR", "LDMXCSR", "VSTMXCSR", "VLDMXCSR", "FXRSTOR", "FXRSTOR64":
			add("+sse")
		case "MOVOU", "PCMPEQB", "PCMPEQL", "PMOVMSKB", "VPMOVMSKB":
			add("+sse2")
		}
	}

	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// AlwaysExecutedFeatures returns the sorted comma-separated subset of target
// features that are guaranteed to execute on every path from entry to any
// exit or call/syscall boundary in fn. Features only executed on conditional
// paths are omitted from the outer function so baseline fallback branches
// never get promoted to extended encodings (e.g. VEX/EVEX).
func AlwaysExecutedFeatures(goarch string, fn asm.Func) string {
	all := map[string]bool{}
	for _, ins := range fn.Instrs {
		for _, f := range RequiredInstrFeatures(goarch, ins) {
			all[f] = true
		}
	}
	if len(all) == 0 {
		return ""
	}

	blocks := amd64SplitBlocks(fn)
	if len(blocks) == 0 {
		return ""
	}
	labelToIdx := make(map[string]int, len(blocks))
	for i, blk := range blocks {
		labelToIdx[blk.name] = i
	}

	blockSuccs := make([][]int, len(blocks))
	blockExits := make([]bool, len(blocks))
	for i, blk := range blocks {
		if len(blk.instrs) == 0 {
			if i+1 < len(blocks) {
				blockSuccs[i] = []int{i + 1}
			} else {
				blockExits[i] = true
			}
			continue
		}
		last := blk.instrs[len(blk.instrs)-1]
		op := asm.Op(strings.ToUpper(string(last.Op)))
		switch {
		case op == asm.OpRET || op == "UD2" || op == "UNDEF" || op == "HLT":
			blockExits[i] = true
		case op == "JMP":
			if tgt, ok := x86LocalBranchTarget(last, labelToIdx); ok {
				blockSuccs[i] = []int{tgt}
			} else {
				blockExits[i] = true
			}
		case isX86CondJumpOp(op):
			if tgt, ok := x86LocalBranchTarget(last, labelToIdx); ok {
				blockSuccs[i] = append(blockSuccs[i], tgt)
			} else {
				blockExits[i] = true
			}
			if i+1 < len(blocks) {
				blockSuccs[i] = append(blockSuccs[i], i+1)
			} else {
				blockExits[i] = true
			}
		default:
			if i+1 < len(blocks) {
				blockSuccs[i] = []int{i + 1}
			} else {
				blockExits[i] = true
			}
		}
	}

	always := map[string]bool{}
	for feat := range all {
		// Pre-classify each block with respect to feat:
		//   blockHitsFeat[i]: executes an instruction requiring feat before any
		//                     external call, trap, or exit boundary.
		//   blockAvoids[i]:   can exit, call, or trap without executing feat.
		blockHitsFeat := make([]bool, len(blocks))
		blockAvoids := make([]bool, len(blocks))
		for bi, blk := range blocks {
			hit := false
			avoid := false
			for _, ins := range blk.instrs {
				for _, f := range RequiredInstrFeatures(goarch, ins) {
					if f == feat {
						hit = true
						break
					}
				}
				if hit {
					break
				}
				op := strings.ToUpper(string(ins.Op))
				switch op {
				case "CALL", "SYSCALL", "SYSENTER", "INT", "INT1", "INT3", "INTO", "ICEBP", "UD2", "UNDEF", "HLT", "BOUND", "XABORT":
					avoid = true
				}
				if avoid {
					break
				}
			}
			blockHitsFeat[bi] = hit
			if !hit && (avoid || blockExits[bi]) {
				blockAvoids[bi] = true
			}
		}

		// 3-color DFS from block 0 in the subgraph that stops at blocks
		// guaranteed to execute feat. Any reachable exit/call/trap OR any
		// reachable cycle (e.g. a non-returning polling/spin fallback loop)
		// means feat is NOT guaranteed to execute on every invocation.
		const (
			white = 0
			gray  = 1
			black = 2
		)
		color := make([]uint8, len(blocks))
		avoidable := false
		reachedFeat := false

		var dfs func(bi int)
		dfs = func(bi int) {
			if avoidable {
				return
			}
			if blockHitsFeat[bi] {
				reachedFeat = true
				return
			}
			if blockAvoids[bi] {
				avoidable = true
				return
			}
			switch color[bi] {
			case gray:
				// Cycle reachable from entry without executing feat.
				avoidable = true
				return
			case black:
				return
			}
			color[bi] = gray
			for _, next := range blockSuccs[bi] {
				dfs(next)
				if avoidable {
					return
				}
			}
			color[bi] = black
		}
		dfs(0)
		if reachedFeat && !avoidable {
			always[feat] = true
		}
	}
	return joinFeatureSet(always)
}

// isX86IntrinsicOnlySafeFeature reports whether enabling feat on an amd64 outer
// function cannot cause LLVM ISel to emit non-SSE2 baseline instructions on
// fallback paths that never call the corresponding intrinsic.
//
// Restricted to amd64 (where SSE2 is architectural baseline) because features
// like +aes/+pclmul/+sha imply +sse2 in LLVM's X86 subtarget, which could emit
// SSE2 instructions on non-SSE2 386 CPUs.
func isX86IntrinsicOnlySafeFeature(goarch, triple, feat string) bool {
	if goarch == "386" {
		return false
	}
	switch feat {
	case "+aes", "+pclmul", "+crc32", "+rdrnd", "+rdseed":
		return true
	case "+sha":
		return matchesX86Target(goarch, triple)
	default:
		return false
	}
}

// OuterFunctionFeatures returns the sorted comma-separated x86 target features
// safe to attach to the outer function definition for goarch/triple. It merges
// AlwaysExecutedFeatures with intrinsic-only features used in fn (without
// promoting +sse4.1/+sse4.2/+ssse3/+avx/+avx512f) so early-return length checks
// in CRC32/AES/PCLMUL/SHA functions never degrade hot loops into per-instruction
// noinline stack-spill helpers.
func OuterFunctionFeatures(goarch, triple string, fn asm.Func) string {
	set := map[string]bool{}
	if always := AlwaysExecutedFeatures(goarch, fn); always != "" {
		for _, f := range strings.Split(always, ",") {
			if f != "" {
				set[f] = true
			}
		}
	}
	if !matchesX86Target(goarch, triple) {
		// Cross-target or target-agnostic lowering uses portable SHA IR.
		delete(set, "+sha")
	}
	for _, ins := range fn.Instrs {
		for _, f := range RequiredInstrFeatures(goarch, ins) {
			if isX86IntrinsicOnlySafeFeature(goarch, triple, f) {
				set[f] = true
			}
		}
	}
	return joinFeatureSet(set)
}

func x86InstrNeedsScratchHelper(goarch string, ins asm.Instr, hasOuter func(...string) bool) bool {
	op := strings.ToUpper(string(ins.Op))
	baseOp, _, _ := strings.Cut(op, ".")
	switch {
	case strings.HasPrefix(baseOp, "CRC32"):
		return false // CRC32 helper passes scalar integers directly (no stack scratch).
	case baseOp == "PCLMULQDQ" || baseOp == "VPCLMULQDQ":
		return !hasOuter("+pclmul")
	case baseOp == "SHA256MSG1" || baseOp == "SHA256MSG2" || baseOp == "SHA256RNDS2" ||
		baseOp == "SHA1NEXTE" || baseOp == "SHA1MSG1" || baseOp == "SHA1MSG2" || baseOp == "SHA1RNDS4":
		return false // SHA falls back to portable IR without stack scratch helpers.
	case baseOp == "RDRANDW" || baseOp == "RDRANDL" || baseOp == "RDRANDQ" ||
		baseOp == "RDSEEDW" || baseOp == "RDSEEDL" || baseOp == "RDSEEDQ" ||
		baseOp == "STMXCSR" || baseOp == "LDMXCSR" || baseOp == "VSTMXCSR" || baseOp == "VLDMXCSR":
		return false
	default:
		need := RequiredInstrFeatures(goarch, ins)
		return len(need) > 0 && !hasOuter(need...)
	}
}

func x86LocalBranchTarget(ins asm.Instr, labelToIdx map[string]int) (int, bool) {
	if len(ins.Args) != 1 {
		return 0, false
	}
	arg := ins.Args[0]
	var name string
	switch arg.Kind {
	case asm.OpIdent:
		name = arg.Ident
	case asm.OpLabel:
		name = arg.Sym
	default:
		return 0, false
	}
	idx, ok := labelToIdx[name]
	return idx, ok
}

func joinFeatureSet(set map[string]bool) string {
	if len(set) == 0 {
		return ""
	}
	list := make([]string, 0, len(set))
	for f := range set {
		list = append(list, f)
	}
	sort.Strings(list)
	return strings.Join(list, ",")
}

func parseExplicitTargetFeatures(attrs string) map[string]bool {
	out := map[string]bool{}
	m := x86TargetFeaturesAttr.FindStringSubmatch(attrs)
	if len(m) < 2 {
		return out
	}
	for _, f := range strings.Split(m[1], ",") {
		f = strings.TrimSpace(f)
		if strings.HasPrefix(f, "+") {
			out[f] = true
		}
	}
	return out
}

func (c *amd64Ctx) initFeatureOutlining(fn asm.Func, attrRef func(string) string, usedSymbols map[string]bool) {
	c.featureOutliningInitialized = true
	c.featureAttrRef = attrRef
	if usedSymbols == nil {
		usedSymbols = make(map[string]bool)
	}
	c.usedSymbols = usedSymbols
	c.outerFeatures = parseExplicitTargetFeatures(c.sig.Attrs)
	outer := AlwaysExecutedFeatures(c.goarch, fn)
	if attrRef != nil {
		outer = OuterFunctionFeatures(c.goarch, c.targetTriple, fn)
	}
	if outer != "" {
		for _, f := range strings.Split(outer, ",") {
			if f != "" {
				c.outerFeatures[f] = true
			}
		}
	}
	if c.goarch != "386" {
		// SSE and SSE2 are architectural baselines on amd64.
		c.outerFeatures["+sse"] = true
		c.outerFeatures["+sse2"] = true
	}
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			if x86InstrNeedsScratchHelper(c.goarch, ins, c.hasOuterFeatures) {
				c.needsFeatScratch = true
				return
			}
		}
	}
}

func (c *amd64Ctx) hasOuterFeatures(feats ...string) bool {
	if !c.featureOutliningInitialized {
		return true
	}
	for _, f := range feats {
		if f != "" && !c.outerFeatures[f] {
			return false
		}
	}
	return true
}

func (c *amd64Ctx) helperAttr(features string) string {
	if c.featureAttrRef != nil {
		return c.featureAttrRef(features)
	}
	return fmt.Sprintf("noinline \"target-features\"=%q", features)
}

func (c *amd64Ctx) getOrDefineFeatHelper(key, retTy, params, features, body string) string {
	if c.featHelpers == nil {
		c.featHelpers = make(map[string]string)
	}
	if name, ok := c.featHelpers[key]; ok {
		return name
	}
	idx := len(c.featHelpers)
	sym := asm.UniqueHelperSymbol("x86", c.sig.Name, idx, c.usedSymbols)
	c.featHelpers[key] = sym
	attr := c.helperAttr(features)
	fmt.Fprintf(&c.helperDefs, "\ndefine private %s %s(%s) unnamed_addr %s {\n%s}\n", retTy, sym, params, attr, body)
	return sym
}

func (c *amd64Ctx) emitX86CRC32Call(suffix, retTy, accTy, accVal, srcTy, srcVal string) string {
	t := c.newTmp()
	if c.hasOuterFeatures("+crc32") {
		fmt.Fprintf(c.b, "  %%%s = call %s @llvm.x86.sse42.crc32.%s(%s %s, %s %s)\n",
			t, retTy, suffix, accTy, accVal, srcTy, srcVal)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		"crc32."+suffix,
		retTy,
		fmt.Sprintf("%s %%a, %s %%b", accTy, srcTy),
		"+crc32,+sse4.2",
		fmt.Sprintf("  %%r = call %s @llvm.x86.sse42.crc32.%s(%s %%a, %s %%b)\n  ret %s %%r\n", retTy, suffix, accTy, srcTy, retTy),
	)
	fmt.Fprintf(c.b, "  %%%s = call %s %s(%s %s, %s %s)\n", t, retTy, helper, accTy, accVal, srcTy, srcVal)
	return "%" + t
}

func (c *amd64Ctx) emitX86RandCall(llvmOp string, width int, ty asm.LLVMType) string {
	feat := "+rdrnd"
	if llvmOp == "rdseed" {
		feat = "+rdseed"
	}
	retTy := fmt.Sprintf("{ %s, i32 }", ty)
	t := c.newTmp()
	if c.hasOuterFeatures(feat) {
		fmt.Fprintf(c.b, "  %%%s = call %s @llvm.x86.%s.%d()\n", t, retTy, llvmOp, width)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		fmt.Sprintf("%s.%d", llvmOp, width),
		retTy,
		"",
		feat,
		fmt.Sprintf("  %%r = call %s @llvm.x86.%s.%d()\n  ret %s %%r\n", retTy, llvmOp, width, retTy),
	)
	fmt.Fprintf(c.b, "  %%%s = call %s %s()\n", t, retTy, helper)
	return "%" + t
}

func (c *amd64Ctx) emitX86MXCSRCall(op, ptr string) {
	if c.hasOuterFeatures("+sse") {
		fmt.Fprintf(c.b, "  call void @llvm.x86.sse.%s(ptr %s)\n", op, ptr)
		return
	}
	helper := c.getOrDefineFeatHelper(
		"sse."+op,
		"void",
		"ptr %p",
		"+sse",
		fmt.Sprintf("  call void @llvm.x86.sse.%s(ptr %%p)\n  ret void\n", op),
	)
	fmt.Fprintf(c.b, "  call void %s(ptr %s)\n", helper, ptr)
}

func (c *amd64Ctx) emitX86PMovMskB128(vec16 string) string {
	t := c.newTmp()
	if c.hasOuterFeatures("+sse2") {
		fmt.Fprintf(c.b, "  %%%s = call i32 @llvm.x86.sse2.pmovmskb.128(<16 x i8> %s)\n", t, vec16)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		"sse2.pmovmskb.128",
		"i32",
		"ptr %p",
		"+sse2",
		"  %v = load <16 x i8>, ptr %p, align 1\n  %r = call i32 @llvm.x86.sse2.pmovmskb.128(<16 x i8> %v)\n  ret i32 %r\n",
	)
	fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %%x86_feat_arg0, align 1\n", vec16)
	fmt.Fprintf(c.b, "  %%%s = call i32 %s(ptr %%x86_feat_arg0)\n", t, helper)
	return "%" + t
}

func (c *amd64Ctx) emitX86PShufB128(src, mask string) string {
	t := c.newTmp()
	if c.hasOuterFeatures("+ssse3") {
		fmt.Fprintf(c.b, "  %%%s = call <16 x i8> @llvm.x86.ssse3.pshuf.b.128(<16 x i8> %s, <16 x i8> %s)\n", t, src, mask)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		"ssse3.pshufb.128",
		"void",
		"ptr %out, ptr %a, ptr %b",
		"+ssse3",
		"  %va = load <16 x i8>, ptr %a, align 1\n  %vb = load <16 x i8>, ptr %b, align 1\n  %r = call <16 x i8> @llvm.x86.ssse3.pshuf.b.128(<16 x i8> %va, <16 x i8> %vb)\n  store <16 x i8> %r, ptr %out, align 1\n  ret void\n",
	)
	fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %%x86_feat_arg0, align 1\n", src)
	fmt.Fprintf(c.b, "  store <16 x i8> %s, ptr %%x86_feat_arg1, align 1\n", mask)
	fmt.Fprintf(c.b, "  call void %s(ptr %%x86_feat_res, ptr %%x86_feat_arg0, ptr %%x86_feat_arg1)\n", helper)
	fmt.Fprintf(c.b, "  %%%s = load <16 x i8>, ptr %%x86_feat_res, align 1\n", t)
	return "%" + t
}

func (c *amd64Ctx) emitX86PCLMULQDQ(a, b string, imm int64) string {
	imm &= 0xff
	t := c.newTmp()
	if c.hasOuterFeatures("+pclmul") {
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @llvm.x86.pclmulqdq(<2 x i64> %s, <2 x i64> %s, i8 %d)\n", t, a, b, imm)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		fmt.Sprintf("pclmulqdq.%d", imm),
		"void",
		"ptr %out, ptr %a, ptr %b",
		"+pclmul,+sse4.1",
		fmt.Sprintf("  %%va = load <2 x i64>, ptr %%a, align 1\n  %%vb = load <2 x i64>, ptr %%b, align 1\n  %%r = call <2 x i64> @llvm.x86.pclmulqdq(<2 x i64> %%va, <2 x i64> %%vb, i8 %d)\n  store <2 x i64> %%r, ptr %%out, align 1\n  ret void\n", imm),
	)
	fmt.Fprintf(c.b, "  store <2 x i64> %s, ptr %%x86_feat_arg0, align 1\n", a)
	fmt.Fprintf(c.b, "  store <2 x i64> %s, ptr %%x86_feat_arg1, align 1\n", b)
	fmt.Fprintf(c.b, "  call void %s(ptr %%x86_feat_res, ptr %%x86_feat_arg0, ptr %%x86_feat_arg1)\n", helper)
	fmt.Fprintf(c.b, "  %%%s = load <2 x i64>, ptr %%x86_feat_res, align 1\n", t)
	return "%" + t
}

func (c *amd64Ctx) emitX86AESRound(llvmOp string, bits int, state, key string) string {
	nQwords := bits / 64
	qTy := fmt.Sprintf("<%d x i64>", nQwords)
	intr := "llvm.x86.aesni." + llvmOp
	feats := []string{"+aes"}
	featStr := "+aes"
	switch bits {
	case 256:
		intr += ".256"
		feats = []string{"+avx", "+vaes"}
		featStr = "+avx,+vaes"
	case 512:
		intr += ".512"
		feats = []string{"+avx512f", "+vaes"}
		featStr = "+avx512f,+vaes"
	}
	t := c.newTmp()
	if c.hasOuterFeatures(feats...) {
		fmt.Fprintf(c.b, "  %%%s = call %s @%s(%s %s, %s %s)\n", t, qTy, intr, qTy, state, qTy, key)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		intr,
		"void",
		"ptr %out, ptr %a, ptr %b",
		featStr,
		fmt.Sprintf("  %%va = load %s, ptr %%a, align 1\n  %%vb = load %s, ptr %%b, align 1\n  %%r = call %s @%s(%s %%va, %s %%vb)\n  store %s %%r, ptr %%out, align 1\n  ret void\n",
			qTy, qTy, qTy, intr, qTy, qTy, qTy),
	)
	fmt.Fprintf(c.b, "  store %s %s, ptr %%x86_feat_arg0, align 1\n", qTy, state)
	fmt.Fprintf(c.b, "  store %s %s, ptr %%x86_feat_arg1, align 1\n", qTy, key)
	fmt.Fprintf(c.b, "  call void %s(ptr %%x86_feat_res, ptr %%x86_feat_arg0, ptr %%x86_feat_arg1)\n", helper)
	fmt.Fprintf(c.b, "  %%%s = load %s, ptr %%x86_feat_res, align 1\n", t, qTy)
	return "%" + t
}

func (c *amd64Ctx) emitX86AESIMC(src string) string {
	t := c.newTmp()
	if c.hasOuterFeatures("+aes") {
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @llvm.x86.aesni.aesimc(<2 x i64> %s)\n", t, src)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		"aesni.aesimc",
		"void",
		"ptr %out, ptr %a",
		"+aes",
		"  %va = load <2 x i64>, ptr %a, align 1\n  %r = call <2 x i64> @llvm.x86.aesni.aesimc(<2 x i64> %va)\n  store <2 x i64> %r, ptr %out, align 1\n  ret void\n",
	)
	fmt.Fprintf(c.b, "  store <2 x i64> %s, ptr %%x86_feat_arg0, align 1\n", src)
	fmt.Fprintf(c.b, "  call void %s(ptr %%x86_feat_res, ptr %%x86_feat_arg0)\n", helper)
	fmt.Fprintf(c.b, "  %%%s = load <2 x i64>, ptr %%x86_feat_res, align 1\n", t)
	return "%" + t
}

func (c *amd64Ctx) emitX86AESKeyGenAssist(src string, imm int64) string {
	imm &= 0xff
	t := c.newTmp()
	if c.hasOuterFeatures("+aes") {
		fmt.Fprintf(c.b, "  %%%s = call <2 x i64> @llvm.x86.aesni.aeskeygenassist(<2 x i64> %s, i8 %d)\n", t, src, imm)
		return "%" + t
	}
	helper := c.getOrDefineFeatHelper(
		fmt.Sprintf("aesni.aeskeygenassist.%d", imm),
		"void",
		"ptr %out, ptr %a",
		"+aes",
		fmt.Sprintf("  %%va = load <2 x i64>, ptr %%a, align 1\n  %%r = call <2 x i64> @llvm.x86.aesni.aeskeygenassist(<2 x i64> %%va, i8 %d)\n  store <2 x i64> %%r, ptr %%out, align 1\n  ret void\n", imm),
	)
	fmt.Fprintf(c.b, "  store <2 x i64> %s, ptr %%x86_feat_arg0, align 1\n", src)
	fmt.Fprintf(c.b, "  call void %s(ptr %%x86_feat_res, ptr %%x86_feat_arg0)\n", helper)
	fmt.Fprintf(c.b, "  %%%s = load <2 x i64>, ptr %%x86_feat_res, align 1\n", t)
	return "%" + t
}
