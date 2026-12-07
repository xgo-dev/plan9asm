package arm64

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/asm"
	"github.com/xgo-dev/plan9asm/internal/exclusive"
)

var arm64TargetFeaturesAttr = regexp.MustCompile(`"target-features"\s*=\s*"([^"]*)"`)

// RequiredInstrFeatures returns the sorted, deduplicated LLVM AArch64 target
// features needed to lower ins without extra global -mattr flags.
func RequiredInstrFeatures(ins asm.Instr) []string {
	var featureSet []string
	add := func(features ...string) {
		for _, feature := range features {
			if feature == "" {
				continue
			}
			exists := false
			for _, v := range featureSet {
				if v == feature {
					exists = true
					break
				}
			}
			if !exists {
				featureSet = append(featureSet, feature)
			}
		}
	}

	op := strings.ToUpper(string(ins.Op))
	if ins.Op == asm.OpWORD && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" {
		w := uint32(ins.Args[0].Imm)
		// Fast filter: SVE encodings have bits [28:25] == 0b0010, CRC32 encodings
		// have bits [29:21] == 0b011010110 and [15:13] == 0b010, and AArch64
		// crypto / 64-bit PMULL encodings live in top-byte 0x4e/0x5e/0xce or
		// (w & 0xbfe0fc00) == 0x0ee0e000.
		hi := w >> 24
		if (w>>25)&15 == 2 || ((w>>21)&0x1ff == 0xd6 && (w>>13)&7 == 2) ||
			hi == 0x4e || hi == 0x5e || hi == 0xce || (w&0xbfe0fc00) == 0x0ee0e000 {
			if decoded, ok := DecodeRawWord(w); ok {
				op = strings.ToUpper(string(decoded.Op))
				ins = decoded
			}
		}
	}

	fp8Features := SVEFP8TargetFeatures(ins.Op, ins.Args)
	if fp8Features != "" {
		add(strings.Split(fp8Features, ",")...)
	}

	if strings.HasPrefix(op, "CRC32") {
		add("+crc")
	}
	switch op {
	case "AESE", "AESD", "AESMC", "AESIMC":
		add("+aes")
	case "VPMULL", "VPMULL2":
		if !(len(ins.Args) > 0 && strings.Contains(strings.ToUpper(string(ins.Args[0].Reg)), ".B")) {
			add("+aes")
		}
	case "SHA1C", "SHA1H", "SHA1M", "SHA1P", "SHA1SU0", "SHA1SU1",
		"SHA256H", "SHA256H2", "SHA256SU0", "SHA256SU1":
		add("+sha2")
	case "SHA512H", "SHA512H2", "SHA512SU0", "SHA512SU1",
		"VEOR3", "VBCAX", "VRAX1", "VXAR":
		add("+sha3")
	}
	if arm64InstrUsesSVE(op, ins) {
		add("+sve")
	}
	if arm64InstrUsesF64MM(op, ins) {
		add("+f64mm")
	}
	if arm64InstrUsesSVE2p1(op, ins) {
		add("+sve", "+sve2", "+sve2p1")
	}
	if arm64InstrUsesSVE2(op) || SVEIntUsesSVE2(ins.Op) ||
		((op == "ZMLA" || op == "ZMLS") && len(ins.Args) == 3) ||
		(op == "ZTBL" && len(ins.Args) == 3 && len(ins.Args[1].RegList) == 2) {
		add("+sve", "+sve2")
	}
	if len(ins.Args) == 3 && (op == "ZFCVTNT" || op == "ZFCVTXNT" || op == "ZBFCVT" || op == "ZBFCVTNT") {
		pred := strings.ToUpper(ins.Args[1].String())
		if strings.HasSuffix(pred, ".Z") || strings.HasSuffix(pred, "/Z") {
			add("+sve2p2")
		}
	}
	switch op {
	case "ZFRINT32X", "ZFRINT32Z", "ZFRINT64X", "ZFRINT64Z", "ZEXPAND", "PFIRSTP", "PLASTP":
		add("+sve2p2")
	case "ZFAMAX", "ZFAMIN":
		add("+sve2", "+faminmax")
	case "ZLUTI2", "ZLUTI4":
		add("+sve2", "+lut")
	case "ZBDEP", "ZBEXT", "ZBGRP":
		add("+sve2-bitperm")
	case "ZAESD", "ZAESE":
		if len(ins.Args) != 0 && ins.Args[len(ins.Args)-1].Kind == asm.OpRegList {
			add("+sve2", "+sve-aes2")
		} else {
			add("+sve2-aes")
		}
	case "ZAESDIMC", "ZAESEMC", "ZPMULL", "ZPMLAL":
		add("+sve2", "+sve-aes2")
	case "ZAESIMC", "ZAESMC":
		add("+sve2-aes")
	case "ZPMULLB", "ZPMULLT":
		if len(ins.Args) == 3 && strings.HasSuffix(strings.ToUpper(ins.Args[2].String()), ".Q") {
			add("+sve2-aes")
		} else {
			add("+sve", "+sve2")
		}
	case "ZRAX1":
		add("+sve2-sha3")
	case "ZSM4E", "ZSM4EKEY":
		add("+sve2-sm4")
	case "ZUSDOT", "ZSUDOT", "ZSMMLA", "ZUMMLA", "ZUSMMLA":
		add("+i8mm")
	case "ZBFDOT", "ZBFMMLA", "ZBFMLALB", "ZBFMLALT", "ZBFMLSLB", "ZBFMLSLT":
		add("+bf16")
	case "ZBFADD", "ZBFSUB", "ZBFMUL", "ZBFMAX", "ZBFMAXNM", "ZBFMIN", "ZBFMINNM",
		"ZBFMLA", "ZBFMLS", "ZBFCLAMP":
		add("+sve2", "+bf16", "+sve-b16b16")
	case "ZBFSCALE":
		add("+sve2", "+bf16", "+sve-b16b16", "+sve-bfscale")
	case "ZBFCVT", "ZBFCVTNT":
		add("+bf16")
	case "ZREVD":
		add("+sme")
	case "ZFMMLA":
		if fp8Features != "" {
			break
		}
		if len(ins.Args) == 3 && strings.HasSuffix(strings.ToUpper(ins.Args[2].String()), ".D") {
			add("+f64mm")
		} else {
			add("+f32mm")
		}
	}

	if len(featureSet) == 0 {
		return nil
	}
	sort.Strings(featureSet)
	return featureSet
}

func arm64InstrUsesSVE(op string, ins asm.Instr) bool {
	if dot := strings.IndexByte(op, '.'); dot >= 0 {
		op = op[:dot]
	}
	switch op {
	case "RDVL", "ADDVL", "ADDPL", "CTERMEQ", "CTERMEQW", "CTERMNE", "CTERMNEW",
		"CNTB", "CNTH", "CNTW", "CNTD", "SETFFR",
		"PLDR", "PSTR", "PPFALSE", "PPTRUE", "PWRFFR", "PRDFFR", "PRDFFRS", "PPTEST",
		"PCNTP", "PFIRSTP", "PLASTP", "PINCP", "PDECP", "PREV", "PSEL",
		"PAND", "PANDS", "PBIC", "PBICS", "PEOR", "PEORS", "PNAND", "PNANDS",
		"PNOR", "PNORS", "PORN", "PORNS", "PORR", "PORRS":
		return true
	}
	if strings.HasPrefix(op, "PWHILE") || strings.HasPrefix(op, "PPRF") ||
		strings.HasPrefix(op, "PBRK") || strings.HasPrefix(op, "PSQINC") ||
		strings.HasPrefix(op, "PSQDEC") || strings.HasPrefix(op, "PUQINC") ||
		strings.HasPrefix(op, "PUQDEC") ||
		(len(op) >= 2 && op[0] == 'Z' && op[1] >= 'A' && op[1] <= 'Z') {
		return true
	}
	if !arm64IsBranchOp(op) {
		for _, a := range ins.Args {
			switch a.Kind {
			case asm.OpReg:
				if arm64IsSVERegToken(string(a.Reg), false) {
					return true
				}
			case asm.OpIdent:
				if arm64IsSVERegToken(a.Ident, false) {
					return true
				}
			case asm.OpSym:
				if !strings.Contains(a.Sym, "(") && arm64IsSVERegToken(a.Sym, false) {
					return true
				}
			case asm.OpRegList:
				for _, r := range a.RegList {
					if arm64IsSVERegToken(string(r), false) {
						return true
					}
				}
			}
		}
	}
	return false
}

func arm64IsBranchOp(op string) bool {
	if strings.HasPrefix(op, "B.") {
		return true
	}
	switch op {
	case "B", "BL", "BLR", "JMP", "CALL", "CBZ", "CBNZ", "CBZW", "CBNZW", "TBZ", "TBNZ",
		"BEQ", "BNE", "BHS", "BLO", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC", "BHI", "BLS",
		"BGE", "BLT", "BGT", "BLE", "BAL", "BNV":
		return true
	}
	return false
}

func arm64IsSVERegToken(raw string, pnOnly bool) bool {
	u := strings.ToUpper(strings.TrimSpace(raw))
	var rest string
	maxIdx := 15
	switch {
	case strings.HasPrefix(u, "PN"):
		rest = u[2:]
	case !pnOnly && strings.HasPrefix(u, "Z"):
		rest = u[1:]
		maxIdx = 31
	case !pnOnly && strings.HasPrefix(u, "P"):
		rest = u[1:]
	default:
		return false
	}
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	if i == 0 || i > 2 {
		return false
	}
	n, err := strconv.Atoi(rest[:i])
	if err != nil || n < 0 || n > maxIdx {
		return false
	}
	if i == len(rest) {
		return true
	}
	return rest[i] == '.' || rest[i] == '/' || rest[i] == '['
}

func arm64ArgHasElemSuffix(arg asm.Operand, elem byte) bool {
	u := strings.ToUpper(strings.TrimSpace(arg.String()))
	dot := strings.IndexByte(u, '.')
	if dot < 0 || dot+1 >= len(u) {
		return false
	}
	return u[dot+1] == elem
}

func arm64InstrUsesF64MM(op string, ins asm.Instr) bool {
	if strings.HasPrefix(op, "ZLD1RO") {
		return true
	}
	switch op {
	case "ZZIP1", "ZZIP2", "ZUZP1", "ZUZP2", "ZTRN1", "ZTRN2":
		if len(ins.Args) == 3 {
			return strings.HasSuffix(strings.ToUpper(ins.Args[2].String()), ".Q")
		}
	}
	return false
}

func arm64InstrUsesSVE2p1(op string, ins asm.Instr) bool {
	switch op {
	case "PPEXT", "ZLD1Q", "ZLD2Q", "ZLD3Q", "ZLD4Q", "ZST1Q", "ZST2Q", "ZST3Q", "ZST4Q",
		"ZZIPQ1", "ZZIPQ2", "ZUZPQ1", "ZUZPQ2", "ZPMOV", "ZEXTQ",
		"ZADDQV", "ZANDQV", "ZEORQV", "ZORQV", "ZSMAXQV", "ZSMINQV", "ZUMAXQV", "ZUMINQV",
		"ZFADDQV", "ZFMAXQV", "ZFMAXNMQV", "ZFMINQV", "ZFMINNMQV",
		"ZDUPQ", "ZTBLQ", "ZTBXQ", "ZSCLAMP", "ZUCLAMP", "ZFCLAMP",
		"ZBFMLSLB", "ZBFMLSLT", "ZBFCLAMP",
		"ZSQCVTN", "ZSQCVTUN", "ZUQCVTN", "ZSQRSHRN", "ZSQRSHRUN", "ZUQRSHRN":
		return true
	case "ZSDOT", "ZUDOT", "ZFDOT":
		if len(ins.Args) == 3 && arm64ArgHasElemSuffix(ins.Args[1], 'H') && arm64ArgHasElemSuffix(ins.Args[2], 'S') {
			return true
		}
	case "PWHILEGE", "PWHILEGT", "PWHILEHI", "PWHILEHS", "PWHILELE", "PWHILELO", "PWHILELS", "PWHILELT":
		if len(ins.Args) == 3 && ins.Args[2].Kind == asm.OpRegList {
			return true
		}
	}
	if !arm64IsBranchOp(op) {
		for _, arg := range ins.Args {
			switch arg.Kind {
			case asm.OpReg:
				if arm64IsSVERegToken(string(arg.Reg), true) {
					return true
				}
			case asm.OpIdent:
				if arm64IsSVERegToken(arg.Ident, true) {
					return true
				}
			case asm.OpSym:
				if !strings.Contains(arg.Sym, "(") && arm64IsSVERegToken(arg.Sym, true) {
					return true
				}
			case asm.OpRegList:
				for _, r := range arg.RegList {
					if arm64IsSVERegToken(string(r), true) {
						return true
					}
				}
			}
		}
	}
	return false
}

func arm64InstrUsesSVE2(op string) bool {
	if dot := strings.IndexByte(op, '.'); dot >= 0 {
		op = op[:dot]
	}
	switch op {
	case "PWHILEGE", "PWHILEGEW", "PWHILEGT", "PWHILEGTW",
		"PWHILEHI", "PWHILEHIW", "PWHILEHS", "PWHILEHSW",
		"PWHILERW", "PWHILEWR", "ZUMULLB", "ZFLOGB", "ZFCVTLT", "ZFCVTNT", "ZFCVTX", "ZFCVTXNT",
		"ZFADDP", "ZFMAXP", "ZFMAXNMP", "ZFMINP", "ZFMINNMP",
		"ZBCAX", "ZBSL", "ZBSL1N", "ZBSL2N", "ZEOR3", "ZNBSL", "ZXAR", "ZTBX", "ZMATCH", "ZNMATCH",
		"ZFMLALB", "ZFMLALT", "ZFMLSLB", "ZFMLSLT",
		"ZCADD", "ZCDOT", "ZCMLA", "ZSQCADD", "ZSQRDCMLAH", "ZBFCVTNT":
		return true
	}
	return false
}

func arm64NormalizeOp(raw asm.Op) asm.Op {
	op := strings.ToUpper(string(raw))
	if strings.HasPrefix(op, "B.") {
		op = "B" + op[2:]
		if op == "BAL" {
			op = "B"
		}
		return asm.Op(op)
	}
	if dot := strings.IndexByte(op, '.'); dot >= 0 {
		op = op[:dot]
	}
	return asm.Op(op)
}

func arm64IsCallOrTrapOp(op asm.Op) bool {
	switch arm64NormalizeOp(op) {
	case "BL", "BLR", "CALL", "SVC", "HVC", "SMC", "BRK", "BREAK", "HLT", "UDF", "UNDEF", asm.OpRET:
		return true
	}
	return false
}

func arm64IsCallOrTrapInstr(ins asm.Instr) bool {
	if arm64IsCallOrTrapOp(ins.Op) {
		return true
	}
	if ins.Op == asm.OpWORD && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" {
		w := uint32(ins.Args[0].Imm)
		// Fast path for AArch64 exception generation (SVC/HVC/SMC/BRK/HLT/DCPS:
		// bits[31:24]=0xd4), permanently undefined (UDF: bits[31:16]=0x0000),
		// BL (bits[31:26]=0x25), and BLR (bits[31:10]=0x358fc0).
		if (w>>24) == 0xd4 || (w>>16) == 0x0000 || (w>>26) == 0x25 || (w&0xfffffc1f) == 0xd63f0000 {
			return true
		}
		if decoded, ok := DecodeRawWord(w); ok {
			return arm64IsCallOrTrapOp(decoded.Op)
		}
	}
	return false
}

func arm64ResolveCFGTarget(blocks []arm64Block, labelToIdx map[string]int, bi int, op asm.Operand) (int, bool) {
	if op.Kind == asm.OpSym && strings.HasSuffix(strings.TrimSpace(op.Sym), "(SB)") {
		return 0, false
	}
	if tgt, ok := arm64BranchTarget(op); ok {
		if idx, found := labelToIdx[tgt]; found {
			return idx, true
		}
		return 0, false
	}
	if op.Kind == asm.OpMem && op.Mem.Base == asm.PC && bi >= 0 && bi < len(blocks) {
		block := blocks[bi]
		dest := block.startPC + int64(len(block.instrs)) - 1 + op.Mem.Off
		for idx, b := range blocks {
			if len(b.instrs) != 0 && b.startPC == dest {
				return idx, true
			}
		}
	}
	return 0, false
}

func arm64BuildCFG(blocks []arm64Block) (blockSuccs [][]int, blockExits []bool) {
	labelToIdx := make(map[string]int, len(blocks))
	for i, blk := range blocks {
		labelToIdx[blk.name] = i
		for _, alias := range blk.aliases {
			labelToIdx[alias] = i
		}
	}
	blockSuccs = make([][]int, len(blocks))
	blockExits = make([]bool, len(blocks))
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
		if last.Op == exclusive.ExitOpcode {
			if len(last.Args) == 1 {
				if tgt, ok := arm64ResolveCFGTarget(blocks, labelToIdx, i, last.Args[0]); ok {
					blockSuccs[i] = append(blockSuccs[i], tgt)
				} else {
					blockExits[i] = true
				}
			} else {
				blockExits[i] = true
			}
			if i+1 < len(blocks) {
				blockSuccs[i] = append(blockSuccs[i], i+1)
			} else {
				blockExits[i] = true
			}
			continue
		}
		op := arm64NormalizeOp(last.Op)
		if last.Op == asm.OpWORD && len(last.Args) == 1 && last.Args[0].Kind == asm.OpImm && last.Args[0].ImmRaw == "" {
			if decoded, ok := DecodeRawWord(uint32(last.Args[0].Imm)); ok {
				op = arm64NormalizeOp(decoded.Op)
			}
		}
		switch op {
		case asm.OpRET, "UNDEF":
			blockExits[i] = true
		case "BREAK", "BRK", "HLT", "UDF":
			// Traps may exit/deliver a signal (so features after them are NOT
			// always executed), but a signal handler or debugger can advance PC
			// and resume at the fallthrough block, matching lowerBlockBody's
			// fallthrough branch.
			blockExits[i] = true
			if i+1 < len(blocks) {
				blockSuccs[i] = []int{i + 1}
			}
		case "B", "JMP":
			if len(last.Args) == 1 {
				if tgt, ok := arm64ResolveCFGTarget(blocks, labelToIdx, i, last.Args[0]); ok {
					blockSuccs[i] = []int{tgt}
				} else {
					blockExits[i] = true
				}
			} else {
				blockExits[i] = true
			}
		case "BEQ", "BNE", "BLO", "BHI", "BLT", "BGE", "BLE", "BGT", "BHS", "BLS",
			"BMI", "BPL", "BVS", "BVC", "BCC", "BCS",
			"CBZ", "CBNZ", "CBZW", "CBNZW", "TBZ", "TBNZ":
			if len(last.Args) > 0 {
				if tgt, ok := arm64ResolveCFGTarget(blocks, labelToIdx, i, last.Args[len(last.Args)-1]); ok {
					blockSuccs[i] = append(blockSuccs[i], tgt)
				} else {
					blockExits[i] = true
				}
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
	return blockSuccs, blockExits
}

func arm64BlocksForFeatures(fn asm.Func) []arm64Block {
	if lowered, groups, err := exclusive.Rewrite(fn, true, false); err == nil && len(groups) > 0 {
		return arm64SplitBlocks(lowered)
	}
	return arm64SplitBlocks(fn)
}

// AlwaysExecutedFeatures returns the sorted comma-separated subset of ARM64
// target features guaranteed to execute on every path from entry before any
// return, tail jump, external call, trap, or cycle. Conditional features (such
// as SVE or CRC32 behind a runtime CPU feature check) are excluded so baseline
// CPUs (e.g. Cortex-A53) never execute extended prologue/fallback instructions
// at -O0 or -O2.
func alwaysExecutedFeaturesFrom(blocks []arm64Block, blockSuccs [][]int, blockExits []bool, start int) map[string]bool {
	if start < 0 || start >= len(blocks) {
		return nil
	}
	reach := make([]bool, len(blocks))
	reach[start] = true
	q := []int{start}
	all := map[string]bool{}
	for len(q) > 0 {
		bi := q[0]
		q = q[1:]
		for _, ins := range blocks[bi].instrs {
			for _, f := range RequiredInstrFeatures(ins) {
				all[f] = true
			}
		}
		for _, next := range blockSuccs[bi] {
			if !reach[next] {
				reach[next] = true
				q = append(q, next)
			}
		}
	}
	if len(all) == 0 {
		return nil
	}

	always := map[string]bool{}
	for feat := range all {
		blockHitsFeat := make([]bool, len(blocks))
		blockAvoids := make([]bool, len(blocks))
		for bi, blk := range blocks {
			if !reach[bi] {
				continue
			}
			hit := false
			avoid := false
			for _, ins := range blk.instrs {
				for _, f := range RequiredInstrFeatures(ins) {
					if f == feat {
						hit = true
						break
					}
				}
				if hit {
					break
				}
				if arm64IsCallOrTrapInstr(ins) {
					avoid = true
					break
				}
			}
			blockHitsFeat[bi] = hit
			if !hit && (avoid || blockExits[bi]) {
				blockAvoids[bi] = true
			}
		}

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
		dfs(start)
		if reachedFeat && !avoidable {
			always[feat] = true
		}
	}
	return always
}

func AlwaysExecutedFeatures(fn asm.Func) string {
	blocks := arm64BlocksForFeatures(fn)
	if len(blocks) == 0 {
		return ""
	}
	blockSuccs, blockExits := arm64BuildCFG(blocks)
	return arm64JoinFeatureSet(alwaysExecutedFeaturesFrom(blocks, blockSuccs, blockExits, 0))
}

func isAppleMacARM64Triple(triple string) bool {
	if !IsTarget(triple) {
		return false
	}
	t := strings.ToLower(triple)
	return strings.Contains(t, "-darwin") || strings.Contains(t, "-macos")
}

// isARM64IntrinsicOnlySafeFeature reports whether enabling feat on the outer
// function cannot cause LLVM ISel to emit non-baseline instructions on fallback
// paths that never execute the corresponding intrinsic.
//
// +crc, +aes, and +sha2 are strictly intrinsic-only in LLVM AArch64.
// +sha3 can auto-select EOR3 for 3-way NEON XORs, so it is only safe on
// conditional paths when the target baseline guarantees SHA3 (Apple Silicon
// macOS/Darwin) or when AlwaysExecutedFeatures proves it runs unconditionally.
func isARM64IntrinsicOnlySafeFeature(triple, feat string) bool {
	switch feat {
	case "+crc", "+aes", "+sha2":
		return true
	case "+sha3":
		return isAppleMacARM64Triple(triple)
	default:
		return false
	}
}

// OuterFunctionFeatures returns the sorted comma-separated AArch64 target
// features safe to attach to the outer function definition for triple. It
// combines AlwaysExecutedFeatures with intrinsic-only features used anywhere in
// fn so early-return length checks (e.g. crc32/aes/sha256) never degrade hot
// loops into per-instruction noinline helpers or fixed-register .inst shuffles.
func OuterFunctionFeatures(triple string, fn asm.Func) string {
	set := map[string]bool{}
	if always := AlwaysExecutedFeatures(fn); always != "" {
		for _, f := range strings.Split(always, ",") {
			if f != "" {
				set[f] = true
			}
		}
	}
	for _, ins := range fn.Instrs {
		for _, f := range RequiredInstrFeatures(ins) {
			if isARM64IntrinsicOnlySafeFeature(triple, f) {
				set[f] = true
			}
		}
	}
	return arm64JoinFeatureSet(set)
}

func arm64JoinFeatureSet(set map[string]bool) string {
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

func parseARM64ExplicitTargetFeatures(attrs string) map[string]bool {
	out := map[string]bool{}
	m := arm64TargetFeaturesAttr.FindStringSubmatch(attrs)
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

type arm64RegionHelper struct {
	sym        string
	features   string
	entries    []int
	included   []bool
	frontier   map[int]*arm64RegionHelper
	children   []*arm64RegionHelper
	returnable bool
	exitBlocks []int
	canRet     bool
}

type arm64RegionPlan struct {
	outerIncluded  []bool
	frontierHelper map[int]*arm64RegionHelper
	helpers        []*arm64RegionHelper
	exitStubs      map[int]bool
	stateSlots     []string // ordered alloca slot names shared via %__arm64_state
	stateRegs      []asm.Reg
	stateVRegs     []int
	stateZRegs     []int
	statePRegs     []int
	hasRetSlot     bool
}

func (c *arm64Ctx) initFeatureOutlining(fn asm.Func, attrRef func(string) string, usedSymbols map[string]bool) {
	c.featureOutliningInitialized = true
	c.featureAttrRef = attrRef
	if usedSymbols == nil {
		usedSymbols = make(map[string]bool)
	}
	c.usedSymbols = usedSymbols
	seq := 0
	c.helperSeq = &seq
	c.outerFeatures = parseARM64ExplicitTargetFeatures(c.sig.Attrs)
	outer := AlwaysExecutedFeatures(fn)
	if attrRef != nil {
		outer = OuterFunctionFeatures(c.targetTriple, fn)
	}
	if outer != "" {
		for _, f := range strings.Split(outer, ",") {
			if f != "" {
				c.outerFeatures[f] = true
			}
		}
	}
	c.planFeatureRegionOutlining()
}

func (c *arm64Ctx) nextHelperSymbol() string {
	if c.helperSeq == nil {
		seq := 0
		c.helperSeq = &seq
	}
	idx := *c.helperSeq
	*c.helperSeq = idx + 1
	return asm.UniqueHelperSymbol("arm64", c.sig.Name, idx, c.usedSymbols)
}

func (c *arm64Ctx) hasOuterFeatures(feats ...string) bool {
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

func (c *arm64Ctx) helperAttr(features string) string {
	if c.featureAttrRef != nil {
		return c.featureAttrRef(features)
	}
	return fmt.Sprintf("noinline \"target-features\"=%q", features)
}

func arm64IsNonRegionFeature(f string) bool {
	switch f {
	case "+crc", "+aes", "+sha2", "+sha3":
		return true
	}
	return false
}

func arm64InstrMissingRegionFeature(ins asm.Instr, curFeatures map[string]bool) bool {
	for _, f := range RequiredInstrFeatures(ins) {
		if arm64IsNonRegionFeature(f) {
			continue
		}
		if !curFeatures[f] {
			return true
		}
	}
	return false
}

func (c *arm64Ctx) instrNeedsRegionOutlining(ins asm.Instr) bool {
	return arm64InstrMissingRegionFeature(ins, c.outerFeatures)
}

func copyFeatureSet(src map[string]bool) map[string]bool {
	dst := make(map[string]bool, len(src))
	for k, v := range src {
		if v {
			dst[k] = true
		}
	}
	return dst
}

func (c *arm64Ctx) blockMissingNonCRC(bi int, curFeatures map[string]bool) bool {
	for _, ins := range c.blocks[bi].instrs {
		if arm64InstrMissingRegionFeature(ins, curFeatures) {
			return true
		}
	}
	return false
}

func (c *arm64Ctx) blockRequiresFeature(bi int, feat string) bool {
	for _, ins := range c.blocks[bi].instrs {
		for _, f := range RequiredInstrFeatures(ins) {
			if f == feat {
				return true
			}
		}
	}
	return false
}

func (c *arm64Ctx) blockFeatureSet(bi int, base map[string]bool) map[string]bool {
	feats := copyFeatureSet(base)
	for _, ins := range c.blocks[bi].instrs {
		for _, f := range RequiredInstrFeatures(ins) {
			if !arm64IsNonRegionFeature(f) {
				feats[f] = true
			}
		}
	}
	if always := alwaysExecutedFeaturesFrom(c.blocks, c.cfgSuccs, c.cfgExits, bi); len(always) > 0 {
		for _, f := range []string{"+crc", "+aes", "+sha2", "+sha3"} {
			if always[f] {
				feats[f] = true
			}
		}
	}
	return feats
}

func (c *arm64Ctx) splitBeforeConditionalFeatures() {
	usedNames := make(map[string]bool, len(c.blocks)+1)
	usedLLVMNames := make(map[string]bool, len(c.blocks)+1)
	registerName := func(name string) {
		usedNames[name] = true
		usedLLVMNames[asm.LLVMBlockName(name)] = true
	}
	registerName("entry")
	for _, blk := range c.blocks {
		registerName(blk.name)
		for _, alias := range blk.aliases {
			registerName(alias)
		}
	}

	splitSeq := 0
	nextSplitName := func() string {
		for {
			splitSeq++
			cand := fmt.Sprintf("__feat_split_%d", splitSeq)
			if !usedNames[cand] && !usedLLVMNames[asm.LLVMBlockName(cand)] {
				registerName(cand)
				return cand
			}
		}
	}

	var out []arm64Block
	changed := false
	for _, blk := range c.blocks {
		segStart := 0
		segName := blk.name
		segAliases := blk.aliases
		seenBoundary := false
		seenFeats := copyFeatureSet(c.outerFeatures)

		for i, ins := range blk.instrs {
			if seenBoundary && arm64InstrMissingRegionFeature(ins, seenFeats) {
				splitIdx := i
				for splitIdx > segStart && strings.EqualFold(string(blk.instrs[splitIdx-1].Op), "ZMOVPRFX") {
					splitIdx--
				}
				if splitIdx > segStart {
					changed = true
					out = append(out, arm64Block{
						startPC: blk.startPC + int64(segStart),
						name:    segName,
						aliases: segAliases,
						instrs:  blk.instrs[segStart:splitIdx],
					})
					segStart = splitIdx
					segName = nextSplitName()
					segAliases = nil
					seenBoundary = false
					seenFeats = copyFeatureSet(c.outerFeatures)
					for j := splitIdx; j <= i; j++ {
						for _, f := range RequiredInstrFeatures(blk.instrs[j]) {
							if f != "+crc" {
								seenFeats[f] = true
							}
						}
					}
					if arm64IsCallOrTrapInstr(ins) {
						seenBoundary = true
					}
					continue
				}
			}
			for _, f := range RequiredInstrFeatures(ins) {
				if f != "+crc" {
					seenFeats[f] = true
				}
			}
			if arm64IsCallOrTrapInstr(ins) {
				seenBoundary = true
			}
		}
		out = append(out, arm64Block{
			startPC: blk.startPC + int64(segStart),
			name:    segName,
			aliases: segAliases,
			instrs:  blk.instrs[segStart:],
		})
	}
	if changed {
		c.blocks = out
	}
}

func (c *arm64Ctx) reachableFrom(entries []int) []bool {
	reach := make([]bool, len(c.blocks))
	q := make([]int, 0, len(entries))
	for _, ei := range entries {
		if ei >= 0 && ei < len(c.blocks) && !reach[ei] {
			reach[ei] = true
			q = append(q, ei)
		}
	}
	for len(q) > 0 {
		bi := q[0]
		q = q[1:]
		for _, next := range c.cfgSuccs[bi] {
			if !reach[next] {
				reach[next] = true
				q = append(q, next)
			}
		}
	}
	return reach
}

// buildReturnableSubHelpers partitions reach blocks under baseFeats into:
//   - carrierIncluded: blocks whose instructions are all satisfied by baseFeats
//   - frontier: map from every remaining block bi in reach to its returnable
//     feature-specific helper (one helper per distinct exact feature set -> O(K))
//   - helpers: ordered slice of those returnable helpers.
func (c *arm64Ctx) buildReturnableSubHelpers(entries []int, reach []bool, baseFeats map[string]bool) (carrierIncluded []bool, frontier map[int]*arm64RegionHelper, helpers []*arm64RegionHelper) {
	carrierIncluded = make([]bool, len(c.blocks))
	frontier = map[int]*arm64RegionHelper{}
	byFeatures := map[string]*arm64RegionHelper{}

	for bi := 0; bi < len(c.blocks); bi++ {
		if !reach[bi] {
			continue
		}
		if !c.blockMissingNonCRC(bi, baseFeats) {
			carrierIncluded[bi] = true
			continue
		}
		featStr := arm64JoinFeatureSet(c.blockFeatureSet(bi, baseFeats))
		h, ok := byFeatures[featStr]
		if !ok {
			h = &arm64RegionHelper{
				sym:        c.nextHelperSymbol(),
				features:   featStr,
				included:   make([]bool, len(c.blocks)),
				returnable: true,
			}
			byFeatures[featStr] = h
			helpers = append(helpers, h)
		}
		h.included[bi] = true
		frontier[bi] = h
	}

	entrySet := make(map[int]bool, len(entries))
	for _, ei := range entries {
		entrySet[ei] = true
	}
	for _, h := range helpers {
		neededEntry := map[int]bool{}
		exitSet := map[int]bool{}
		for bi, inc := range h.included {
			if !inc {
				continue
			}
			if entrySet[bi] {
				neededEntry[bi] = true
			}
			if c.cfgExits[bi] {
				h.canRet = true
			}
			for _, next := range c.cfgSuccs[bi] {
				if !h.included[next] {
					exitSet[next] = true
				}
			}
		}
		for p := 0; p < len(c.blocks); p++ {
			if !reach[p] || h.included[p] {
				continue
			}
			for _, next := range c.cfgSuccs[p] {
				if h.included[next] {
					neededEntry[next] = true
				}
			}
		}
		for bi := range neededEntry {
			h.entries = append(h.entries, bi)
		}
		sort.Ints(h.entries)
		for bi := range exitSet {
			h.exitBlocks = append(h.exitBlocks, bi)
		}
		sort.Ints(h.exitBlocks)
	}
	return carrierIncluded, frontier, helpers
}

func (c *arm64Ctx) planFeatureRegionOutlining() {
	hasRegionCond := false
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			if c.instrNeedsRegionOutlining(ins) {
				hasRegionCond = true
				break
			}
		}
		if hasRegionCond {
			break
		}
	}
	if !hasRegionCond {
		return
	}

	c.splitBeforeConditionalFeatures()
	c.cfgSuccs, c.cfgExits = arm64BuildCFG(c.blocks)

	outerCond := make([]bool, len(c.blocks))
	for bi := range c.blocks {
		outerCond[bi] = c.blockMissingNonCRC(bi, c.outerFeatures)
	}
	if outerCond[0] {
		return
	}

	// Case 1: Tier 0 already carries +sve (so it already holds all scalable
	// Z/P allocas). Partition all blocks reachable from entry directly into
	// Tier-0 native blocks + O(K) returnable feature helpers.
	if c.outerFeatures["+sve"] {
		reach := c.reachableFrom([]int{0})
		outerIncluded, frontierHelper, helpers := c.buildReturnableSubHelpers([]int{0}, reach, c.outerFeatures)
		c.regionPlan = &arm64RegionPlan{
			outerIncluded:  outerIncluded,
			frontierHelper: frontierHelper,
			helpers:        helpers,
		}
		return
	}

	// Case 2: Tier 0 does not carry +sve (baseline CPU). Keep every block
	// reachable without crossing into any condBlock in Tier 0.
	outerIncluded := make([]bool, len(c.blocks))
	queue := []int{0}
	outerIncluded[0] = true
	for len(queue) > 0 {
		bi := queue[0]
		queue = queue[1:]
		for _, next := range c.cfgSuccs[bi] {
			if outerCond[next] || outerIncluded[next] {
				continue
			}
			outerIncluded[next] = true
			queue = append(queue, next)
		}
	}

	frontierSet := map[int]bool{}
	for bi, inOuter := range outerIncluded {
		if !inOuter {
			continue
		}
		for _, next := range c.cfgSuccs[bi] {
			if outerCond[next] {
				frontierSet[next] = true
			}
		}
	}
	if len(frontierSet) == 0 {
		// Conditional instructions exist only in unreachable dead blocks.
		c.regionPlan = &arm64RegionPlan{outerIncluded: outerIncluded}
		return
	}

	frontier := make([]int, 0, len(frontierSet))
	for bi := range frontierSet {
		frontier = append(frontier, bi)
	}
	sort.Ints(frontier)

	// Check whether every frontier entry is self-contained (every block
	// reachable from entryIdx is already satisfied by features guaranteed on
	// entering entryIdx). When so (e.g. single-tier GuardCopy, dispatch1,
	// TwoTierSVE, rawbrk), emit direct tail-call helpers without an
	// intermediate +sve carrier.
	allSelfContained := true
	entryFeats := make(map[int]string, len(frontier))
	entryReach := make(map[int][]bool, len(frontier))
	for _, ei := range frontier {
		feats := copyFeatureSet(c.outerFeatures)
		for f := range alwaysExecutedFeaturesFrom(c.blocks, c.cfgSuccs, c.cfgExits, ei) {
			feats[f] = true
		}
		for f := range c.blockFeatureSet(ei, feats) {
			feats[f] = true
		}
		reach := c.reachableFrom([]int{ei})
		for bi, r := range reach {
			if r && c.blockMissingNonCRC(bi, feats) {
				allSelfContained = false
				break
			}
		}
		entryFeats[ei] = arm64JoinFeatureSet(feats)
		entryReach[ei] = reach
	}

	frontierHelper := make(map[int]*arm64RegionHelper, len(frontier))
	var helpers []*arm64RegionHelper

	if allSelfContained {
		byFeatures := map[string]*arm64RegionHelper{}
		for _, ei := range frontier {
			featStr := entryFeats[ei]
			h, ok := byFeatures[featStr]
			if !ok {
				h = &arm64RegionHelper{
					sym:      c.nextHelperSymbol(),
					features: featStr,
					included: make([]bool, len(c.blocks)),
				}
				byFeatures[featStr] = h
				helpers = append(helpers, h)
			}
			h.entries = append(h.entries, ei)
			for bi, r := range entryReach[ei] {
				if r {
					h.included[bi] = true
				}
			}
			frontierHelper[ei] = h
		}
		c.regionPlan = &arm64RegionPlan{
			outerIncluded:  outerIncluded,
			frontierHelper: frontierHelper,
			helpers:        helpers,
		}
		return
	}

	// General multi-tier / multi-feature case (e.g. nested SVE1->SVE2 or
	// sequential independent feature probes dispatch2..dispatch5): route all
	// +sve-requiring frontiers into ONE shared +sve carrier helper that holds
	// all scalable Z/P slots once and dispatches to O(K) returnable feature
	// helpers — preventing 2^K helper blowup while keeping every tier strictly
	// scoped to its guaranteed features.
	var sveEntries []int
	byDirectFeats := map[string]*arm64RegionHelper{}
	for _, ei := range frontier {
		if c.blockRequiresFeature(ei, "+sve") {
			sveEntries = append(sveEntries, ei)
			continue
		}
		featStr := entryFeats[ei]
		h, ok := byDirectFeats[featStr]
		if !ok {
			h = &arm64RegionHelper{
				sym:      c.nextHelperSymbol(),
				features: featStr,
				included: make([]bool, len(c.blocks)),
			}
			byDirectFeats[featStr] = h
			helpers = append(helpers, h)
		}
		h.entries = append(h.entries, ei)
		for bi, r := range entryReach[ei] {
			if r {
				h.included[bi] = true
			}
		}
		frontierHelper[ei] = h
	}

	if len(sveEntries) > 0 {
		carrierFeats := copyFeatureSet(c.outerFeatures)
		carrierFeats["+sve"] = true
		carrierReach := c.reachableFrom(sveEntries)
		carrier := &arm64RegionHelper{
			sym:      c.nextHelperSymbol(),
			features: arm64JoinFeatureSet(carrierFeats),
			entries:  sveEntries,
		}
		carrier.included, carrier.frontier, carrier.children = c.buildReturnableSubHelpers(sveEntries, carrierReach, carrierFeats)
		helpers = append(helpers, carrier)
		for _, ei := range sveEntries {
			frontierHelper[ei] = carrier
		}
	}

	c.regionPlan = &arm64RegionPlan{
		outerIncluded:  outerIncluded,
		frontierHelper: frontierHelper,
		helpers:        helpers,
	}
}

func (c *arm64Ctx) regionPlanNeedsRetSlot() bool {
	if c.regionPlan == nil || c.sig.Ret == asm.Void {
		return false
	}
	for _, h := range c.regionPlan.helpers {
		if h.returnable {
			return true
		}
	}
	return false
}

// scanFPResultWrites pre-populates fpResWritten and fpResAddrTaken across all
// blocks whenever region outlining is active so RET statements lowered in the
// outer function, carrier, or returnable helpers agree on FP slot returns
// regardless of emission order.
func (c *arm64Ctx) scanFPResultWrites() {
	if len(c.fpResults) == 0 {
		return
	}
	for _, blk := range c.blocks {
		for _, ins := range blk.instrs {
			for i, arg := range ins.Args {
				if arg.Kind == asm.OpFPAddr {
					c.markFPResultAddrTaken(arg.FPOffset)
				} else if arg.Kind == asm.OpFP && i == len(ins.Args)-1 {
					c.markFPResultWritten(arg.FPOffset)
					op := arm64NormalizeOp(ins.Op)
					switch op {
					case "STP", "VST1":
						c.markFPResultWritten(arg.FPOffset + 8)
					case "STPW":
						c.markFPResultWritten(arg.FPOffset + 4)
					}
				}
			}
		}
	}
}

func (c *arm64Ctx) populateRegionStateSlots() {
	regs := make([]string, 0, len(c.regSlot))
	for r := range c.regSlot {
		regs = append(regs, string(r))
	}
	sort.Strings(regs)
	stateRegs := make([]asm.Reg, 0, len(regs))
	for _, rs := range regs {
		r := asm.Reg(rs)
		stateRegs = append(stateRegs, r)
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.regSlot[r])
	}
	c.regionPlan.stateRegs = stateRegs

	vIdx := make([]int, 0, len(c.vRegSlot))
	for i := range c.vRegSlot {
		vIdx = append(vIdx, i)
	}
	sort.Ints(vIdx)
	c.regionPlan.stateVRegs = vIdx
	for _, i := range vIdx {
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.vRegSlot[i])
	}

	zIdx := make([]int, 0, len(c.zRegSlot))
	for i := range c.zRegSlot {
		zIdx = append(zIdx, i)
	}
	sort.Ints(zIdx)
	c.regionPlan.stateZRegs = zIdx
	for _, i := range zIdx {
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.zRegSlot[i])
	}

	pIdx := make([]int, 0, len(c.pRegSlot))
	for i := range c.pRegSlot {
		pIdx = append(pIdx, i)
	}
	sort.Ints(pIdx)
	c.regionPlan.statePRegs = pIdx
	for _, i := range pIdx {
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.pRegSlot[i])
	}

	c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.flagsNSlot, c.flagsZSlot, c.flagsCSlot, c.flagsVSlot)
	if c.fpFrameBytes != 0 {
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, "%fp_frame")
	}
	for _, r := range c.fpResults {
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.fpResAllocaIdx[r.Index])
	}
	if c.retSlot != "" {
		c.regionPlan.hasRetSlot = true
		c.regionPlan.stateSlots = append(c.regionPlan.stateSlots, c.retSlot)
	}
	fmt.Fprintf(c.b, "  %%__arm64_state = alloca [%d x ptr], align 8\n", len(c.regionPlan.stateSlots))
}

func (c *arm64Ctx) emitARM64CRC32Call(intr, crcVal, dataTy, dataVal string) string {
	t := c.newTmp()
	if c.hasOuterFeatures("+crc") {
		fmt.Fprintf(c.b, "  %%%s = call i32 @%s(i32 %s, %s %s)\n", t, intr, crcVal, dataTy, dataVal)
		return "%" + t
	}
	helper := c.getOrDefineCRC32Helper(intr, dataTy)
	fmt.Fprintf(c.b, "  %%%s = call i32 %s(i32 %s, %s %s)\n", t, helper, crcVal, dataTy, dataVal)
	return "%" + t
}

func (c *arm64Ctx) getOrDefineCRC32Helper(intr, dataTy string) string {
	if c.featHelpers == nil {
		c.featHelpers = make(map[string]string)
	}
	if name, ok := c.featHelpers[intr]; ok {
		return name
	}
	sym := c.nextHelperSymbol()
	c.featHelpers[intr] = sym
	attr := c.helperAttr("+crc")
	fmt.Fprintf(&c.helperDefs,
		"\ndefine private i32 %s(i32 %%a, %s %%b) unnamed_addr %s {\n  %%r = call i32 @%s(i32 %%a, %s %%b)\n  ret i32 %%r\n}\n",
		sym, dataTy, attr, intr, dataTy)
	return sym
}

func (c *arm64Ctx) emitRegionFrontierStub(bi int, h *arm64RegionHelper) {
	fmt.Fprintf(c.b, "\n%s:\n", c.blockLabel(bi))
	nSlots := len(c.regionPlan.stateSlots)
	for i, slot := range c.regionPlan.stateSlots {
		gep := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = getelementptr inbounds [%d x ptr], ptr %%__arm64_state, i64 0, i64 %d\n", gep, nSlots, i)
		fmt.Fprintf(c.b, "  store ptr %s, ptr %%%s, align 8\n", slot, gep)
	}
	var callArgs []string
	for i, ty := range c.sig.Args {
		callArgs = append(callArgs, fmt.Sprintf("%s %%arg%d", ty, i))
	}
	callArgs = append(callArgs, fmt.Sprintf("i32 %d", bi), "ptr %__arm64_state")

	if !h.returnable {
		if c.sig.Ret == asm.Void {
			fmt.Fprintf(c.b, "  call void %s(%s)\n", h.sym, strings.Join(callArgs, ", "))
			c.b.WriteString("  ret void\n")
			return
		}
		res := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = call %s %s(%s)\n", res, c.sig.Ret, h.sym, strings.Join(callArgs, ", "))
		fmt.Fprintf(c.b, "  ret %s %%%s\n", c.sig.Ret, res)
		return
	}

	next := c.newTmp()
	fmt.Fprintf(c.b, "  %%%s = call i32 %s(%s)\n", next, h.sym, strings.Join(callArgs, ", "))
	emitRetFromSlot := func() {
		if c.sig.Ret == asm.Void {
			c.emitFuncRet("")
			return
		}
		rv := c.newTmp()
		fmt.Fprintf(c.b, "  %%%s = load %s, ptr %s\n", rv, c.sig.Ret, c.retSlot)
		c.emitFuncRet("%" + rv)
	}
	switch {
	case len(h.exitBlocks) == 0 && h.canRet:
		emitRetFromSlot()
	case len(h.exitBlocks) == 0:
		c.b.WriteString("  unreachable\n")
	case len(h.exitBlocks) == 1 && !h.canRet:
		fmt.Fprintf(c.b, "  br label %%%s\n", c.blockLabel(h.exitBlocks[0]))
	default:
		retLbl := fmt.Sprintf("p9ret_%d", bi)
		fmt.Fprintf(c.b, "  switch i32 %%%s, label %%%s [\n", next, retLbl)
		for _, ei := range h.exitBlocks {
			fmt.Fprintf(c.b, "    i32 %d, label %%%s\n", ei, c.blockLabel(ei))
		}
		c.b.WriteString("  ]\n")
		fmt.Fprintf(c.b, "%s:\n", retLbl)
		if h.canRet {
			emitRetFromSlot()
		} else {
			c.b.WriteString("  unreachable\n")
		}
	}
}

func (c *arm64Ctx) emitRegionHelpers(combinedFlows []flagBlock) error {
	if c.regionPlan == nil {
		return nil
	}
	populated := make([]bool, len(c.blocks))
	for bi, inc := range c.regionPlan.outerIncluded {
		if inc {
			populated[bi] = true
		}
	}
	for _, h := range c.regionPlan.helpers {
		if err := c.emitSingleRegionHelper(h, combinedFlows, populated); err != nil {
			return err
		}
	}
	// Preserve error reporting on unreachable conditional blocks (e.g. malformed
	// instructions in dead code), while still ignoring unreachable raw WORD
	// literal pools via flagFlow.rawErr.
	var deadDiscard strings.Builder
	for bi := range c.blocks {
		if populated[bi] {
			continue
		}
		if err := c.validateDeadBlock(&deadDiscard, bi); err != nil {
			return err
		}
	}
	return nil
}

func (c *arm64Ctx) newRegionHelperCtx(b *strings.Builder, features string, returnable bool) *arm64Ctx {
	hc := &arm64Ctx{
		exclusive:                   c.exclusive,
		nativeAArch64:               c.nativeAArch64,
		targetTriple:                c.targetTriple,
		b:                           b,
		sig:                         c.sig,
		resolve:                     c.resolve,
		sigs:                        c.sigs,
		annotate:                    c.annotate,
		blocks:                      c.blocks,
		blockLabels:                 c.blockLabels,
		stack:                       c.stack,
		usedRegs:                    map[asm.Reg]bool{},
		regSlot:                     map[asm.Reg]string{},
		usedVRegs:                   map[int]bool{},
		vRegSlot:                    map[int]string{},
		usedZRegs:                   map[int]bool{},
		zRegSlot:                    map[int]string{},
		usedPRegs:                   map[int]bool{},
		pRegSlot:                    map[int]string{},
		explicitFPEnvironment:       c.explicitFPEnvironment,
		flagsNSlot:                  c.flagsNSlot,
		flagsZSlot:                  c.flagsZSlot,
		flagsCSlot:                  c.flagsCSlot,
		flagsVSlot:                  c.flagsVSlot,
		fpFrameBytes:                c.fpFrameBytes,
		fpParams:                    c.fpParams,
		fpResults:                   c.fpResults,
		fpResAllocaOff:              map[int64]string{},
		fpResAllocaIdx:              map[int]string{},
		fpResWritten:                map[int]bool{},
		fpResAddrTaken:              map[int]bool{},
		featureOutliningInitialized: true,
		featureAttrRef:              c.featureAttrRef,
		usedSymbols:                 c.usedSymbols,
		helperSeq:                   c.helperSeq,
		cfgSuccs:                    c.cfgSuccs,
		cfgExits:                    c.cfgExits,
		returnableHelper:            returnable,
		outerFeatures:               map[string]bool{},
	}
	for _, f := range strings.Split(features, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			hc.outerFeatures[f] = true
		}
	}
	for k, v := range c.fpResWritten {
		hc.fpResWritten[k] = v
	}
	for k, v := range c.fpResAddrTaken {
		hc.fpResAddrTaken[k] = v
	}
	return hc
}

func (c *arm64Ctx) scanSVEUsedRegs(included []bool) {
	markReg := func(r asm.Reg) {
		if idx, _, _, ok := arm64ParseZReg(string(r)); ok {
			c.usedZRegs[idx] = true
			return
		}
		if idx, _, _, ok := arm64ParsePReg(string(r)); ok {
			c.usedPRegs[idx] = true
			return
		}
		if idx, _, ok := parseSVECountReg(string(r)); ok {
			c.usedPRegs[idx] = true
			return
		}
	}
	markOp := func(op asm.Operand) {
		switch op.Kind {
		case asm.OpReg:
			markReg(op.Reg)
		case asm.OpSym, asm.OpIdent:
			name := arm64OpText(op)
			if idx, _, _, ok := arm64ParseZReg(name); ok {
				c.usedZRegs[idx] = true
			} else if idx, _, _, ok := arm64ParsePReg(name); ok {
				c.usedPRegs[idx] = true
			} else if idx, _, ok := parseSVECountReg(name); ok {
				c.usedPRegs[idx] = true
			} else if idx, _, ok := sveExtractCounterSource(name); ok {
				c.usedPRegs[idx] = true
			}
		case asm.OpRegList:
			for _, r := range op.RegList {
				markReg(r)
			}
		}
	}
	for bi, blk := range c.blocks {
		if included != nil && !included[bi] {
			continue
		}
		for _, ins := range blk.instrs {
			for _, op := range ins.Args {
				markOp(op)
			}
			if ins.Op == asm.OpWORD && len(ins.Args) == 1 && ins.Args[0].Kind == asm.OpImm && ins.Args[0].ImmRaw == "" {
				if decoded, ok := DecodeRawWord(uint32(ins.Args[0].Imm)); ok {
					for _, op := range decoded.Args {
						markOp(op)
					}
				}
			}
		}
	}
}

func (c *arm64Ctx) emitSingleRegionHelper(h *arm64RegionHelper, combinedFlows []flagBlock, populated []bool) error {
	var hb strings.Builder
	var params []string
	for i, ty := range c.sig.Args {
		params = append(params, fmt.Sprintf("%s %%arg%d", ty, i))
	}
	params = append(params, "i32 %__entry", "ptr %__state")
	attr := c.helperAttr(h.features)
	retTy := string(c.sig.Ret)
	if h.returnable {
		retTy = "i32"
	}
	fmt.Fprintf(&hb, "\ndefine private %s %s(%s) unnamed_addr %s {\nentry:\n", retTy, h.sym, strings.Join(params, ", "), attr)

	hc := c.newRegionHelperCtx(&hb, h.features, h.returnable)
	var exitStubs map[int]bool
	if h.returnable && len(h.exitBlocks) > 0 {
		exitStubs = make(map[int]bool, len(h.exitBlocks))
		for _, ei := range h.exitBlocks {
			exitStubs[ei] = true
		}
	}
	hc.regionPlan = &arm64RegionPlan{
		outerIncluded:  h.included,
		frontierHelper: h.frontier,
		helpers:        h.children,
		exitStubs:      exitStubs,
	}

	// Scan SVE register usage across this helper AND all its returnable
	// children (for a carrier) so live Z/P registers survive across calls
	// between independent child feature helpers (e.g. ZAESE -> ZBFDOT).
	scanScope := h.included
	if len(h.children) > 0 {
		scanScope = make([]bool, len(hc.blocks))
		copy(scanScope, h.included)
		for _, ch := range h.children {
			for bi, inc := range ch.included {
				if inc {
					scanScope[bi] = true
				}
			}
		}
	}
	hc.scanSVEUsedRegs(scanScope)

	nSlots := len(c.regionPlan.stateSlots)
	slotIdx := 0
	loadStatePtr := func(targetName string) {
		gep := hc.newTmp()
		fmt.Fprintf(&hb, "  %%%s = getelementptr inbounds [%d x ptr], ptr %%__state, i64 0, i64 %d\n", gep, nSlots, slotIdx)
		fmt.Fprintf(&hb, "  %s = load ptr, ptr %%%s, align 8\n", targetName, gep)
		slotIdx++
	}
	for _, r := range c.regionPlan.stateRegs {
		name := c.regSlot[r]
		hc.regSlot[r] = name
		loadStatePtr(name)
	}
	for _, idx := range c.regionPlan.stateVRegs {
		name := c.vRegSlot[idx]
		hc.vRegSlot[idx] = name
		loadStatePtr(name)
	}
	for _, idx := range c.regionPlan.stateZRegs {
		name := c.zRegSlot[idx]
		hc.zRegSlot[idx] = name
		loadStatePtr(name)
	}
	for _, idx := range c.regionPlan.statePRegs {
		name := c.pRegSlot[idx]
		hc.pRegSlot[idx] = name
		loadStatePtr(name)
	}
	loadStatePtr(hc.flagsNSlot)
	loadStatePtr(hc.flagsZSlot)
	loadStatePtr(hc.flagsCSlot)
	loadStatePtr(hc.flagsVSlot)
	if hc.fpFrameBytes != 0 {
		loadStatePtr("%fp_frame")
	}
	for _, r := range c.fpResults {
		name := c.fpResAllocaIdx[r.Index]
		hc.fpResAllocaIdx[r.Index] = name
		hc.fpResAllocaOff[r.Offset] = name
		loadStatePtr(name)
	}
	if c.regionPlan.hasRetSlot {
		hc.retSlot = "%__arm64_ret"
		loadStatePtr(hc.retSlot)
	}

	// Allocate scalable Z and P register slots strictly inside SVE-featured
	// helpers for any registers not already provided by the caller's state.
	if hc.hasOuterFeatures("+sve") && len(hc.usedZRegs) > 0 {
		zIdx := make([]int, 0, len(hc.usedZRegs))
		for i := range hc.usedZRegs {
			if hc.zRegSlot[i] == "" {
				zIdx = append(zIdx, i)
			}
		}
		sort.Ints(zIdx)
		for _, i := range zIdx {
			name := fmt.Sprintf("%%z%d", i)
			hc.zRegSlot[i] = name
			fmt.Fprintf(&hb, "  %s = alloca <vscale x 16 x i8>\n", name)
			if vSlot, ok := hc.vRegSlot[i]; ok {
				lv := hc.newTmp()
				iv := hc.newTmp()
				fmt.Fprintf(&hb, "  %%%s = load <16 x i8>, ptr %s\n", lv, vSlot)
				fmt.Fprintf(&hb, "  %%%s = call <vscale x 16 x i8> @llvm.vector.insert.nxv16i8.v16i8(<vscale x 16 x i8> zeroinitializer, <16 x i8> %%%s, i64 0)\n", iv, lv)
				fmt.Fprintf(&hb, "  store <vscale x 16 x i8> %%%s, ptr %s\n", iv, name)
			} else {
				fmt.Fprintf(&hb, "  store <vscale x 16 x i8> zeroinitializer, ptr %s\n", name)
			}
		}
	}
	if hc.hasOuterFeatures("+sve") && len(hc.usedPRegs) > 0 {
		pIdx := make([]int, 0, len(hc.usedPRegs))
		for i := range hc.usedPRegs {
			if hc.pRegSlot[i] == "" {
				pIdx = append(pIdx, i)
			}
		}
		sort.Ints(pIdx)
		for _, i := range pIdx {
			name := fmt.Sprintf("%%p%d", i)
			hc.pRegSlot[i] = name
			fmt.Fprintf(&hb, "  %s = alloca <vscale x 16 x i1>\n", name)
			fmt.Fprintf(&hb, "  store <vscale x 16 x i1> zeroinitializer, ptr %s\n", name)
		}
	}

	if len(h.children) > 0 {
		if hc.regionPlanNeedsRetSlot() && hc.retSlot == "" {
			hc.retSlot = "%__arm64_ret"
			fmt.Fprintf(&hb, "  %s = alloca %s\n", hc.retSlot, hc.sig.Ret)
			fmt.Fprintf(&hb, "  store %s %s, ptr %s\n", hc.sig.Ret, asm.LLVMZeroValue(hc.sig.Ret), hc.retSlot)
		}
		hc.populateRegionStateSlots()
	}

	if len(h.entries) == 1 {
		fmt.Fprintf(&hb, "  br label %%%s\n", hc.blockLabel(h.entries[0]))
	} else {
		fmt.Fprintf(&hb, "  switch i32 %%__entry, label %%%s [\n", hc.blockLabel(h.entries[0]))
		for _, ei := range h.entries {
			fmt.Fprintf(&hb, "    i32 %d, label %%%s\n", ei, hc.blockLabel(ei))
		}
		hb.WriteString("  ]\n")
	}

	hFlows, err := hc.lowerRegionBlocks(true)
	if err != nil {
		return err
	}
	for bi, inc := range h.included {
		if inc && !populated[bi] {
			combinedFlows[bi] = hFlows[bi]
			populated[bi] = true
		}
	}
	hb.WriteString("}\n")
	for _, child := range h.children {
		if err := hc.emitSingleRegionHelper(child, combinedFlows, populated); err != nil {
			return err
		}
	}
	c.helperDefs.WriteString(hb.String())
	if hc.helperDefs.Len() > 0 {
		c.helperDefs.WriteString(hc.helperDefs.String())
	}
	return nil
}

func (c *arm64Ctx) validateDeadBlock(discard *strings.Builder, bi int) error {
	included := make([]bool, len(c.blocks))
	included[bi] = true
	hc := c.newRegionHelperCtx(discard, "", false)
	hc.scanSVEUsedRegs(included)
	for r, slot := range c.regSlot {
		hc.regSlot[r] = slot
	}
	for i, slot := range c.vRegSlot {
		hc.vRegSlot[i] = slot
	}
	for idx, slot := range c.fpResAllocaIdx {
		hc.fpResAllocaIdx[idx] = slot
	}
	for off, slot := range c.fpResAllocaOff {
		hc.fpResAllocaOff[off] = slot
	}
	for i := range hc.usedZRegs {
		hc.zRegSlot[i] = fmt.Sprintf("%%z%d", i)
	}
	for i := range hc.usedPRegs {
		hc.pRegSlot[i] = fmt.Sprintf("%%p%d", i)
	}
	_, err := hc.lowerBlockSubset(map[int]bool{bi: true})
	return err
}
