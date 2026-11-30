package plan9asm

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/arm64"
	"github.com/xgo-dev/plan9asm/internal/x86"
)

const featureAttrBase = 200

type featureAttrRegistry struct {
	order []string
	refs  map[string]string
}

func newFeatureAttrRegistry() *featureAttrRegistry {
	return &featureAttrRegistry{refs: make(map[string]string)}
}

func (r *featureAttrRegistry) ref(features string) string {
	if features == "" {
		return ""
	}
	if ref, ok := r.refs[features]; ok {
		return ref
	}
	ref := fmt.Sprintf("#%d", featureAttrBase+len(r.order))
	r.order = append(r.order, features)
	r.refs[features] = ref
	return ref
}

func (r *featureAttrRegistry) emit(b *strings.Builder) {
	if len(r.order) == 0 {
		return
	}
	for _, features := range r.order {
		fmt.Fprintf(b, "attributes %s = { \"target-features\"=%q }\n", r.refs[features], features)
	}
	b.WriteString("\n")
}

func inferFuncTargetFeatures(arch Arch, fn Func) string {
	return inferFuncTargetFeaturesForGOARCH(arch, "", fn)
}

func inferFuncTargetFeaturesForGOARCH(arch Arch, goarch string, fn Func) string {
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

	for _, ins := range fn.Instrs {
		op := strings.ToUpper(string(ins.Op))
		switch arch {
		case ArchWASM:
			switch op {
			case "TABLECOPY":
				add("+reference-types", "+bulk-memory")
			case "TABLEFILL", "TABLESIZE", "TABLEGROW", "TABLEGET", "REFNULL":
				add("+reference-types")
			}
			if strings.HasPrefix(op, "V128") || strings.HasPrefix(op, "I8X16") ||
				strings.HasPrefix(op, "I16X8") || strings.HasPrefix(op, "I32X4") ||
				strings.HasPrefix(op, "I64X2") || strings.HasPrefix(op, "F32X4") || strings.HasPrefix(op, "F64X2") {
				add("+simd128")
			}
		case ArchAMD64:
			if features := x86.AVX512SpecialFPFeatures(ins.Op, ins.Args); features != "" {
				add(strings.Split(features, ",")...)
			}
			switch {
			case goarch == "386" && (op == "MOVOU" || op == "PCMPEQB" || op == "PCMPEQL" || op == "PMOVMSKB"):
				add("+sse2")
			case strings.HasPrefix(op, "CRC32"):
				add("+crc32", "+sse4.2")
			case op == "PCLMULQDQ":
				add("+pclmul", "+sse4.1")
			case op == "PSHUFB" || op == "VPSHUFB":
				add("+ssse3")
			case op == "AESENC" || op == "AESENCLAST" || op == "AESDEC" || op == "AESDECLAST" || op == "AESIMC" || op == "AESKEYGENASSIST":
				add("+aes")
			}
		case ArchARM64:
			if ins.Op == OpWORD && len(ins.Args) == 1 && ins.Args[0].Kind == OpImm &&
				ins.Args[0].ImmRaw == "" && (uint32(ins.Args[0].Imm)>>25)&15 == 2 {
				if decoded, ok := arm64.DecodeRawWord(uint32(ins.Args[0].Imm)); ok {
					op = string(decoded.Op)
					ins = decoded
				}
			}
			fp8Features := arm64.SVEFP8TargetFeatures(ins.Op, ins.Args)
			if fp8Features != "" {
				add(strings.Split(fp8Features, ",")...)
			}

			if strings.HasPrefix(op, "CRC32") {
				add("+crc")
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
			if arm64InstrUsesSVE2(op) || arm64.SVEIntUsesSVE2(ins.Op) ||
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
				if len(ins.Args) != 0 && ins.Args[len(ins.Args)-1].Kind == OpRegList {
					add("+sve2", "+sve-aes2")
				} else {
					add("+sve2-aes")
				}
			case "ZAESDIMC", "ZAESEMC", "ZPMULL", "ZPMLAL":
				add("+sve2", "+sve-aes2")
			case "ZAESIMC", "ZAESMC", "ZPMULLB", "ZPMULLT":
				add("+sve2-aes")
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
				if len(ins.Args) == 3 && strings.HasSuffix(ins.Args[2].String(), ".D") {
					add("+f64mm")
				} else {
					add("+f32mm")
				}
			}
		case ArchARM:
			// Go's ARM runtime keeps VFP save/restore instructions in the
			// GOARM=5 image and guards their execution with goarmsoftfp. LLVM
			// still needs VFP enabled while assembling that otherwise-dead path.
			// Attach the feature only to functions which name VFP state or
			// floating-point registers; this does not raise the target-wide CPU
			// baseline.
			for _, arg := range ins.Args {
				var reg string
				switch arg.Kind {
				case OpReg:
					reg = strings.ToUpper(string(arg.Reg))
				case OpIdent:
					reg = strings.ToUpper(arg.Ident)
				default:
					continue
				}
				if reg == "FPCR" || reg == "FPSR" || strings.HasPrefix(reg, "F") {
					add("+vfp2")
					break
				}
			}
		}
	}

	if len(featureSet) == 0 {
		return ""
	}
	sort.Strings(featureSet)
	return strings.Join(featureSet, ",")
}

func arm64InstrUsesSVE(op string, ins Instr) bool {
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
	for _, a := range ins.Args {
		var txt string
		switch a.Kind {
		case OpReg:
			txt = string(a.Reg)
		case OpSym:
			txt = a.Sym
		case OpIdent:
			txt = a.Ident
		case OpRegList:
			for _, r := range a.RegList {
				u := strings.ToUpper(string(r))
				if (len(u) >= 2 && (u[0] == 'Z' || u[0] == 'P') && u[1] >= '0' && u[1] <= '9') ||
					(len(u) >= 3 && strings.HasPrefix(u, "PN") && u[2] >= '0' && u[2] <= '9') {
					return true
				}
			}
			continue
		default:
			continue
		}
		u := strings.ToUpper(strings.TrimSpace(txt))
		if (len(u) >= 2 && (u[0] == 'Z' || u[0] == 'P') && u[1] >= '0' && u[1] <= '9') ||
			(len(u) >= 3 && strings.HasPrefix(u, "PN") && u[2] >= '0' && u[2] <= '9') {
			return true
		}
	}
	return false
}

func arm64InstrUsesF64MM(op string, ins Instr) bool {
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

func arm64InstrUsesSVE2p1(op string, ins Instr) bool {
	switch op {
	case "PPEXT", "ZLD1Q", "ZLD2Q", "ZLD3Q", "ZLD4Q", "ZST1Q", "ZST2Q", "ZST3Q", "ZST4Q",
		"ZZIPQ1", "ZZIPQ2", "ZUZPQ1", "ZUZPQ2", "ZPMOV", "ZEXTQ",
		"ZADDQV", "ZANDQV", "ZEORQV", "ZORQV", "ZSMAXQV", "ZSMINQV", "ZUMAXQV", "ZUMINQV",
		"ZFADDQV", "ZFMAXQV", "ZFMAXNMQV", "ZFMINQV", "ZFMINNMQV",
		"ZDUPQ", "ZTBLQ", "ZTBXQ", "ZSCLAMP", "ZUCLAMP", "ZFCLAMP", "ZSDOT", "ZUDOT", "ZFDOT",
		"ZBFMLSLB", "ZBFMLSLT", "ZBFCLAMP",
		"ZSQCVTN", "ZSQCVTUN", "ZUQCVTN", "ZSQRSHRN", "ZSQRSHRUN", "ZUQRSHRN":
		return true
	case "PWHILEGE", "PWHILEGT", "PWHILEHI", "PWHILEHS", "PWHILELE", "PWHILELO", "PWHILELS", "PWHILELT":
		if len(ins.Args) == 3 && ins.Args[2].Kind == OpRegList {
			return true
		}
	}
	for _, arg := range ins.Args {
		var name string
		switch arg.Kind {
		case OpReg:
			name = string(arg.Reg)
		case OpSym:
			name = arg.Sym
		case OpIdent:
			name = arg.Ident
		}
		if len(name) >= 3 && strings.EqualFold(name[:2], "PN") && name[2] >= '0' && name[2] <= '9' {
			return true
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

var targetFeaturesAttr = regexp.MustCompile(`"target-features"\s*=\s*"([^"]*)"`)

func (r *featureAttrRegistry) merge(attrs, required string) (string, error) {
	if required == "" {
		return attrs, nil
	}
	if attrs == "" {
		return r.ref(required), nil
	}
	match := targetFeaturesAttr.FindStringSubmatchIndex(attrs)
	if match == nil {
		return attrs + " " + r.ref(required), nil
	}
	features := attrs[match[2]:match[3]]
	existing := strings.Split(features, ",")
	for _, want := range strings.Split(required, ",") {
		present := false
		for _, feature := range existing {
			if feature == "-"+want[1:] {
				return "", fmt.Errorf("required target feature %s conflicts with explicit %s", want, feature)
			}
			if feature == want {
				present = true
			}
		}
		if !present {
			if features != "" {
				features += ","
			}
			features += want
		}
	}
	return attrs[:match[2]] + features + attrs[match[3]:], nil
}
