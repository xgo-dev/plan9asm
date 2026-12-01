package plan9asm

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/plan9asm/internal/arm64"
	"github.com/xgo-dev/plan9asm/internal/x86"
)

const featureAttrBase = 200

type featureAttrKey struct {
	features string
	noinline bool
}

type featureAttrRegistry struct {
	nextID int
	order  []featureAttrKey
	refs   map[featureAttrKey]string
}

var attrGroupRefPattern = regexp.MustCompile(`#([0-9]+)`)

func newFeatureAttrRegistry() *featureAttrRegistry {
	return &featureAttrRegistry{
		nextID: featureAttrBase,
		refs:   make(map[featureAttrKey]string),
	}
}

func (r *featureAttrRegistry) reserveFromAttrs(attrs string) {
	for _, m := range attrGroupRefPattern.FindAllStringSubmatch(attrs, -1) {
		if id, err := strconv.Atoi(m[1]); err == nil && id >= r.nextID {
			r.nextID = id + 1
		}
	}
}

func (r *featureAttrRegistry) ref(features string) string {
	return r.refWithNoinline(features, false)
}

func (r *featureAttrRegistry) refNoinline(features string) string {
	return r.refWithNoinline(features, true)
}

func (r *featureAttrRegistry) refWithNoinline(features string, noinline bool) string {
	if features == "" {
		return ""
	}
	key := featureAttrKey{features: features, noinline: noinline}
	if ref, ok := r.refs[key]; ok {
		return ref
	}
	ref := fmt.Sprintf("#%d", r.nextID)
	r.nextID++
	r.order = append(r.order, key)
	r.refs[key] = ref
	return ref
}

func (r *featureAttrRegistry) emit(b *strings.Builder) {
	if len(r.order) == 0 {
		return
	}
	for _, key := range r.order {
		if key.noinline {
			fmt.Fprintf(b, "attributes %s = { noinline \"target-features\"=%q }\n", r.refs[key], key.features)
		} else {
			fmt.Fprintf(b, "attributes %s = { \"target-features\"=%q }\n", r.refs[key], key.features)
		}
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
			add(x86.RequiredInstrFeatures(goarch, ins)...)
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
		case ArchARM:
			// Go's ARM runtime keeps VFP save/restore instructions in the
			// GOARM=5 image and guards their execution with goarmsoftfp. LLVM
			// still needs VFP enabled while assembling that otherwise-dead path.
			// Attach the feature only to functions which name VFP state or
			// floating-point registers; this does not raise the target-wide CPU
			// baseline.
			for _, arg := range ins.Args {
				switch arg.Kind {
				case OpReg:
					reg := strings.ToUpper(string(arg.Reg))
					if reg == "FPCR" || reg == "FPSR" || (len(reg) >= 2 && reg[0] == 'F' && reg[1] >= '0' && reg[1] <= '9') {
						add("+vfp2")
					}
				case OpIdent:
					reg := strings.ToUpper(arg.Ident)
					if reg == "FPCR" || reg == "FPSR" {
						add("+vfp2")
					}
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
	if !arm64IsBranchOp(op) {
		for _, a := range ins.Args {
			switch a.Kind {
			case OpReg:
				if arm64IsSVERegToken(string(a.Reg), false) {
					return true
				}
			case OpIdent:
				if arm64IsSVERegToken(a.Ident, false) {
					return true
				}
			case OpSym:
				if !strings.Contains(a.Sym, "(") && arm64IsSVERegToken(a.Sym, false) {
					return true
				}
			case OpRegList:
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
	switch op {
	case "B", "BL", "JMP", "CALL", "CBZ", "CBNZ", "CBZW", "CBNZW", "TBZ", "TBNZ",
		"BEQ", "BNE", "BHS", "BLO", "BMI", "BPL", "BVS", "BVC", "BHI", "BLS",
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

func arm64ArgHasElemSuffix(arg Operand, elem byte) bool {
	u := strings.ToUpper(strings.TrimSpace(arg.String()))
	dot := strings.IndexByte(u, '.')
	if dot < 0 || dot+1 >= len(u) {
		return false
	}
	return u[dot+1] == elem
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
		"ZDUPQ", "ZTBLQ", "ZTBXQ", "ZSCLAMP", "ZUCLAMP", "ZFCLAMP",
		"ZBFMLSLB", "ZBFMLSLT", "ZBFCLAMP",
		"ZSQCVTN", "ZSQCVTUN", "ZUQCVTN", "ZSQRSHRN", "ZSQRSHRUN", "ZUQRSHRN":
		return true
	case "ZSDOT", "ZUDOT", "ZFDOT":
		if len(ins.Args) == 3 && arm64ArgHasElemSuffix(ins.Args[1], 'H') && arm64ArgHasElemSuffix(ins.Args[2], 'S') {
			return true
		}
	case "PWHILEGE", "PWHILEGT", "PWHILEHI", "PWHILEHS", "PWHILELE", "PWHILELO", "PWHILELS", "PWHILELT":
		if len(ins.Args) == 3 && ins.Args[2].Kind == OpRegList {
			return true
		}
	}
	if !arm64IsBranchOp(op) {
		for _, arg := range ins.Args {
			switch arg.Kind {
			case OpReg:
				if arm64IsSVERegToken(string(arg.Reg), true) {
					return true
				}
			case OpIdent:
				if arm64IsSVERegToken(arg.Ident, true) {
					return true
				}
			case OpSym:
				if !strings.Contains(arg.Sym, "(") && arm64IsSVERegToken(arg.Sym, true) {
					return true
				}
			case OpRegList:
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

var targetFeaturesAttr = regexp.MustCompile(`"target-features"\s*=\s*"([^"]*)"`)

func (r *featureAttrRegistry) checkConflicts(attrs, required string) error {
	if required == "" || attrs == "" {
		return nil
	}
	match := targetFeaturesAttr.FindStringSubmatchIndex(attrs)
	if match == nil {
		return nil
	}
	existing := strings.Split(attrs[match[2]:match[3]], ",")
	for _, want := range strings.Split(required, ",") {
		if len(want) < 2 {
			continue
		}
		for _, feature := range existing {
			if strings.TrimSpace(feature) == "-"+want[1:] {
				return fmt.Errorf("required target feature %s conflicts with explicit %s", want, strings.TrimSpace(feature))
			}
		}
	}
	return nil
}

func (r *featureAttrRegistry) merge(attrs, required string) (string, error) {
	r.reserveFromAttrs(attrs)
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
