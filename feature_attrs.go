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
			add(arm64.RequiredInstrFeatures(ins)...)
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
