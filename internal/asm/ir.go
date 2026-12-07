package asm

import (
	"crypto/sha256"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var llvmIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// SBDataSymbol qualifies a bare package data name for the resolver. File-local
// symbols already have an exact spelling: name<> and ·name<> are distinct.
func SBDataSymbol(symbol string) string {
	if strings.HasSuffix(symbol, "<>") || strings.ContainsAny(symbol, "·/.") {
		return symbol
	}
	return "·" + symbol
}

// LLVMGlobal formats a linker symbol name as an LLVM global identifier.
func LLVMGlobal(name string) string {
	if llvmIdentRe.MatchString(name) {
		return "@" + name
	}
	return "@\"" + strings.ReplaceAll(name, "\"", "\\\"") + "\""
}

// LLVMBlockName sanitizes a Plan 9 label into a valid LLVM basic-block label.
func LLVMBlockName(src string) string {
	if src == "" {
		return "bb"
	}
	var out []byte
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			out = append(out, ch)
			continue
		}
		out = append(out, '_')
	}
	s := string(out)
	if s == "" {
		return "bb"
	}
	if s[0] >= '0' && s[0] <= '9' {
		s = "bb_" + s
	}
	if s == "entry" {
		s = "bb_entry"
	}
	return s
}

// UniqueEntryBlockName returns a synthetic entry block name that does not
// collide with any source label in used, registering the chosen name in used.
func UniqueEntryBlockName(used map[string]bool) string {
	if !used["entry"] {
		used["entry"] = true
		return "entry"
	}
	for i := 0; ; i++ {
		cand := fmt.Sprintf("__p9_entry_%d", i)
		if !used[cand] {
			used[cand] = true
			return cand
		}
	}
}

// BlockLabelTable maps Plan 9 / synthetic block names within a single function
// to unique LLVM basic-block labels that never collide with each other (even
// for distinct Unicode/punctuation labels like 甲 and 乙), with the function
// entry block, or with compiler-generated SSA/alloca names (%t1, %reg_R0, etc.).
type BlockLabelTable struct {
	byIdx  []string
	byName map[string]string
}

// NewBlockLabelTable builds a deterministic, collision-free LLVM basic-block
// label table for the ordered block names of a function.
func NewBlockLabelTable(names []string) *BlockLabelTable {
	t := &BlockLabelTable{
		byIdx:  make([]string, len(names)),
		byName: make(map[string]string, len(names)),
	}
	for i, name := range names {
		lbl := fmt.Sprintf("p9bb_%d_%s", i, LLVMBlockName(name))
		t.byIdx[i] = lbl
		if _, exists := t.byName[name]; !exists {
			t.byName[name] = lbl
		}
	}
	return t
}

// Block returns the LLVM basic-block label for block index idx.
func (t *BlockLabelTable) Block(idx int) string {
	if t != nil && idx >= 0 && idx < len(t.byIdx) {
		return t.byIdx[idx]
	}
	return fmt.Sprintf("p9bb_%d", idx)
}

// AddAlias binds an additional source label (for consecutive labels at the same
// source PC) to the canonical LLVM basic-block label of block idx.
func (t *BlockLabelTable) AddAlias(alias string, idx int) {
	if t == nil || alias == "" || idx < 0 || idx >= len(t.byIdx) {
		return
	}
	if _, exists := t.byName[alias]; !exists {
		t.byName[alias] = t.byIdx[idx]
	}
}

// Target returns the LLVM basic-block label for a Plan 9 / synthetic block name.
func (t *BlockLabelTable) Target(name string) string {
	if t != nil {
		if lbl, ok := t.byName[name]; ok {
			return lbl
		}
	}
	return "p9bb_u_" + LLVMBlockName(name)
}

// UniqueHelperSymbol returns a collision-free LLVM global symbol name derived
// from prefix, owner, and idx, avoiding any symbol already present in used.
// A SHA-256 tag over owner ensures distinct non-ASCII or punctuation-bearing
// Go function names (e.g. Unicode identifiers) never collapse to the same name.
func UniqueHelperSymbol(prefix, owner string, idx int, used map[string]bool) string {
	sum := sha256.Sum256([]byte(owner))
	base := fmt.Sprintf("__plan9asm_%s_%s_%x_%d", prefix, LLVMBlockName(owner), sum[:8], idx)
	name := base
	for suffix := 1; used != nil && used[name]; suffix++ {
		name = fmt.Sprintf("%s_%d", base, suffix)
	}
	if used != nil {
		used[name] = true
	}
	return LLVMGlobal(name)
}

// FuncSigSymbol returns the effective symbol name for sig.
func FuncSigSymbol(resolved string, sig FuncSig) string {
	if sig.Name != "" {
		return sig.Name
	}
	return resolved
}

// EmitIRSourceComment appends Plan 9 source assembly lines as LLVM IR comments.
func EmitIRSourceComment(b *strings.Builder, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\t", " "))
		if line == "" {
			continue
		}
		fmt.Fprintf(b, "  ; s: %s\n", line)
	}
}

// FormatLLVMFloat64Literal renders v as an LLVM double literal.
func FormatLLVMFloat64Literal(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Sprintf("0x%016X", math.Float64bits(v))
	}
	s := strconv.FormatFloat(v, 'e', -1, 64)
	if i := strings.IndexByte(s, 'e'); i >= 0 {
		if !strings.Contains(s[:i], ".") {
			return s[:i] + ".0" + s[i:]
		}
		return s
	}
	if !strings.Contains(s, ".") {
		return s + ".0"
	}
	return s
}

// ParseLiteralStructFields splits an anonymous LLVM struct type "{ T1, T2 }" into its field types.
func ParseLiteralStructFields(ty LLVMType) (fields []LLVMType, ok bool) {
	s := strings.TrimSpace(string(ty))
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, false
	}
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}"))
	if inner == "" {
		return nil, false
	}
	parts := strings.Split(inner, ",")
	fields = make([]LLVMType, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, false
		}
		fields = append(fields, LLVMType(p))
	}
	return fields, true
}

// LiteralFieldsAllScalar reports whether every field in fields is an LLVM scalar int or ptr.
func LiteralFieldsAllScalar(fields []LLVMType) bool {
	for _, ty := range fields {
		switch ty {
		case Ptr, I1, I8, I16, I32, I64:
		default:
			return false
		}
	}
	return true
}

// LLVMZeroValue returns the canonical LLVM zero constant literal for ty.
func LLVMZeroValue(ty LLVMType) string {
	switch string(ty) {
	case "ptr":
		return "null"
	case "i1":
		return "false"
	case "i8", "i16", "i32", "i64":
		return "0"
	case "float", "double":
		return "0.000000e+00"
	default:
		return "zeroinitializer"
	}
}

// ParseSBRef parses a Plan 9 static-base symbol reference like "r2r1<>+0(SB)" or "runtime·memequal(SB)".
func ParseSBRef(sym string) (base string, off int64, ok bool) {
	sym = strings.TrimSpace(sym)
	if strings.HasSuffix(sym, "(SB)") {
		s := strings.TrimSpace(strings.TrimSuffix(sym, "(SB)"))
		if s == "" {
			return "", 0, false
		}
		base, off = SplitSymPlusOff(s)
		return base, off, true
	}
	if strings.IndexAny(sym, " \t,") >= 0 {
		return "", 0, false
	}
	if _, ok := ParseMem(sym); ok {
		return "", 0, false
	}
	base, off = SplitSymPlusOff(sym)
	if strings.TrimSpace(base) == "" {
		return "", 0, false
	}
	return base, off, true
}

// EmitTLSOffset computes a Go local-exec relocation from actual TLS storage.
func EmitTLSOffset(b *strings.Builder, tmp func() string, symbol string, bits int) string {
	addr, tp := tmp(), tmp()
	a, t, offset := tmp(), tmp(), tmp()
	fmt.Fprintf(b, "  %%%s = call ptr @llvm.threadlocal.address.p0(ptr %s)\n", addr, LLVMGlobal(symbol))
	fmt.Fprintf(b, "  %%%s = call ptr @llvm.thread.pointer()\n", tp)
	fmt.Fprintf(b, "  %%%s = ptrtoint ptr %%%s to i%d\n", a, addr, bits)
	fmt.Fprintf(b, "  %%%s = ptrtoint ptr %%%s to i%d\n", t, tp, bits)
	fmt.Fprintf(b, "  %%%s = sub i%d %%%s, %%%s\n", offset, bits, a, t)
	return "%" + offset
}
