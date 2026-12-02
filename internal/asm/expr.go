package asm

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"text/scanner"
	"unicode/utf8"
)

// ErrInvalidImmExpr reports a pure integer constant expression that violates
// Go cmd/asm's integer evaluation rules (e.g. division/modulo/right-shift of a
// value with the high bit set, division by zero, negative shift count, or
// invalid shift chaining such as 1<<2*3). Callers must propagate this error
// instead of re-interpreting the expression as a float or placeholder.
var ErrInvalidImmExpr = errors.New("invalid integer constant expression")

const (
	asmTokLSH    rune = -100
	asmTokRSH    rune = -101
	asmTokAndNot rune = -102
)

type asmExprToken struct {
	tok  rune
	text string
}

type asmExprParser struct {
	tokens []asmExprToken
	pos    int
	failed bool
	errMsg string
}

func (p *asmExprParser) fail(msg string) uint64 {
	if !p.failed {
		p.failed = true
		p.errMsg = msg
	}
	return 0
}

func lexAsmExpr(v string) ([]asmExprToken, string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, ""
	}
	var s scanner.Scanner
	s.Init(strings.NewReader(v))
	s.Whitespace = 1<<'\t' | 1<<'\r' | 1<<' ' | 1<<'\n'
	s.Mode = scanner.ScanInts | scanner.ScanChars | scanner.ScanFloats | scanner.ScanStrings | scanner.ScanIdents
	lexErr := ""
	s.Error = func(_ *scanner.Scanner, msg string) {
		if lexErr == "" {
			lexErr = msg
		}
	}

	var tokens []asmExprToken
	for {
		tok := s.Scan()
		if lexErr != "" {
			return nil, lexErr
		}
		if tok == scanner.EOF {
			break
		}
		text := s.TokenText()
		switch tok {
		case '<':
			if s.Peek() == '<' {
				s.Next()
				tok = asmTokLSH
				text = "<<"
			}
		case '>':
			if s.Peek() == '>' {
				s.Next()
				tok = asmTokRSH
				text = ">>"
			}
		case '&':
			if s.Peek() == '^' {
				s.Next()
				tok = asmTokAndNot
				text = "&^"
			}
		}
		tokens = append(tokens, asmExprToken{tok: tok, text: text})
	}
	if len(tokens) == 0 {
		return nil, ""
	}
	return tokens, ""
}

func isPureIntExprTokens(tokens []asmExprToken) bool {
	hasAtom := false
	for _, t := range tokens {
		switch t.tok {
		case scanner.Int, scanner.Char:
			hasAtom = true
		case '+', '-', '*', '/', '%', '&', '|', '^', '~', '(', ')', asmTokLSH, asmTokRSH, asmTokAndNot:
		default:
			return false
		}
	}
	return hasAtom
}

// normalizeAsmQuotedLiteral applies Go cmd/asm's lex.Make substitution
// (U+00B7 '·' -> '.', U+2215 '∕' -> '/') to raw source literal text before
// strconv.Unquote so literal '·'/'∕' map to '.'/'/' while escape sequences
// such as "\u00b7" or "\u2215" retain their escaped code points.
func normalizeAsmQuotedLiteral(raw string) string {
	normalized := strings.ReplaceAll(raw, "\u00B7", ".")
	return strings.ReplaceAll(normalized, "\u2215", "/")
}

// evalAsmCharLiteral evaluates a single-quoted Plan 9 character literal using
// Go cmd/asm's lex.Make substitution (U+00B7 '·' -> '.', U+2215 '∕' -> '/').
func evalAsmCharLiteral(raw string) (uint64, bool) {
	if len(raw) < 3 || raw[0] != '\'' || raw[len(raw)-1] != '\'' {
		return 0, false
	}
	unquoted, err := strconv.Unquote(normalizeAsmQuotedLiteral(raw))
	if err != nil {
		return 0, false
	}
	r, w := utf8.DecodeRuneInString(unquoted)
	if w != len(unquoted) || (w == 1 && r == utf8.RuneError) {
		return 0, false
	}
	return uint64(r), true
}

func (p *asmExprParser) peek() rune {
	if p.pos >= len(p.tokens) {
		return scanner.EOF
	}
	return p.tokens[p.pos].tok
}

func (p *asmExprParser) next() asmExprToken {
	if p.pos >= len(p.tokens) {
		return asmExprToken{tok: scanner.EOF}
	}
	t := p.tokens[p.pos]
	p.pos++
	return t
}

// expr = term | term ('+' | '-' | '|' | '^') term.
// Mirrors Go cmd/asm/internal/asm/parse.go.
func (p *asmExprParser) expr() uint64 {
	value := p.term()
	for !p.failed {
		switch p.peek() {
		case '+':
			p.next()
			value += p.term()
		case '-':
			p.next()
			value -= p.term()
		case '|':
			p.next()
			value |= p.term()
		case '^':
			p.next()
			value ^= p.term()
		default:
			return value
		}
	}
	return 0
}

// term = factor | factor ('*' | '/' | '%' | '>>' | '<<' | '&' | '&^') factor.
// Matches Go cmd/asm/internal/asm/parse.go:
//   - '<<' consumes a factor and immediately returns from term();
//   - '>>' recurses into term() on its right-hand side (so 64>>1*2 == 64>>(1*2)
//     and 64>>1>>2 == 64>>(1>>2));
//   - '/', '%', '>>' reject negative uint64->int64 dividends/values, and
//     '<<', '>>' reject negative shift counts.
func (p *asmExprParser) term() uint64 {
	value := p.factor()
	for !p.failed {
		switch p.peek() {
		case '*':
			p.next()
			value *= p.factor()
		case '/':
			p.next()
			if int64(value) < 0 {
				return p.fail("divide of value with high bit set")
			}
			divisor := p.factor()
			if divisor == 0 {
				return p.fail("division by zero")
			}
			value /= divisor
		case '%':
			p.next()
			divisor := p.factor()
			if int64(value) < 0 {
				return p.fail("modulo of value with high bit set")
			}
			if divisor == 0 {
				return p.fail("modulo by zero")
			}
			value %= divisor
		case asmTokLSH:
			p.next()
			shift := p.factor()
			if int64(shift) < 0 {
				return p.fail("negative left shift count")
			}
			return value << shift
		case asmTokRSH:
			p.next()
			shift := p.term()
			if int64(shift) < 0 {
				return p.fail("negative right shift count")
			}
			if int64(value) < 0 {
				return p.fail("right shift of value with high bit set")
			}
			value >>= shift
		case '&':
			p.next()
			value &= p.factor()
		case asmTokAndNot:
			p.next()
			value &^= p.factor()
		default:
			return value
		}
	}
	return 0
}

// factor = const | '+' factor | '-' factor | '~' factor | '^' factor | '(' expr ')'.
func (p *asmExprParser) factor() uint64 {
	tok := p.next()
	switch tok.tok {
	case scanner.Int:
		if u, err := strconv.ParseUint(tok.text, 0, 64); err == nil {
			return u
		}
		return p.fail("integer literal overflow")
	case scanner.Char:
		if v, ok := evalAsmCharLiteral(tok.text); ok {
			return v
		}
		return p.fail("invalid character literal")
	case '+':
		return +p.factor()
	case '-':
		return uint64(0) - p.factor()
	case '~', '^':
		return ^p.factor()
	case '(':
		v := p.expr()
		if p.next().tok != ')' {
			return p.fail("missing closing paren")
		}
		return v
	default:
		return p.fail("unexpected token")
	}
}

// EvalImmExpr evaluates an integer constant expression using Go cmd/asm's
// tokenization and operator-precedence rules. It distinguishes:
//   - (val, true, nil): valid integer constant expression;
//   - (0, false, nil): not a pure integer expression (e.g. contains float
//     literals or symbolic identifiers);
//   - (0, false, err): pure integer expression that failed cmd/asm evaluation
//     (wrapping ErrInvalidImmExpr).
func EvalImmExpr(v string) (uint64, bool, error) {
	tokens, lexErr := lexAsmExpr(v)
	if lexErr != "" {
		return 0, false, fmt.Errorf("%w: %s", ErrInvalidImmExpr, lexErr)
	}
	if len(tokens) == 0 || !isPureIntExprTokens(tokens) {
		return 0, false, nil
	}
	p := asmExprParser{tokens: tokens}
	val := p.expr()
	if p.failed {
		return 0, false, fmt.Errorf("%w: %s", ErrInvalidImmExpr, p.errMsg)
	}
	if p.pos != len(p.tokens) {
		return 0, false, fmt.Errorf("%w: unexpected token %q", ErrInvalidImmExpr, p.tokens[p.pos].text)
	}
	return val, true, nil
}

// ParseImmExpr evaluates an integer constant expression using Go cmd/asm's
// tokenization and operator-precedence rules.
func ParseImmExpr(v string) (uint64, bool) {
	val, ok, _ := EvalImmExpr(v)
	return val, ok
}

// ParseSVEVLMult parses an ARM64 SVE scalable vector-length displacement such
// as "VL", "-VL", "VL*2", or "-VL*3".
func ParseSVEVLMult(s string) (int64, bool) {
	text := strings.ToUpper(strings.Trim(strings.TrimSpace(s), " ()"))
	base, multiplier, hasMultiplier := strings.Cut(text, "*")
	base = strings.TrimSpace(base)
	sign := ""
	if strings.HasPrefix(base, "-") {
		sign, base = "-", strings.TrimSpace(base[1:])
	} else if strings.HasPrefix(base, "+") {
		base = strings.TrimSpace(base[1:])
	}
	if base != "VL" {
		return 0, false
	}
	if !hasMultiplier {
		multiplier = "1"
	}
	multiplier = strings.TrimSpace(multiplier)
	if multiplier == "" || multiplier[0] < '0' || multiplier[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseUint(multiplier, 0, 64)
	if sign == "-" {
		return -int64(n), err == nil
	}
	return int64(n), err == nil
}

// UsesSVEVLAddress identifies the scalable memory instruction families.
func UsesSVEVLAddress(op Op) bool {
	name := string(op)
	return strings.HasPrefix(name, "ZLD") || strings.HasPrefix(name, "ZST") || strings.HasPrefix(name, "ZPRF") || strings.HasPrefix(name, "PPRF") || name == "PLDR" || name == "PSTR"
}

// IsSVEVLOffset reports whether s is a valid ARM64 SVE VL-scaled offset.
func IsSVEVLOffset(s string) bool {
	_, ok := ParseSVEVLMult(s)
	return ok
}
