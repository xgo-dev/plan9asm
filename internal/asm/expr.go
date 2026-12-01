package asm

import (
	"strconv"
	"strings"
	"text/scanner"
	"unicode/utf8"
)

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
}

func lexAsmExpr(v string) ([]asmExprToken, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, false
	}
	var s scanner.Scanner
	s.Init(strings.NewReader(v))
	s.Whitespace = 1<<'\t' | 1<<'\r' | 1<<' ' | 1<<'\n'
	s.Mode = scanner.ScanInts | scanner.ScanChars | scanner.ScanFloats | scanner.ScanIdents
	lexErr := false
	s.Error = func(*scanner.Scanner, string) {
		lexErr = true
	}

	var tokens []asmExprToken
	for {
		tok := s.Scan()
		if lexErr {
			return nil, false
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
		return nil, false
	}
	return tokens, true
}

// evalAsmCharLiteral evaluates a single-quoted Plan 9 character literal using
// Go cmd/asm's lex.Make substitution (U+00B7 '·' -> '.', U+2215 '∕' -> '/').
func evalAsmCharLiteral(raw string) (uint64, bool) {
	if len(raw) < 3 || raw[0] != '\'' || raw[len(raw)-1] != '\'' {
		return 0, false
	}
	normalized := strings.ReplaceAll(raw, "\u00B7", ".")
	normalized = strings.ReplaceAll(normalized, "\u2215", "/")
	unquoted, err := strconv.Unquote(normalized)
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
				p.failed = true
				return 0
			}
			divisor := p.factor()
			if divisor == 0 {
				p.failed = true
				return 0
			}
			value /= divisor
		case '%':
			p.next()
			divisor := p.factor()
			if int64(value) < 0 || divisor == 0 {
				p.failed = true
				return 0
			}
			value %= divisor
		case asmTokLSH:
			p.next()
			shift := p.factor()
			if int64(shift) < 0 {
				p.failed = true
				return 0
			}
			return value << shift
		case asmTokRSH:
			p.next()
			shift := p.term()
			if int64(shift) < 0 || int64(value) < 0 {
				p.failed = true
				return 0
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
		p.failed = true
		return 0
	case scanner.Char:
		if v, ok := evalAsmCharLiteral(tok.text); ok {
			return v
		}
		p.failed = true
		return 0
	case '+':
		return +p.factor()
	case '-':
		return uint64(0) - p.factor()
	case '~', '^':
		return ^p.factor()
	case '(':
		v := p.expr()
		if p.next().tok != ')' {
			p.failed = true
			return 0
		}
		return v
	default:
		p.failed = true
		return 0
	}
}

// ParseImmExpr evaluates an integer constant expression using Go cmd/asm's
// tokenization and operator-precedence rules.
func ParseImmExpr(v string) (uint64, bool) {
	tokens, ok := lexAsmExpr(v)
	if !ok {
		return 0, false
	}
	p := asmExprParser{tokens: tokens}
	val := p.expr()
	if p.failed || p.pos != len(p.tokens) {
		return 0, false
	}
	return val, true
}
