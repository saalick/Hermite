package traffic

// HTTPQL is a small, safe query language over captured traffic. An agent or an
// operator can filter the transaction corpus with expressions like:
//
//	status >= 500 AND resp_body ~ "exception"
//	method == POST AND (path ~ /admin OR req_header:Authorization ~ bearer)
//	NOT resp_header:Content-Type ~ json
//
// It is deliberately a SELECT-only filter: a closed set of comparison operators,
// boolean AND/OR/NOT with parentheses, and nothing else — no functions, no way
// to make the target do anything. The single "powerful" operator, =~ (regex),
// is validated at parse time. A query compiles into the same Condition tree the
// signal-rule engine evaluates, so there is almost no new evaluation surface.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/httpql.ts.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"fmt"
	"regexp"
	"strings"
)

const maxHTTPQLLen = 8192

// ParseHTTPQL parses a query into a Condition. The error names the position of a
// syntax problem.
func ParseHTTPQL(query string) (Condition, error) {
	if len(query) > maxHTTPQLLen {
		return Condition{}, fmt.Errorf("httpql: query too long (%d > %d)", len(query), maxHTTPQLLen)
	}
	toks, err := tokenizeHTTPQL(query)
	if err != nil {
		return Condition{}, err
	}
	p := &qlParser{toks: toks}
	cond, err := p.parseExpr()
	if err != nil {
		return Condition{}, err
	}
	if p.peek().kind != qlEOF {
		return Condition{}, fmt.Errorf("httpql: unexpected %q after expression", p.peek().val)
	}
	return cond, nil
}

// MatchHTTPQL reports whether tx satisfies the query.
func MatchHTTPQL(query string, tx Transaction) (bool, error) {
	cond, err := ParseHTTPQL(query)
	if err != nil {
		return false, err
	}
	return evalCondition(cond, tx), nil
}

// FilterTransactions returns the transactions matching the query, order kept.
func FilterTransactions(query string, txs []Transaction) ([]Transaction, error) {
	cond, err := ParseHTTPQL(query)
	if err != nil {
		return nil, err
	}
	var out []Transaction
	for _, tx := range txs {
		if evalCondition(cond, tx) {
			out = append(out, tx)
		}
	}
	return out, nil
}

// --- tokenizer ---

type qlKind int

const (
	qlEOF qlKind = iota
	qlIdent
	qlString
	qlOp
	qlAnd
	qlOr
	qlNot
	qlLParen
	qlRParen
)

type qlToken struct {
	kind qlKind
	val  string
}

// isBarewordByte reports whether c can appear in an unquoted field/value token.
func isBarewordByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	// Allowed punctuation inside field names and simple values.
	return strings.IndexByte("_:.-/@%+", c) >= 0
}

func tokenizeHTTPQL(s string) ([]qlToken, error) {
	var toks []qlToken
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			toks = append(toks, qlToken{qlLParen, "("})
			i++
		case c == ')':
			toks = append(toks, qlToken{qlRParen, ")"})
			i++
		case c == '"' || c == '\'':
			quote := c
			i++
			var b strings.Builder
			closed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == quote {
					closed = true
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("httpql: unterminated string")
			}
			toks = append(toks, qlToken{qlString, b.String()})
		case c == '&' || c == '|':
			if i+1 < len(s) && s[i+1] == c {
				if c == '&' {
					toks = append(toks, qlToken{qlAnd, "&&"})
				} else {
					toks = append(toks, qlToken{qlOr, "||"})
				}
				i += 2
			} else {
				return nil, fmt.Errorf("httpql: unexpected %q (did you mean %c%c?)", string(c), c, c)
			}
		case c == '=' || c == '!' || c == '~' || c == '<' || c == '>':
			op, n := matchOp(s[i:])
			if op == "" {
				return nil, fmt.Errorf("httpql: unknown operator near %q", s[i:min(i+3, len(s))])
			}
			if op == "!" { // standalone ! is NOT
				toks = append(toks, qlToken{qlNot, "!"})
			} else {
				toks = append(toks, qlToken{qlOp, op})
			}
			i += n
		default:
			if !isBarewordByte(c) {
				return nil, fmt.Errorf("httpql: unexpected character %q", string(c))
			}
			j := i
			for j < len(s) && isBarewordByte(s[j]) {
				j++
			}
			word := s[i:j]
			i = j
			switch strings.ToLower(word) {
			case "and":
				toks = append(toks, qlToken{qlAnd, word})
			case "or":
				toks = append(toks, qlToken{qlOr, word})
			case "not":
				toks = append(toks, qlToken{qlNot, word})
			default:
				toks = append(toks, qlToken{qlIdent, word})
			}
		}
	}
	toks = append(toks, qlToken{qlEOF, ""})
	return toks, nil
}

// matchOp returns the operator at the start of s and its byte length.
func matchOp(s string) (string, int) {
	for _, op := range []string{"==", "!=", "=~", ">=", "<=", "~"} {
		if strings.HasPrefix(s, op) {
			return op, len(op)
		}
	}
	if strings.HasPrefix(s, "!") {
		return "!", 1
	}
	return "", 0
}

// opToCondOp maps an HTTPQL operator to a Condition operator.
func opToCondOp(op string) (CondOp, bool) {
	switch op {
	case "==":
		return OpEq, true
	case "!=":
		return OpNe, true
	case "~":
		return OpIContains, true
	case "=~":
		return OpRegex, true
	case ">=":
		return OpGte, true
	case "<=":
		return OpLte, true
	}
	return "", false
}

// --- recursive-descent parser ---

type qlParser struct {
	toks []qlToken
	pos  int
}

func (p *qlParser) peek() qlToken { return p.toks[p.pos] }
func (p *qlParser) next() qlToken {
	t := p.toks[p.pos]
	if p.pos < len(p.toks)-1 {
		p.pos++
	}
	return t
}

// expr := orExpr
func (p *qlParser) parseExpr() (Condition, error) { return p.parseOr() }

func (p *qlParser) parseOr() (Condition, error) {
	left, err := p.parseAnd()
	if err != nil {
		return Condition{}, err
	}
	if p.peek().kind != qlOr {
		return left, nil
	}
	any := []Condition{left}
	for p.peek().kind == qlOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return Condition{}, err
		}
		any = append(any, right)
	}
	return Condition{Any: any}, nil
}

func (p *qlParser) parseAnd() (Condition, error) {
	left, err := p.parseNot()
	if err != nil {
		return Condition{}, err
	}
	if p.peek().kind != qlAnd {
		return left, nil
	}
	all := []Condition{left}
	for p.peek().kind == qlAnd {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return Condition{}, err
		}
		all = append(all, right)
	}
	return Condition{All: all}, nil
}

func (p *qlParser) parseNot() (Condition, error) {
	if p.peek().kind == qlNot {
		p.next()
		sub, err := p.parseNot()
		if err != nil {
			return Condition{}, err
		}
		return Condition{Not: &sub}, nil
	}
	return p.parsePrimary()
}

func (p *qlParser) parsePrimary() (Condition, error) {
	if p.peek().kind == qlLParen {
		p.next()
		inner, err := p.parseExpr()
		if err != nil {
			return Condition{}, err
		}
		if p.peek().kind != qlRParen {
			return Condition{}, fmt.Errorf("httpql: missing closing parenthesis")
		}
		p.next()
		return inner, nil
	}
	return p.parseComparison()
}

func (p *qlParser) parseComparison() (Condition, error) {
	field := p.next()
	if field.kind != qlIdent {
		return Condition{}, fmt.Errorf("httpql: expected a field name, got %q", field.val)
	}
	opTok := p.next()
	if opTok.kind != qlOp {
		return Condition{}, fmt.Errorf("httpql: expected an operator after %q, got %q", field.val, opTok.val)
	}
	valTok := p.next()
	if valTok.kind != qlIdent && valTok.kind != qlString {
		return Condition{}, fmt.Errorf("httpql: expected a value after %q, got %q", opTok.val, valTok.val)
	}
	condOp, ok := opToCondOp(opTok.val)
	if !ok {
		return Condition{}, fmt.Errorf("httpql: unsupported operator %q", opTok.val)
	}
	if condOp == OpRegex {
		if _, err := regexp.Compile(valTok.val); err != nil {
			return Condition{}, fmt.Errorf("httpql: invalid regex %q: %v", valTok.val, err)
		}
	}
	name, param, _ := strings.Cut(field.val, ":")
	if !knownHTTPQLField(name) {
		return Condition{}, fmt.Errorf("httpql: unknown field %q", name)
	}
	return Condition{Field: name, Param: param, Op: condOp, Value: valTok.val}, nil
}

func knownHTTPQLField(name string) bool {
	switch name {
	case "method", "url", "scheme", "host", "path", "status",
		"req_body", "resp_body", "content_type", "req_header", "resp_header":
		return true
	}
	return false
}
