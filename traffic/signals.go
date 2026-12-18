package traffic

// Declarative detection rules and a signal taxonomy. A rule is data, not code:
// a named signal plus a serializable condition tree over a fixed, safe field
// vocabulary (method, url, status, headers, body…). The engine runs every rule
// over a captured transaction and emits the signals that match. This turns
// passive detection into something an agent (or an operator) can read, audit,
// and extend without touching Go — and gives the agents precise leads to verify
// instead of hunting blind.
//
// Conditions are a typed tree (All / Any / Not + leaf comparisons), not a parsed
// string DSL, so there is no expression parser to exploit and no way for a rule
// to run an unbounded regex over attacker-controlled bytes beyond the operators
// below. Pure evaluation; it sends nothing.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/{rule,declarative,expr,scan}.ts and
// packages/vortex/src/rules/*.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Signal is one detection emitted for a transaction.
type Signal struct {
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Evidence  string `json:"evidence,omitempty"`
	RuleID    string `json:"rule_id"`
	RequestID string `json:"request_id,omitempty"`
}

// Signal types (the taxonomy). Kept as plain strings so rule data can reference
// them and new types need no code change.
const (
	SigSQLError          = "sql_error"
	SigCORSMisconfig     = "cors_misconfig"
	SigMissingSecHeaders = "missing_security_headers"
	SigMissingHSTS       = "missing_hsts"
	SigWeakCookie        = "weak_cookie_flags"
	SigJWTLeak           = "jwt_leak"
	SigStackTrace        = "stack_trace"
	SigDirectoryListing  = "directory_listing"
	SigServerBanner      = "server_banner"
	SigTechnology        = "technology"
	SigGraphQLIntrospect = "graphql_introspection"
	SigExposedArtifact   = "exposed_artifact"
	SigBasicAuthOverHTTP = "basic_auth_over_http"
	SigOpenRedirectHint  = "open_redirect_hint"
)

// Transaction is the captured request/response pair a rule runs over.
type Transaction struct {
	RequestID   string
	Method      string
	URL         string
	Scheme      string
	Host        string
	Path        string
	Status      int
	ReqHeaders  map[string][]string
	RespHeaders map[string][]string
	ReqBody     string
	RespBody    string
}

// CondOp is a leaf comparison operator.
type CondOp string

const (
	OpPresent   CondOp = "present"
	OpAbsent    CondOp = "absent"
	OpEq        CondOp = "eq"
	OpEqFold    CondOp = "eqfold"
	OpNe        CondOp = "ne"
	OpContains  CondOp = "contains"
	OpIContains CondOp = "icontains"
	OpPrefix    CondOp = "prefix"
	OpSuffix    CondOp = "suffix"
	OpRegex     CondOp = "regex"
	OpGte       CondOp = "gte"
	OpLte       CondOp = "lte"
)

// Condition is a serializable match. A node is either a combinator (All/Any/Not)
// or a leaf (Field + Op [+ Value]).
type Condition struct {
	All []Condition `json:"all,omitempty"`
	Any []Condition `json:"any,omitempty"`
	Not *Condition  `json:"not,omitempty"`

	// Leaf. Field is one of the vocabulary names; Param qualifies header fields
	// (the header name).
	Field string `json:"field,omitempty"`
	Param string `json:"param,omitempty"`
	Op    CondOp `json:"op,omitempty"`
	Value string `json:"value,omitempty"`
}

// Rule is a named, data-defined detector.
type Rule struct {
	ID         string    `json:"id"`
	SignalType string    `json:"signal_type"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	When       Condition `json:"when"`
	// Evidence names a field ("field" or "field:param") to attach as evidence.
	Evidence string `json:"evidence,omitempty"`
}

// RuleEngine evaluates a set of rules against transactions.
type RuleEngine struct {
	rules []Rule
}

// NewRuleEngine builds an engine from the given rules.
func NewRuleEngine(rules ...Rule) *RuleEngine { return &RuleEngine{rules: rules} }

// Rules returns the engine's rules.
func (e *RuleEngine) Rules() []Rule { return e.rules }

// Evaluate runs every rule over tx and returns the matching signals, de-duped by
// (type, evidence).
func (e *RuleEngine) Evaluate(tx Transaction) []Signal {
	var out []Signal
	seen := map[string]bool{}
	for _, r := range e.rules {
		if !evalCondition(r.When, tx) {
			continue
		}
		ev := ""
		if r.Evidence != "" {
			ev, _ = fieldValue(r.Evidence, tx)
		}
		key := r.SignalType + "\x00" + ev
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Signal{
			Type:      r.SignalType,
			Severity:  r.Severity,
			Title:     r.Title,
			Evidence:  ev,
			RuleID:    r.ID,
			RequestID: tx.RequestID,
		})
	}
	return out
}

var regexCache sync.Map // string -> *regexp.Regexp

func compileRegex(pat string) *regexp.Regexp {
	if v, ok := regexCache.Load(pat); ok {
		re, _ := v.(*regexp.Regexp)
		return re
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		regexCache.Store(pat, (*regexp.Regexp)(nil))
		return nil
	}
	regexCache.Store(pat, re)
	return re
}

func evalCondition(c Condition, tx Transaction) bool {
	switch {
	case len(c.All) > 0:
		for _, sub := range c.All {
			if !evalCondition(sub, tx) {
				return false
			}
		}
		return true
	case len(c.Any) > 0:
		for _, sub := range c.Any {
			if evalCondition(sub, tx) {
				return true
			}
		}
		return false
	case c.Not != nil:
		return !evalCondition(*c.Not, tx)
	default:
		return evalLeaf(c, tx)
	}
}

func evalLeaf(c Condition, tx Transaction) bool {
	key := c.Field
	if c.Param != "" {
		key = c.Field + ":" + c.Param
	}
	val, present := fieldValue(key, tx)
	switch c.Op {
	case OpPresent:
		return present
	case OpAbsent:
		return !present
	case OpEq:
		return val == c.Value
	case OpEqFold:
		return strings.EqualFold(val, c.Value)
	case OpNe:
		return val != c.Value
	case OpContains:
		return strings.Contains(val, c.Value)
	case OpIContains:
		return strings.Contains(strings.ToLower(val), strings.ToLower(c.Value))
	case OpPrefix:
		return strings.HasPrefix(val, c.Value)
	case OpSuffix:
		return strings.HasSuffix(val, c.Value)
	case OpRegex:
		re := compileRegex(c.Value)
		return re != nil && re.MatchString(val)
	case OpGte:
		a, b, ok := twoInts(val, c.Value)
		return ok && a >= b
	case OpLte:
		a, b, ok := twoInts(val, c.Value)
		return ok && a <= b
	}
	return false
}

func twoInts(a, b string) (int, int, bool) {
	ai, err1 := strconv.Atoi(strings.TrimSpace(a))
	bi, err2 := strconv.Atoi(strings.TrimSpace(b))
	return ai, bi, err1 == nil && err2 == nil
}

// fieldValue returns the value of a field key and whether it is present. Header
// fields use "req_header:Name" / "resp_header:Name".
func fieldValue(key string, tx Transaction) (string, bool) {
	field, param, _ := strings.Cut(key, ":")
	switch field {
	case "method":
		return tx.Method, tx.Method != ""
	case "url":
		return tx.URL, tx.URL != ""
	case "scheme":
		return tx.Scheme, tx.Scheme != ""
	case "host":
		return tx.Host, tx.Host != ""
	case "path":
		return tx.Path, tx.Path != ""
	case "status":
		return strconv.Itoa(tx.Status), tx.Status != 0
	case "req_body":
		return tx.ReqBody, tx.ReqBody != ""
	case "resp_body":
		return tx.RespBody, tx.RespBody != ""
	case "content_type":
		return headerValue(tx.RespHeaders, "Content-Type")
	case "req_header":
		return headerValue(tx.ReqHeaders, param)
	case "resp_header":
		return headerValue(tx.RespHeaders, param)
	}
	return "", false
}

func headerValue(h map[string][]string, name string) (string, bool) {
	if h == nil || name == "" {
		return "", false
	}
	for k, vs := range h {
		if strings.EqualFold(k, name) {
			return strings.Join(vs, ", "), true
		}
	}
	return "", false
}

// DefaultRules is the built-in passive-detection corpus. It is plain data: edit
// or extend it, or load more rules from elsewhere, without changing the engine.
func DefaultRules() []Rule {
	leaf := func(field, param string, op CondOp, value string) Condition {
		return Condition{Field: field, Param: param, Op: op, Value: value}
	}
	return []Rule{
		{
			ID: "cors-wildcard-credentials", SignalType: SigCORSMisconfig, Severity: "high",
			Title:    "CORS allows any origin with credentials",
			Evidence: "resp_header:Access-Control-Allow-Origin",
			When: Condition{All: []Condition{
				leaf("resp_header", "Access-Control-Allow-Origin", OpEq, "*"),
				leaf("resp_header", "Access-Control-Allow-Credentials", OpIContains, "true"),
			}},
		},
		{
			ID: "missing-csp", SignalType: SigMissingSecHeaders, Severity: "low",
			Title: "Missing Content-Security-Policy on an HTML response",
			When: Condition{All: []Condition{
				leaf("content_type", "", OpIContains, "text/html"),
				leaf("resp_header", "Content-Security-Policy", OpAbsent, ""),
			}},
		},
		{
			ID: "missing-hsts", SignalType: SigMissingHSTS, Severity: "low",
			Title: "HTTPS response without Strict-Transport-Security",
			When: Condition{All: []Condition{
				leaf("scheme", "", OpEq, "https"),
				leaf("resp_header", "Strict-Transport-Security", OpAbsent, ""),
			}},
		},
		{
			ID: "cookie-missing-secure", SignalType: SigWeakCookie, Severity: "low",
			Title:    "Set-Cookie without the Secure attribute",
			Evidence: "resp_header:Set-Cookie",
			When: Condition{All: []Condition{
				leaf("resp_header", "Set-Cookie", OpPresent, ""),
				{Not: &Condition{Field: "resp_header", Param: "Set-Cookie", Op: OpIContains, Value: "secure"}},
			}},
		},
		{
			ID: "sql-error-body", SignalType: SigSQLError, Severity: "high",
			Title:    "SQL error message in response body",
			Evidence: "resp_body",
			When:     leaf("resp_body", "", OpRegex, `(?i)(you have an error in your sql syntax|warning: mysql|unclosed quotation mark after the character|pg_query|ORA-0[0-9]{4}|SQLite3::|SQLSTATE\[)`),
		},
		{
			ID: "jwt-in-body", SignalType: SigJWTLeak, Severity: "medium",
			Title: "JSON Web Token present in response body",
			When:  leaf("resp_body", "", OpRegex, `eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}`),
		},
		{
			ID: "stack-trace", SignalType: SigStackTrace, Severity: "medium",
			Title: "Stack trace / framework error in response body",
			When: Condition{Any: []Condition{
				leaf("resp_body", "", OpContains, "Traceback (most recent call last)"),
				leaf("resp_body", "", OpContains, "java.lang."),
				leaf("resp_body", "", OpIContains, "Exception in thread"),
				leaf("resp_body", "", OpContains, "at org.springframework"),
			}},
		},
		{
			ID: "directory-listing", SignalType: SigDirectoryListing, Severity: "medium",
			Title: "Directory listing enabled",
			When:  leaf("resp_body", "", OpContains, "<title>Index of /"),
		},
		{
			ID: "server-banner", SignalType: SigServerBanner, Severity: "info",
			Title: "Server banner disclosed", Evidence: "resp_header:Server",
			When: leaf("resp_header", "Server", OpPresent, ""),
		},
		{
			ID: "x-powered-by", SignalType: SigTechnology, Severity: "info",
			Title: "X-Powered-By technology disclosure", Evidence: "resp_header:X-Powered-By",
			When: leaf("resp_header", "X-Powered-By", OpPresent, ""),
		},
		{
			ID: "graphql-introspection", SignalType: SigGraphQLIntrospect, Severity: "medium",
			Title: "GraphQL introspection appears enabled",
			When: Condition{All: []Condition{
				leaf("path", "", OpIContains, "graphql"),
				leaf("resp_body", "", OpContains, "__schema"),
			}},
		},
		{
			ID: "exposed-dotfile", SignalType: SigExposedArtifact, Severity: "high",
			Title: "Sensitive artifact served (dotfile / VCS)", Evidence: "path",
			When: Condition{All: []Condition{
				leaf("status", "", OpEq, "200"),
				Condition{Any: []Condition{
					leaf("path", "", OpSuffix, "/.env"),
					leaf("path", "", OpIContains, "/.git/"),
					leaf("path", "", OpSuffix, "/.htpasswd"),
				}},
			}},
		},
		{
			ID: "basic-auth-over-http", SignalType: SigBasicAuthOverHTTP, Severity: "medium",
			Title: "HTTP Basic credentials sent over plaintext",
			When: Condition{All: []Condition{
				leaf("scheme", "", OpEq, "http"),
				leaf("req_header", "Authorization", OpIContains, "basic "),
			}},
		},
		{
			ID: "redirect-with-location", SignalType: SigOpenRedirectHint, Severity: "info",
			Title: "Redirect carrying a Location (verify for open redirect)", Evidence: "resp_header:Location",
			When: Condition{All: []Condition{
				leaf("status", "", OpGte, "300"),
				leaf("status", "", OpLte, "399"),
				leaf("resp_header", "Location", OpPresent, ""),
			}},
		},
	}
}
