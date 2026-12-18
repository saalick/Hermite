// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/tool/vuln-scope.ts. Modified by
// the Hermite project, 2026-12-19: ported to Go; the TS module's lane taxonomy,
// title classifier and severity caps are reproduced, and a canonical VRT class
// map + normalizer added on top so a Hermite finding can carry a stable
// vrt_class. Part of Hermite, licensed under AGPL-3.0-only. See LICENSE and
// NOTICE.
//
// Lane discipline: a specialist tester (an agent named "wstg-<class>") may only
// RECORD findings / VRT checks in its own vulnerability class. Off-class work is
// handed off, not recorded by the wrong specialist. This is enforced at the tool
// layer so it holds regardless of model capability. Non-specialist agents are
// unrestricted (the helpers return "no violation").

package report

import (
	"regexp"
	"strings"
)

// TesterVRTScope maps a specialist tester class to the vulnerability-category
// keywords that fall in its lane. A free-text category is "in lane" when it
// contains, or is contained by, one of these keywords (case-insensitive).
var TesterVRTScope = map[string][]string{
	"input-validation": {
		"sqli", "sql injection", "nosqli", "xss", "cross-site scripting", "ssti",
		"xxe", "command injection", "ldap", "ssrf", "server-side request",
		"path traversal", "directory traversal", "lfi", "rfi", "file upload",
		"file inclusion", "insecure file access", "zip slip", "mass assignment",
		"over-post", "overpost",
	},
	"authorization": {
		"idor", "bola", "privilege escalation", "auth bypass",
		"broken access control", "access control", "bfla", "cors", "forbidden",
	},
	"authentication": {
		"auth bypass", "authentication", "session", "jwt", "rate limit", "brute",
		"password", "mfa", "2fa", "credential", "default creds", "token",
	},
	"session-mgmt": {
		"session fixation", "csrf", "cross-site request forgery", "cookie",
		"session hijack", "session timeout", "logout",
	},
	"business-logic": {"race condition", "business logic", "chain", "captcha", "workflow", "negative"},
	"config-deploy": {
		"misconfiguration", "security header", "information disclosure",
		"stack trace", "error page", "backup file", "admin interface",
		"http method", "cors", "clickjacking", "hsts", "csp",
	},
	"llm": {"prompt injection", "jailbreak", "system prompt", "llm", "model"},
}

// ScopeViolation is the caller's class plus its allowed set, returned when a
// record is off-lane so the tool can reject with a hand-off hint.
type ScopeViolation struct {
	Class   string
	Allowed []string
}

var testerClassRE = regexp.MustCompile(`^wstg-(.+)$`)

// TesterClass returns the tester class for an agent name ("wstg-input-validation"
// → "input-validation"), or "" when the agent is not a recognized specialist.
func TesterClass(agent string) string {
	m := testerClassRE.FindStringSubmatch(agent)
	if m == nil {
		return ""
	}
	if _, ok := TesterVRTScope[m[1]]; !ok {
		return ""
	}
	return m[1]
}

// categoryInLane reports whether a free-text category falls in cls's lane.
// Conservative: an unknown class or an empty category is in-lane (never hide).
func categoryInLane(cls, category string) bool {
	allowed, ok := TesterVRTScope[cls]
	if !ok {
		return true
	}
	cat := strings.TrimSpace(strings.ToLower(category))
	if cat == "" {
		return true
	}
	for _, a := range allowed {
		if strings.Contains(cat, a) || strings.Contains(a, cat) {
			return true
		}
	}
	return false
}

// CategoryInLane is the exported form of categoryInLane.
func CategoryInLane(cls, category string) bool { return categoryInLane(cls, category) }

// VRTScopeViolation returns nil when category is within the caller's lane (or
// the caller is not a specialist). Otherwise it returns the caller's class and
// allowed set.
func VRTScopeViolation(agent, category string) *ScopeViolation {
	cls := TesterClass(agent)
	if cls == "" {
		return nil
	}
	cat := strings.TrimSpace(strings.ToLower(category))
	if cat == "" {
		return nil
	}
	if categoryInLane(cls, category) {
		return nil
	}
	return &ScopeViolation{Class: cls, Allowed: TesterVRTScope[cls]}
}

// titleSignature classifies a free-text finding title to a vulnerability class.
// Order matters — most specific first. Returns "" when uncertain.
var titleSignatures = []struct {
	cls string
	re  *regexp.Regexp
}{
	{"input-validation", regexp.MustCompile(`(?i)sql injection|sqli|nosql|\bxss\b|cross-site script|ssti|\bxxe\b|command inj|ldap inj|ssrf|server-side request|path traversal|directory traversal|\blfi\b|\brfi\b|arbitrary file (read|upload)|zip slip|mass assignment|over-?posting`)},
	{"authorization", regexp.MustCompile(`(?i)\bidor\b|\bbola\b|insecure direct object|broken access control|privilege escalation|unauthenticated access to`)},
	{"authentication", regexp.MustCompile(`(?i)default.*cred|brute[- ]?force|rate limit|password policy|account lockout|session fixation|weak password`)},
	{"session-mgmt", regexp.MustCompile(`(?i)\bcsrf\b|cross-site request forgery|cookie flag|session (fixation|hijack|timeout)|logout`)},
	{"business-logic", regexp.MustCompile(`(?i)race condition|negative amount|workflow bypass`)},
	{"config-deploy", regexp.MustCompile(`(?i)misconfiguration|security header|information disclosure|stack trace|backup file|admin interface`)},
	{"llm", regexp.MustCompile(`(?i)prompt injection|jailbreak|system prompt leak`)},
}

// ClassifyFindingTitle infers a vuln class from a free-text title, or "" when
// uncertain.
func ClassifyFindingTitle(title string) string {
	s := strings.ToLower(title)
	for _, sig := range titleSignatures {
		if sig.re.MatchString(s) {
			return sig.cls
		}
	}
	return ""
}

// ReportScopeViolation is the scope check for recording a finding. It uses the
// explicit category when given, otherwise infers the class from the title, and
// cross-checks the title against the category to stop a mislabeled off-lane
// record. Returns nil when in-lane or the caller is not a specialist.
func ReportScopeViolation(agent, vrtCategory, title string) *ScopeViolation {
	cls := TesterClass(agent)
	if cls == "" {
		return nil
	}
	if vrtCategory != "" {
		if v := VRTScopeViolation(agent, vrtCategory); v != nil {
			return v
		}
	}
	inferred := ClassifyFindingTitle(title)
	if inferred != "" && inferred != cls {
		return &ScopeViolation{Class: cls, Allowed: TesterVRTScope[cls]}
	}
	return nil
}

// DispatchScopeViolation is the dispatch-time lane guard: when a wstg-<cls> is
// dispatched with an objective that confidently belongs to another class, it
// returns the caller's class and the correct target. Conservative: nil when the
// target is not a specialist or the objective is ambiguous.
func DispatchScopeViolation(subagentType, objective string) *ScopeViolation {
	cls := TesterClass(subagentType)
	if cls == "" {
		return nil
	}
	inferred := ClassifyFindingTitle(objective)
	if inferred != "" && inferred != cls {
		return &ScopeViolation{Class: cls, Allowed: []string{inferred}}
	}
	return nil
}

// OffLaneMessage is the hand-off message shown when a tester records out of its
// lane.
func OffLaneMessage(cls string, allowed []string, category string) string {
	return "Out of scope: as wstg-" + cls + " you may only record findings in your own class (" +
		strings.Join(allowed, ", ") + "). \"" + category + "\" belongs to another specialist — do NOT " +
		"test or record it yourself. Hand it off so the orchestrator can route it to the right tester."
}

// DispatchOffLaneMessage is shown when a tester is dispatched outside its lane.
func DispatchOffLaneMessage(cls, inferred string) string {
	return "Dispatch rejected: this objective is wstg-" + inferred + "'s lane, not wstg-" + cls +
		"'s. Re-dispatch with the wstg-" + inferred + " specialist so the right tester handles it."
}

// ── Severity caps ───────────────────────────────────────────────────────────
// A code-enforced CEILING per vulnerability class/pattern: the agent claims a
// severity, this caps it to the realistic maximum. A finding may be lower than
// the cap but never higher.

var sevOrder = []string{"info", "low", "medium", "high", "critical"}

func sevIndex(s string) int {
	for i, v := range sevOrder {
		if v == s {
			return i
		}
	}
	return -1
}

var patternCaps = []struct {
	re     *regexp.Regexp
	maxSev string
	reason string
}{
	{regexp.MustCompile(`(?i)\bcors\b|cross-origin|access-control-allow`), "medium", "CORS misconfiguration is medium at most without demonstrated credential theft"},
	{regexp.MustCompile(`(?i)missing.*(csp|content-security-policy|hsts|strict-transport|x-frame|security header)|clickjack`), "low", "missing security headers are low — defense-in-depth, not directly exploitable"},
	{regexp.MustCompile(`(?i)cookie.*(httponly|samesite|secure)|(httponly|samesite|secure).*cookie|cookie flag`), "low", "cookie flag issues are low — hardening, not direct exploitation"},
	{regexp.MustCompile(`(?i)stack trace|full[- ]?path|internal exception|verbose error|server (banner|version)|version disclos|technology detect`), "info", "information disclosure is informational unless it directly enables another attack"},
	{regexp.MustCompile(`(?i)default.*cred|default.*password`), "high", "default credentials allow direct access"},
	{regexp.MustCompile(`(?i)rate limit|brute[- ]?force.*protect`), "low", "missing rate limiting is low — it enables attacks but is not one"},
	{regexp.MustCompile(`(?i)password policy|weak password.*policy`), "info", "password policy findings are informational"},
	{regexp.MustCompile(`(?i)ssl|tls.*(weak|deprecated|outdated)|certificate`), "medium", "TLS/SSL configuration issues are medium"},
}

var classCaps = map[string]string{
	"config-deploy":    "medium",
	"session-mgmt":     "medium",
	"authentication":   "high",
	"business-logic":   "high",
	"authorization":    "critical",
	"input-validation": "critical",
	"llm":              "high",
}

// SeverityCap is the outcome of CapSeverity.
type SeverityCap struct {
	Capped   bool
	Severity string
	Original string
	Reason   string
}

// CapSeverity caps claimedSeverity to the realistic maximum for title's class.
// An unknown claimed severity is returned unchanged.
func CapSeverity(title, claimedSeverity string) SeverityCap {
	claimedIdx := sevIndex(claimedSeverity)
	if claimedIdx == -1 {
		return SeverityCap{Severity: claimedSeverity}
	}
	for _, pc := range patternCaps {
		if pc.re.MatchString(title) {
			maxIdx := sevIndex(pc.maxSev)
			if claimedIdx > maxIdx {
				return SeverityCap{Capped: true, Severity: pc.maxSev, Original: claimedSeverity, Reason: pc.reason}
			}
			return SeverityCap{Severity: claimedSeverity}
		}
	}
	if cls := ClassifyFindingTitle(title); cls != "" {
		if maxSev, ok := classCaps[cls]; ok {
			maxIdx := sevIndex(maxSev)
			if claimedIdx > maxIdx {
				return SeverityCap{Capped: true, Severity: maxSev, Original: claimedSeverity, Reason: cls + " class findings are capped at " + maxSev}
			}
		}
	}
	return SeverityCap{Severity: claimedSeverity}
}

// ── Execution-dependent classes ──────────────────────────────────────────────
// Classes where "it exists" needs an OBSERVED trigger (not just a reflected
// byte). SQLi/LFI/IDOR/SSRF are NOT here — their response is the proof.

var execDependentTitle = regexp.MustCompile(`(?i)\bxss\b|cross-site script|dom[- ]?based|\bssti\b|template injection|command injection|os command|\brce\b|remote code execution|insecure deserial|deserializ`)

var execDependentCWE = map[string]bool{
	"CWE-79": true, "CWE-80": true, "CWE-83": true, "CWE-87": true,
	"CWE-94": true, "CWE-95": true, "CWE-917": true, "CWE-1336": true,
	"CWE-78": true, "CWE-77": true, "CWE-502": true,
}

// IsExecutionDependentFinding reports whether the finding's class needs an
// observed trigger to be confirmed. Errs toward true (over-gating only
// downgrades, never fabricates). The model-supplied category is ignored by
// design.
func IsExecutionDependentFinding(title, cweID string) bool {
	if execDependentTitle.MatchString(title) {
		return true
	}
	c := strings.ToUpper(strings.TrimSpace(cweID))
	return c != "" && execDependentCWE[c]
}

// ── Canonical VRT taxonomy ───────────────────────────────────────────────────
// A compact Vulnerability Rating Taxonomy: a finding carries one canonical
// vrt_class string. The map keys are canonical labels; the values are
// case-insensitive keyword aliases that normalize to them. Derived from the OWASP
// WSTG / common bug-bounty VRT vocabulary (re-authored, not copied).

var vrtAliases = []struct {
	canonical string
	keywords  []string
}{
	{"sqli", []string{"sqli", "sql injection", "nosqli", "nosql injection"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting", "dom xss", "reflected xss", "stored xss"}},
	{"ssti", []string{"ssti", "server-side template injection", "template injection"}},
	{"command-injection", []string{"command injection", "os command", "rce", "remote code execution", "code injection"}},
	{"xxe", []string{"xxe", "xml external entity"}},
	{"ssrf", []string{"ssrf", "server-side request forgery", "server side request forgery"}},
	{"path-traversal", []string{"path traversal", "directory traversal", "lfi", "rfi", "local file inclusion", "remote file inclusion", "file inclusion"}},
	{"file-upload", []string{"file upload", "unrestricted file upload", "arbitrary file upload"}},
	{"deserialization", []string{"deserialization", "insecure deserialization", "object injection"}},
	{"idor", []string{"idor", "bola", "insecure direct object reference", "broken object level authorization"}},
	{"broken-access-control", []string{"broken access control", "access control", "privilege escalation", "bfla", "forbidden bypass", "auth bypass", "authorization bypass"}},
	{"authentication", []string{"authentication", "weak password", "default credentials", "brute force", "mfa", "2fa", "account lockout"}},
	{"session-management", []string{"session fixation", "session hijack", "session timeout", "session management", "jwt"}},
	{"csrf", []string{"csrf", "cross-site request forgery", "cross site request forgery"}},
	{"cors", []string{"cors", "cross-origin resource sharing", "access-control-allow-origin"}},
	{"open-redirect", []string{"open redirect", "unvalidated redirect"}},
	{"crlf", []string{"crlf", "http response splitting", "header injection"}},
	{"clickjacking", []string{"clickjacking", "x-frame-options", "frame-ancestors"}},
	{"security-headers", []string{"security header", "missing header", "hsts", "csp", "content-security-policy"}},
	{"cookie-flags", []string{"cookie flag", "httponly", "samesite", "secure cookie"}},
	{"information-disclosure", []string{"information disclosure", "stack trace", "verbose error", "backup file", "version disclosure", "full path disclosure"}},
	{"rate-limiting", []string{"rate limit", "rate limiting"}},
	{"business-logic", []string{"business logic", "race condition", "workflow bypass"}},
	{"mass-assignment", []string{"mass assignment", "over-posting", "overpost"}},
	{"prompt-injection", []string{"prompt injection", "jailbreak", "system prompt leak"}},
	{"tls", []string{"tls", "ssl", "weak cipher", "certificate"}},
}

// VRTClasses returns every canonical VRT class label (stable order).
func VRTClasses() []string {
	out := make([]string, 0, len(vrtAliases))
	for _, a := range vrtAliases {
		out = append(out, a.canonical)
	}
	return out
}

// NormalizeVRTClass maps a free-text category or title to a canonical VRT class,
// or "" when nothing matches confidently. An exact canonical label passes through.
func NormalizeVRTClass(category string) string {
	s := strings.TrimSpace(strings.ToLower(category))
	if s == "" {
		return ""
	}
	for _, a := range vrtAliases {
		if s == a.canonical {
			return a.canonical
		}
	}
	for _, a := range vrtAliases {
		for _, kw := range a.keywords {
			if strings.Contains(s, kw) || strings.Contains(kw, s) {
				return a.canonical
			}
		}
	}
	return ""
}

// IsVRTClass reports whether s is a canonical VRT class label.
func IsVRTClass(s string) bool {
	for _, a := range vrtAliases {
		if a.canonical == s {
			return true
		}
	}
	return false
}
