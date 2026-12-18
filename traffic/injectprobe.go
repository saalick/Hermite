package traffic

// Inject-probe detection: the confirmation half of a deterministic probe. Given
// a baseline response (the request as-is) and an attack response (one injection
// point mutated with a payload), decide whether a real difference proves a
// vulnerability. This is the "baseline -> attack -> diff" gate: a signature that
// is present in the attack but ALSO in the baseline proves nothing and is
// discarded, which is what keeps false positives down.
//
// Pure evaluation only; sending is the caller's job (via the replay path).
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/injectprobe.ts and
// packages/cyberstrike/src/tool/inject-probe/probe/*.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"regexp"
	"strconv"
	"strings"
)

// ProbeClass is a family of injection a payload tests for.
type ProbeClass string

const (
	ClassSQLi         ProbeClass = "sqli"          // DBMS error surfaced by a broken-syntax payload
	ClassLFI          ProbeClass = "lfi"           // file-read signature from a traversal payload
	ClassSSTI         ProbeClass = "ssti"          // template engine evaluated an expression
	ClassXSS          ProbeClass = "xss"           // markup reflected unescaped
	ClassOpenRedirect ProbeClass = "open_redirect" // Location header points at our host
	ClassCRLF         ProbeClass = "crlf"          // injected header surfaced in the response
	ClassBlindTime    ProbeClass = "blind_time"    // response delayed by an injected sleep
)

// ProbeResponse is the minimum of a response the detectors need.
type ProbeResponse struct {
	Status     int
	Location   string // value of the Location header, if any
	Headers    map[string]string
	Body       string
	DurationMS int64
}

// ProbeVerdict is the result of evaluating one probe.
type ProbeVerdict struct {
	Vulnerable bool       `json:"vulnerable"`
	Class      ProbeClass `json:"class"`
	// Signal is a short machine-readable reason (e.g. the matched error family).
	Signal string `json:"signal,omitempty"`
	// Evidence is the concrete substring or value that proves it.
	Evidence string `json:"evidence,omitempty"`
}

// sqlErrorSignatures are DBMS error fragments. Matched case-insensitively.
var sqlErrorSignatures = map[string]string{
	"you have an error in your sql syntax":        "mysql",
	"warning: mysql":                              "mysql",
	"mysql_fetch":                                 "mysql",
	"unclosed quotation mark after the character": "mssql",
	"microsoft odbc":                              "mssql",
	"microsoft sql server":                        "mssql",
	"pg_query":                                    "postgres",
	"postgresql query failed":                     "postgres",
	"unterminated quoted string":                  "postgres",
	"ora-00933":                                   "oracle",
	"ora-01756":                                   "oracle",
	"sqlite3::":                                   "sqlite",
	"sqlite_error":                                "sqlite",
	"sqlite3.operationalerror":                    "sqlite",
}

// fileReadSignatures prove a path-traversal / local-file-include read landed.
var fileReadSignatures = map[string]*regexp.Regexp{
	"unix-passwd": regexp.MustCompile(`root:.*:0:0:`),
	"windows-ini": regexp.MustCompile(`(?i)\[(boot loader|fonts|extensions)\]`),
}

func lower(s string) string { return strings.ToLower(s) }

// EvaluateSQLi reports a SQL-injection hit: a DBMS error present in the attack
// response but absent from the baseline.
func EvaluateSQLi(baseline, attack ProbeResponse) ProbeVerdict {
	b, a := lower(baseline.Body), lower(attack.Body)
	for sig, family := range sqlErrorSignatures {
		if strings.Contains(a, sig) && !strings.Contains(b, sig) {
			return ProbeVerdict{Vulnerable: true, Class: ClassSQLi, Signal: family, Evidence: sig}
		}
	}
	return ProbeVerdict{Class: ClassSQLi}
}

// EvaluateLFI reports a file-read hit from a traversal payload: a file-content
// signature present in the attack but not the baseline.
func EvaluateLFI(baseline, attack ProbeResponse) ProbeVerdict {
	for name, re := range fileReadSignatures {
		if re.MatchString(attack.Body) && !re.MatchString(baseline.Body) {
			return ProbeVerdict{Vulnerable: true, Class: ClassLFI, Signal: name, Evidence: re.FindString(attack.Body)}
		}
	}
	return ProbeVerdict{Class: ClassLFI}
}

// EvaluateOpenRedirect reports an open redirect: a 3xx whose Location points at
// the attacker-controlled host (which the caller passes as canaryHost).
func EvaluateOpenRedirect(attack ProbeResponse, canaryHost string) ProbeVerdict {
	if canaryHost == "" || attack.Status < 300 || attack.Status >= 400 {
		return ProbeVerdict{Class: ClassOpenRedirect}
	}
	loc := strings.ToLower(strings.TrimSpace(attack.Location))
	needle := strings.ToLower(canaryHost)
	// The host must appear as the redirect target's authority, not merely as a
	// query-parameter value.
	if strings.HasPrefix(loc, "http://"+needle) || strings.HasPrefix(loc, "https://"+needle) ||
		strings.HasPrefix(loc, "//"+needle) {
		return ProbeVerdict{Vulnerable: true, Class: ClassOpenRedirect, Evidence: attack.Location}
	}
	return ProbeVerdict{Class: ClassOpenRedirect}
}

// EvaluateCRLF reports header injection: a canary header the payload tried to
// smuggle in surfaced in the response headers.
func EvaluateCRLF(attack ProbeResponse, canaryHeader, canaryValue string) ProbeVerdict {
	if canaryHeader == "" {
		return ProbeVerdict{Class: ClassCRLF}
	}
	for k, v := range attack.Headers {
		if strings.EqualFold(k, canaryHeader) && (canaryValue == "" || strings.Contains(v, canaryValue)) {
			return ProbeVerdict{Vulnerable: true, Class: ClassCRLF, Evidence: k + ": " + v}
		}
	}
	return ProbeVerdict{Class: ClassCRLF}
}

// EvaluateBlindTime reports a time-based blind hit: the attack response was
// slower than the baseline by at least the delay the payload asked for (minus a
// margin), so an injected SLEEP almost certainly executed. injectedDelayMS is
// the sleep the payload requested.
func EvaluateBlindTime(baseline, attack ProbeResponse, injectedDelayMS int64) ProbeVerdict {
	if injectedDelayMS <= 0 {
		return ProbeVerdict{Class: ClassBlindTime}
	}
	// Require most of the delay to show up, over the baseline, to rule out jitter.
	threshold := injectedDelayMS - injectedDelayMS/5 // 80% of the requested delay
	if attack.DurationMS-baseline.DurationMS >= threshold {
		return ProbeVerdict{Vulnerable: true, Class: ClassBlindTime,
			Evidence: formatDelay(baseline.DurationMS, attack.DurationMS, injectedDelayMS)}
	}
	return ProbeVerdict{Class: ClassBlindTime}
}

func formatDelay(baseMS, attackMS, injectedMS int64) string {
	return "baseline=" + strconv.FormatInt(baseMS, 10) + "ms attack=" + strconv.FormatInt(attackMS, 10) +
		"ms injected=" + strconv.FormatInt(injectedMS, 10) + "ms"
}
