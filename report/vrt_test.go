package report

import "testing"

func TestClassifyFindingTitle(t *testing.T) {
	cases := map[string]string{
		"Reflected XSS in search param":             "input-validation",
		"SQL injection in /login":                   "input-validation",
		"IDOR lets any user read another's invoice": "authorization",
		"Default credentials on admin panel":        "authentication",
		"CSRF on password change":                   "session-mgmt",
		"Race condition in coupon redemption":       "business-logic",
		"Verbose stack trace leaks file paths":      "config-deploy",
		"Prompt injection via system prompt leak":   "llm",
		"Totally unclassifiable widget":             "",
	}
	for title, want := range cases {
		if got := ClassifyFindingTitle(title); got != want {
			t.Errorf("ClassifyFindingTitle(%q) = %q, want %q", title, got, want)
		}
	}
}

func TestCapSeverity(t *testing.T) {
	cases := []struct {
		title    string
		claimed  string
		wantSev  string
		wantCapd bool
	}{
		{"Permissive CORS reflects arbitrary Origin", "critical", "medium", true},
		{"Missing CSP / clickjacking protection", "high", "low", true},
		{"Cookie set without HttpOnly / SameSite", "medium", "low", true},
		{"Verbose error / stack trace disclosure", "high", "info", true},
		{"Default credentials on admin panel", "critical", "high", true},
		{"SQL injection in /login", "critical", "critical", false}, // input-validation cap is critical
		{"Reflected XSS", "low", "low", false},                     // already below cap
		{"Mystery finding", "bogus", "bogus", false},               // unknown severity passes through
	}
	for _, c := range cases {
		got := CapSeverity(c.title, c.claimed)
		if got.Severity != c.wantSev || got.Capped != c.wantCapd {
			t.Errorf("CapSeverity(%q,%q) = {sev:%q capped:%v}, want {sev:%q capped:%v}",
				c.title, c.claimed, got.Severity, got.Capped, c.wantSev, c.wantCapd)
		}
	}
}

func TestNormalizeVRTClass(t *testing.T) {
	cases := map[string]string{
		"SQLi":                             "sqli",
		"Cross-Site Scripting":             "xss",
		"server-side request forgery":      "ssrf",
		"Insecure Direct Object Reference": "idor",
		"access-control-allow-origin":      "cors",
		"open redirect":                    "open-redirect",
		"sqli":                             "sqli", // canonical passes through
		"":                                 "",
		"something made up":                "",
	}
	for in, want := range cases {
		if got := NormalizeVRTClass(in); got != want {
			t.Errorf("NormalizeVRTClass(%q) = %q, want %q", in, got, want)
		}
	}
	for _, c := range VRTClasses() {
		if !IsVRTClass(c) {
			t.Errorf("VRTClasses() returned %q but IsVRTClass says false", c)
		}
	}
}

func TestScopeViolation(t *testing.T) {
	// A non-specialist agent is never constrained.
	if v := VRTScopeViolation("hermite", "sqli"); v != nil {
		t.Errorf("non-specialist agent should have no scope violation, got %+v", v)
	}
	// In-lane for its class.
	if v := VRTScopeViolation("wstg-input-validation", "sqli"); v != nil {
		t.Errorf("sqli is in input-validation lane, got violation %+v", v)
	}
	// Off-lane: an input-validation tester recording an IDOR.
	v := VRTScopeViolation("wstg-input-validation", "idor")
	if v == nil {
		t.Fatal("idor should be out of input-validation lane")
	}
	if v.Class != "input-validation" {
		t.Errorf("violation class = %q, want input-validation", v.Class)
	}
	// Mislabel cross-check: category in-lane but title classifies elsewhere.
	if r := ReportScopeViolation("wstg-input-validation", "sqli", "IDOR in /invoice/{id}"); r == nil {
		t.Error("mislabeled IDOR-as-SQLi report should be rejected by title cross-check")
	}
	// TesterClass resolution.
	if TesterClass("wstg-authorization") != "authorization" {
		t.Error("TesterClass(wstg-authorization) should be authorization")
	}
	if TesterClass("wstg-nonsense") != "" {
		t.Error("unknown specialist class should resolve to empty")
	}
}

func TestIsExecutionDependentFinding(t *testing.T) {
	if !IsExecutionDependentFinding("Reflected XSS in search", "") {
		t.Error("XSS must be execution-dependent")
	}
	if !IsExecutionDependentFinding("some finding", "CWE-78") {
		t.Error("CWE-78 (OS command injection) must be execution-dependent")
	}
	if IsExecutionDependentFinding("SQL injection error-based", "") {
		t.Error("SQLi must NOT be execution-dependent (response is the proof)")
	}
	if IsExecutionDependentFinding("IDOR reads other users", "") {
		t.Error("IDOR must NOT be execution-dependent")
	}
}
