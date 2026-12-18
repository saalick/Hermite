package traffic

import (
	"encoding/json"
	"testing"
)

func engineWithDefaults() *RuleEngine { return NewRuleEngine(DefaultRules()...) }

func sigTypes(sigs []Signal) map[string]Signal {
	m := map[string]Signal{}
	for _, s := range sigs {
		m[s.Type] = s
	}
	return m
}

func TestSignalsCORSWithCredentials(t *testing.T) {
	tx := Transaction{
		RequestID: "r1", Scheme: "https", Status: 200,
		RespHeaders: map[string][]string{
			"Access-Control-Allow-Origin":      {"*"},
			"Access-Control-Allow-Credentials": {"true"},
		},
	}
	got := sigTypes(engineWithDefaults().Evaluate(tx))
	if _, ok := got[SigCORSMisconfig]; !ok {
		t.Fatal("expected cors_misconfig signal")
	}
	if got[SigCORSMisconfig].Severity != "high" {
		t.Fatalf("cors severity = %q, want high", got[SigCORSMisconfig].Severity)
	}
}

func TestSignalsCORSWildcardWithoutCredentialsNotFlagged(t *testing.T) {
	tx := Transaction{
		RequestID: "r1", Scheme: "https", Status: 200,
		RespHeaders: map[string][]string{"Access-Control-Allow-Origin": {"*"}},
	}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(tx))[SigCORSMisconfig]; ok {
		t.Fatal("wildcard without credentials must not be flagged as cors_misconfig")
	}
}

func TestSignalsMissingCSPOnlyForHTML(t *testing.T) {
	html := Transaction{RequestID: "r1", Status: 200, RespHeaders: map[string][]string{"Content-Type": {"text/html; charset=utf-8"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(html))[SigMissingSecHeaders]; !ok {
		t.Fatal("html without CSP should flag missing_security_headers")
	}
	jsonResp := Transaction{RequestID: "r2", Status: 200, RespHeaders: map[string][]string{"Content-Type": {"application/json"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(jsonResp))[SigMissingSecHeaders]; ok {
		t.Fatal("non-html response must not flag missing CSP")
	}
}

func TestSignalsCookieSecure(t *testing.T) {
	insecure := Transaction{RequestID: "r1", RespHeaders: map[string][]string{"Set-Cookie": {"sid=abc; HttpOnly"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(insecure))[SigWeakCookie]; !ok {
		t.Fatal("cookie without Secure should be flagged")
	}
	secure := Transaction{RequestID: "r2", RespHeaders: map[string][]string{"Set-Cookie": {"sid=abc; Secure; HttpOnly"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(secure))[SigWeakCookie]; ok {
		t.Fatal("cookie with Secure must not be flagged")
	}
}

func TestSignalsSQLError(t *testing.T) {
	tx := Transaction{RequestID: "r1", Status: 500, RespBody: "You have an error in your SQL syntax; check the manual"}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(tx))[SigSQLError]; !ok {
		t.Fatal("sql error body should be flagged")
	}
}

func TestSignalsJWTLeak(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
	tx := Transaction{RequestID: "r1", RespBody: `{"token":"` + jwt + `"}`}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(tx))[SigJWTLeak]; !ok {
		t.Fatal("jwt in body should be flagged")
	}
}

func TestSignalsExposedDotfile(t *testing.T) {
	tx := Transaction{RequestID: "r1", Status: 200, Path: "/app/.env", RespBody: "SECRET_KEY=1"}
	got := sigTypes(engineWithDefaults().Evaluate(tx))
	if s, ok := got[SigExposedArtifact]; !ok || s.Severity != "high" {
		t.Fatalf("exposed .env should be high exposed_artifact, got %+v", got[SigExposedArtifact])
	}
	// A 404 for the same path must not flag.
	miss := Transaction{RequestID: "r2", Status: 404, Path: "/app/.env"}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(miss))[SigExposedArtifact]; ok {
		t.Fatal("404 dotfile must not be flagged")
	}
}

func TestSignalsBasicAuthOverHTTP(t *testing.T) {
	tx := Transaction{RequestID: "r1", Scheme: "http", ReqHeaders: map[string][]string{"Authorization": {"Basic dXNlcjpwYXNz"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(tx))[SigBasicAuthOverHTTP]; !ok {
		t.Fatal("basic auth over http should be flagged")
	}
	https := Transaction{RequestID: "r2", Scheme: "https", ReqHeaders: map[string][]string{"Authorization": {"Basic dXNlcjpwYXNz"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(https))[SigBasicAuthOverHTTP]; ok {
		t.Fatal("basic auth over https must not be flagged")
	}
}

func TestSignalsRedirectRange(t *testing.T) {
	tx := Transaction{RequestID: "r1", Status: 302, RespHeaders: map[string][]string{"Location": {"/next"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(tx))[SigOpenRedirectHint]; !ok {
		t.Fatal("302 with Location should hint open redirect")
	}
	ok200 := Transaction{RequestID: "r2", Status: 200, RespHeaders: map[string][]string{"Location": {"/next"}}}
	if _, ok := sigTypes(engineWithDefaults().Evaluate(ok200))[SigOpenRedirectHint]; ok {
		t.Fatal("200 must not hint open redirect")
	}
}

func TestSignalsCleanResponseProducesNothing(t *testing.T) {
	tx := Transaction{
		RequestID: "r1", Scheme: "https", Status: 200,
		RespHeaders: map[string][]string{
			"Content-Type":              {"application/json"},
			"Strict-Transport-Security": {"max-age=63072000"},
		},
		RespBody: `{"ok":true}`,
	}
	if sigs := engineWithDefaults().Evaluate(tx); len(sigs) != 0 {
		t.Fatalf("clean response should yield no signals, got %+v", sigs)
	}
}

func TestRulesAreJSONSerializable(t *testing.T) {
	// Rules-as-data: the whole corpus must round-trip through JSON.
	b, err := json.Marshal(DefaultRules())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back []Rule
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(back) != len(DefaultRules()) {
		t.Fatalf("round-trip lost rules: %d -> %d", len(DefaultRules()), len(back))
	}
	// A reconstructed engine still detects.
	eng := NewRuleEngine(back...)
	tx := Transaction{RequestID: "r1", Scheme: "http", ReqHeaders: map[string][]string{"Authorization": {"Basic x"}}}
	if len(eng.Evaluate(tx)) == 0 {
		t.Fatal("engine from round-tripped rules should still fire")
	}
}
