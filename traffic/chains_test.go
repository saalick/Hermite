package traffic

import (
	"strings"
	"testing"
)

const sampleJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsImlhdCI6MTUxNjIzOTB9.dozjgNryP4J3jVmNHl0w5N"

func chainTypes(fs []ChainFinding) map[string]ChainFinding {
	m := map[string]ChainFinding{}
	for _, f := range fs {
		m[f.Type] = f
	}
	return m
}

func TestChainCrossHostLeak(t *testing.T) {
	txs := []Transaction{
		{RequestID: "1", Host: "api.example.com", Status: 200, RespBody: `{"token":"` + sampleJWT + `"}`},
		{RequestID: "2", Host: "analytics.evil.com", ReqHeaders: map[string][]string{
			"Authorization": {"Bearer " + sampleJWT},
		}},
	}
	got := chainTypes(CorrelateChains(txs))
	f, ok := got[ChainCrossHostLeak]
	if !ok {
		t.Fatal("expected cross_host_secret_leak")
	}
	if f.Severity != "high" || f.SourceRequestID != "1" || f.SinkRequestID != "2" {
		t.Fatalf("bad finding: %+v", f)
	}
	if strings.Contains(f.Fingerprint, sampleJWT) {
		t.Fatalf("fingerprint leaked the full value: %q", f.Fingerprint)
	}
}

func TestChainNoLeakSameHostTokenReuse(t *testing.T) {
	// A token reused across paths on the SAME host is normal bearer-token use.
	txs := []Transaction{
		{RequestID: "1", Host: "api.example.com", Status: 200, RespBody: `{"token":"` + sampleJWT + `"}`},
		{RequestID: "2", Host: "api.example.com", Path: "/orders", ReqHeaders: map[string][]string{
			"Authorization": {"Bearer " + sampleJWT},
		}},
	}
	if fs := CorrelateChains(txs); len(fs) != 0 {
		t.Fatalf("same-host token reuse should not be flagged, got %+v", fs)
	}
}

func TestChainCrossHostCredentialLocation(t *testing.T) {
	key := "a1b2c3d4e5f60718293a4b5c6d7e8f90" // 32-char hex
	txs := []Transaction{
		{RequestID: "1", Host: "app.example.com", Status: 200, RespBody: `{"api_key":"` + key + `"}`},
		{RequestID: "2", Host: "third-party.net", Path: "/v2/data", ReqHeaders: map[string][]string{
			"X-API-Key": {key},
		}},
	}
	got := chainTypes(CorrelateChains(txs))
	f, ok := got[ChainCrossHostLeak]
	if !ok {
		t.Fatalf("expected cross_host_secret_leak, got %+v", CorrelateChains(txs))
	}
	if f.ValueKind != ChainAPIKey || f.SinkLocation != "credential header" {
		t.Fatalf("bad finding: %+v", f)
	}
}

func TestChainCookieCrossHost(t *testing.T) {
	txs := []Transaction{
		{RequestID: "1", Host: "a.example.com", RespHeaders: map[string][]string{
			"Set-Cookie": {"session=abcdef0123456789abcdef; Path=/; HttpOnly"},
		}},
		{RequestID: "2", Host: "b.other.com", ReqHeaders: map[string][]string{
			"Cookie": {"session=abcdef0123456789abcdef"},
		}},
	}
	got := chainTypes(CorrelateChains(txs))
	if f, ok := got[ChainCrossHostLeak]; !ok || f.ValueKind != ChainSessionCookie {
		t.Fatalf("expected cross-host cookie leak, got %+v", CorrelateChains(txs))
	}
}

func TestChainNoBackwardMatch(t *testing.T) {
	// A value only counts as leaked if the sink comes AFTER the source.
	txs := []Transaction{
		{RequestID: "1", Host: "a.example.com", ReqHeaders: map[string][]string{
			"Authorization": {"Bearer " + sampleJWT},
		}},
		{RequestID: "2", Host: "b.example.com", Status: 200, RespBody: `{"token":"` + sampleJWT + `"}`},
	}
	if fs := CorrelateChains(txs); len(fs) != 0 {
		t.Fatalf("source must precede sink; got %+v", fs)
	}
}

func TestChainCleanTrafficNothing(t *testing.T) {
	txs := []Transaction{
		{RequestID: "1", Host: "a.example.com", Status: 200, RespBody: `{"ok":true}`},
		{RequestID: "2", Host: "b.example.com", Status: 200, RespBody: `{"items":[]}`},
	}
	if fs := CorrelateChains(txs); len(fs) != 0 {
		t.Fatalf("clean traffic should produce nothing, got %+v", fs)
	}
}

func TestChainFingerprintRedaction(t *testing.T) {
	if got := fingerprint("eyJabcdWXYZ1234"); strings.Contains(got, "bcdWXYZ12") {
		t.Fatalf("fingerprint exposed too much: %q", got)
	}
	if got := fingerprint("short"); !strings.Contains(got, "len 5") {
		t.Fatalf("short value fingerprint = %q", got)
	}
}
