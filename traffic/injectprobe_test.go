package traffic

import "testing"

func TestEvaluateSQLiDifferential(t *testing.T) {
	base := ProbeResponse{Status: 200, Body: "<html>results</html>"}
	attack := ProbeResponse{Status: 500, Body: "Error: You have an error in your SQL syntax; near '''"}
	v := EvaluateSQLi(base, attack)
	if !v.Vulnerable || v.Signal != "mysql" {
		t.Fatalf("want mysql sqli, got %+v", v)
	}
}

func TestEvaluateSQLiNoHitWhenBaselineAlsoErrors(t *testing.T) {
	// The error is present in BOTH responses -> it is not caused by our payload.
	errBody := "warning: mysql_fetch failed"
	v := EvaluateSQLi(ProbeResponse{Body: errBody}, ProbeResponse{Body: errBody})
	if v.Vulnerable {
		t.Fatal("signature in baseline too must not count as a hit")
	}
}

func TestEvaluateLFI(t *testing.T) {
	base := ProbeResponse{Body: "home page"}
	attack := ProbeResponse{Body: "root:x:0:0:root:/root:/bin/bash\n"}
	v := EvaluateLFI(base, attack)
	if !v.Vulnerable || v.Signal != "unix-passwd" {
		t.Fatalf("want unix-passwd lfi, got %+v", v)
	}
}

func TestEvaluateOpenRedirect(t *testing.T) {
	hit := EvaluateOpenRedirect(ProbeResponse{Status: 302, Location: "https://canary.evil.test/x"}, "canary.evil.test")
	if !hit.Vulnerable {
		t.Fatalf("want open redirect hit, got %+v", hit)
	}
	// Host only in a query param, not the redirect authority -> not a hit.
	miss := EvaluateOpenRedirect(ProbeResponse{Status: 302, Location: "https://app.test/go?u=canary.evil.test"}, "canary.evil.test")
	if miss.Vulnerable {
		t.Fatal("host in a query value must not count")
	}
	// Non-redirect status -> not a hit.
	if EvaluateOpenRedirect(ProbeResponse{Status: 200, Location: "https://canary.evil.test/"}, "canary.evil.test").Vulnerable {
		t.Fatal("200 must not count as a redirect")
	}
}

func TestEvaluateCRLF(t *testing.T) {
	attack := ProbeResponse{Headers: map[string]string{"X-Injected": "hermite-crlf"}}
	v := EvaluateCRLF(attack, "X-Injected", "hermite-crlf")
	if !v.Vulnerable {
		t.Fatalf("want crlf hit, got %+v", v)
	}
	if EvaluateCRLF(ProbeResponse{Headers: map[string]string{"X-Other": "y"}}, "X-Injected", "hermite-crlf").Vulnerable {
		t.Fatal("absent canary header must not count")
	}
}

func TestEvaluateBlindTime(t *testing.T) {
	base := ProbeResponse{DurationMS: 120}
	slow := ProbeResponse{DurationMS: 5200}
	if v := EvaluateBlindTime(base, slow, 5000); !v.Vulnerable {
		t.Fatalf("want blind-time hit, got %+v", v)
	}
	// A response only slightly slower than baseline is jitter, not a sleep.
	if EvaluateBlindTime(base, ProbeResponse{DurationMS: 400}, 5000).Vulnerable {
		t.Fatal("jitter must not count as time-based injection")
	}
}
