package traffic

import (
	"strings"
	"testing"
)

func baseReq() RawRequest {
	return RawRequest{
		Method:  "GET",
		Target:  "/api/users/123?q=hi&lang=en",
		Version: "HTTP/1.1",
		Headers: []ReplayHeader{{Name: "Host", Value: "app.example.com"}, {Name: "Cookie", Value: "sid=abc; theme=dark"}},
	}
}

func TestMutateDoesNotMutateBase(t *testing.T) {
	base := baseReq()
	_ = base.setQuery("q", "x").setHeader("Host", "evil")
	if base.Target != "/api/users/123?q=hi&lang=en" || base.Headers[0].Value != "app.example.com" {
		t.Fatal("base request was mutated in place")
	}
}

func TestSetAndAddQuery(t *testing.T) {
	got := baseReq().setQuery("q", "new").Target
	if got != "/api/users/123?q=new&lang=en" {
		t.Fatalf("setQuery: %q", got)
	}
	got = baseReq().addQuery("q", "2").Target
	if got != "/api/users/123?q=hi&lang=en&q=2" {
		t.Fatalf("addQuery (pollution): %q", got)
	}
	got = baseReq().removeQuery("lang").Target
	if got != "/api/users/123?q=hi" {
		t.Fatalf("removeQuery: %q", got)
	}
}

func TestSetHeaderCaseInsensitive(t *testing.T) {
	got := baseReq().setHeader("host", "other.example.com")
	if got.Headers[0].Name != "Host" || got.Headers[0].Value != "other.example.com" {
		t.Fatalf("setHeader should match case-insensitively, keep case: %+v", got.Headers[0])
	}
	got = baseReq().setHeader("X-New", "1")
	if last := got.Headers[len(got.Headers)-1]; last.Name != "X-New" || last.Value != "1" {
		t.Fatalf("setHeader should append when absent: %+v", last)
	}
}

func TestCookieSetRemove(t *testing.T) {
	got := baseReq().setCookie("sid", "HIJACK")
	if v := got.Headers[1].Value; v != "sid=HIJACK; theme=dark" {
		t.Fatalf("setCookie: %q", v)
	}
	got = baseReq().removeCookie("theme")
	if v := got.Headers[1].Value; v != "sid=abc" {
		t.Fatalf("removeCookie: %q", v)
	}
	// Removing the last cookie drops the header entirely.
	got = baseReq().removeCookie("sid").removeCookie("theme")
	for _, h := range got.Headers {
		if strings.EqualFold(h.Name, "cookie") {
			t.Fatalf("empty Cookie header should be dropped: %+v", got.Headers)
		}
	}
}

func TestSetPathParam(t *testing.T) {
	// /api/users/123 -> ["","api","users","123"], position 3 = "123".
	got := baseReq().setPathParam(3, "456").Target
	if got != "/api/users/456?q=hi&lang=en" {
		t.Fatalf("setPathParam: %q", got)
	}
	if out := baseReq().setPathParam(99, "x").Target; out != baseReq().Target {
		t.Fatalf("out-of-range path param should be a no-op, got %q", out)
	}
}

func TestBodyJSON(t *testing.T) {
	req := RawRequest{Method: "POST", Target: "/", Version: "HTTP/1.1", Body: []byte(`{"user":{"role":"guest"},"n":1}`)}
	got := req.bodySetField("user.role", "admin")
	if !strings.Contains(string(got.Body), `"role":"admin"`) {
		t.Fatalf("bodySetField dot-path: %q", got.Body)
	}
	got = req.bodyRemoveField("n")
	if strings.Contains(string(got.Body), `"n"`) {
		t.Fatalf("bodyRemoveField: %q", got.Body)
	}
	got = req.bodyMerge(`{"n":2,"x":true}`)
	if !strings.Contains(string(got.Body), `"n":2`) || !strings.Contains(string(got.Body), `"x":true`) {
		t.Fatalf("bodyMerge: %q", got.Body)
	}
}

func TestApplyMutationsOrderedWithEncode(t *testing.T) {
	out, err := ApplyMutations(baseReq(), []Mutation{
		{Op: "set-query", Name: "q", Value: "a b", Encode: []Codec{CodecURL}},
		{Op: "add-header", Name: "X-Payload", Value: "'"},
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !strings.Contains(out.Target, "q=a%20b") {
		t.Fatalf("encode-before-set failed: %q", out.Target)
	}
	if last := out.Headers[len(out.Headers)-1]; last.Name != "X-Payload" || last.Value != "'" {
		t.Fatalf("add-header: %+v", last)
	}
}

func TestApplyMutationsErrors(t *testing.T) {
	if _, err := ApplyMutations(baseReq(), []Mutation{{Op: "set-header"}}); err == nil {
		t.Fatal("missing name should error")
	}
	if _, err := ApplyMutations(baseReq(), []Mutation{{Op: "nonsense"}}); err == nil {
		t.Fatal("unknown op should error")
	}
	if _, err := ApplyMutations(baseReq(), []Mutation{{Op: "set-query", Name: "q", Value: "x", Encode: []Codec{"bad"}}}); err == nil {
		t.Fatal("unknown codec should error")
	}
}

func TestToCurl(t *testing.T) {
	req := RawRequest{Method: "POST", Target: "/login", Version: "HTTP/1.1",
		Headers: []ReplayHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "Content-Length", Value: "9"}},
		Body:    []byte(`{"a":1}`)}
	curl := req.ToCurl("https://app.example.com")
	if !strings.Contains(curl, "curl -sk -X 'POST' 'https://app.example.com/login'") {
		t.Fatalf("curl line: %s", curl)
	}
	if strings.Contains(curl, "Content-Length") {
		t.Fatalf("curl should skip Content-Length: %s", curl)
	}
	if !strings.Contains(curl, "--data-raw '{\"a\":1}'") {
		t.Fatalf("curl body: %s", curl)
	}
}
