package traffic

import (
	"bytes"
	"testing"
)

func TestParseRawRequestRoundTrip(t *testing.T) {
	raw := "POST /api/users?id=1 HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: application/json\r\nX-Dup: a\r\nX-Dup: b\r\n\r\n{\"k\":\"v\"}"
	req, err := ParseRawRequest([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if req.Method != "POST" || req.Target != "/api/users?id=1" || req.Version != "HTTP/1.1" {
		t.Fatalf("request line wrong: %+v", req)
	}
	if len(req.Headers) != 4 {
		t.Fatalf("headers = %d, want 4 (dup preserved)", len(req.Headers))
	}
	if req.Headers[2].Name != "X-Dup" || req.Headers[2].Value != "a" || req.Headers[3].Value != "b" {
		t.Fatalf("duplicate header order/case lost: %+v", req.Headers)
	}
	if string(req.Body) != `{"k":"v"}` {
		t.Fatalf("body = %q", req.Body)
	}
	// Serialize is byte-exact (input already canonical CRLF).
	if got := string(req.Bytes()); got != raw {
		t.Fatalf("round-trip mismatch:\n got %q\nwant %q", got, raw)
	}
}

func TestParseRawRequestBareLF(t *testing.T) {
	raw := "GET / HTTP/1.1\nHost: h\n\nbody"
	req, err := ParseRawRequest([]byte(raw))
	if err != nil {
		t.Fatalf("parse bare-LF: %v", err)
	}
	if req.Method != "GET" || len(req.Headers) != 1 || string(req.Body) != "body" {
		t.Fatalf("bare-LF parse wrong: %+v body=%q", req, req.Body)
	}
	// Output is canonicalized to CRLF regardless of input line endings.
	want := "GET / HTTP/1.1\r\nHost: h\r\n\r\nbody"
	if got := string(req.Bytes()); got != want {
		t.Fatalf("canonical serialize:\n got %q\nwant %q", got, want)
	}
}

func TestParseRawRequestNoHeaders(t *testing.T) {
	req, err := ParseRawRequest([]byte("GET / HTTP/1.1\r\n\r\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(req.Headers) != 0 {
		t.Fatalf("want no headers, got %+v", req.Headers)
	}
	if got := string(req.Bytes()); got != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("no-header serialize = %q", got)
	}
}

func TestParseRawRequestMalformed(t *testing.T) {
	if _, err := ParseRawRequest([]byte("")); err == nil {
		t.Fatal("empty input should error")
	}
	if _, err := ParseRawRequest([]byte("GETONLY\r\n\r\n")); err == nil {
		t.Fatal("single-token request line should error")
	}
}

func TestParseRawResponse(t *testing.T) {
	raw := "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Type: text/plain\r\n\r\nnope"
	res, err := ParseRawResponse([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if res.Status != 503 || res.Reason != "Service Unavailable" || res.Version != "HTTP/1.1" {
		t.Fatalf("status line wrong: %+v", res)
	}
	if !res.HasRetryAfter() {
		t.Fatal("Retry-After not detected")
	}
	if ct, ok := res.Header("content-type"); !ok || ct != "text/plain" {
		t.Fatalf("case-insensitive header lookup failed: %q %v", ct, ok)
	}
	if string(res.Body) != "nope" {
		t.Fatalf("body = %q", res.Body)
	}
}

func TestParseRawResponseNoReason(t *testing.T) {
	res, err := ParseRawResponse([]byte("HTTP/1.1 200\r\n\r\n"))
	if err != nil || res.Status != 200 {
		t.Fatalf("parse 200 no-reason: %+v err %v", res, err)
	}
}

func TestSerializePreservesBodyBytes(t *testing.T) {
	req := RawRequest{Method: "POST", Target: "/", Version: "HTTP/1.1", Body: []byte{0x00, 0xff, 0x0a}}
	out := req.Bytes()
	if !bytes.HasSuffix(out, []byte{0x00, 0xff, 0x0a}) {
		t.Fatalf("binary body not preserved: %x", out)
	}
}
