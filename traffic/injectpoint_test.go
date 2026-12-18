package traffic

import (
	"net/url"
	"strings"
	"testing"
)

func pointNames(pts []InjectionPoint, loc InjectionLocation) []string {
	var out []string
	for _, p := range pts {
		if p.Location == loc {
			out = append(out, p.Name)
		}
	}
	return out
}

func hasPoint(pts []InjectionPoint, loc InjectionLocation, name string) bool {
	for _, p := range pts {
		if p.Location == loc && p.Name == name {
			return true
		}
	}
	return false
}

func TestEnumerateInjectionPoints(t *testing.T) {
	req := ReplayRequest{
		Method: "POST",
		URL:    "https://app.example.com/api/users/42/orders?status=open&q=x",
		Headers: []ReplayHeader{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
			{Name: "User-Agent", Value: "curl/8"},
			{Name: "Accept", Value: "*/*"}, // not in the injectable allowlist
		},
		Body: []byte("name=alice&role=user"),
	}
	pts := EnumerateInjectionPoints(req)

	if !hasPoint(pts, LocPath, "3") { // /api/users/42/orders -> segment 3 == "42"
		t.Fatalf("expected id-shaped path segment 3 (42); got path points %v", pointNames(pts, LocPath))
	}
	if !hasPoint(pts, LocQuery, "status") || !hasPoint(pts, LocQuery, "q") {
		t.Fatalf("missing query points; got %v", pointNames(pts, LocQuery))
	}
	if !hasPoint(pts, LocForm, "name") || !hasPoint(pts, LocForm, "role") {
		t.Fatalf("missing form points; got %v", pointNames(pts, LocForm))
	}
	if !hasPoint(pts, LocHeader, "User-Agent") {
		t.Fatal("User-Agent should be an injection point")
	}
	if hasPoint(pts, LocHeader, "Accept") {
		t.Fatal("Accept must not be an injection point")
	}
}

func TestEnumerateJSONLeaves(t *testing.T) {
	req := ReplayRequest{
		Method:  "POST",
		URL:     "https://app.example.com/graphql",
		Headers: []ReplayHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"user":{"email":"a@b.c","roles":["admin"]},"n":5}`),
	}
	pts := EnumerateInjectionPoints(req)
	if !hasPoint(pts, LocJSON, "user.email") {
		t.Fatalf("missing nested json leaf user.email; got %v", pointNames(pts, LocJSON))
	}
	if !hasPoint(pts, LocJSON, "user.roles.0") {
		t.Fatalf("missing array json leaf user.roles.0; got %v", pointNames(pts, LocJSON))
	}
	if !hasPoint(pts, LocJSON, "n") {
		t.Fatalf("missing numeric json leaf n; got %v", pointNames(pts, LocJSON))
	}
}

func TestApplyQuery(t *testing.T) {
	req := ReplayRequest{Method: "GET", URL: "https://x.test/s?q=orig&p=1"}
	p := InjectionPoint{Location: LocQuery, Name: "q", Value: "orig"}
	out := p.Apply(req, "PAY'LOAD")
	u, _ := url.Parse(out.URL)
	if got := u.Query().Get("q"); got != "PAY'LOAD" {
		t.Fatalf("q = %q, want payload", got)
	}
	if u.Query().Get("p") != "1" {
		t.Fatal("other query param must be preserved")
	}
	if req.URL != "https://x.test/s?q=orig&p=1" {
		t.Fatal("Apply must not mutate the original request")
	}
}

func TestApplyPath(t *testing.T) {
	req := ReplayRequest{Method: "GET", URL: "https://x.test/api/users/42/orders"}
	p := InjectionPoint{Location: LocPath, Name: "3", Value: "42"}
	out := p.Apply(req, "99")
	if !strings.Contains(out.URL, "/api/users/99/orders") {
		t.Fatalf("path not replaced: %s", out.URL)
	}
}

func TestApplyJSON(t *testing.T) {
	req := ReplayRequest{
		Method:  "POST",
		URL:     "https://x.test/u",
		Headers: []ReplayHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"user":{"email":"a@b.c"}}`),
	}
	p := InjectionPoint{Location: LocJSON, Name: "user.email", Value: "a@b.c"}
	out := p.Apply(req, "x@evil.test")
	if !strings.Contains(string(out.Body), "x@evil.test") {
		t.Fatalf("json not updated: %s", out.Body)
	}
	if strings.Contains(string(req.Body), "evil") {
		t.Fatal("Apply must not mutate the original body")
	}
}

func TestApplyHeader(t *testing.T) {
	req := ReplayRequest{Method: "GET", URL: "https://x.test/", Headers: []ReplayHeader{{Name: "User-Agent", Value: "curl"}}}
	out := p(LocHeader, "User-Agent", "curl").Apply(req, "sqlmap")
	found := false
	for _, h := range out.Headers {
		if h.Name == "User-Agent" && h.Value == "sqlmap" {
			found = true
		}
	}
	if !found {
		t.Fatal("header not replaced")
	}
	if req.Headers[0].Value != "curl" {
		t.Fatal("Apply must not mutate the original headers")
	}
}

// p is a tiny constructor used by header test readability.
func p(loc InjectionLocation, name, val string) InjectionPoint {
	return InjectionPoint{Location: loc, Name: name, Value: val}
}

func TestIdShaped(t *testing.T) {
	yes := []string{"42", "0", "550e8400-e29b-41d4-a716-446655440000", "deadbeefcafe", "abc123def456ghi"}
	no := []string{"", "orders", "api", "v1", "users"}
	for _, s := range yes {
		if !idShaped(s) {
			t.Errorf("idShaped(%q) = false, want true", s)
		}
	}
	for _, s := range no {
		if idShaped(s) {
			t.Errorf("idShaped(%q) = true, want false", s)
		}
	}
}
