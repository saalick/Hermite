package traffic

import (
	"strings"
	"testing"
)

func TestCanaryTokensAreUniqueAndSafe(t *testing.T) {
	r := NewCanaryRegistry()
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		c := r.MintReflection("req-1", "comment")
		if seen[c.Token] {
			t.Fatalf("duplicate token %q", c.Token)
		}
		seen[c.Token] = true
		// Token must be lowercase alphanumeric so it survives HTML/URL encoding.
		for _, ch := range c.Token {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9') {
				t.Fatalf("token %q has non-alphanumeric byte %q", c.Token, string(ch))
			}
		}
		if !strings.HasPrefix(c.Token, canaryPrefix) {
			t.Fatalf("token %q missing prefix", c.Token)
		}
	}
}

func TestCanaryReflectionSameResponseNotSecondOrder(t *testing.T) {
	r := NewCanaryRegistry()
	c := r.MintReflection("req-1", "q")
	body := "<html><body>results for " + c.Token + "</body></html>"
	hits := r.Scan("req-1", []byte(body))
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %d", len(hits))
	}
	h := hits[0]
	if h.SecondOrder {
		t.Fatal("same request id must not be flagged second-order")
	}
	if h.Context != CtxHTMLText {
		t.Fatalf("context = %q, want html-text", h.Context)
	}
	if h.BrokeOut {
		t.Fatal("bare token in text must not be flagged broke-out")
	}
}

func TestCanaryStoredSecondOrderDetected(t *testing.T) {
	r := NewCanaryRegistry()
	c := r.MintReflection("post-profile", "bio")
	// The value posted to /profile surfaces later on /admin — second order.
	hits := r.Scan("get-admin", []byte("<td>"+c.Token+"</td>"))
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %d", len(hits))
	}
	if !hits[0].SecondOrder {
		t.Fatal("hit in a different request must be flagged second-order")
	}
	if hits[0].OriginRequestID != "post-profile" {
		t.Fatalf("origin = %q, want post-profile", hits[0].OriginRequestID)
	}
}

func TestCanaryBreakoutIsXSSSignal(t *testing.T) {
	r := NewCanaryRegistry()
	c := r.MintReflection("req-1", "q")
	// The angle brackets survived unescaped: XSS candidate.
	hits := r.Scan("req-1", []byte("<div><"+c.Token+"></div>"))
	if len(hits) != 1 || !hits[0].BrokeOut {
		t.Fatalf("expected a broke-out hit, got %+v", hits)
	}
}

func TestCanaryContextClassification(t *testing.T) {
	cases := []struct {
		name string
		tmpl string // %s is replaced by the token
		want ReflectionContext
	}{
		{"script", "<script>var x='%s';</script>", CtxScript},
		{"comment", "<!-- %s -->", CtxComment},
		{"attribute quoted", `<input value="%s">`, CtxAttribute},
		{"attribute unquoted", `<input value=%s>`, CtxAttributeUnquoted},
		{"html text", "<p>%s</p>", CtxHTMLText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewCanaryRegistry()
			c := r.MintReflection("req-1", "")
			body := strings.Replace(tc.tmpl, "%s", c.Token, 1)
			hits := r.Scan("req-1", []byte(body))
			if len(hits) != 1 {
				t.Fatalf("want 1 hit, got %d", len(hits))
			}
			if hits[0].Context != tc.want {
				t.Fatalf("context = %q, want %q (body %q)", hits[0].Context, tc.want, body)
			}
		})
	}
}

func TestCanaryTemplateEvaluationDetected(t *testing.T) {
	r := NewCanaryRegistry()
	c := r.MintTemplate("req-1", "name")
	if !strings.Contains(c.Token, "*") || c.Product == "" {
		t.Fatalf("template canary malformed: %+v", c)
	}
	// Target rendered the product -> the expression was evaluated (SSTI).
	hits := r.Scan("req-1", []byte("Hello "+c.Product+"!"))
	if len(hits) != 1 || hits[0].Kind != CanaryTemplate {
		t.Fatalf("expected a template hit, got %+v", hits)
	}
	// The un-evaluated expression must NOT be a product match.
	none := r.Scan("req-1", []byte("Hello "+c.Token+"!"))
	for _, h := range none {
		if h.Kind == CanaryTemplate {
			t.Fatal("un-evaluated expression should not match the product")
		}
	}
}

func TestCanaryNoFalsePositiveWhenAbsent(t *testing.T) {
	r := NewCanaryRegistry()
	r.MintReflection("req-1", "q")
	r.MintTemplate("req-1", "q")
	if hits := r.Scan("req-2", []byte("<html>nothing to see</html>")); len(hits) != 0 {
		t.Fatalf("want no hits, got %+v", hits)
	}
}
