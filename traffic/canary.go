package traffic

// Canary tracking detects stored / second-order injection — a payload that is
// submitted at one place and surfaces later in a *different* response (for
// example a value posted to /profile that is rendered back on /admin). A single
// request/response pair can never show this; you have to mint a unique marker,
// remember where it went in, and then watch every later response for it.
//
// Two canary kinds are supported:
//
//   - A reflection canary: a unique, injection-safe token wrapped in structural
//     markup (<token>). If the bare token shows up in a later response, the
//     input is reflected; if the angle-bracketed form survives verbatim, the
//     markup was not escaped — a cross-site-scripting candidate.
//   - A template canary: two random five-digit factors whose product is a nine-
//     or ten-digit number. A response that contains the product proves the
//     target evaluated the expression (server-side template injection). Unlike
//     the classic {{7*7}}→49, a ten-digit product almost never collides with an
//     unrelated number already on the page.
//
// This engine only *scans* captured traffic; it never sends anything itself, so
// it is safe to run over the live traffic corpus.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/canary.ts.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// canaryPrefix starts every reflection token. It is lowercase alphanumeric so
// the token survives HTML- and URL-encoding unchanged and stays easy to grep.
const canaryPrefix = "hcx"

// CanaryKind distinguishes a reflection canary from a template canary.
type CanaryKind string

const (
	CanaryReflection CanaryKind = "reflection"
	CanaryTemplate   CanaryKind = "template"
)

// ReflectionContext describes where in a response a reflected canary landed,
// which decides what follow-up (if any) is worthwhile.
type ReflectionContext string

const (
	CtxHTMLText          ReflectionContext = "html-text"
	CtxScript            ReflectionContext = "script"
	CtxAttribute         ReflectionContext = "attribute"
	CtxAttributeUnquoted ReflectionContext = "attribute-unquoted"
	CtxComment           ReflectionContext = "comment"
	CtxUnknown           ReflectionContext = "unknown"
)

// Canary is a minted marker registered against the request that carried it.
type Canary struct {
	Token string     `json:"token"`
	Kind  CanaryKind `json:"kind"`
	// OriginRequestID and OriginField record where the canary was injected, so a
	// later hit in a different request can be recognised as second-order.
	OriginRequestID string `json:"origin_request_id"`
	OriginField     string `json:"origin_field,omitempty"`
	CreatedUnixNano int64  `json:"created_unix_nano"`
	// Template canaries only: the product string to search for.
	Product string `json:"product,omitempty"`
}

// Payload returns the string to inject for a reflection canary: the token
// wrapped in angle brackets and a quote, so the scan can tell "reflected but
// escaped" from "markup survived" (an XSS candidate). For a template canary it
// returns a small arithmetic expression carrying the two factors.
func (c *Canary) Payload() string {
	if c.Kind == CanaryTemplate {
		return c.Token // e.g. "${12345*67890}" / "{{12345*67890}}"-style callers wrap it
	}
	return `"><` + c.Token + `>`
}

// CanaryHit is one match of a registered canary in a scanned response.
type CanaryHit struct {
	Token             string            `json:"token"`
	Kind              CanaryKind        `json:"kind"`
	ResponseRequestID string            `json:"response_request_id"`
	OriginRequestID   string            `json:"origin_request_id"`
	OriginField       string            `json:"origin_field,omitempty"`
	Context           ReflectionContext `json:"context,omitempty"`
	// BrokeOut is true when the structural markup around a reflection canary
	// survived unescaped (strong XSS signal).
	BrokeOut bool `json:"broke_out"`
	// SecondOrder is true when the hit is in a different request than the one the
	// canary was injected into (stored / second-order injection).
	SecondOrder bool `json:"second_order"`
	Offset      int  `json:"offset"`
}

// CanaryRegistry mints canaries and scans responses for them. It is safe for
// concurrent use.
type CanaryRegistry struct {
	mu        sync.Mutex
	byToken   map[string]*Canary
	byProduct map[string]*Canary
	counter   atomic.Uint64
}

// NewCanaryRegistry returns an empty registry.
func NewCanaryRegistry() *CanaryRegistry {
	return &CanaryRegistry{
		byToken:   map[string]*Canary{},
		byProduct: map[string]*Canary{},
	}
}

// randUint64 returns a cryptographically random uint64.
func randUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read never fails on supported platforms; fall back to time.
		return uint64(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint64(b[:])
}

// newToken builds a unique lowercase-alphanumeric token:
// prefix + time + per-registry counter + random, each base-36.
func (r *CanaryRegistry) newToken() string {
	n := r.counter.Add(1)
	return canaryPrefix +
		strconv.FormatInt(time.Now().UnixNano(), 36) +
		strconv.FormatUint(n, 36) +
		strconv.FormatUint(randUint64(), 36)
}

// MintReflection registers a reflection canary for the given origin request and
// field (field may be empty).
func (r *CanaryRegistry) MintReflection(originRequestID, field string) *Canary {
	c := &Canary{
		Token:           r.newToken(),
		Kind:            CanaryReflection,
		OriginRequestID: originRequestID,
		OriginField:     field,
		CreatedUnixNano: time.Now().UnixNano(),
	}
	r.mu.Lock()
	r.byToken[c.Token] = c
	r.mu.Unlock()
	return c
}

// MintTemplate registers a template canary. Token holds a bare marker for
// bookkeeping; Product is the value to search for in responses.
func (r *CanaryRegistry) MintTemplate(originRequestID, field string) *Canary {
	// Two five-digit factors (10000..99999); product is 9–10 digits.
	a := int(randUint64()%90000) + 10000
	b := int(randUint64()%90000) + 10000
	product := strconv.Itoa(a * b)
	c := &Canary{
		Token:           fmt.Sprintf("%d*%d", a, b),
		Kind:            CanaryTemplate,
		OriginRequestID: originRequestID,
		OriginField:     field,
		CreatedUnixNano: time.Now().UnixNano(),
		Product:         product,
	}
	r.mu.Lock()
	r.byProduct[product] = c
	r.mu.Unlock()
	return c
}

// minTrackLen is the shortest observed value Track will register, so Scan does
// not match short, common substrings (e.g. "1", "en") across unrelated pages.
const minTrackLen = 8

// Track registers an already-known value as a reflection canary so Scan can find
// it reflected in a later response. Unlike MintReflection it generates no token:
// it is how a caller watches a value it only *observed* (for example a parameter
// a client already sent in recorded traffic) rather than one it minted and
// injected. Values shorter than minTrackLen are ignored and nil is returned.
// Registration only — the detection stays in Scan.
func (r *CanaryRegistry) Track(value, originRequestID, field string) *Canary {
	if len(value) < minTrackLen {
		return nil
	}
	c := &Canary{
		Token:           value,
		Kind:            CanaryReflection,
		OriginRequestID: originRequestID,
		OriginField:     field,
		CreatedUnixNano: time.Now().UnixNano(),
	}
	r.mu.Lock()
	r.byToken[c.Token] = c
	r.mu.Unlock()
	return c
}

// Len reports how many canaries are registered.
func (r *CanaryRegistry) Len() int {
	r.mu.Lock()
	n := len(r.byToken) + len(r.byProduct)
	r.mu.Unlock()
	return n
}

// Scan searches a response body for every registered canary and returns the
// hits. responseRequestID is the id of the request whose response this is; a
// hit whose origin differs is flagged SecondOrder.
func (r *CanaryRegistry) Scan(responseRequestID string, body []byte) []CanaryHit {
	r.mu.Lock()
	tokens := make([]*Canary, 0, len(r.byToken))
	for _, c := range r.byToken {
		tokens = append(tokens, c)
	}
	products := make([]*Canary, 0, len(r.byProduct))
	for _, c := range r.byProduct {
		products = append(products, c)
	}
	r.mu.Unlock()

	s := string(body)
	var hits []CanaryHit

	for _, c := range tokens {
		idx := strings.Index(s, c.Token)
		if idx < 0 {
			continue
		}
		ctx := classifyReflectionContext(s, idx)
		broke := strings.Contains(s, "<"+c.Token) || strings.Contains(s, c.Token+">")
		hits = append(hits, CanaryHit{
			Token:             c.Token,
			Kind:              CanaryReflection,
			ResponseRequestID: responseRequestID,
			OriginRequestID:   c.OriginRequestID,
			OriginField:       c.OriginField,
			Context:           ctx,
			BrokeOut:          broke,
			SecondOrder:       c.OriginRequestID != "" && responseRequestID != c.OriginRequestID,
			Offset:            idx,
		})
	}

	for _, c := range products {
		idx := strings.Index(s, c.Product)
		if idx < 0 {
			continue
		}
		hits = append(hits, CanaryHit{
			Token:             c.Token,
			Kind:              CanaryTemplate,
			ResponseRequestID: responseRequestID,
			OriginRequestID:   c.OriginRequestID,
			OriginField:       c.OriginField,
			SecondOrder:       c.OriginRequestID != "" && responseRequestID != c.OriginRequestID,
			Offset:            idx,
		})
	}

	return hits
}

// classifyReflectionContext inspects the bytes before idx to decide where a
// reflected token landed. It is a heuristic, good enough to route a follow-up.
func classifyReflectionContext(s string, idx int) ReflectionContext {
	prefix := s[:idx]

	// Inside a <script> block?
	if lastIndexFold(prefix, "<script") > lastIndexFold(prefix, "</script") {
		return CtxScript
	}
	// Inside an HTML comment?
	if strings.LastIndex(prefix, "<!--") > strings.LastIndex(prefix, "-->") {
		return CtxComment
	}
	// Inside a tag (an unclosed '<' after the last '>')?
	lt := strings.LastIndex(prefix, "<")
	gt := strings.LastIndex(prefix, ">")
	if lt > gt {
		tag := prefix[lt:]
		// Look for the attribute delimiter nearest the token.
		eq := strings.LastIndex(tag, "=")
		if eq >= 0 {
			after := strings.TrimLeft(tag[eq+1:], " ")
			if strings.HasPrefix(after, `"`) || strings.HasPrefix(after, `'`) {
				return CtxAttribute
			}
			return CtxAttributeUnquoted
		}
		return CtxUnknown
	}
	return CtxHTMLText
}

// lastIndexFold is strings.LastIndex with ASCII case folding of substr.
func lastIndexFold(s, substr string) int {
	return strings.LastIndex(strings.ToLower(s), strings.ToLower(substr))
}
