package traffic

// Chain-rule correlation: findings that only emerge across more than one
// exchange. A single request/response can't show that a token minted by host A
// later travels to host B, or that a value printed in a response body comes
// back as a credential. This engine tracks sensitive-looking values emitted in
// responses and reports where they are reused — the second-order leads a
// per-transaction rule cannot see.
//
// It is pure analysis over an ordered transaction list (earliest first) and
// sends nothing. Extracted values are never returned verbatim: a finding
// carries only a short fingerprint (first/last few characters and the length),
// enough to locate the value in the stored traffic without printing the secret.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/{chain,pivot,lead}.ts.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"fmt"
	"regexp"
	"strings"
)

// chainMinLen is the shortest value worth correlating; below it, matches are
// mostly coincidence.
const chainMinLen = 12

// Chain value kinds.
const (
	ChainJWT           = "jwt"
	ChainUUID          = "uuid"
	ChainAPIKey        = "api_key"
	ChainEmail         = "email"
	ChainSessionCookie = "session_cookie"
)

// Chain finding types.
const (
	ChainCrossHostLeak = "cross_host_secret_leak"
)

// ChainFinding is one correlated reuse of a value across two exchanges.
type ChainFinding struct {
	Type            string `json:"type"`
	Severity        string `json:"severity"`
	Title           string `json:"title"`
	ValueKind       string `json:"value_kind"`
	Fingerprint     string `json:"value_fingerprint"`
	SourceRequestID string `json:"source_request_id"`
	SourceHost      string `json:"source_host"`
	SinkRequestID   string `json:"sink_request_id"`
	SinkHost        string `json:"sink_host"`
	SinkLocation    string `json:"sink_location"`
}

var (
	chainJWTRe   = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}`)
	chainUUIDRe  = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	chainHexRe   = regexp.MustCompile(`\b[0-9a-f]{32,}\b`)
	chainEmailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
)

type chainSource struct {
	value    string
	kind     string
	host     string
	reqID    string
	fromBody bool
	idx      int
}

// fingerprint renders a value as a short, non-secret locator.
func fingerprint(v string) string {
	n := len(v)
	if n <= 8 {
		return fmt.Sprintf("****(len %d)", n)
	}
	return fmt.Sprintf("%s…%s (len %d)", v[:4], v[n-4:], n)
}

// cookieValue returns the value of a Set-Cookie header (the part after the first
// '=' and before the first ';').
func cookieValue(setCookie string) string {
	first := setCookie
	if i := strings.IndexByte(first, ';'); i >= 0 {
		first = first[:i]
	}
	if eq := strings.IndexByte(first, '='); eq >= 0 {
		return strings.TrimSpace(first[eq+1:])
	}
	return ""
}

// extractResponseValues collects sensitive-looking values emitted in a
// response (Set-Cookie values and body tokens).
func extractResponseValues(tx Transaction, idx int) []chainSource {
	var out []chainSource
	seen := map[string]bool{}
	add := func(v, kind string, body bool) {
		if len(v) < chainMinLen || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, chainSource{value: v, kind: kind, host: tx.Host, reqID: tx.RequestID, fromBody: body, idx: idx})
	}
	for name, vs := range tx.RespHeaders {
		if strings.EqualFold(name, "Set-Cookie") {
			for _, c := range vs {
				add(cookieValue(c), ChainSessionCookie, false)
			}
		}
	}
	body := tx.RespBody
	for _, m := range chainJWTRe.FindAllString(body, -1) {
		add(m, ChainJWT, true)
	}
	for _, m := range chainUUIDRe.FindAllString(body, -1) {
		add(m, ChainUUID, true)
	}
	for _, m := range chainHexRe.FindAllString(body, -1) {
		add(m, ChainAPIKey, true)
	}
	for _, m := range chainEmailRe.FindAllString(body, -1) {
		add(m, ChainEmail, true)
	}
	return out
}

// sinkBlobs returns the full searchable text of a request and, separately, just
// its credential channel (Authorization / Cookie / API-key headers).
func sinkBlobs(tx Transaction) (full, cred string) {
	var fb, cb strings.Builder
	fb.WriteString(tx.URL)
	fb.WriteByte(' ')
	for name, vs := range tx.ReqHeaders {
		joined := strings.Join(vs, " ")
		fb.WriteString(joined)
		fb.WriteByte(' ')
		switch strings.ToLower(name) {
		case "authorization", "cookie", "x-api-key", "x-auth-token":
			cb.WriteString(joined)
			cb.WriteByte(' ')
		}
	}
	fb.WriteString(tx.ReqBody)
	return fb.String(), cb.String()
}

// CorrelateChains scans an ordered transaction list (earliest first) and reports
// values that leak from one response into a later request.
func CorrelateChains(txs []Transaction) []ChainFinding {
	var sources []chainSource
	for i, tx := range txs {
		sources = append(sources, extractResponseValues(tx, i)...)
	}
	var out []ChainFinding
	seen := map[string]bool{}
	for _, s := range sources {
		for j := s.idx + 1; j < len(txs); j++ {
			sink := txs[j]
			full, cred := sinkBlobs(sink)
			if !strings.Contains(full, s.value) {
				continue
			}
			// Reuse of a value on the SAME host (e.g. a login response returns a
			// token that is then sent as Bearer to the same API) is the normal
			// auth flow, not a leak. Only a value that crosses to a DIFFERENT host
			// is reported — it may still be legitimate (OAuth/SSO), so it is a lead
			// to verify, not proof.
			if s.host == "" || sink.Host == "" || strings.EqualFold(sink.Host, s.host) {
				continue
			}
			inCred := strings.Contains(cred, s.value)
			f := ChainFinding{
				Type:     ChainCrossHostLeak,
				Severity: "high",
				Title:    "Value from one host's response was sent to a different host",
			}
			key := f.Type + "\x00" + s.reqID + "\x00" + sink.RequestID + "\x00" + s.kind
			if seen[key] {
				continue
			}
			seen[key] = true
			f.ValueKind = s.kind
			f.Fingerprint = fingerprint(s.value)
			f.SourceRequestID = s.reqID
			f.SourceHost = s.host
			f.SinkRequestID = sink.RequestID
			f.SinkHost = sink.Host
			if inCred {
				f.SinkLocation = "credential header"
			} else {
				f.SinkLocation = "request"
			}
			out = append(out, f)
		}
	}
	return out
}
