package traffic

// Agent tools for governed HTTP replay/tamper. Unlike the read-only analysis
// tools, these SEND: every send routes through Hermite's Replay() — the task
// egress proxy and the AssessReplaySafety gate — wrapped in the governor
// (budget + circuit breaker + retry). A successful governed send mints a
// verification_token (persisted for Phase 3's finding gate). Because the request
// target is in the tool input, these tools are scope-gated by the intercept
// target gate and are NOT in noTargetTools.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/tool/http-replay.ts and
// packages/cyberstrike/src/replay/observe.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go; sends through the
// governed proxy Replay() path. Part of Hermite, licensed under AGPL-3.0-only.
// See LICENSE and NOTICE.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// authHeaderNames are stripped by strip_auth (lower-case match).
var authHeaderNames = map[string]bool{
	"cookie": true, "authorization": true, "x-auth-token": true, "x-api-key": true,
	"x-csrf-token": true, "x-xsrf-token": true, "x-access-token": true, "x-session-token": true,
	"proxy-authorization": true, "authentication": true,
}

// ── Observe (facts, never verdicts) ──────────────────────────────────────────

type reflectionFacts struct {
	Raw         bool `json:"raw"`
	HTMLEncoded bool `json:"html_encoded"`
	Count       int  `json:"count"`
}

var reflectSpecial = map[rune]string{'<': "&lt;", '>': "&gt;", '&': "&amp;", '"': "&quot;", '\'': "&#39;"}

func htmlSpecialNamed(marker string) string {
	var b strings.Builder
	for _, ch := range marker {
		if enc, ok := reflectSpecial[ch]; ok {
			b.WriteString(enc)
		} else {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

func htmlSpecialNumeric(marker string) string {
	var b strings.Builder
	for _, ch := range marker {
		if _, ok := reflectSpecial[ch]; ok {
			fmt.Fprintf(&b, "&#%d;", ch)
		} else {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

// observeReflection reports whether/how a unique marker is reflected: a raw
// reflection is a lead for XSS/SSTI; an html-encoded-only reflection suggests
// output encoding is applied. It concludes neither way.
func observeReflection(body, marker string) reflectionFacts {
	if marker == "" {
		return reflectionFacts{}
	}
	count := 0
	for idx := strings.Index(body, marker); idx != -1; {
		count++
		rest := idx + len(marker)
		next := strings.Index(body[rest:], marker)
		if next == -1 {
			break
		}
		idx = rest + next
	}
	hasSpecial := false
	for _, ch := range marker {
		if _, ok := reflectSpecial[ch]; ok {
			hasSpecial = true
			break
		}
	}
	htmlEncoded := hasSpecial && (strings.Contains(body, htmlSpecialNumeric(marker)) || strings.Contains(body, htmlSpecialNamed(marker)))
	return reflectionFacts{Raw: count > 0, HTMLEncoded: htmlEncoded, Count: count}
}

var observeSignatures = []struct {
	cls string
	re  *regexp.Regexp
}{
	{"sqli", regexp.MustCompile(`(?i)SQL syntax|mysql_fetch|valid MySQL result|ORA-\d{5}|PostgreSQL.*ERROR|SQLite3?::|SQLSTATE\[`)},
	{"sqli", regexp.MustCompile(`(?i)Unclosed quotation mark|quoted string not properly terminated|Incorrect syntax near`)},
	{"nosql", regexp.MustCompile(`MongoError|BSONError|E11000 duplicate key|CastError`)},
	{"ldap", regexp.MustCompile(`javax\.naming|LDAPException|Invalid DN syntax`)},
	{"xpath", regexp.MustCompile(`XPathException|MS\.Internal\.Xml|org\.apache\.xpath`)},
	{"stacktrace", regexp.MustCompile(`Traceback \(most recent call last\)|Exception in thread|at [\w.$]+\([\w.]+:\d+\)`)},
}

func observeErrorSignatures(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, sig := range observeSignatures {
		if !seen[sig.cls] && sig.re.MatchString(body) {
			seen[sig.cls] = true
			out = append(out, sig.cls)
		}
	}
	return out
}

// ── Base-request construction ────────────────────────────────────────────────

// loadBaseRequest reconstructs a RawRequest (and its origin) from a recorded
// exchange id.
func (t *Traffic) loadBaseRequest(ctx context.Context, id string) (RawRequest, string, error) {
	var out RawRequest
	var origin string
	found := false
	err := t.ReadEvidence(ctx, []string{id}, func(e EvidenceExchange) error {
		found = true
		target := e.URL
		if u, err := url.Parse(e.URL); err == nil && u.Host != "" {
			origin = u.Scheme + "://" + u.Host
			target = u.RequestURI()
		}
		_, hdrs := parseStoredRequestHead(e.ReqHead)
		var rh []ReplayHeader
		for _, h := range hdrs {
			rh = append(rh, ReplayHeader{Name: h.Name, Value: h.Value})
		}
		var body []byte
		if e.Request != nil {
			body, _ = io.ReadAll(io.LimitReader(e.Request, signalBodyLimit))
		}
		out = RawRequest{Method: e.Method, Target: target, Version: "HTTP/1.1", Headers: rh, Body: body}
		return nil
	})
	if err != nil {
		return out, "", err
	}
	if !found {
		return out, "", fmt.Errorf("no recorded exchange with id %q", id)
	}
	return out, origin, nil
}

// baseFromURL builds a RawRequest + origin from an explicit URL, method, headers
// and body.
func baseFromURL(rawURL, method string, headers []ReplayHeader, body []byte) (RawRequest, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.Scheme == "" {
		return RawRequest{}, "", fmt.Errorf("invalid url %q (need scheme://host/path)", rawURL)
	}
	if method == "" {
		method = "GET"
	}
	return RawRequest{Method: method, Target: u.RequestURI(), Version: "HTTP/1.1", Headers: headers, Body: body}, u.Scheme + "://" + u.Host, nil
}

func stripAuth(req RawRequest) RawRequest {
	out := req
	for name := range authHeaderNames {
		out = out.removeHeader(name)
	}
	return out
}

// rawToReplay turns a RawRequest + origin into a ReplayRequest for Replay().
func rawToReplay(req RawRequest, origin string, allowUnsafe bool) ReplayRequest {
	return ReplayRequest{
		Method:      req.Method,
		URL:         strings.TrimRight(origin, "/") + req.Target,
		Headers:     append([]ReplayHeader(nil), req.Headers...),
		Body:        append([]byte(nil), req.Body...),
		AllowUnsafe: allowUnsafe,
	}
}

// syntheticRequestID derives a stable id for a non-recorded replay target, so a
// verification token still names the request it proved.
func syntheticRequestID(req RawRequest, origin string) string {
	h := sha256.Sum256([]byte(req.Method + " " + origin + req.Target))
	return "replay:" + hex.EncodeToString(h[:])[:16]
}

// sendResult summarizes one governed send for the tool output.
func (t *Traffic) sendAndSummarize(ctx context.Context, req RawRequest, origin, marker string, allowUnsafe bool) (map[string]any, GovernedResult) {
	gov := NewGovernors()
	gr := t.GovernedReplay(ctx, rawToReplay(req, origin, allowUnsafe), gov, SendOptions{})
	out := map[string]any{
		"attempts": gr.Attempts,
		"curl":     req.ToCurl(origin),
	}
	if gr.Skipped != "" {
		out["skipped"] = gr.Skipped
		return out, gr
	}
	if gr.Err != nil {
		out["error"] = gr.Err.Error()
		out["error_kind"] = string(ClassifyReplayError(gr.Err))
		if gr.Result.Safety.Blocked() {
			out["safety"] = gr.Result.Safety
		}
		return out, gr
	}
	res := gr.Result
	bodyText := string(res.Body)
	out["status"] = res.Status
	out["duration_ms"] = res.DurationMS
	out["response_bytes"] = len(res.Body)
	out["retried"] = gr.Retried
	out["safety"] = res.Safety
	if marker != "" {
		out["reflection"] = observeReflection(bodyText, marker)
	}
	if sigs := observeErrorSignatures(bodyText); len(sigs) > 0 {
		out["error_signatures"] = sigs
	}
	return out, gr
}

// ── Tools ────────────────────────────────────────────────────────────────────

func (t *Traffic) httpReplayTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "http_replay",
		Description: "Replay an HTTP request through the governed proxy path (safety-gated, egress-scoped, budgeted) after optional field-level tampering. " +
			"Base the request on a recorded exchange (id) or an explicit url (+method, headers, body). Apply an ordered list of mutations (set/add/remove query/header/cookie, set-body, set-method, set-target, body-merge, body-set-field, body-remove-field, set-path-param), each value optionally run through an encode pipeline (url, url-all, url-double, base64, base64url, hex, overlong-utf8, html-dec, html-hex, unicode, upper, lower). " +
			"Reports facts, not verdicts: marker reflection (raw vs html-encoded), server error signatures, and — with compare — a baseline-vs-mutated diff. A successful send returns a verification_token. strip_auth drops auth headers; allow_unsafe overrides the replay-safety guard (use only for a request you know is side-effect-free).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":     map[string]any{"type": "string", "description": "Recorded exchange id to use as the base request."},
				"url":    map[string]any{"type": "string", "description": "Explicit target URL (scheme://host/path?query) when not basing on a recorded id."},
				"method": map[string]any{"type": "string", "description": "HTTP method for an explicit url (default GET)."},
				"headers": map[string]any{
					"type":  "array",
					"items": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "value": map[string]any{"type": "string"}}},
				},
				"body": map[string]any{"type": "string", "description": "Request body for an explicit url."},
				"mutations": map[string]any{
					"type":        "array",
					"description": "Ordered tamper operations applied to the base request.",
					"items":       map[string]any{"type": "object"},
				},
				"marker":       map[string]any{"type": "string", "description": "A unique token you injected — reported back as reflected raw / html-encoded / absent."},
				"strip_auth":   map[string]any{"type": "boolean", "description": "Strip auth headers before sending (auth-enforcement test)."},
				"compare":      map[string]any{"type": "boolean", "description": "Also send the un-mutated base and return a baseline-vs-mutated diff."},
				"allow_unsafe": map[string]any{"type": "boolean", "description": "Override the replay-safety guard (side-effect-free requests only)."},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				ID          string         `json:"id"`
				URL         string         `json:"url"`
				Method      string         `json:"method"`
				Headers     []ReplayHeader `json:"headers"`
				Body        string         `json:"body"`
				Mutations   []Mutation     `json:"mutations"`
				Marker      string         `json:"marker"`
				StripAuth   bool           `json:"strip_auth"`
				Compare     bool           `json:"compare"`
				AllowUnsafe bool           `json:"allow_unsafe"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			var base RawRequest
			var origin string
			var err error
			switch {
			case args.ID != "":
				base, origin, err = t.loadBaseRequest(ctx, args.ID)
			case args.URL != "":
				base, origin, err = baseFromURL(args.URL, args.Method, args.Headers, []byte(args.Body))
			default:
				return actool.Errorf("provide either id (a recorded exchange) or url (an explicit target)"), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.StripAuth {
				base = stripAuth(base)
			}
			mutated, err := ApplyMutations(base, args.Mutations)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			requestID := args.ID
			if requestID == "" {
				requestID = syntheticRequestID(mutated, origin)
			}

			output := map[string]any{}
			exploitOut, gr := t.sendAndSummarize(ctx, mutated, origin, args.Marker, args.AllowUnsafe)
			output["result"] = exploitOut

			if args.Compare {
				baseOut, baseGR := t.sendAndSummarize(ctx, base, origin, args.Marker, args.AllowUnsafe)
				output["baseline"] = baseOut
				output["diff"] = replayDiff(baseGR, gr)
			}

			// verification_token on a successful governed send.
			if gr.Err == nil && gr.Skipped == "" && gr.Result.Status > 0 {
				prefix := string(gr.Result.Body)
				if len(prefix) > 256 {
					prefix = prefix[:256]
				}
				if token, terr := t.RecordVerification(requestID, gr.Result.Status, prefix); terr == nil {
					output["verification_token"] = token
					output["request_id"] = requestID
				}
			}
			raw, _ := json.Marshal(output)
			return actool.Text(string(raw)), nil
		},
	})
}

// replayDiff reports raw differences between a baseline and a mutated send.
func replayDiff(baseline, mutated GovernedResult) map[string]any {
	b, m := baseline.Result, mutated.Result
	bodyIdentical := len(b.Body) == len(m.Body)
	if bodyIdentical {
		for i := range b.Body {
			if b.Body[i] != m.Body[i] {
				bodyIdentical = false
				break
			}
		}
	}
	return map[string]any{
		"status_changed":  b.Status != m.Status,
		"baseline_status": b.Status,
		"mutated_status":  m.Status,
		"length_delta":    len(m.Body) - len(b.Body),
		"time_delta_ms":   m.DurationMS - b.DurationMS,
		"body_identical":  bodyIdentical,
	}
}

func (t *Traffic) httpReplayRawTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "http_replay_raw",
		Description: "Replay a constructed raw HTTP request (request line + headers + body as text) to origin (scheme://host[:port]) through the governed proxy path (safety-gated, egress-scoped, budgeted). " +
			"The raw text is parsed losslessly (header order/case/duplicates preserved) and sent; note that the proxy transport still normalizes framing (Content-Length), so this is 'send this exact constructed request', not on-wire request smuggling. A successful send returns a verification_token. allow_unsafe overrides the replay-safety guard.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"raw":          map[string]any{"type": "string", "description": "The raw request: METHOD target HTTP/1.1, CRLF headers, blank line, body."},
				"origin":       map[string]any{"type": "string", "description": "scheme://host[:port] the request-target is sent to."},
				"marker":       map[string]any{"type": "string", "description": "Optional reflection marker."},
				"allow_unsafe": map[string]any{"type": "boolean"},
			},
			"required": []any{"raw", "origin"},
		},
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Raw         string `json:"raw"`
				Origin      string `json:"origin"`
				Marker      string `json:"marker"`
				AllowUnsafe bool   `json:"allow_unsafe"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			if strings.TrimSpace(args.Raw) == "" || strings.TrimSpace(args.Origin) == "" {
				return actool.Errorf("both raw and origin are required"), nil
			}
			req, err := ParseRawRequest([]byte(args.Raw))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			u, err := url.Parse(strings.TrimSpace(args.Origin))
			if err != nil || u.Host == "" || u.Scheme == "" {
				return actool.Errorf("invalid origin (need scheme://host)"), nil
			}
			origin := u.Scheme + "://" + u.Host
			out, gr := t.sendAndSummarize(ctx, req, origin, args.Marker, args.AllowUnsafe)
			output := map[string]any{"result": out}
			if gr.Err == nil && gr.Skipped == "" && gr.Result.Status > 0 {
				prefix := string(gr.Result.Body)
				if len(prefix) > 256 {
					prefix = prefix[:256]
				}
				requestID := syntheticRequestID(req, origin)
				if token, terr := t.RecordVerification(requestID, gr.Result.Status, prefix); terr == nil {
					output["verification_token"] = token
					output["request_id"] = requestID
				}
			}
			raw, _ := json.Marshal(output)
			return actool.Text(string(raw)), nil
		},
	})
}
