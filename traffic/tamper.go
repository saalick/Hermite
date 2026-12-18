package traffic

// Field-level mutation over the RawRequest model, plus ordered mutation
// application and a curl-equivalent export. Every mutator clones the request and
// returns a new one — never mutates the input — so a battery can derive many
// variants from one base without cross-contamination. Values are treated as RAW:
// nothing here URL-encodes; encoding is the separate, explicit encode.go toolkit,
// applied per-mutation before the value is set. No network, no dependencies.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/replay/{mutate,apply}.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// clone deep-copies a RawRequest so mutations cannot leak back to the base.
func (r RawRequest) clone() RawRequest {
	out := r
	out.Headers = append([]ReplayHeader(nil), r.Headers...)
	out.Body = append([]byte(nil), r.Body...)
	return out
}

// ── Request line ────────────────────────────────────────────────────────────

func (r RawRequest) setMethod(m string) RawRequest  { o := r.clone(); o.Method = m; return o }
func (r RawRequest) setTarget(t string) RawRequest  { o := r.clone(); o.Target = t; return o }
func (r RawRequest) setVersion(v string) RawRequest { o := r.clone(); o.Version = v; return o }

// ── Query string ──────────────────────────────────────────────────────────

// queryParam is one query parameter kept raw. hasEquals distinguishes "k=" (empty
// value) from a bare "k" (no "=") — both occur in real apps and change parsing.
type queryParam struct {
	key       string
	value     string
	hasEquals bool
}

func splitTarget(target string) (string, []queryParam) {
	q := strings.IndexByte(target, '?')
	if q == -1 {
		return target, nil
	}
	path := target[:q]
	rest := target[q+1:]
	if rest == "" {
		return path, nil
	}
	var query []queryParam
	for _, pair := range strings.Split(rest, "&") {
		eq := strings.IndexByte(pair, '=')
		if eq == -1 {
			query = append(query, queryParam{key: pair})
			continue
		}
		query = append(query, queryParam{key: pair[:eq], value: pair[eq+1:], hasEquals: true})
	}
	return path, query
}

func joinTarget(path string, query []queryParam) string {
	if len(query) == 0 {
		return path
	}
	parts := make([]string, len(query))
	for i, p := range query {
		if p.hasEquals {
			parts[i] = p.key + "=" + p.value
		} else {
			parts[i] = p.key
		}
	}
	return path + "?" + strings.Join(parts, "&")
}

func (r RawRequest) withQuery(fn func([]queryParam) []queryParam) RawRequest {
	path, query := splitTarget(r.Target)
	return r.setTarget(joinTarget(path, fn(query)))
}

// setQuery replaces the value of every param named key (no-op if absent).
func (r RawRequest) setQuery(key, value string) RawRequest {
	return r.withQuery(func(q []queryParam) []queryParam {
		for i := range q {
			if q[i].key == key {
				q[i] = queryParam{key: key, value: value, hasEquals: true}
			}
		}
		return q
	})
}

// addQuery appends a param even if key already exists (parameter pollution).
func (r RawRequest) addQuery(key, value string) RawRequest {
	return r.withQuery(func(q []queryParam) []queryParam {
		return append(q, queryParam{key: key, value: value, hasEquals: true})
	})
}

func (r RawRequest) removeQuery(key string) RawRequest {
	return r.withQuery(func(q []queryParam) []queryParam {
		out := q[:0:0]
		for _, p := range q {
			if p.key != key {
				out = append(out, p)
			}
		}
		return out
	})
}

// ── Headers ─────────────────────────────────────────────────────────────────

// setHeader replaces every header named name (case-insensitive); appends if none.
func (r RawRequest) setHeader(name, value string) RawRequest {
	out := r.clone()
	lower := strings.ToLower(name)
	found := false
	for i := range out.Headers {
		if strings.ToLower(out.Headers[i].Name) == lower {
			out.Headers[i].Value = value
			found = true
		}
	}
	if !found {
		out.Headers = append(out.Headers, ReplayHeader{Name: name, Value: value})
	}
	return out
}

// addHeader appends unconditionally (duplicate headers — smuggling / differentials).
func (r RawRequest) addHeader(name, value string) RawRequest {
	out := r.clone()
	out.Headers = append(out.Headers, ReplayHeader{Name: name, Value: value})
	return out
}

func (r RawRequest) removeHeader(name string) RawRequest {
	out := r.clone()
	lower := strings.ToLower(name)
	kept := out.Headers[:0:0]
	for _, h := range out.Headers {
		if strings.ToLower(h.Name) != lower {
			kept = append(kept, h)
		}
	}
	out.Headers = kept
	return out
}

// ── Body ──────────────────────────────────────────────────────────────────

// setBody replaces the raw body bytes. Does NOT touch Content-Length.
func (r RawRequest) setBody(body []byte) RawRequest {
	out := r.clone()
	out.Body = append([]byte(nil), body...)
	return out
}

// ── Cookies ─────────────────────────────────────────────────────────────────

type cookiePair struct{ key, value string }

func parseCookieHeader(header string) []cookiePair {
	var out []cookiePair
	for _, pair := range strings.Split(header, ";") {
		trimmed := strings.TrimSpace(pair)
		if trimmed == "" {
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq == -1 {
			out = append(out, cookiePair{key: trimmed})
			continue
		}
		out = append(out, cookiePair{key: trimmed[:eq], value: trimmed[eq+1:]})
	}
	return out
}

func serializeCookieHeader(cookies []cookiePair) string {
	parts := make([]string, len(cookies))
	for i, c := range cookies {
		if c.value != "" {
			parts[i] = c.key + "=" + c.value
		} else {
			parts[i] = c.key
		}
	}
	return strings.Join(parts, "; ")
}

func (r RawRequest) cookieIndex() int {
	for i, h := range r.Headers {
		if strings.ToLower(h.Name) == "cookie" {
			return i
		}
	}
	return -1
}

func (r RawRequest) setCookie(name, value string) RawRequest {
	out := r.clone()
	idx := out.cookieIndex()
	if idx == -1 {
		out.Headers = append(out.Headers, ReplayHeader{Name: "Cookie", Value: name + "=" + value})
		return out
	}
	cookies := parseCookieHeader(out.Headers[idx].Value)
	replaced := false
	for i := range cookies {
		if cookies[i].key == name {
			cookies[i].value = value
			replaced = true
		}
	}
	if !replaced {
		cookies = append(cookies, cookiePair{key: name, value: value})
	}
	out.Headers[idx].Value = serializeCookieHeader(cookies)
	return out
}

func (r RawRequest) removeCookie(name string) RawRequest {
	out := r.clone()
	idx := out.cookieIndex()
	if idx == -1 {
		return out
	}
	cookies := parseCookieHeader(out.Headers[idx].Value)
	kept := cookies[:0:0]
	for _, c := range cookies {
		if c.key != name {
			kept = append(kept, c)
		}
	}
	if len(kept) == 0 {
		out.Headers = append(out.Headers[:idx], out.Headers[idx+1:]...)
		return out
	}
	out.Headers[idx].Value = serializeCookieHeader(kept)
	return out
}

// ── JSON body (dot-path) ─────────────────────────────────────────────────────

func (r RawRequest) parseJSONBody() map[string]any {
	obj := map[string]any{}
	_ = json.Unmarshal(r.Body, &obj)
	return obj
}

func setNested(obj map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	cur := obj
	for i := 0; i < len(parts)-1; i++ {
		k := parts[i]
		next, ok := cur[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[k] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = value
}

func removeNested(obj map[string]any, path string) {
	parts := strings.Split(path, ".")
	cur := obj
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur[parts[i]].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
	delete(cur, parts[len(parts)-1])
}

// tryParseJSON parses value as JSON, falling back to the raw string.
func tryParseJSON(value string) any {
	var v any
	if err := json.Unmarshal([]byte(value), &v); err != nil {
		return value
	}
	return v
}

// bodyMerge shallow-merges top-level JSON keys from fields into the body.
func (r RawRequest) bodyMerge(fields string) RawRequest {
	var obj map[string]any
	if err := json.Unmarshal(r.Body, &obj); err != nil {
		return r
	}
	var merge map[string]any
	if err := json.Unmarshal([]byte(fields), &merge); err != nil {
		return r
	}
	for k, v := range merge {
		obj[k] = v
	}
	b, _ := json.Marshal(obj)
	return r.setBody(b)
}

func (r RawRequest) bodySetField(path, value string) RawRequest {
	obj := r.parseJSONBody()
	setNested(obj, path, tryParseJSON(value))
	b, _ := json.Marshal(obj)
	return r.setBody(b)
}

func (r RawRequest) bodyRemoveField(path string) RawRequest {
	obj := r.parseJSONBody()
	removeNested(obj, path)
	b, _ := json.Marshal(obj)
	return r.setBody(b)
}

// ── Path parameters ──────────────────────────────────────────────────────────

// setPathParam replaces a slash-separated path segment by 0-based position
// (position 0 is before the first "/"). Out-of-range is a no-op.
func (r RawRequest) setPathParam(position int, value string) RawRequest {
	path, query := splitTarget(r.Target)
	segments := strings.Split(path, "/")
	if position < 0 || position >= len(segments) {
		return r
	}
	segments[position] = value
	return r.setTarget(joinTarget(strings.Join(segments, "/"), query))
}

// ── Apply ─────────────────────────────────────────────────────────────────

// Mutation is one agent-requested change. Value is optionally passed through an
// Encode pipeline BEFORE it is applied (WAF-bypass control).
type Mutation struct {
	Op     string  `json:"op"`
	Name   string  `json:"name,omitempty"`
	Value  string  `json:"value,omitempty"`
	Encode []Codec `json:"encode,omitempty"`
}

func (m Mutation) encodedValue() (string, error) {
	if len(m.Encode) == 0 {
		return m.Value, nil
	}
	out, ok := EncodePipeline(m.Value, m.Encode)
	if !ok {
		return "", fmt.Errorf("mutation %s: unknown codec in encode pipeline", m.Op)
	}
	return out, nil
}

func (m Mutation) requireName() (string, error) {
	if m.Name == "" {
		return "", fmt.Errorf("mutation %s requires a \"name\"", m.Op)
	}
	return m.Name, nil
}

// ApplyMutations applies an ordered list of mutations, returning a new request.
// An unknown op or a missing required field is an error (malformed input surfaces
// loudly rather than silently no-op'ing).
func ApplyMutations(req RawRequest, ops []Mutation) (RawRequest, error) {
	out := req
	for _, m := range ops {
		val, err := m.encodedValue()
		if err != nil {
			return RawRequest{}, err
		}
		named := func() (string, error) { return m.requireName() }
		switch m.Op {
		case "set-query":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.setQuery(n, val)
		case "add-query":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.addQuery(n, val)
		case "remove-query":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.removeQuery(n)
		case "set-header":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.setHeader(n, val)
		case "add-header":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.addHeader(n, val)
		case "remove-header":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.removeHeader(n)
		case "set-body":
			out = out.setBody([]byte(val))
		case "set-method":
			out = out.setMethod(val)
		case "set-target":
			out = out.setTarget(val)
		case "body-merge":
			out = out.bodyMerge(val)
		case "body-set-field":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.bodySetField(n, val)
		case "body-remove-field":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.bodyRemoveField(n)
		case "set-cookie":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.setCookie(n, val)
		case "remove-cookie":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			out = out.removeCookie(n)
		case "set-path-param":
			n, err := named()
			if err != nil {
				return RawRequest{}, err
			}
			pos, err := strconv.Atoi(n)
			if err != nil {
				return RawRequest{}, fmt.Errorf("mutation set-path-param: name must be an integer position: %v", err)
			}
			out = out.setPathParam(pos, val)
		default:
			return RawRequest{}, fmt.Errorf("unknown mutation op %q", m.Op)
		}
	}
	return out, nil
}

// ToCurl builds a copy-pasteable curl command equivalent to req against origin —
// evidence for a report. Not executed; single-quoted so a shell treats payloads
// as literal data.
func (r RawRequest) ToCurl(origin string) string {
	url := strings.TrimRight(origin, "/") + r.Target
	parts := []string{"curl -sk -X " + shellSingleQuote(r.Method), shellSingleQuote(url)}
	for _, h := range r.Headers {
		if strings.ToLower(h.Name) == "content-length" {
			continue // curl sets it
		}
		parts = append(parts, "-H "+shellSingleQuote(h.Name+": "+h.Value))
	}
	if len(r.Body) > 0 {
		parts = append(parts, "--data-raw "+shellSingleQuote(string(r.Body)))
	}
	return strings.Join(parts, " ")
}

// shellSingleQuote wraps s in single quotes, escaping embedded ' as '\”.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
