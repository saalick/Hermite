package traffic

// Injection-point enumeration: given a captured request, list every place a
// value could be tampered with — query parameters, form and JSON body fields,
// id-shaped path segments, and a small allowlist of injectable headers — and
// produce a mutated copy of the request with one point's value replaced by a
// payload. This is the inventory half of a deterministic inject-probe: you walk
// every real parameter instead of hoping an agent happens to pick the right one.
//
// It only *builds* mutated requests; it never sends them. Sending goes through
// the existing replay path (and its safety guard).
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/injectpoint.ts and
// packages/cyberstrike/src/tool/inject-probe/*.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// InjectionLocation names where in a request an injectable value lives.
type InjectionLocation string

const (
	LocQuery  InjectionLocation = "query"
	LocForm   InjectionLocation = "form"
	LocJSON   InjectionLocation = "json"
	LocPath   InjectionLocation = "path"
	LocHeader InjectionLocation = "header"
)

// InjectionPoint is one tamperable value in a request.
type InjectionPoint struct {
	Location InjectionLocation `json:"location"`
	// Name is the parameter name, JSON dotpath (e.g. "user.email"), header name,
	// or, for a path segment, its index as a string (e.g. "2").
	Name  string `json:"name"`
	Value string `json:"value"`
}

// injectableHeaders is the allowlist of request headers worth fuzzing. Framing
// and hop-by-hop headers are deliberately excluded.
var injectableHeaders = map[string]bool{
	"User-Agent":       true,
	"Referer":          true,
	"X-Forwarded-For":  true,
	"X-Forwarded-Host": true,
	"X-Real-Ip":        true,
	"Origin":           true,
	"Cookie":           true,
	"Accept-Language":  true,
}

var (
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reAllHex   = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	reHasDigit = regexp.MustCompile(`[0-9]`)
)

// idShaped reports whether a path segment looks like a resource identifier
// (numeric, UUID, long hex, or a long alphanumeric token containing a digit),
// which are the segments worth tampering with for IDOR/path traversal.
func idShaped(seg string) bool {
	if seg == "" {
		return false
	}
	if _, err := strconv.Atoi(seg); err == nil {
		return true
	}
	if reUUID.MatchString(seg) || reAllHex.MatchString(seg) {
		return true
	}
	return len(seg) >= 12 && reHasDigit.MatchString(seg) && !strings.ContainsAny(seg, "/?#")
}

// EnumerateInjectionPoints lists the injectable points of req, in a stable order
// (path, query, body, headers).
func EnumerateInjectionPoints(req ReplayRequest) []InjectionPoint {
	var pts []InjectionPoint
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil {
		return pts
	}

	// Path segments that look like identifiers.
	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		if idShaped(seg) {
			pts = append(pts, InjectionPoint{Location: LocPath, Name: strconv.Itoa(i), Value: seg})
		}
	}

	// Query parameters.
	for k, vs := range u.Query() {
		val := ""
		if len(vs) > 0 {
			val = vs[0]
		}
		pts = append(pts, InjectionPoint{Location: LocQuery, Name: k, Value: val})
	}

	// Body.
	ct := replayContentType(req.Headers)
	switch {
	case strings.Contains(ct, "application/json") || looksJSON(req.Body):
		for _, p := range jsonLeafPaths(req.Body) {
			pts = append(pts, InjectionPoint{Location: LocJSON, Name: p.path, Value: p.value})
		}
	case looksForm(req.Body) && !strings.Contains(ct, "multipart/form-data"):
		if vals, err := url.ParseQuery(string(req.Body)); err == nil {
			for k, vs := range vals {
				val := ""
				if len(vs) > 0 {
					val = vs[0]
				}
				pts = append(pts, InjectionPoint{Location: LocForm, Name: k, Value: val})
			}
		}
	}

	// Injectable headers that are present.
	for _, h := range req.Headers {
		if injectableHeaders[canonicalHeader(h.Name)] {
			pts = append(pts, InjectionPoint{Location: LocHeader, Name: canonicalHeader(h.Name), Value: h.Value})
		}
	}

	return pts
}

// Apply returns a copy of req with this point's value replaced by payload. The
// original request is not modified.
func (p InjectionPoint) Apply(req ReplayRequest, payload string) ReplayRequest {
	out := req
	out.Headers = append([]ReplayHeader(nil), req.Headers...)
	out.Body = append([]byte(nil), req.Body...)

	switch p.Location {
	case LocQuery:
		if u, err := url.Parse(req.URL); err == nil {
			q := u.Query()
			q.Set(p.Name, payload)
			u.RawQuery = q.Encode()
			out.URL = u.String()
		}
	case LocForm:
		if vals, err := url.ParseQuery(string(req.Body)); err == nil {
			vals.Set(p.Name, payload)
			out.Body = []byte(vals.Encode())
		}
	case LocJSON:
		out.Body = setJSONPath(req.Body, p.Name, payload)
	case LocPath:
		if u, err := url.Parse(req.URL); err == nil {
			segs := strings.Split(u.Path, "/")
			if i, err := strconv.Atoi(p.Name); err == nil && i >= 0 && i < len(segs) {
				segs[i] = payload
				u.Path = strings.Join(segs, "/")
				out.URL = u.String()
			}
		}
	case LocHeader:
		replaced := false
		for i := range out.Headers {
			if canonicalHeader(out.Headers[i].Name) == p.Name {
				out.Headers[i].Value = payload
				replaced = true
				break
			}
		}
		if !replaced {
			out.Headers = append(out.Headers, ReplayHeader{Name: p.Name, Value: payload})
		}
	}
	return out
}

func canonicalHeader(name string) string {
	parts := strings.Split(strings.TrimSpace(name), "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + strings.ToLower(p[1:])
	}
	return strings.Join(parts, "-")
}

type jsonLeaf struct {
	path  string
	value string
}

// jsonLeafPaths returns the dotpaths of string/number leaves in a JSON body.
func jsonLeafPaths(body []byte) []jsonLeaf {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return nil
	}
	var out []jsonLeaf
	var walk func(prefix string, n any)
	walk = func(prefix string, n any) {
		switch t := n.(type) {
		case map[string]any:
			for k, val := range t {
				child := k
				if prefix != "" {
					child = prefix + "." + k
				}
				walk(child, val)
			}
		case []any:
			for i, e := range t {
				walk(prefix+"."+strconv.Itoa(i), e)
			}
		case string:
			out = append(out, jsonLeaf{path: prefix, value: t})
		case float64:
			out = append(out, jsonLeaf{path: prefix, value: strconv.FormatFloat(t, 'f', -1, 64)})
		case bool:
			out = append(out, jsonLeaf{path: prefix, value: strconv.FormatBool(t)})
		}
	}
	walk("", v)
	return out
}

// setJSONPath returns body with the leaf at dotpath set to a string payload. On
// any error it returns the original body unchanged.
func setJSONPath(body []byte, dotpath, payload string) []byte {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return body
	}
	parts := strings.Split(dotpath, ".")
	cur := v
	for i, part := range parts {
		last := i == len(parts)-1
		switch node := cur.(type) {
		case map[string]any:
			if last {
				node[part] = payload
				continue
			}
			cur = node[part]
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return body
			}
			if last {
				node[idx] = payload
				continue
			}
			cur = node[idx]
		default:
			return body
		}
	}
	out, err := json.Marshal(v)
	if err != nil {
		return body
	}
	return out
}
