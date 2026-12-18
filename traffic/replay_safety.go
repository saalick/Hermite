package traffic

// Replay-safety guard: before an edited request is replayed against the live
// target, classify — from the request alone — whether sending it would damage
// the very session the scan depends on. Replaying a login, a token exchange, or
// anything that carries a one-time credential (an OAuth code, a PKCE verifier, a
// refresh token) consumes or rotates that credential and logs the scan out;
// replaying a logout or a token revocation ends the session outright. This is a
// common way an autonomous scan quietly breaks itself partway through.
//
// The verdict is advisory data attached to every replay, plus a hard gate:
// Replay refuses a "blocked" request unless the caller sets AllowUnsafe. Soft,
// rotating values (CSRF tokens, nonces, state) are never blocked — they are
// listed in SoftFields so a caller can refresh them before sending rather than
// replay them verbatim.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/replay-safety.ts.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// ReplaySafetyVerdict classifies how risky it is to replay a captured request.
type ReplaySafetyVerdict string

const (
	// ReplaySafe: nothing in the request suggests replaying changes session state.
	ReplaySafe ReplaySafetyVerdict = "safe"
	// ReplayCaution: replaying may change session state or resend a rotating
	// token; proceed, but a caller should refresh SoftFields first.
	ReplayCaution ReplaySafetyVerdict = "caution"
	// ReplayBlocked: replaying would consume a one-time credential or end the
	// session, breaking the scan. Refused unless AllowUnsafe is set.
	ReplayBlocked ReplaySafetyVerdict = "blocked"
)

// ReplaySafety is the assessment of a ReplayRequest. SoftFields names rotating
// single-use values (CSRF, nonce, state) the caller should refresh before send.
type ReplaySafety struct {
	Verdict    ReplaySafetyVerdict `json:"verdict"`
	Reasons    []string            `json:"reasons,omitempty"`
	SoftFields []string            `json:"soft_fields,omitempty"`
}

// Blocked reports whether the verdict is "blocked".
func (s ReplaySafety) Blocked() bool { return s.Verdict == ReplayBlocked }

// hardSingleUseFields, present anywhere in a request, mean a replay consumes or
// rotates a one-time credential and so breaks the live session. Matched lowercased.
var hardSingleUseFields = map[string]bool{
	"refresh_token": true,
	"code_verifier": true, // PKCE
	"id_token":      true,
	"grant_type":    true, // an OAuth token-grant request
	"device_code":   true,
}

// sessionEndingSegments: a path with one of these ends or revokes the session
// when replayed.
var sessionEndingSegments = map[string]bool{
	"logout":  true,
	"signout": true,
	"logoff":  true,
	"revoke":  true,
}

// authExchangeSegments mark a path that establishes or rotates a session.
var authExchangeSegments = map[string]bool{
	"login": true, "signin": true, "logon": true,
	"token": true, "oauth": true, "oauth2": true,
	"authorize": true, "authorization": true,
	"callback": true, "refresh": true, "session": true,
	"sso": true, "saml": true, "introspect": true,
}

// credentialFields hint that an auth-exchange request carries live credentials,
// so replaying it may lock an account or rotate the session.
var credentialFields = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"code": true, "otp": true, "totp": true, "pin": true,
	"client_secret": true, "secret": true, "assertion": true,
}

// softRotatingFields are advisory: safe to resend but should be refreshed first.
var softRotatingFields = map[string]bool{
	"csrf": true, "csrf_token": true, "_csrf": true, "csrftoken": true,
	"xsrf": true, "xsrf_token": true, "_xsrf": true,
	"authenticity_token": true, "requestverificationtoken": true,
	"nonce": true, "state": true, "request_token": true,
}

func verdictRank(v ReplaySafetyVerdict) int {
	switch v {
	case ReplayBlocked:
		return 2
	case ReplayCaution:
		return 1
	default:
		return 0
	}
}

// AssessReplaySafety classifies a replay request without sending it. It is a
// pure function of the request, so callers (and the UI) can show the verdict
// before anything goes out.
func AssessReplaySafety(req ReplayRequest) ReplaySafety {
	fields := replayRequestFields(req)
	segs := pathSegments(req.URL)

	verdict := ReplaySafe
	var reasons []string
	var soft []string
	raise := func(v ReplaySafetyVerdict) {
		if verdictRank(v) > verdictRank(verdict) {
			verdict = v
		}
	}

	// Session-ending endpoints.
	for seg := range sessionEndingSegments {
		if segs[seg] {
			reasons = append(reasons, "path segment \""+seg+"\" ends or revokes the session; replaying it logs the scan out")
			raise(ReplayBlocked)
			break
		}
	}

	// Hard one-time credential fields, anywhere in the request.
	var hard []string
	for f := range fields {
		if hardSingleUseFields[f] {
			hard = append(hard, f)
		}
	}
	if len(hard) > 0 {
		sort.Strings(hard)
		reasons = append(reasons, "one-time credential field(s) present ("+strings.Join(hard, ", ")+"); replaying consumes or rotates them and invalidates the session")
		raise(ReplayBlocked)
	}

	// Authentication endpoints.
	authPath := false
	for seg := range authExchangeSegments {
		if segs[seg] {
			authPath = true
			break
		}
	}
	if authPath {
		var cred []string
		for f := range fields {
			if credentialFields[f] {
				cred = append(cred, f)
			}
		}
		if len(cred) > 0 {
			sort.Strings(cred)
			reasons = append(reasons, "authentication endpoint carries credential field(s) ("+strings.Join(cred, ", ")+"); replaying may lock the account or rotate the session")
			raise(ReplayBlocked)
		} else {
			reasons = append(reasons, "request targets an authentication endpoint; replaying may change session state")
			raise(ReplayCaution)
		}
	}

	// Soft rotating tokens: refresh before replay, do not block.
	for f := range fields {
		if softRotatingFields[f] {
			soft = append(soft, f)
		}
	}
	if len(soft) > 0 {
		sort.Strings(soft)
		reasons = append(reasons, "rotating anti-CSRF/nonce field(s) present ("+strings.Join(soft, ", ")+"); refresh them before replay instead of resending verbatim")
		raise(ReplayCaution)
	}

	return ReplaySafety{Verdict: verdict, Reasons: reasons, SoftFields: soft}
}

// pathSegments returns the lowercased path segments of a URL, with a trailing
// file extension stripped (so "token.php" matches "token").
func pathSegments(raw string) map[string]bool {
	out := map[string]bool{}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return out
	}
	for _, seg := range strings.Split(u.Path, "/") {
		seg = strings.ToLower(strings.TrimSpace(seg))
		if seg == "" {
			continue
		}
		if i := strings.IndexByte(seg, '.'); i > 0 {
			seg = seg[:i]
		}
		out[seg] = true
	}
	return out
}

// replayRequestFields collects the lowercased field names present in the
// request's query string and body (form-urlencoded, JSON, or multipart).
func replayRequestFields(req ReplayRequest) map[string]bool {
	out := map[string]bool{}
	if u, err := url.Parse(strings.TrimSpace(req.URL)); err == nil {
		for k := range u.Query() {
			out[strings.ToLower(k)] = true
		}
	}
	ct := replayContentType(req.Headers)
	body := req.Body
	switch {
	case strings.Contains(ct, "application/json") || looksJSON(body):
		collectJSONKeys(body, out)
	case strings.Contains(ct, "multipart/form-data"):
		for _, name := range multipartFieldNames(body) {
			out[strings.ToLower(name)] = true
		}
	default:
		if looksForm(body) {
			if vals, err := url.ParseQuery(string(body)); err == nil {
				for k := range vals {
					out[strings.ToLower(k)] = true
				}
			}
		}
	}
	return out
}

func replayContentType(headers []ReplayHeader) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Content-Type") {
			if mt, _, err := mime.ParseMediaType(h.Value); err == nil {
				return strings.ToLower(mt)
			}
			return strings.ToLower(strings.TrimSpace(h.Value))
		}
	}
	return ""
}

func looksJSON(body []byte) bool {
	t := strings.TrimSpace(string(body))
	return len(t) > 0 && (t[0] == '{' || t[0] == '[')
}

func looksForm(body []byte) bool {
	return len(body) > 0 && !looksJSON(body) && strings.Contains(string(body), "=")
}

func collectJSONKeys(body []byte, out map[string]bool) {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return
	}
	var walk func(any)
	walk = func(n any) {
		switch t := n.(type) {
		case map[string]any:
			for k, val := range t {
				out[strings.ToLower(k)] = true
				walk(val)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
}

var multipartNameRe = regexp.MustCompile(`name="([^"]+)"`)

func multipartFieldNames(body []byte) []string {
	var names []string
	for _, m := range multipartNameRe.FindAllSubmatch(body, -1) {
		names = append(names, string(m[1]))
	}
	return names
}
