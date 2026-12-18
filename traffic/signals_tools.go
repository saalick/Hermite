package traffic

// Agent tools that expose the declarative signal engine, HTTPQL, cross-exchange
// correlation, reflection canaries, and dry-run injection analysis over the
// captured-traffic corpus. Every tool here is read-only: it loads already-
// recorded exchanges, runs pure analysis, and returns results. Most send
// nothing, change nothing, and verify no finding — exactly like diff_identity.
// traffic_inject_probe defaults to dry-run (it reports the injection points and
// payloads a probe WOULD send); passing live:true opts into real sending through
// the governed replay path (see injectProbeDryRunDefault and injectprobe_live.go).
// They are part of the Traffic.Tools() set, which the server injects only when
// capture is on.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/agent.ts and
// packages/cyberstrike/src/tool/vortex.ts.
// Modified by the Hermite project, 2026-12-18: ported to Go. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// signalBodyLimit bounds how much of a body is scanned per exchange.
const signalBodyLimit = 512 << 10

// maxAnalysisIDs bounds how many exchanges one tool call may analyse.
const maxAnalysisIDs = 50

// harHeadersToMap groups parsed HAR headers by name (values preserved, order of
// values kept).
func harHeadersToMap(hs []HARHeader) map[string][]string {
	m := make(map[string][]string, len(hs))
	for _, h := range hs {
		m[h.Name] = append(m[h.Name], h.Value)
	}
	return m
}

// evidenceToTransaction builds a Transaction from a stored exchange so the rule
// engine and HTTPQL can run over it. Bodies are size-bounded; the response body
// is content-decoded (gzip/brotli) best-effort.
func evidenceToTransaction(e EvidenceExchange) Transaction {
	tx := Transaction{RequestID: e.ID, Method: e.Method, URL: e.URL, Status: e.Status}
	if u, err := url.Parse(e.URL); err == nil {
		tx.Scheme, tx.Host, tx.Path = u.Scheme, u.Host, u.Path
	}
	_, reqHeaders := parseStoredRequestHead(e.ReqHead)
	_, _, respHeaders := parseStoredResponseHead(e.RespHead)
	tx.ReqHeaders = harHeadersToMap(reqHeaders)
	tx.RespHeaders = harHeadersToMap(respHeaders)
	if e.Request != nil {
		b, _ := io.ReadAll(io.LimitReader(e.Request, signalBodyLimit))
		tx.ReqBody = string(b)
	}
	if e.Response != nil {
		if b, err := identityResponseBody(e.Response, findHeaderValue(respHeaders, "Content-Encoding")); err == nil {
			if len(b) > signalBodyLimit {
				b = b[:signalBodyLimit]
			}
			tx.RespBody = string(b)
		}
	}
	return tx
}

func validateAnalysisIDs(ids []string) error {
	if len(ids) == 0 {
		return fmt.Errorf("ids must name at least one recorded exchange")
	}
	if len(ids) > maxAnalysisIDs {
		return fmt.Errorf("too many ids (%d); analyse at most %d per call", len(ids), maxAnalysisIDs)
	}
	return nil
}

// signalsTool runs the passive detection rules over recorded exchanges.
func (t *Traffic) signalsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_signals",
		Description: "Run passive security-detection rules over already-recorded HTTP exchanges (by traffic ID) and return named signals " +
			"(e.g. cors_misconfig, missing_security_headers, sql_error, jwt_leak, weak_cookie_flags, exposed_artifact, stack_trace, graphql_introspection). " +
			"Read-only: loads stored traffic, sends nothing, changes nothing, and verifies no finding — a signal is a lead to confirm, not proof. " +
			"First find exchanges with traffic_search, then pass their ids here.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Traffic IDs of recorded exchanges to analyse (1-50).",
				},
			},
			"required": []any{"ids"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				IDs []string `json:"ids"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			if err := validateAnalysisIDs(args.IDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			engine := NewRuleEngine(DefaultRules()...)
			type idSignals struct {
				ID      string   `json:"id"`
				Signals []Signal `json:"signals"`
			}
			var results []idSignals
			err := t.ReadEvidence(ctx, args.IDs, func(e EvidenceExchange) error {
				results = append(results, idSignals{ID: e.ID, Signals: engine.Evaluate(evidenceToTransaction(e))})
				return nil
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(map[string]any{"results": results})
			return actool.Text(string(raw)), nil
		},
	})
}

// chainsTool correlates values across recorded exchanges to find cross-host leaks.
func (t *Traffic) chainsTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_chains",
		Description: "Correlate values across several already-recorded HTTP exchanges (by traffic ID) to find a sensitive value (JWT, UUID, API key, session cookie, email) " +
			"that was emitted in one host's response and later sent to a DIFFERENT host (cross_host_secret_leak) — a lead to verify (it can be legitimate OAuth/SSO), not proof. " +
			"Exchanges are ordered by capture time automatically. Read-only: loads stored traffic, sends nothing, and never returns a value verbatim — only a short fingerprint. " +
			"First find related exchanges with traffic_search, then pass their ids here.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Traffic IDs of recorded exchanges to correlate (1-50).",
				},
			},
			"required": []any{"ids"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				IDs []string `json:"ids"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			if err := validateAnalysisIDs(args.IDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type tsTx struct {
				ts int64
				tx Transaction
			}
			var collected []tsTx
			err := t.ReadEvidence(ctx, args.IDs, func(e EvidenceExchange) error {
				collected = append(collected, tsTx{ts: e.TS, tx: evidenceToTransaction(e)})
				return nil
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sort.SliceStable(collected, func(i, j int) bool { return collected[i].ts < collected[j].ts })
			txs := make([]Transaction, len(collected))
			for i, c := range collected {
				txs[i] = c.tx
			}
			raw, _ := json.Marshal(map[string]any{"findings": CorrelateChains(txs)})
			return actool.Text(string(raw)), nil
		},
	})
}

// httpqlTool filters recorded exchanges with an HTTPQL query.
func (t *Traffic) httpqlTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_query",
		Description: "Filter already-recorded HTTP exchanges (by traffic ID) with an HTTPQL expression and return the ids that match. " +
			"HTTPQL is a safe, read-only filter: fields method, url, scheme, host, path, status, content_type, req_body, resp_body, req_header:Name, resp_header:Name; " +
			"operators == != ~ (contains) =~ (regex) >= <=; combine with AND / OR / NOT and parentheses. " +
			"Example: status >= 500 AND resp_body ~ \"exception\". Sends nothing and changes nothing.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Traffic IDs of recorded exchanges to filter (1-50).",
				},
				"query": map[string]any{"type": "string", "description": "HTTPQL expression."},
			},
			"required": []any{"ids", "query"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				IDs   []string `json:"ids"`
				Query string   `json:"query"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			if err := validateAnalysisIDs(args.IDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cond, err := ParseHTTPQL(args.Query)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var matched []string
			err = t.ReadEvidence(ctx, args.IDs, func(e EvidenceExchange) error {
				if evalCondition(cond, evidenceToTransaction(e)) {
					matched = append(matched, e.ID)
				}
				return nil
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(map[string]any{"query": args.Query, "matched": matched})
			return actool.Text(string(raw)), nil
		},
	})
}

// evidenceToReplayRequest rebuilds the request side of a stored exchange as a
// ReplayRequest so the injection-point enumerator and the replay-safety guard
// can run over it. For analysis only; nothing here sends.
func evidenceToReplayRequest(e EvidenceExchange) ReplayRequest {
	_, reqHeaders := parseStoredRequestHead(e.ReqHead)
	hdrs := make([]ReplayHeader, 0, len(reqHeaders))
	for _, h := range reqHeaders {
		hdrs = append(hdrs, ReplayHeader{Name: h.Name, Value: h.Value})
	}
	var body []byte
	if e.Request != nil {
		body, _ = io.ReadAll(io.LimitReader(e.Request, signalBodyLimit))
	}
	return ReplayRequest{Method: e.Method, URL: e.URL, Headers: hdrs, Body: body}
}

// fingerprintValue returns a non-verbatim preview of a reflected value — a short
// head plus its length — so a hit is actionable without echoing a secret.
func fingerprintValue(v string) string {
	const head = 6
	if len(v) <= head {
		return fmt.Sprintf("len=%d", len(v))
	}
	return fmt.Sprintf("%s… (len=%d)", v[:head], len(v))
}

// canaryTool scans recorded responses for reflected request inputs. It registers
// every observed request value as a reflection canary and, walking the exchanges
// in capture-time order, scans each response against the values seen so far:
// a hit in the same exchange is a reflected-XSS lead, a hit in a later, different
// exchange is a stored / second-order injection lead. Read-only: loads stored
// traffic, sends nothing, changes nothing, and verifies no finding.
func (t *Traffic) canaryTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_canary",
		Description: "Scan already-recorded HTTP responses (by traffic ID) for reflected request inputs — a value a client sent that reappears in a response body. " +
			"Flags reflected (same exchange: a reflected-XSS lead) and second_order (a DIFFERENT, later exchange: a stored/second-order injection lead), with the HTML context it landed in and whether structural markup survived unescaped (broke_out). " +
			"Read-only: loads stored traffic, sends nothing, changes nothing, and verifies no finding — a reflection is a lead to confirm, not proof. Never echoes the value verbatim, only a short fingerprint. First find exchanges with traffic_search, then pass their ids here.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Traffic IDs of recorded exchanges to scan (1-50).",
				},
			},
			"required": []any{"ids"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				IDs []string `json:"ids"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			rep, err := t.AnalyzeExchanges(ctx, args.IDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(map[string]any{"hits": rep.Canary})
			return actool.Text(string(raw)), nil
		},
	})
}

// injectProbeDryRunDefault documents that traffic_inject_probe defaults to the
// dry-run plan (enumerate injection points and the payloads a probe WOULD send,
// returning them without sending). As of Phase 2, passing live:true opts into
// real sending through the governed replay path and the AssessReplaySafety gate,
// classifying responses with EvaluateSQLi / EvaluateLFI / … (see
// injectprobe_live.go). Dry-run stays the default; live is explicit.
const injectProbeDryRunDefault = true

// dryRunProbePayloads is a small representative battery per probe class, shown by
// the dry-run so the agent sees what a live probe would fire. The __CANARY__ and
// __TEMPLATE__ placeholders are substituted with a freshly minted canary by the
// Phase 2 sender. The detection logic lives in injectprobe.go and is unused here.
var dryRunProbePayloads = map[ProbeClass][]string{
	ClassSQLi:         {"'", "' OR '1'='1", "1' AND SLEEP(0)-- -"},
	ClassLFI:          {"../../../../etc/passwd", "....//....//....//etc/passwd"},
	ClassSSTI:         {"{{__TEMPLATE__}}", "${__TEMPLATE__}"},
	ClassXSS:          {`"><__CANARY__>`},
	ClassOpenRedirect: {"https://canary.invalid/"},
	ClassCRLF:         {"%0d%0aX-Canary:__CANARY__"},
	ClassBlindTime:    {"1' AND SLEEP(5)-- -"},
}

// dryRunProbeOrder fixes the class order in the dry-run output.
var dryRunProbeOrder = []ProbeClass{ClassSQLi, ClassLFI, ClassSSTI, ClassXSS, ClassOpenRedirect, ClassCRLF, ClassBlindTime}

// selectProbeClasses resolves the optional classes filter to a stable list,
// defaulting to every class.
func selectProbeClasses(sel []string) []ProbeClass {
	if len(sel) == 0 {
		return dryRunProbeOrder
	}
	want := make(map[ProbeClass]bool, len(sel))
	for _, s := range sel {
		want[ProbeClass(strings.ToLower(strings.TrimSpace(s)))] = true
	}
	var out []ProbeClass
	for _, cl := range dryRunProbeOrder {
		if want[cl] {
			out = append(out, cl)
		}
	}
	return out
}

// injectProbeTool reports, per recorded request, every injection point and the
// payloads a probe would send. It defaults to a dry run that sends nothing; with
// live:true it fires them through the governed replay path (see injectprobe_live.go).
// Each exchange also carries its replay-safety verdict so the agent can see which
// requests a live probe would skip.
func (t *Traffic) injectProbeTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_inject_probe",
		Description: "DRY-RUN injection analysis over already-recorded HTTP requests (by traffic ID). Enumerates every injectable point (query, form, JSON, path-id, header) and, per vulnerability class, the payloads a live probe WOULD send — then RETURNS that plan. " +
			"It sends NOTHING in this phase: live probing is gated behind the governed replay path and is not available yet. Each exchange carries its replay-safety verdict, so you can see which requests a live probe would skip. " +
			"Read-only and non-sending: a plan is a lead to act on later, not proof. First find exchanges with traffic_search, then pass their ids here. Optional classes filters the vuln classes (sqli, lfi, ssti, xss, open_redirect, crlf, blind_time).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Traffic IDs of recorded exchanges to analyse (1-50).",
				},
				"classes": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional vuln classes to include: sqli, lfi, ssti, xss, open_redirect, crlf, blind_time. Default all.",
				},
				"live":         map[string]any{"type": "boolean", "description": "Fire payloads for real through the governed replay path (default false = dry-run plan only)."},
				"allow_unsafe": map[string]any{"type": "boolean", "description": "With live, probe even requests the safety gate flags (side-effect-free only)."},
			},
			"required": []any{"ids"},
		},
		// Dry-run is read-only; a live probe sends. ReadOnly reflects the mode.
		ReadOnly: func(in json.RawMessage) bool {
			var a struct {
				Live bool `json:"live"`
			}
			_ = json.Unmarshal(in, &a)
			return !a.Live
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				IDs         []string `json:"ids"`
				Classes     []string `json:"classes"`
				Live        bool     `json:"live"`
				AllowUnsafe bool     `json:"allow_unsafe"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			if err := validateAnalysisIDs(args.IDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			classes := selectProbeClasses(args.Classes)

			// Live mode: fire payloads through the governed replay path.
			if args.Live {
				gov := NewGovernors()
				var live []liveExchangeResult
				err := t.ReadEvidence(ctx, args.IDs, func(e EvidenceExchange) error {
					live = append(live, t.runLiveProbe(ctx, e, classes, args.AllowUnsafe, gov))
					return nil
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				raw, _ := json.Marshal(map[string]any{
					"mode":    "live",
					"note":    "Payloads were fired through the governed replay path (safety-gated, egress-scoped). Only vulnerable verdicts are listed under hits.",
					"results": live,
				})
				return actool.Text(string(raw)), nil
			}
			type classPlan struct {
				Class    ProbeClass `json:"class"`
				Payloads []string   `json:"payloads"`
			}
			type pointPlan struct {
				Location InjectionLocation `json:"location"`
				Name     string            `json:"name"`
				Probes   []classPlan       `json:"probes"`
			}
			type exPlan struct {
				ID           string       `json:"id"`
				Method       string       `json:"method"`
				URL          string       `json:"url"`
				ReplaySafety ReplaySafety `json:"replay_safety"`
				Points       []pointPlan  `json:"points"`
			}
			var results []exPlan
			err := t.ReadEvidence(ctx, args.IDs, func(e EvidenceExchange) error {
				req := evidenceToReplayRequest(e)
				plan := exPlan{ID: e.ID, Method: e.Method, URL: e.URL, ReplaySafety: AssessReplaySafety(req)}
				for _, p := range EnumerateInjectionPoints(req) {
					pp := pointPlan{Location: p.Location, Name: p.Name}
					for _, cl := range classes {
						if pays := dryRunProbePayloads[cl]; len(pays) > 0 {
							pp.Probes = append(pp.Probes, classPlan{Class: cl, Payloads: pays})
						}
					}
					plan.Points = append(plan.Points, pp)
				}
				results = append(results, plan)
				return nil
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(map[string]any{
				"mode":    "dry-run",
				"note":    "No requests were sent. Live probing is gated behind the governed replay path (Phase 2); these are the points and payloads it WOULD fire.",
				"results": results,
			})
			return actool.Text(string(raw)), nil
		},
	})
}
