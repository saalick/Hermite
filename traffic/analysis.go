package traffic

// Read-only analysis of a set of recorded exchanges, shared by the agent tools
// (traffic_signals / traffic_canary) and the HTTP surface (POST /api/traffic/
// signals that the traffic and findings pages call). It loads stored traffic,
// runs the already-ported passive-rule and canary engines, and returns the
// results. It sends nothing, changes nothing, and verifies no finding.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/vortex/src/{scan,canary}.ts.
// Modified by the Hermite project, 2026-12-18: ported to Go; one analysis entry
// point shared by the agent tools and the web UI. Part of Hermite, licensed
// under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"context"
	"sort"
)

// ExchangeSignals is the passive-rule verdict for one recorded exchange.
type ExchangeSignals struct {
	ID      string   `json:"id"`
	Signals []Signal `json:"signals"`
}

// ReflectionHit is one reflected request input found in a recorded response.
// The reflected value is never echoed verbatim — only a short fingerprint.
type ReflectionHit struct {
	ResponseID       string            `json:"response_id"`
	OriginID         string            `json:"origin_id"`
	OriginField      string            `json:"origin_field,omitempty"`
	ValueFingerprint string            `json:"value_fingerprint"`
	Context          ReflectionContext `json:"context,omitempty"`
	BrokeOut         bool              `json:"broke_out"`
	SecondOrder      bool              `json:"second_order"`
}

// SignalsReport is the combined read-only analysis of a set of exchanges.
type SignalsReport struct {
	Results []ExchangeSignals `json:"results"`
	Canary  []ReflectionHit   `json:"canary"`
}

// transactionToReplayRequest derives the request side needed by the injection-
// point enumerator from an already-parsed Transaction, so the exchange's
// one-shot request reader is not consumed twice in one analysis pass.
func transactionToReplayRequest(tx Transaction) ReplayRequest {
	var hdrs []ReplayHeader
	for name, vals := range tx.ReqHeaders {
		for _, v := range vals {
			hdrs = append(hdrs, ReplayHeader{Name: name, Value: v})
		}
	}
	return ReplayRequest{Method: tx.Method, URL: tx.URL, Headers: hdrs, Body: []byte(tx.ReqBody)}
}

// AnalyzeExchanges runs the passive signal rules on each exchange and scans the
// set for reflected request inputs (reflection canaries), in capture-time order
// so a response is only matched against values sent in the same or an earlier
// request. Read-only: it never sends.
func (t *Traffic) AnalyzeExchanges(ctx context.Context, ids []string) (SignalsReport, error) {
	var rep SignalsReport
	if err := validateAnalysisIDs(ids); err != nil {
		return rep, err
	}
	engine := NewRuleEngine(DefaultRules()...)
	type exEntry struct {
		id   string
		ts   int64
		pts  []InjectionPoint
		body []byte
	}
	var entries []exEntry
	err := t.ReadEvidence(ctx, ids, func(e EvidenceExchange) error {
		tx := evidenceToTransaction(e)
		rep.Results = append(rep.Results, ExchangeSignals{ID: e.ID, Signals: engine.Evaluate(tx)})
		entries = append(entries, exEntry{
			id:   e.ID,
			ts:   e.TS,
			pts:  EnumerateInjectionPoints(transactionToReplayRequest(tx)),
			body: []byte(tx.RespBody),
		})
		return nil
	})
	if err != nil {
		return rep, err
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].ts < entries[j].ts })
	reg := NewCanaryRegistry()
	for _, en := range entries {
		for _, p := range en.pts {
			reg.Track(p.Value, en.id, string(p.Location)+":"+p.Name)
		}
		if len(en.body) == 0 {
			continue
		}
		for _, h := range reg.Scan(en.id, en.body) {
			rep.Canary = append(rep.Canary, ReflectionHit{
				ResponseID:       h.ResponseRequestID,
				OriginID:         h.OriginRequestID,
				OriginField:      h.OriginField,
				ValueFingerprint: fingerprintValue(h.Token),
				Context:          h.Context,
				BrokeOut:         h.BrokeOut,
				SecondOrder:      h.SecondOrder,
			})
		}
	}
	return rep, nil
}
