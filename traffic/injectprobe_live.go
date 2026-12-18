package traffic

// Live injection probing (Phase 2 opt-in). traffic_inject_probe defaults to the
// dry-run plan; with live:true it actually fires one representative payload per
// injectable point per selected class through the GOVERNED replay path
// (t.GovernedReplay -> t.Replay -> task egress proxy), behind AssessReplaySafety,
// and classifies each response with the detectors in injectprobe.go /
// canary.go. A request the safety gate blocks is skipped unless allow_unsafe is
// set. Sending is bounded by the shared governor budget. This resolves the
// Phase-1 dry-run-only guard.
//
// Part of Hermite, licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// liveProbeHit is one confirmed (or attempted) live probe against one point.
type liveProbeHit struct {
	Location       InjectionLocation `json:"location"`
	Name           string            `json:"name"`
	Class          ProbeClass        `json:"class"`
	Payload        string            `json:"payload"`
	AttackStatus   int               `json:"attack_status"`
	BaselineStatus int               `json:"baseline_status"`
	Verdict        ProbeVerdict      `json:"verdict"`
}

// liveExchangeResult is the live-probe outcome for one recorded exchange.
type liveExchangeResult struct {
	ID       string         `json:"id"`
	Method   string         `json:"method"`
	URL      string         `json:"url"`
	Skipped  string         `json:"skipped,omitempty"`
	Attempts int            `json:"attempts"`
	Hits     []liveProbeHit `json:"hits"`
}

func shortToken() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func resultToProbeResponse(res ReplayResult) ProbeResponse {
	headers := make(map[string]string, len(res.Headers))
	location := ""
	for _, h := range res.Headers {
		headers[h.Name] = h.Value
		if strings.EqualFold(h.Name, "Location") {
			location = h.Value
		}
	}
	return ProbeResponse{Status: res.Status, Location: location, Headers: headers, Body: string(res.Body), DurationMS: res.DurationMS}
}

// probePlan is one payload for one class plus how to judge the response.
type probePlan struct {
	class   ProbeClass
	payload string
	eval    func(baseline, attack ProbeResponse) ProbeVerdict
}

// plansForClass builds the live payload(s) for one class against one point. The
// canary registry is used for the reflection/template classes.
func plansForClass(cl ProbeClass, reg *CanaryRegistry, originID, field string) []probePlan {
	switch cl {
	case ClassSQLi:
		return []probePlan{{cl, "'", EvaluateSQLi}}
	case ClassLFI:
		return []probePlan{{cl, "../../../../etc/passwd", EvaluateLFI}}
	case ClassBlindTime:
		return []probePlan{{cl, "1' AND SLEEP(5)-- -", func(b, a ProbeResponse) ProbeVerdict {
			return EvaluateBlindTime(b, a, 5000)
		}}}
	case ClassOpenRedirect:
		host := "canary-" + shortToken() + ".invalid"
		return []probePlan{{cl, "https://" + host + "/", func(_, a ProbeResponse) ProbeVerdict {
			return EvaluateOpenRedirect(a, host)
		}}}
	case ClassCRLF:
		hdr := "X-Canary-" + shortToken()
		val := shortToken()
		return []probePlan{{cl, "%0d%0a" + hdr + ": " + val, func(_, a ProbeResponse) ProbeVerdict {
			return EvaluateCRLF(a, hdr, val)
		}}}
	case ClassXSS:
		c := reg.MintReflection(originID, field)
		return []probePlan{{cl, c.Payload(), func(_, a ProbeResponse) ProbeVerdict {
			for _, h := range reg.Scan(originID, []byte(a.Body)) {
				if h.Token == c.Token {
					if h.BrokeOut {
						return ProbeVerdict{Vulnerable: true, Class: ClassXSS, Signal: "markup-survived", Evidence: c.Token}
					}
					return ProbeVerdict{Class: ClassXSS, Signal: "reflected-escaped", Evidence: c.Token}
				}
			}
			return ProbeVerdict{Class: ClassXSS}
		}}}
	case ClassSSTI:
		c := reg.MintTemplate(originID, field)
		plan := func(wrap string) probePlan {
			return probePlan{cl, wrap, func(_, a ProbeResponse) ProbeVerdict {
				if strings.Contains(a.Body, c.Product) {
					return ProbeVerdict{Vulnerable: true, Class: ClassSSTI, Signal: "template-evaluated", Evidence: c.Product}
				}
				return ProbeVerdict{Class: ClassSSTI}
			}}
		}
		return []probePlan{plan("${" + c.Token + "}"), plan("{{" + c.Token + "}}")}
	}
	return nil
}

// runLiveProbe fires live probes against one recorded exchange and returns the
// per-point results. Every send is governed and safety-gated.
func (t *Traffic) runLiveProbe(ctx context.Context, e EvidenceExchange, classes []ProbeClass, allowUnsafe bool, gov Governors) liveExchangeResult {
	out := liveExchangeResult{ID: e.ID, Method: e.Method, URL: e.URL}
	base := evidenceToReplayRequest(e)
	if AssessReplaySafety(base).Blocked() && !allowUnsafe {
		out.Skipped = "safety-blocked (pass allow_unsafe to override for a request you know is side-effect-free)"
		return out
	}
	base.AllowUnsafe = allowUnsafe

	baseGR := t.GovernedReplay(ctx, base, gov, SendOptions{})
	out.Attempts += baseGR.Attempts
	if baseGR.Err != nil || baseGR.Skipped != "" {
		out.Skipped = "baseline send failed"
		if baseGR.Skipped != "" {
			out.Skipped = "baseline send skipped: " + baseGR.Skipped
		}
		return out
	}
	baseline := resultToProbeResponse(baseGR.Result)
	reg := NewCanaryRegistry()

	for _, p := range EnumerateInjectionPoints(base) {
		for _, cl := range classes {
			for _, plan := range plansForClass(cl, reg, e.ID, p.Name) {
				attackReq := p.Apply(base, plan.payload)
				attackReq.AllowUnsafe = allowUnsafe
				gr := t.GovernedReplay(ctx, attackReq, gov, SendOptions{})
				out.Attempts += gr.Attempts
				if gr.Err != nil || gr.Skipped != "" {
					continue
				}
				verdict := plan.eval(baseline, resultToProbeResponse(gr.Result))
				if verdict.Vulnerable {
					out.Hits = append(out.Hits, liveProbeHit{
						Location: p.Location, Name: p.Name, Class: cl, Payload: plan.payload,
						AttackStatus: gr.Result.Status, BaselineStatus: baseGR.Result.Status, Verdict: verdict,
					})
				}
			}
		}
	}
	return out
}
