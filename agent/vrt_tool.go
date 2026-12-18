// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/tool/vrt-check.ts (update_vrt_check)
// and packages/cyberstrike/src/tool/vuln-scope.ts. Modified by the Hermite
// project, 2026-12-19: ported to Go; CyberStrike records VRT checks against intel
// entries for coverage, Hermite attaches a canonical VRT class to a finding and
// enforces the same capability-agnostic lane discipline. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/hermite-sec/hermite/report"
)

// deriveVRTClass picks a canonical VRT class for a finding at creation time:
// the declared vulnerability class first, then the title. "" when neither
// classifies — the finding is stored unclassified and shown as such.
func deriveVRTClass(vulnClass, name string) string {
	if c := report.NormalizeVRTClass(vulnClass); c != "" {
		return c
	}
	return report.NormalizeVRTClass(name)
}

// vrtCheck is the vrt_check tool: it classifies a finding's vulnerability into a
// canonical VRT class and persists it, under the same lane discipline as
// report_finding — a wstg-<class> specialist may only classify findings in its
// own class. Non-specialist agents are unrestricted.
func (t *ToolSet) vrtCheck() actool.CoreTool {
	return writeTool("vrt_check",
		"Attach a canonical VRT (Vulnerability Rating Taxonomy) class to a registered finding after testing it. "+
			"Pass the standalone finding_id (from report_finding's JSON, not the node id) and the vulnerability "+
			"category you tested (for example \"SQLi\", \"IDOR\", \"Reflected XSS\", \"CORS\"); it is normalized to a "+
			"stable VRT class and stored on the finding. Optionally pass the claimed severity to get the realistic "+
			"severity ceiling for that class. A specialist tester may only classify findings in its own lane.",
		obj(map[string]any{
			"finding_id":   idp("standalone finding id (the finding_id in report_finding's JSON result, not the node id)"),
			"vrt_category": str("vulnerability category tested, e.g. SQLi / IDOR / Reflected XSS / SSRF / CORS"),
			"severity":     str("optional: the severity you would claim (critical|high|medium|low|info) — returns the class ceiling"),
		}, "finding_id", "vrt_category"),
		t.vrtCheckRun)
}

func (t *ToolSet) vrtCheckRun(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		FindingID   int64  `json:"finding_id"`
		VRTCategory string `json:"vrt_category"`
		Severity    string `json:"severity"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	if a.FindingID <= 0 {
		return actool.Errorf("finding_id must be a positive standalone finding id"), nil
	}
	category := strings.TrimSpace(a.VRTCategory)
	if category == "" {
		return actool.Errorf("vrt_category must not be empty"), nil
	}

	// Lane discipline: reject an off-lane classification (not written) with a
	// hand-off hint. Non-specialist agents never trip this.
	if v := report.VRTScopeViolation(t.worker, category); v != nil {
		return actool.Text(report.OffLaneMessage(v.Class, v.Allowed, category)), nil
	}

	cls := report.NormalizeVRTClass(category)
	if cls == "" {
		return actool.Errorf(fmt.Sprintf("unrecognized VRT category %q. Known classes: %s", category, strings.Join(report.VRTClasses(), ", "))), nil
	}

	classifier, ok := t.findingRecorder.(VRTClassifier)
	if !ok || t.findingRecorder == nil {
		return actool.Errorf("vrt_check is unavailable: the host did not wire a VRT-capable finding recorder"), nil
	}
	if err := classifier.SetFindingVRTClass(ctx, a.FindingID, cls); err != nil {
		return actool.Errorf("could not set VRT class: " + err.Error()), nil
	}

	out := map[string]any{"finding_id": a.FindingID, "vrt_class": cls}
	if sev := strings.TrimSpace(strings.ToLower(a.Severity)); sev != "" {
		sc := report.CapSeverity(category, sev)
		out["severity"] = sc.Severity
		out["severity_capped"] = sc.Capped
		if sc.Capped {
			out["severity_cap_reason"] = sc.Reason
			out["claimed_severity"] = sc.Original
		}
	}
	return jsonResult(out)
}
