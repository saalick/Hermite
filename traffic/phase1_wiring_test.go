package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func findTrafficTool(tr *Traffic, name string) actool.CoreTool {
	for _, c := range tr.Tools() {
		if c.Name() == name {
			return c
		}
	}
	return nil
}

// TestPhase1ToolsRegisteredReadOnly checks the two newly wired tools are in the
// catalog and declare themselves read-only (the agent-side contract).
func TestPhase1ToolsRegisteredReadOnly(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, name := range []string{"traffic_canary", "traffic_inject_probe"} {
		tool := findTrafficTool(tr, name)
		if tool == nil {
			t.Fatalf("%s missing from Traffic.Tools()", name)
		}
		if !tool.IsReadOnly(nil) {
			t.Fatalf("%s must be read-only", name)
		}
	}
}

// TestCanaryTrackSecondOrder exercises the Track -> Scan path the canary tool
// relies on: a value is first-order in its own request's response and
// second-order in a different request's response.
func TestCanaryTrackSecondOrder(t *testing.T) {
	reg := NewCanaryRegistry()
	if reg.Track("short", "reqA", "f") != nil {
		t.Fatal("values under minTrackLen must be ignored")
	}
	if reg.Track("longenoughvalue", "reqA", "query:x") == nil {
		t.Fatal("expected a tracked canary")
	}
	same := reg.Scan("reqA", []byte("...longenoughvalue..."))
	if len(same) != 1 || same[0].SecondOrder {
		t.Fatalf("same-request hit must not be second-order: %+v", same)
	}
	other := reg.Scan("reqB", []byte("x longenoughvalue y"))
	if len(other) != 1 || !other[0].SecondOrder {
		t.Fatalf("different-request hit must be second-order: %+v", other)
	}
}

// TestCanaryToolDetectsReflections drives traffic_canary end to end over two
// recorded exchanges: a value submitted in the first is reflected in a later,
// different exchange's response (a stored / second-order lead), without echoing
// the value verbatim and without creating traffic.
func TestCanaryToolDetectsReflections(t *testing.T) {
	tr, _ := openTraffic(t)
	const stored = "CANARYVALUE123456" // len >= minTrackLen, uncommon
	a := recordIdentityFixture(t, tr, ExternalExchange{
		Method:         "POST",
		URL:            "https://app.example/profile",
		RequestHeaders: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		RequestBody:    "bio=" + stored,
		ResponseBody:   "{}",
	})
	b := recordIdentityFixture(t, tr, ExternalExchange{
		URL:             "https://app.example/admin",
		ResponseHeaders: map[string]string{"content-type": "text/html"},
		ResponseBody:    "<div>" + stored + "</div>",
	})
	tool := findTrafficTool(tr, "traffic_canary")
	if tool == nil {
		t.Fatal("traffic_canary missing")
	}
	before, _ := tr.Count()
	res, err := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"ids":[%q,%q]}`, a, b)), nil)
	if err != nil || res.IsError {
		t.Fatalf("canary tool failed: res=%v err=%v", res, err)
	}
	out := res.Flatten()
	if !strings.Contains(out, `"second_order":true`) {
		t.Fatalf("expected a second-order hit, got: %s", out)
	}
	if strings.Contains(out, stored) {
		t.Fatalf("canary output leaked the reflected value verbatim: %s", out)
	}
	if after, _ := tr.Count(); before != after {
		t.Fatalf("canary tool created traffic (%d -> %d)", before, after)
	}
}

// TestInjectProbeToolDryRun drives traffic_inject_probe and asserts it reports a
// dry-run plan (points + payloads + replay-safety), honours the classes filter,
// sends nothing, and creates no traffic.
func TestInjectProbeToolDryRun(t *testing.T) {
	tr, _ := openTraffic(t)
	id := recordIdentityFixture(t, tr, ExternalExchange{
		Method: "GET",
		URL:    "https://app.example/api/items/12345?q=test",
	})
	tool := findTrafficTool(tr, "traffic_inject_probe")
	if tool == nil {
		t.Fatal("traffic_inject_probe missing")
	}
	before, _ := tr.Count()
	res, err := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"ids":[%q],"classes":["sqli","xss"]}`, id)), nil)
	if err != nil || res.IsError {
		t.Fatalf("inject_probe tool failed: res=%v err=%v", res, err)
	}
	out := res.Flatten()
	for _, want := range []string{`"mode":"dry-run"`, "No requests were sent", `"class":"sqli"`, `"class":"xss"`, "replay_safety"} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry-run output missing %q: %s", want, out)
		}
	}
	if strings.Contains(out, `"class":"lfi"`) {
		t.Fatalf("classes filter not applied (lfi present): %s", out)
	}
	if after, _ := tr.Count(); before != after {
		t.Fatalf("inject_probe created traffic (%d -> %d)", before, after)
	}
}

// TestDryRunProbeBatteryCoversAllClasses guards the invariant: the tool defaults
// to dry-run and every probe class has at least one preview payload.
func TestDryRunProbeBatteryCoversAllClasses(t *testing.T) {
	if !injectProbeDryRunDefault {
		t.Fatal("injectProbeDryRunDefault must be true (dry-run is the default; live is opt-in)")
	}
	for _, cl := range dryRunProbeOrder {
		if len(dryRunProbePayloads[cl]) == 0 {
			t.Fatalf("no dry-run payloads for class %s", cl)
		}
	}
}
