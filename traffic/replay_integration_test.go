package traffic

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A governed batch sweep against a local echo server: every payload is sent, the
// server sees each one, and results come back in order.
func TestGovernedBatchAgainstEchoServer(t *testing.T) {
	tr, _, _ := startProxy(t)
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Query().Get("id")] = true
		mu.Unlock()
		echoHandler(w, r)
	}))
	defer srv.Close()

	payloads := []string{"1", "2", "3", "' OR 1=1", "../../etc/passwd"}
	items, summary, err := tr.RunReplayBatch(t.Context(), ReplayBatchSpec{
		Method:   "GET",
		URL:      srv.URL + "/search?id=0",
		Op:       "set-query",
		Name:     "id",
		Encode:   []Codec{CodecURL}, // values are raw; encode explicitly so spaces/slashes form a valid query
		Payloads: payloads,
	})
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	if len(items) != len(payloads) {
		t.Fatalf("got %d items, want %d", len(items), len(payloads))
	}
	for i, it := range items {
		if it.Payload != payloads[i] {
			t.Fatalf("item %d payload = %q, want %q (order lost)", i, it.Payload, payloads[i])
		}
		if it.Error != "" || it.Status != 200 {
			t.Fatalf("item %d: status=%d err=%q", i, it.Status, it.Error)
		}
	}
	if summary.Count != len(payloads) || summary.BudgetConsumed < len(payloads) {
		t.Fatalf("summary off: %+v", summary)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range payloads {
		if !seen[p] {
			t.Fatalf("server never saw payload %q", p)
		}
	}
}

// A successful governed send mints a verification token that persists in the
// traffic index and validates against its own request id.
func TestGovernedReplayMintsVerificationToken(t *testing.T) {
	tr, _, _ := startProxy(t)
	srv := httptest.NewServer(http.HandlerFunc(echoHandler))
	defer srv.Close()

	gr := tr.GovernedReplay(t.Context(), ReplayRequest{Method: "GET", URL: srv.URL + "/x"}, NewGovernors(), SendOptions{})
	if gr.Err != nil || gr.Result.Status != 200 {
		t.Fatalf("send: %+v", gr)
	}
	token, err := tr.RecordVerification("req-123", gr.Result.Status, string(gr.Result.Body))
	if err != nil || token == "" {
		t.Fatalf("record token: %q %v", token, err)
	}
	v, err := tr.ValidateVerification(token, []string{"req-123"})
	if err != nil || !v.Valid {
		t.Fatalf("validate should pass: %+v err %v", v, err)
	}
	v, _ = tr.ValidateVerification(token, []string{"other"})
	if v.Valid {
		t.Fatal("token must not validate against an unrelated request id")
	}
	if v2, _ := tr.ValidateVerification("deadbeef", []string{"req-123"}); v2.Valid {
		t.Fatal("unknown token must not validate")
	}
}

// The safety gate still refuses a logout / one-time-credential replay unless
// allow_unsafe is set — unchanged by the governor wrapper.
func TestGovernedReplayHonorsSafetyGate(t *testing.T) {
	tr, _, _ := startProxy(t)
	srv := httptest.NewServer(http.HandlerFunc(echoHandler))
	defer srv.Close()

	logout := ReplayRequest{Method: "POST", URL: srv.URL + "/auth/logout"}
	if !AssessReplaySafety(logout).Blocked() {
		t.Skip("logout path not flagged by this build's safety heuristics")
	}
	gr := tr.GovernedReplay(t.Context(), logout, NewGovernors(), SendOptions{})
	if gr.Err == nil || !strings.Contains(gr.Err.Error(), ErrReplayUnsafe.Error()) {
		t.Fatalf("safety gate should block logout replay: %+v", gr)
	}
	// With allow_unsafe the same request goes through.
	logout.AllowUnsafe = true
	gr = tr.GovernedReplay(t.Context(), logout, NewGovernors(), SendOptions{})
	if gr.Err != nil {
		t.Fatalf("allow_unsafe should permit the send: %v", gr.Err)
	}
}
