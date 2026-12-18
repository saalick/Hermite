package traffic

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Baseline smoke test (regression net for the feature merge): traffic store
// + recording proxy + request replay + replay-safety guard. If this breaks, a
// port has disturbed the capture/replay path. Runs without Postgres (SQLite +
// httptest). Uses the in-package startProxy/echoHandler helpers.
func TestSmokeTrafficCaptureReplay(t *testing.T) {
	tr, _, _ := startProxy(t)

	srv := httptest.NewServer(http.HandlerFunc(echoHandler))
	t.Cleanup(srv.Close)

	// A safe GET replays, returns the upstream response, and is recorded.
	res, err := tr.Replay(t.Context(), ReplayRequest{Method: "GET", URL: srv.URL + "/health"})
	if err != nil {
		t.Fatalf("replay safe GET: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("replay status = %d, want 200", res.Status)
	}
	if res.Safety.Blocked() {
		t.Fatalf("safe GET must not be blocked by the safety guard: %+v", res.Safety)
	}

	// The replay-safety guard refuses a session-ending request unless AllowUnsafe.
	if _, err := tr.Replay(t.Context(), ReplayRequest{Method: "POST", URL: srv.URL + "/logout"}); !errors.Is(err, ErrReplayUnsafe) {
		t.Fatalf("logout replay should be blocked by the safety guard, got err=%v", err)
	}
}
