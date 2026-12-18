package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hermite-sec/hermite/db"
	"github.com/hermite-sec/hermite/traffic"
)

// newVerifyGateServer builds a minimal server backed by a real Postgres and an open
// traffic index, for exercising the Phase-3 replay verification gate.
func newVerifyGateServer(t *testing.T) *Server {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}, traffic: tr, trafficOn: true}}
}

// bindProof inserts a proof traffic-evidence binding carrying sourceTrafficID so
// the finding looks like it has replayable HTTP evidence.
func bindProof(t *testing.T, s *Server, findingID int64, sourceTrafficID string) {
	t.Helper()
	snapID := "snap-" + sourceTrafficID
	if _, err := s.m.pg.Exec(`INSERT INTO traffic_evidence_snapshots
		(id, source_traffic_id, captured_at, url, method, status, req_head, resp_head, req_hash, resp_hash, req_len, resp_len)
		VALUES ($1,$2,0,'http://t/','GET',200,'GET / HTTP/1.1','HTTP/1.1 200 OK','a','b',0,0)
		ON CONFLICT (id) DO NOTHING`, snapID, sourceTrafficID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO finding_traffic_bindings (finding_id, snapshot_id, role, position)
		VALUES ($1,$2,'proof',0) ON CONFLICT DO NOTHING`, findingID, snapID); err != nil {
		t.Fatal(err)
	}
}

func TestReplayVerificationGate(t *testing.T) {
	s := newVerifyGateServer(t)
	ctx := context.Background()

	// Finding WITH replayable HTTP evidence.
	fid, err := s.m.pg.AddFinding(0, 0, "sqli", "SQLi in id param", "high", "sum", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	const srcID = "tx-gate-1"
	bindProof(t, s, fid, srcID)

	// No token → refused.
	if ok, reason := s.replayVerificationGate(ctx, fid, ""); ok {
		t.Error("gate must refuse a finding with HTTP evidence and no token")
	} else if !strings.Contains(reason, "verification required") {
		t.Errorf("unexpected refusal reason: %q", reason)
	}

	// Bogus token → refused.
	if ok, _ := s.replayVerificationGate(ctx, fid, "deadbeefdeadbeefdeadbeefdeadbeef"); ok {
		t.Error("gate must refuse a bogus token")
	}

	// A valid token minted for the finding's evidence request → passes.
	token, err := s.m.Traffic().RecordVerification(srcID, 200, "body")
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := s.replayVerificationGate(ctx, fid, token); !ok {
		t.Errorf("gate must pass with a valid token, got refusal: %q", reason)
	}

	// A token minted for a DIFFERENT request must not clear this finding.
	otherToken, err := s.m.Traffic().RecordVerification("tx-unrelated", 200, "body")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.replayVerificationGate(ctx, fid, otherToken); ok {
		t.Error("gate must refuse a token bound to an unrelated request")
	}

	// Finding with NO replayable evidence → gate inapplicable (passes without token).
	fid2, err := s.m.pg.AddFinding(0, 0, "logic", "Business logic flaw", "medium", "sum", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := s.replayVerificationGate(ctx, fid2, ""); !ok {
		t.Errorf("gate must be inapplicable for a finding without HTTP evidence, got refusal: %q", reason)
	}
}

func TestPatchFindingConfirmGate(t *testing.T) {
	s := newVerifyGateServer(t)

	fid, err := s.m.pg.AddFinding(0, 0, "xss", "Reflected XSS", "medium", "sum", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	bindProof(t, s, fid, "tx-patch-1")

	patch := func(bodyJSON string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("PATCH", fmt.Sprintf("/api/exploration/findings/%d", fid), strings.NewReader(bodyJSON))
		req.SetPathValue("id", fmt.Sprintf("%d", fid))
		s.patchFinding(rec, req)
		return rec
	}

	// Confirm without a token → 422.
	if rec := patch(`{"status":"confirmed"}`); rec.Code != 422 {
		t.Fatalf("confirm without token: got %d, want 422 (%s)", rec.Code, rec.Body.String())
	}

	// Still pending.
	if f, _ := s.m.pg.GetFinding(fid); f == nil || f.Status != db.FindingPending {
		t.Fatalf("finding must remain pending after refused confirm")
	}

	// Confirm WITH a valid token → 200, status confirmed, verified_at stamped.
	token, err := s.m.Traffic().RecordVerification("tx-patch-1", 200, "body")
	if err != nil {
		t.Fatal(err)
	}
	if rec := patch(fmt.Sprintf(`{"status":"confirmed","verification_token":%q}`, token)); rec.Code != 200 {
		t.Fatalf("confirm with token: got %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatal("finding read after confirm")
	}
	if f.Status != db.FindingConfirmed {
		t.Errorf("status = %q, want confirmed", f.Status)
	}
	if f.VerificationToken != token {
		t.Errorf("verification_token = %q, want %q", f.VerificationToken, token)
	}
	if f.VerifiedAt == nil {
		t.Error("verified_at must be stamped after a gated confirm")
	}

	// A finding with no HTTP evidence confirms freely (gate inapplicable).
	fid2, err := s.m.pg.AddFinding(0, 0, "logic", "Logic flaw", "low", "sum", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("PATCH", fmt.Sprintf("/api/exploration/findings/%d", fid2), strings.NewReader(`{"status":"confirmed"}`))
	req.SetPathValue("id", fmt.Sprintf("%d", fid2))
	s.patchFinding(rec, req)
	if rec.Code != 200 {
		t.Fatalf("confirm of evidence-free finding: got %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}
