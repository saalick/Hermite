package db

import "testing"

// Baseline smoke tests (regression net for the feature merge) at the data
// layer. They need Postgres and skip cleanly when none is configured. If one
// breaks, a port has disturbed a core existing flow.

// Task / scan lifecycle: create, read, pause round-trip, delete.
func TestSmokeTaskScanLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	tk, err := d.CreateTask("smoke: scan lifecycle", "verify baseline", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	got, err := d.GetTask(tk.ID)
	if err != nil || got == nil {
		t.Fatalf("get task: %+v err=%v", got, err)
	}
	if got.Paused {
		t.Fatalf("a new task should not be paused")
	}
	if err := d.SetPaused(tk.ID, true); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if again, _ := d.GetTask(tk.ID); again == nil || !again.Paused {
		t.Fatalf("pause did not persist: %+v", again)
	}
	if err := d.DeleteTask(tk.ID); err != nil {
		t.Fatalf("delete task: %v", err)
	}
	if gone, _ := d.GetTask(tk.ID); gone != nil {
		t.Fatalf("task should be deleted, got %+v", gone)
	}
}

// Findings + verification: seed a finding on an exploration node, read it back
// (including the verification-status field), and change its triage status.
func TestSmokeFindingsVerification(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	tk, err := d.CreateTask("smoke: findings verification", "verify baseline", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "smoke", "severity": "low"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatalf("add finding node: %v", err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "smoke finding", "low", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}

	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %+v err=%v", f, err)
	}
	if f.VerificationStatus == "" {
		t.Fatalf("verification status should have a default value, got empty")
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatalf("set finding status: %v", err)
	}
	if updated, _ := d.GetFinding(fid); updated == nil || updated.Status != FindingConfirmed {
		t.Fatalf("finding status not updated: %+v", updated)
	}
}
