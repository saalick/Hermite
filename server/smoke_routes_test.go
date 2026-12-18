package server

import (
	"testing"

	"github.com/hermite-sec/hermite/server/perm"
)

// Baseline smoke test (regression net for the feature merge) for the core
// /api/* surface: the route table builds, the critical feature routes are
// registered, and health/ready stay public. Needs no database. A port that
// drops or misregisters a core route trips this.
func TestSmokeAPIRouteSurface(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()

	if len(mux.perms) < 250 {
		t.Fatalf("only %d routes recorded; the route table looks incomplete", len(mux.perms))
	}

	// Critical feature routes must exist with the expected permission tier.
	want := map[string]perm.Perm{
		"GET /api/health":               perm.Public,
		"GET /api/ready":                perm.Public,
		"GET /api/tasks":                perm.Authenticated,
		"GET /api/exploration/findings": perm.Authenticated,
		"POST /api/traffic/replay":      perm.Authenticated,
	}
	for pattern, tier := range want {
		got, ok := mux.perms[pattern]
		if !ok {
			t.Errorf("core route missing: %q", pattern)
			continue
		}
		if got != tier {
			t.Errorf("%q permission = %v, want %v", pattern, got, tier)
		}
	}
}
