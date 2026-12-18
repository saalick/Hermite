package server

import (
	"net/http"
	"os"
	"strings"
)

// DefaultSourceURL is where Hermite's corresponding source lives. AGPL-3.0
// section 13 requires a network-deployed copy to offer its source to users;
// GET /api/source and the web UI "Source" link provide that offer. Override the
// repository link with HERMITE_SOURCE_URL (e.g. for a fork).
const DefaultSourceURL = "https://github.com/hermite-sec/hermite"

func sourceURL() string {
	if v := strings.TrimSpace(os.Getenv("HERMITE_SOURCE_URL")); v != "" {
		return v
	}
	return DefaultSourceURL
}

// source answers GET /api/source: a public, unauthenticated offer of the
// corresponding source for the running version, as AGPL-3.0 section 13 requires.
// It intentionally returns the version and commit to anonymous callers so the
// offer names the exact running build.
func (s *Server) source(w http.ResponseWriter, _ *http.Request) {
	bi := currentBuildInfo(BuildVersion, BuildCommit)
	writeJSON(w, http.StatusOK, map[string]any{
		"name":       "Hermite",
		"license":    "AGPL-3.0-only",
		"repository": sourceURL(),
		"version":    bi.Version,
		"commit":     bi.Commit,
	})
}
