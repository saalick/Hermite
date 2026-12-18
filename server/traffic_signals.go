package server

import (
	"encoding/json"
	"net/http"
)

// analyzeTrafficSignals answers POST /api/traffic/signals: given recorded
// traffic IDs it returns the passive signals per exchange and any reflected
// request inputs (canary hits) across them, so the traffic and findings pages
// can surface leads. Read-only — it runs the ported rule and canary engines and
// sends nothing.
func (s *Server) analyzeTrafficSignals(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic disabled")
		return
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rep, err := tr.AnalyzeExchanges(r.Context(), body.IDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}
