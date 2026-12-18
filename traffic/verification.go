package traffic

// Replay verification tokens (Phase 2). A token proves that a governed replay of
// a given request produced a given status + response body prefix. http_replay
// emits one on a successful governed send and persists it in the traffic index;
// Phase 3's finding-triage gate will consume it (validate a finding's evidence
// against a recorded replay). The gate itself is NOT wired here — this only
// mints and persists. The token is a truncated SHA-256 over a per-process secret
// plus the request id, status, and body prefix, so it cannot be forged from the
// public inputs alone.
//
// Modelled on CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/)'s packages/cyberstrike/src/inspection/verification.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go; persisted in the
// traffic SQLite index instead of an in-memory per-session map. Part of Hermite,
// licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"time"
)

// verificationSecret is a per-process secret mixed into every token.
var verificationSecret = func() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}()

const verificationBodyPrefixMax = 256

func makeVerificationToken(requestID string, status int, bodyPrefix string) string {
	h := sha256.Sum256([]byte(verificationSecret + ":" + requestID + ":" + strconv.Itoa(status) + ":" + bodyPrefix))
	return hex.EncodeToString(h[:])[:32]
}

// RecordVerification mints a token for a successful governed send and persists
// it, returning the token. bodyPrefix is capped to the first 256 bytes.
func (t *Traffic) RecordVerification(requestID string, status int, bodyPrefix string) (string, error) {
	if len(bodyPrefix) > verificationBodyPrefixMax {
		bodyPrefix = bodyPrefix[:verificationBodyPrefixMax]
	}
	token := makeVerificationToken(requestID, status, bodyPrefix)
	if t.DB() == nil {
		return token, nil
	}
	_, err := t.DB().Exec(
		`INSERT OR REPLACE INTO replay_verifications(token, request_id, status, body_prefix, created) VALUES(?,?,?,?,?)`,
		token, requestID, status, bodyPrefix, time.Now().Unix(),
	)
	if err != nil {
		return "", err
	}
	return token, nil
}

// VerificationValidation is the outcome of validating a token (Phase 3 use).
type VerificationValidation struct {
	Valid             bool
	ReplayedRequestID string
	Reason            string
}

// ValidateVerification reports whether token exists and was produced from one of
// evidenceRequestIDs. Not yet wired to the finding gate — provided for Phase 3.
func (t *Traffic) ValidateVerification(token string, evidenceRequestIDs []string) (VerificationValidation, error) {
	if t.DB() == nil {
		return VerificationValidation{Reason: "no replay records available"}, nil
	}
	var reqID string
	var status int
	err := t.DB().QueryRow(`SELECT request_id, status FROM replay_verifications WHERE token = ?`, token).Scan(&reqID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return VerificationValidation{Reason: "token not found — run http_replay first to get a valid token"}, nil
	}
	if err != nil {
		return VerificationValidation{}, err
	}
	for _, id := range evidenceRequestIDs {
		if id == reqID {
			return VerificationValidation{Valid: true, ReplayedRequestID: reqID}, nil
		}
	}
	return VerificationValidation{ReplayedRequestID: reqID, Reason: "token was produced from a request not in this finding's evidence"}, nil
}
