package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hermite-sec/hermite/db"
)

// Hermite-specific endpoints: multi-user signup and DNS-verified domains.
// These sit alongside the original break-glass setup flow; the first admin is
// still bootstrapped via /api/auth/init, but anyone can now create a
// regular account via /api/auth/signup and claim domains they control.

const (
	// txtRecordName is the DNS TXT record name users publish under their
	// domain to prove ownership. The full record is _hermite.<domain>.
	txtRecordName = "_hermite"
	// txtRecordPrefix is the required prefix of the TXT value.
	txtRecordPrefix = "hermite-verify="
	// txtTokenBytes is the size of the random token in bytes (hex-encoded to 2x).
	txtTokenBytes = 16
	// signupMinPasswordLen is the minimum password length for new signups.
	signupMinPasswordLen = 10
)

// signupReq is the body of POST /api/auth/signup.
type signupReq struct {
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	Password string `json:"password"`
}

// authSignup creates a new local user and immediately issues a session
// token. Passwords are bcrypt-hashed at the same cost as the existing
// change-password flow. The first signup does NOT become admin; the admin
// path is still /api/auth/init with the setup token.
func (s *Server) authSignup(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}

	// Rate-limit signup attempts per IP, same policy as login.
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		writeErr(w, 429, "Too many attempts, try again later")
		return
	}

	var req signupReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)

	if req.Username == "" {
		writeErr(w, 400, "Username is required")
		return
	}
	if !possibleUsername(req.Username) {
		writeErr(w, 400, "Username contains invalid characters")
		return
	}
	if len(req.Password) < signupMinPasswordLen {
		writeErr(w, 400, "Password must be at least 10 characters")
		return
	}
	// Reserve the break-glass name so a regular signup cannot shadow it.
	if strings.EqualFold(req.Username, hermiteUsername) {
		writeErr(w, 409, "Username is reserved")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}

	newUser := db.NewUser{
		Username:     req.Username,
		DisplayName:  req.Username,
		PasswordHash: string(hash),
		Source:       db.UserSourceLocal,
	}
	if req.Email != "" {
		newUser.Email = &req.Email
	}
	u, err := pg.CreateUser(newUser)
	if err != nil {
		switch err {
		case db.ErrUsernameTaken:
			writeErr(w, 409, "This username is already taken")
		case db.ErrUserInvalid:
			writeErr(w, 400, "Invalid user")
		default:
			logSessionStoreError("create user", err)
			writeErr(w, 503, errDataSourceUnavailable)
		}
		return
	}

	// Load the current password version so the issued token is at the right epoch.
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	version := s.pwdVersion.Load()
	tok, err := s.issueSession(r, u, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	s.loginLimit.reset(ip)
	writeJSON(w, 200, map[string]any{"token": tok, "username": u.Username})
}

// ---------- Domain verification ----------

// domainResp is the public representation of a verified_domains row.
type domainResp struct {
	ID         int64      `json:"id"`
	Domain     string     `json:"domain"`
	Status     string     `json:"status"`
	TXTName    string     `json:"txt_name"`  // e.g. "_hermite.example.com"
	TXTValue   string     `json:"txt_value"` // e.g. "hermite-verify=abc..."
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

func toDomainResp(v db.VerifiedDomain) domainResp {
	return domainResp{
		ID:         v.ID,
		Domain:     v.Domain,
		Status:     v.Status,
		TXTName:    txtRecordName + "." + v.Domain,
		TXTValue:   txtRecordPrefix + v.TXTToken,
		VerifiedAt: v.VerifiedAt,
		CreatedAt:  v.CreatedAt,
	}
}

// POST /api/domains — begin a claim on a domain; returns the TXT record the
// user must publish before calling the verify endpoint.
func (s *Server) listOrAddDomains(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.listDomains(w, r)
	case http.MethodPost:
		s.addDomain(w, r)
	default:
		writeErr(w, 405, "method not allowed")
	}
}

func (s *Server) listDomains(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	rows, err := pg.ListVerifiedDomainsForUser(p.UserID)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	out := make([]domainResp, 0, len(rows))
	for _, v := range rows {
		out = append(out, toDomainResp(v))
	}
	writeJSON(w, 200, map[string]any{"domains": out})
}

type addDomainReq struct {
	Domain string `json:"domain"`
}

func (s *Server) addDomain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	var req addDomainReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	domain := db.NormalizeDomain(req.Domain)
	if !db.ValidDomain(domain) {
		writeErr(w, 400, "Invalid domain. Use the apex form like example.com")
		return
	}
	buf := make([]byte, txtTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		writeErr(w, 500, "Could not generate verification token")
		return
	}
	tok := hex.EncodeToString(buf)
	v, err := pg.AddVerifiedDomain(p.UserID, domain, tok)
	if err != nil {
		switch err {
		case db.ErrDomainTaken:
			writeErr(w, 409, "This domain is already claimed")
		case db.ErrDomainInvalid:
			writeErr(w, 400, "Invalid domain")
		default:
			writeErr(w, 503, errDataSourceUnavailable)
		}
		return
	}
	writeJSON(w, 201, toDomainResp(*v))
}

// POST /api/domains/{id}/verify — do the DNS TXT lookup.
func (s *Server) verifyDomain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "Invalid domain id")
		return
	}
	v, err := pg.GetVerifiedDomain(id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if v == nil || v.UserID != p.UserID {
		writeErr(w, 404, "Domain not found")
		return
	}
	if v.Status == "verified" {
		writeJSON(w, 200, toDomainResp(*v))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	res := &net.Resolver{PreferGo: true}
	host := txtRecordName + "." + v.Domain
	records, lookupErr := res.LookupTXT(ctx, host)
	if lookupErr != nil {
		writeErr(w, 400, "Could not read TXT record for "+host+": "+lookupErr.Error())
		return
	}
	want := txtRecordPrefix + v.TXTToken
	found := false
	for _, rec := range records {
		if strings.TrimSpace(rec) == want {
			found = true
			break
		}
	}
	if !found {
		writeErr(w, 400, "TXT record not found or does not match. Expected: "+want)
		return
	}
	ok2, err := pg.MarkDomainVerified(p.UserID, id)
	if err != nil || !ok2 {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	// Re-fetch to get the fresh verified_at.
	v, _ = pg.GetVerifiedDomain(id)
	writeJSON(w, 200, toDomainResp(*v))
}

// DELETE /api/domains/{id} — remove a claim.
func (s *Server) deleteDomain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "Invalid domain id")
		return
	}
	ok2, err := pg.DeleteVerifiedDomain(p.UserID, id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok2 {
		writeErr(w, 404, "Domain not found")
		return
	}
	w.WriteHeader(204)
}
