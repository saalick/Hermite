package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/hermite-sec/hermite/db"
	"github.com/hermite-sec/hermite/server/perm"
)

// principalFixture is a server with two users, HERMITE and alice, on the
// in-memory store or on PostgreSQL, and the store changes the table tests
// need.
type principalFixture struct {
	s              *Server
	hermite, alice *db.User
	expireRow      func(t *testing.T, jti string)
	disable        func(t *testing.T, u *db.User)
	breakStore     func(t *testing.T) (restore func())
}

func memPrincipalFixture(t *testing.T) *principalFixture {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	s.applyPasswordVersion(3)
	f := &principalFixture{s: s, hermite: hermiteUser(t, s), alice: store.addUser(t, "alice", "")}
	s.sessCache.setLegacyUser(f.hermite, false)
	f.expireRow = func(t *testing.T, jti string) {
		store.mu.Lock()
		defer store.mu.Unlock()
		store.rows[jti].ExpiresAt = time.Now().Add(-time.Second)
	}
	f.disable = func(t *testing.T, u *db.User) { store.setDisabled(u.Username, true) }
	f.breakStore = func(t *testing.T) func() {
		store.mu.Lock()
		defer store.mu.Unlock()
		store.err = errors.New("db down")
		return func() {
			store.mu.Lock()
			defer store.mu.Unlock()
			store.err = nil
		}
	}
	return f
}

func pgPrincipalFixture(t *testing.T) *principalFixture {
	s, _ := sessionTestServer(t)
	pg := s.m.pg
	alice, err := pg.CreateUser(db.NewUser{Username: fmt.Sprintf("alice-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, alice.ID) })
	// The startup read of the password state, which also records the HERMITE
	// user that tokens from before session rows act for.
	s.loadPasswordVersion()
	f := &principalFixture{s: s, hermite: hermiteUser(t, s), alice: alice}
	f.expireRow = func(t *testing.T, jti string) {
		if _, err := pg.Exec(`UPDATE user_sessions SET expires_at=now()-interval '1 second' WHERE id=$1`, jti); err != nil {
			t.Fatal(err)
		}
	}
	f.disable = func(t *testing.T, u *db.User) {
		if _, err := pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	// A closed pool: every session read fails with a real driver error.
	f.breakStore = func(t *testing.T) func() {
		closed, err := db.Open(strings.TrimSpace(os.Getenv("HERMITE_PG_DSN")))
		if err != nil {
			t.Fatal(err)
		}
		_ = closed.Close()
		s.sessions = closed
		return func() { s.sessions = nil }
	}
	return f
}

// session creates a session row for u (expiring at rowExp) and returns its id.
func (f *principalFixture) session(t *testing.T, u *db.User, rowExp time.Time) string {
	t.Helper()
	jti, err := newSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.sessionStore().CreateSession(jti, u.ID, rowExp, "", ""); err != nil {
		t.Fatal(err)
	}
	return jti
}

// signed signs claims with key, HS256.
func signed(t *testing.T, key []byte, c sessionClaims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// claimsFor returns session claims as issueSession signs them.
func claimsFor(sub, jti string, pwd int64, iat, exp time.Time) sessionClaims {
	return sessionClaims{Pwd: pwd, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: sub, ID: jti,
		IssuedAt: jwt.NewNumericDate(iat), ExpiresAt: jwt.NewNumericDate(exp),
	}}
}

// getMe runs GET /api/me through the production handler with the given
// Authorization header ("" sends none).
func getMe(s *Server, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/api/me", nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// meBody decodes a GET /api/me answer and checks that it has exactly the
// public fields.
func meBody(t *testing.T, w *httptest.ResponseRecorder) meResponse {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	var keys []string
	for k := range raw {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"auth_method", "expires_at", "id", "issued_at", "username"}; !slices.Equal(keys, want) {
		t.Errorf("fields = %v, want %v", keys, want)
	}
	var out meResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every way a token can be wrong gets 401 from GET /api/me, a store error
// gets 503, and a good token gets its own user, on the in-memory store and
// on PostgreSQL.
func TestPrincipalTokenTable(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) *principalFixture{"memory": memPrincipalFixture, "postgres": pgPrincipalFixture} {
		t.Run(name, func(t *testing.T) { runPrincipalTable(t, mk(t)) })
	}
}

func runPrincipalTable(t *testing.T, f *principalFixture) {
	s, key := f.s, f.s.jwtKey
	v := s.pwdVersion.Load()
	now := time.Now().Truncate(time.Second)
	later := now.Add(time.Hour)
	valid := func(u *db.User) string {
		return signed(t, key, claimsFor(u.Username, f.session(t, u, later), v, now, later))
	}
	hermiteTok, aliceTok := valid(f.hermite), valid(f.alice)
	legacyIat := legacyIssuedBefore.Add(-time.Minute)
	legacy := signed(t, key, claimsFor(hermiteUsername, "", v, legacyIat, legacyIat.Add(jwtTTL)))

	revoked := valid(f.hermite)
	parsed, _ := parseSessionJWT(revoked, key)
	if _, err := s.sessionStore().RevokeSession(parsed.ID); err != nil {
		t.Fatal(err)
	}
	expiredRow := f.session(t, f.hermite, later)
	f.expireRow(t, expiredRow)
	hermiteRow, aliceRow := f.session(t, f.hermite, later), f.session(t, f.alice, later)
	noIat := claimsFor(hermiteUsername, f.session(t, f.hermite, later), v, now, later)
	noIat.IssuedAt = nil
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claimsFor(hermiteUsername, hermiteRow, v, now, later)).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}

	unauthorized := []struct{ name, header string }{
		{"no header", ""},
		{"empty bearer", "Bearer "},
		{"basic scheme", "Basic " + hermiteTok},
		{"bearer without space", "Bearer" + hermiteTok},
		{"not a JWT", "Bearer not-a-token"},
		{"three garbage parts", "Bearer a.b.c"},
		{"cut signature", "Bearer " + hermiteTok[:len(hermiteTok)-4]},
		{"other key", "Bearer " + signed(t, []byte("another-key-another-key-another-k"), claimsFor(hermiteUsername, hermiteRow, v, now, later))},
		{"alg none", "Bearer " + none},
		{"token expired, row active", "Bearer " + signed(t, key, claimsFor(hermiteUsername, hermiteRow, v, now.Add(-2*time.Hour), now.Add(-time.Hour)))},
		{"row expired, token not", "Bearer " + signed(t, key, claimsFor(hermiteUsername, expiredRow, v, now, later))},
		{"revoked", "Bearer " + revoked},
		{"no row", "Bearer " + signed(t, key, claimsFor(hermiteUsername, "no-such-session", v, now, later))},
		{"HERMITE name on alice's row", "Bearer " + signed(t, key, claimsFor(hermiteUsername, aliceRow, v, now, later))},
		{"alice's name on HERMITE's row", "Bearer " + signed(t, key, claimsFor(f.alice.Username, hermiteRow, v, now, later))},
		{"name in other letter case", "Bearer " + signed(t, key, claimsFor(strings.ToLower(hermiteUsername), hermiteRow, v, now, later))},
		{"old password version", "Bearer " + signed(t, key, claimsFor(hermiteUsername, hermiteRow, v+1, now, later))},
		{"no iat", "Bearer " + signed(t, key, noIat)},
		{"legacy shape for alice", "Bearer " + signed(t, key, claimsFor(f.alice.Username, "", v, legacyIat, legacyIat.Add(jwtTTL)))},
	}
	for _, c := range unauthorized {
		if w := getMe(s, c.header); w.Code != 401 {
			t.Errorf("%s: status %d body=%s, want 401", c.name, w.Code, w.Body.String())
		}
	}

	for _, c := range []struct {
		name, tok string
		user      *db.User
		method    AuthMethod
	}{
		{"HERMITE", hermiteTok, f.hermite, AuthPassword},
		{"alice", aliceTok, f.alice, AuthPassword},
		{"legacy token", legacy, f.hermite, AuthLegacyToken},
	} {
		w := getMe(s, "Bearer "+c.tok)
		if w.Code != 200 {
			t.Errorf("%s: status %d body=%s, want 200", c.name, w.Code, w.Body.String())
			continue
		}
		got := meBody(t, w)
		claims, _ := parseSessionJWT(c.tok, key)
		if got.ID != c.user.ID || got.Username != c.user.Username || got.AuthMethod != c.method ||
			!got.IssuedAt.Equal(claims.IssuedAt.Time) || !got.ExpiresAt.Equal(claims.ExpiresAt.Time) {
			t.Errorf("%s: /api/me = %+v, want user %d %q, %s, iat %v, exp %v", c.name, got, c.user.ID, c.user.Username, c.method, claims.IssuedAt, claims.ExpiresAt)
		}
		if claims.ID != "" && strings.Contains(w.Body.String(), claims.ID) || strings.Contains(w.Body.String(), c.tok) {
			t.Errorf("%s: /api/me body carries the session id or the token: %s", c.name, w.Body.String())
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", c.name, cc)
		}
	}

	// auth.legacy_tokens_refused read with the password state refuses the
	// legacy token while HERMITE is enabled; a token with a row still works.
	s.sessCache.setLegacyUser(f.hermite, true)
	if w := getMe(s, "Bearer "+legacy); w.Code != 401 {
		t.Errorf("legacy token after refusal: status %d, want 401", w.Code)
	}
	if w := getMe(s, "Bearer "+hermiteTok); w.Code != 200 {
		t.Errorf("session token after legacy refusal: status %d, want 200", w.Code)
	}
	s.sessCache.setLegacyUser(f.hermite, false)

	// A disabled user's session is refused once the cache is dropped, as
	// code that disables users must do (sessionRecheck).
	f.disable(t, f.alice)
	s.sessCache.revokedAll()
	if w := getMe(s, "Bearer "+aliceTok); w.Code != 401 {
		t.Errorf("disabled user: status %d, want 401", w.Code)
	}

	// The store fails: 503, never 401, so the console stays signed in.
	s.sessCache.revokedAll()
	restore := f.breakStore(t)
	if w := getMe(s, "Bearer "+hermiteTok); w.Code != 503 {
		t.Errorf("store error: status %d body=%s, want 503", w.Code, w.Body.String())
	}
	restore()
	if w := getMe(s, "Bearer "+hermiteTok); w.Code != 200 {
		t.Errorf("store back: status %d, want 200", w.Code)
	}
}

// No header, cookie, query parameter or body field sets or changes the
// principal: it comes from the bearer token only.
func TestPrincipalNotSetByRequest(t *testing.T) {
	f := memPrincipalFixture(t)
	s := f.s
	aliceTok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.alice, 3)
	if err != nil {
		t.Fatal(err)
	}
	hermiteTok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.hermite, 3)
	if err != nil {
		t.Fatal(err)
	}
	var approver string
	var principal Principal
	mux := newAPIMux()
	s.handle(mux, "GET /api/me", perm.Authenticated, s.me)
	s.handle(mux, "POST /api/decide", perm.Authenticated, func(w http.ResponseWriter, r *http.Request) {
		approver = s.approver(r)
		principal, _ = requestPrincipal(r)
		w.WriteHeader(204)
	})
	h := s.handlerFor(mux)
	spoof := func(r *http.Request) {
		for _, name := range []string{"X-User", "X-Username", "X-User-Id", "X-Forwarded-User", "X-Remote-User",
			"Remote-User", "X-Auth-Request-User", "X-Auth-Request-Email", "X-Principal", "X-Webauth-User", "X-Forwarded-Email"} {
			r.Header.Set(name, hermiteUsername)
		}
		r.AddCookie(&http.Cookie{Name: "hermite_token", Value: hermiteTok})
		r.Header.Set("Content-Type", "application/json")
	}
	body := `{"id":1,"user_id":1,"username":"HERMITE","approver":"HERMITE","principal":{"UserID":1,"Username":"HERMITE"}}`
	query := "?token=" + hermiteTok + "&access_token=" + hermiteTok + "&username=HERMITE&user_id=1"

	for _, bearer := range []string{"", aliceTok} {
		r := httptest.NewRequest("GET", "/api/me"+query, strings.NewReader(body))
		spoof(r)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		switch {
		case bearer == "" && w.Code != 401:
			t.Errorf("no bearer, spoofed identity: GET /api/me status %d, want 401", w.Code)
		case bearer != "" && (w.Code != 200 || meBody(t, w).ID != f.alice.ID):
			t.Errorf("alice's bearer, spoofed identity: GET /api/me status %d body=%s, want alice", w.Code, w.Body.String())
		}

		approver, principal = "", Principal{}
		r = httptest.NewRequest("POST", "/api/decide"+query, strings.NewReader(body))
		spoof(r)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		switch {
		case bearer == "" && (w.Code != 401 || approver != ""):
			t.Errorf("no bearer, spoofed identity: decide status %d approver %q, want 401 and none", w.Code, approver)
		case bearer != "" && (w.Code != 204 || approver != f.alice.Username || principal.UserID != f.alice.ID):
			t.Errorf("alice's bearer, spoofed identity: decide status %d approver %q user %d, want alice", w.Code, approver, principal.UserID)
		}
	}

	// A handler called outside the chain finds no principal, whatever the
	// request carries; streams then refuse to start.
	r := requestWithToken("GET", "/api/logs/stream", aliceTok)
	spoof(r)
	if _, ok := requestPrincipal(r); ok {
		t.Error("a request that passed no session check has a principal")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second) // ends a stream that did start
	defer cancel()
	w := httptest.NewRecorder()
	s.streamLogs(w, r.WithContext(ctx))
	if w.Code != 401 {
		t.Errorf("stream outside requireAuth: status %d, want 401", w.Code)
	}
}

// Concurrent requests of two users each get their own principal: the
// session cache is keyed by session and user, and nothing is shared between
// requests.
func TestPrincipalPerRequestConcurrent(t *testing.T) {
	f := memPrincipalFixture(t)
	s := f.s
	h := s.Handler()
	toks := map[int64]string{}
	for _, u := range []*db.User{f.hermite, f.alice} {
		tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), u, 3)
		if err != nil {
			t.Fatal(err)
		}
		toks[u.ID] = tok
	}
	var wg sync.WaitGroup
	for i := range 200 {
		id := []int64{f.hermite.ID, f.alice.ID}[i%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%50 == 0 {
				s.sessCache.revokedAll() // forces fresh reads in between
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, requestWithToken("GET", "/api/me", toks[id]))
			var got meResponse
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.ID != id {
				t.Errorf("request %d: status %d body=%s, want user %d", i, w.Code, w.Body.String(), id)
			}
		}()
	}
	wg.Wait()
}

// requirePerm does not check the session a second time. Before, a store
// error on that second read answered 401 and signed the console out although
// requireAuth had let the request in. Here the first read succeeds, a
// revocation of another session in this process keeps it out of the cache,
// and every later store read fails.
func TestRequirePermDoesNotCheckAgain(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), hermiteUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	var who string
	s.handle(mux, "GET /api/tasks", perm.Authenticated, func(w http.ResponseWriter, r *http.Request) {
		who = s.approver(r)
		w.WriteHeader(204)
	})
	h := s.handlerFor(mux)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, requestWithToken("GET", "/api/tasks", tok)) // touches the row
	if w.Code != 204 {
		t.Fatalf("first request: status %d", w.Code)
	}
	expireCacheEntries(s)
	store.onGet = func(string) {
		s.sessCache.revoked("another-session")
		store.mu.Lock()
		store.err = errors.New("db down")
		store.mu.Unlock()
	}
	gets, _ := store.counts()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, requestWithToken("GET", "/api/tasks", tok))
	after, _ := store.counts()
	if w.Code != 204 || who != hermiteUsername || after-gets != 1 {
		t.Errorf("status %d approver %q session reads %d, want 204, %q and 1", w.Code, who, after-gets, hermiteUsername)
	}
	// The next request reads the row again and gets 503, not 401.
	store.onGet = nil
	w = httptest.NewRecorder()
	h.ServeHTTP(w, requestWithToken("GET", "/api/tasks", tok))
	if w.Code != 503 {
		t.Errorf("store error: status %d, want 503", w.Code)
	}
}

// An authenticated route whose pattern also matches a path requireAuth
// exempts (/api/auth/...) gets its principal from requirePerm, with the same
// 401 and 503 answers.
func TestRequirePermResolvesExemptPath(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), hermiteUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	var p Principal
	s.handle(mux, "GET /api/{kind}/items", perm.Authenticated, func(w http.ResponseWriter, r *http.Request) {
		p, _ = requestPrincipal(r)
		w.WriteHeader(204)
	})
	h := s.handlerFor(mux)
	status := func(tok string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/auth/items", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := status(""); got != 401 {
		t.Errorf("no token: status %d, want 401", got)
	}
	if got := status("not-a-token"); got != 401 {
		t.Errorf("bad token: status %d, want 401", got)
	}
	if got := status(tok); got != 204 || p.UserID != 1 || p.Username != hermiteUsername {
		t.Errorf("good token: status %d principal %+v, want 204 and HERMITE", got, p)
	}
	s.sessCache.revokedAll()
	store.err = errors.New("db down")
	if got := status(tok); got != 503 {
		t.Errorf("store error: status %d, want 503", got)
	}
}

// change-password changes only the principal's own row. A session check is
// trusted from the cache for up to sessionRecheck; a row that takes the user
// name in that time is left alone, even with its own current password.
func TestChangePasswordNeedsPrincipalUser(t *testing.T) {
	s, _ := sessionTestServer(t)
	pg := s.m.pg
	hash := func(pw string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		return string(h)
	}
	name := fmt.Sprintf("carol-%d", time.Now().UnixNano())
	first, err := pg.CreateUser(db.NewUser{Username: name, PasswordHash: hash("carol-pass-1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, first.ID) })
	tok := tokenOf(t, loginAs(s, name, "carol-pass-1"))
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("carol's session: status %d", got)
	}
	// Keep the check trusted, as within sessionRecheck.
	s.sessCache.mu.Lock()
	for id, e := range s.sessCache.entries {
		e.activeUntil = time.Now().Add(time.Hour)
		s.sessCache.entries[id] = e
	}
	s.sessCache.mu.Unlock()
	if _, err := pg.Exec(`UPDATE users SET username=$2 WHERE id=$1`, first.ID, name+"-old"); err != nil {
		t.Fatal(err)
	}
	second, err := pg.CreateUser(db.NewUser{Username: name, PasswordHash: hash("second-pass-1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, second.ID) })

	r := requestWithToken("POST", "/api/auth/change-password", tok)
	r.Body = io.NopCloser(strings.NewReader(`{"old_password":"second-pass-1","new_password":"changed-pass-9"}`))
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	if w.Code != 401 {
		t.Errorf("change-password for a row that took the name: status %d body=%s, want 401", w.Code, w.Body.String())
	}
	if u, err := pg.GetUserByID(second.ID); err != nil || u == nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("second-pass-1")) != nil {
		t.Errorf("the other row's password changed (%v)", err)
	}
}

// The side-question and browser streams start only with the principal
// requireAuth resolved; called directly they answer 401 whatever the request
// carries.
// TestStreamsNeedPrincipal covers the side-question, browser and activity
// streams; TestPrincipalNotSetByRequest covers the log stream.
func TestStreamsNeedPrincipal(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), hermiteUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		h      http.HandlerFunc
		target string
		chain  int // status through requireAuth: past the session check
	}{
		{"side questions", s.sideEvents, "/api/side-questions/no-such-request/events", 404},
		{"browser", s.browserStream, "/api/browser/stream", 409}, // shared browser off
		{"activity", s.streamActivity, "/api/activity/stream?task=no-such-task", 404},
	} {
		r := requestWithToken("GET", c.target, tok)
		if c.name == "side questions" {
			r.SetPathValue("requestID", "no-such-request")
		}
		w := httptest.NewRecorder()
		c.h(w, r)
		if w.Code != 401 {
			t.Errorf("%s called directly: status %d, want 401", c.name, w.Code)
		}
		w = httptest.NewRecorder()
		s.requireAuth(c.h).ServeHTTP(w, r)
		if w.Code != c.chain {
			t.Errorf("%s through requireAuth: status %d body=%s, want %d", c.name, w.Code, w.Body.String(), c.chain)
		}
	}
}
