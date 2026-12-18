// Ed25519 JWKS verifier for Neon Managed Auth (aka Stack Auth) tokens.
// Neon's /api/auth/token endpoint hands the browser a signed EdDSA JWT whose
// sub is the Neon user uuid. Everything protected by requireAuth accepts those
// tokens as an equal to our legacy HS256 session JWTs.
package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type neonJWKS struct {
	Keys []struct {
		Alg string `json:"alg"` // "EdDSA"
		Crv string `json:"crv"` // "Ed25519"
		Kty string `json:"kty"` // "OKP"
		X   string `json:"x"`   // base64url public key, 32 bytes
		Kid string `json:"kid"`
	} `json:"keys"`
}

type NeonClaims struct {
	Email string `json:"email,omitempty"`
	Name  string `json:"name,omitempty"`
	jwt.RegisteredClaims
}

// NeonAuthVerifier validates Ed25519 JWTs from Neon Managed Auth. Nil when the
// NEON_AUTH_JWKS_URL env var is unset: everything degrades to legacy auth only.
type NeonAuthVerifier struct {
	url string

	mu          sync.RWMutex
	keys        map[string]ed25519.PublicKey
	refreshedAt time.Time
}

// NewNeonAuthVerifier returns a verifier for the configured JWKS URL.
// jwksURL="" disables the verifier.
func NewNeonAuthVerifier() *NeonAuthVerifier {
	url := strings.TrimSpace(os.Getenv("NEON_AUTH_JWKS_URL"))
	if url == "" {
		return nil
	}
	return &NeonAuthVerifier{url: url, keys: map[string]ed25519.PublicKey{}}
}

func (v *NeonAuthVerifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "GET", v.url, nil)
	if err != nil {
		return err
	}
	cli := &http.Client{Timeout: 6 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("JWKS fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS status %d", resp.StatusCode)
	}
	var j neonJWKS
	if err := json.NewDecoder(resp.Body).Decode(&j); err != nil {
		return fmt.Errorf("JWKS decode: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, k := range j.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Alg != "EdDSA" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(raw)
	}
	v.mu.Lock()
	v.keys = keys
	v.refreshedAt = time.Now()
	v.mu.Unlock()
	return nil
}

var errUnknownKid = errors.New("unknown jwks kid")

func (v *NeonAuthVerifier) keyFor(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.RLock()
	k, ok := v.keys[kid]
	v.mu.RUnlock()
	if ok {
		return k, nil
	}
	// Try a refresh in case Neon rotated keys.
	if err := v.refresh(ctx); err != nil {
		return nil, err
	}
	v.mu.RLock()
	k, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, errUnknownKid
	}
	return k, nil
}

// Verify parses a token with golang-jwt, requires EdDSA, fetches the matching
// kid from the JWKS cache (refreshing if needed), and returns the claims when
// the token is a non-expired, well-signed Neon JWT.
func (v *NeonAuthVerifier) Verify(ctx context.Context, token string) (*NeonClaims, error) {
	if v == nil {
		return nil, errors.New("neon verifier disabled")
	}
	claims := &NeonClaims{}
	tok, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != "EdDSA" {
			return nil, fmt.Errorf("unexpected alg %q", t.Method.Alg())
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing kid")
		}
		return v.keyFor(ctx, kid)
	}, jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	if !tok.Valid {
		return nil, errors.New("invalid token")
	}
	if claims.Subject == "" {
		return nil, errors.New("missing sub")
	}
	return claims, nil
}

// neonPrincipalFromClaims upserts a users row keyed by the Neon sub and
// returns a Principal with that users.id (int64) as UserID. SessionID is the
// Neon token's sub+exp signature so logout tracking keeps something stable
// even though the Neon JWT has no jti we issued.
func (s *Server) neonPrincipalFromClaims(c *NeonClaims) (Principal, error) {
	if s.m.pg == nil {
		return Principal{}, fmt.Errorf("no postgres: cannot upsert neon user %s", c.Subject)
	}
	u, err := s.m.pg.UpsertStackUser(c.Subject, c.Email, c.Name)
	if err != nil {
		return Principal{}, fmt.Errorf("upsert neon user: %w", err)
	}
	if u == nil {
		return Principal{}, errors.New("upsert returned nil user")
	}
	var issuedAt, expiresAt time.Time
	if c.IssuedAt != nil {
		issuedAt = c.IssuedAt.Time
	}
	if c.ExpiresAt != nil {
		expiresAt = c.ExpiresAt.Time
	}
	return Principal{
		UserID:    u.ID,
		Username:  u.Username,
		SessionID: c.Subject, // reused as a cache-key handle; not revocable by us
		Method:    AuthNeonStack,
		IssuedAt:  issuedAt,
		ExpiresAt: expiresAt,
	}, nil
}
