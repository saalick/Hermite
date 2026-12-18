package db

import (
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrDomainTaken   = errors.New("this domain is already claimed by another user")
	ErrDomainInvalid = errors.New("invalid domain")
)

// VerifiedDomain is one row of verified_domains. Status is "pending",
// "verified" or "revoked" (CHECK constraint in migration 0039).
type VerifiedDomain struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Domain     string     `json:"domain"`
	TXTToken   string     `json:"txt_token"`
	Status     string     `json:"status"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

const verifiedDomainCols = `id, user_id, domain, txt_token, status, verified_at, created_at, updated_at`

func scanVerifiedDomain(row interface{ Scan(...any) error }) (*VerifiedDomain, error) {
	var d VerifiedDomain
	if err := row.Scan(&d.ID, &d.UserID, &d.Domain, &d.TXTToken, &d.Status, &d.VerifiedAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return nil, err
	}
	return &d, nil
}

// validDomainRE matches the same shape the verified_domains_domain_limits
// CHECK enforces: lowercased labels of [a-z0-9] with optional internal
// hyphens, at least one dot, 253 chars max.
var validDomainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// NormalizeDomain lower-cases, trims spaces and strips a trailing dot. It
// does NOT validate; callers do that separately so they can return a clean
// 400 instead of a DB constraint error.
func NormalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	return d
}

// ValidDomain reports whether d matches verified_domains_domain_limits. Call
// NormalizeDomain first.
func ValidDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	return validDomainRE.MatchString(d)
}

// AddVerifiedDomain inserts a new pending claim. The caller provides
// txtToken (a cryptographically-random nonce). Returns ErrDomainTaken if
// another user already claims the domain, ErrDomainInvalid on bad input.
func (d *DB) AddVerifiedDomain(userID int64, domain, txtToken string) (*VerifiedDomain, error) {
	domain = NormalizeDomain(domain)
	if !ValidDomain(domain) {
		return nil, ErrDomainInvalid
	}
	if strings.TrimSpace(txtToken) == "" {
		return nil, ErrDomainInvalid
	}
	row, err := scanVerifiedDomain(d.QueryRow(`INSERT INTO verified_domains (user_id, domain, txt_token)
VALUES ($1, $2, $3) RETURNING `+verifiedDomainCols, userID, domain, txtToken))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "uq_verified_domains_domain" {
		return nil, ErrDomainTaken
	}
	return row, err
}

// GetVerifiedDomain returns the row by id, or nil when there is none.
func (d *DB) GetVerifiedDomain(id int64) (*VerifiedDomain, error) {
	row, err := scanVerifiedDomain(d.QueryRow(`SELECT `+verifiedDomainCols+` FROM verified_domains WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return row, err
}

// ListVerifiedDomainsForUser returns every row for the user, newest first.
func (d *DB) ListVerifiedDomainsForUser(userID int64) ([]VerifiedDomain, error) {
	rows, err := d.Query(`SELECT `+verifiedDomainCols+` FROM verified_domains WHERE user_id=$1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VerifiedDomain
	for rows.Next() {
		v, err := scanVerifiedDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

// MarkDomainVerified flips a row to status='verified' and stamps verified_at.
// Only the owning user may flip it (scoped UPDATE). ok is false when the row
// does not exist or is not owned by userID.
func (d *DB) MarkDomainVerified(userID, id int64) (ok bool, err error) {
	res, err := d.Exec(`UPDATE verified_domains SET status='verified', verified_at=now(), updated_at=now()
WHERE id=$1 AND user_id=$2 AND status='pending'`, id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeleteVerifiedDomain removes a row scoped to its owner. ok is false when
// the row does not exist or is not owned by userID.
func (d *DB) DeleteVerifiedDomain(userID, id int64) (ok bool, err error) {
	res, err := d.Exec(`DELETE FROM verified_domains WHERE id=$1 AND user_id=$2`, id, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// IsDomainVerifiedForUser reports whether userID has a verified claim on
// domain. The lookup is case-insensitive and matches the apex or any
// subdomain of a verified claim (e.g. "api.example.com" is verified when
// the user holds a 'verified' claim on "example.com").
func (d *DB) IsDomainVerifiedForUser(userID int64, domain string) (bool, error) {
	domain = NormalizeDomain(domain)
	if !ValidDomain(domain) {
		return false, nil
	}
	// Check exact match first, then walk up labels.
	candidates := []string{domain}
	for {
		dot := strings.Index(domain, ".")
		if dot < 0 {
			break
		}
		domain = domain[dot+1:]
		if strings.Count(domain, ".") < 1 { // only use registrable parts (at least one dot)
			break
		}
		candidates = append(candidates, domain)
	}
	rows, err := d.Query(`SELECT 1 FROM verified_domains WHERE user_id=$1 AND status='verified' AND domain = ANY($2) LIMIT 1`, userID, candidates)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), nil
}
