// Mapping between Neon Managed Auth (Stack Auth) subject ids and our
// local users row. UpsertStackUser is called on every verified JWT so a
// just-signed-up Neon user lazily gets a users row the rest of the backend
// can key off (int64 users.id → Principal.UserID).
package db

import (
	"errors"
	"strings"
)

// UserSourceStack marks a users row provisioned from Neon Managed Auth.
const UserSourceStack = "stack"

// UpsertStackUser idempotently upserts a users row for the Neon user whose
// token sub = stackUserID. Returns the full users row either way. The row's
// password_hash is always NULL (SSO-only account).
func (d *DB) UpsertStackUser(stackUserID, email, displayName string) (*User, error) {
	stackUserID = strings.TrimSpace(stackUserID)
	if stackUserID == "" {
		return nil, errors.New("stack user id required")
	}
	username := strings.TrimSpace(email)
	if username == "" {
		username = stackUserID
	}
	// Username must be unique (case-insensitive). If we get a conflict,
	// prefer the existing row keyed by stack_user_id.
	row, err := d.getUser(`SELECT `+userCols+` FROM users WHERE stack_user_id=$1`, stackUserID)
	if err != nil {
		return nil, err
	}
	if row != nil {
		return row, nil
	}
	// Try an insert. If the email already matches a legacy user, fall back
	// to GetUserByUsername to retrieve it and patch stack_user_id on top.
	emailPtr := &email
	if email == "" {
		emailPtr = nil
	}
	_, insertErr := d.Exec(
		`INSERT INTO users (username, display_name, email, source, stack_user_id)
     VALUES ($1, $2, $3, $4, $5)`,
		username, displayName, emailPtr, UserSourceStack, stackUserID,
	)
	if insertErr == nil {
		return d.getUser(`SELECT `+userCols+` FROM users WHERE stack_user_id=$1`, stackUserID)
	}
	// Probably a username uniqueness conflict. Fall through and link.
	existing, err := d.GetUserByUsername(username)
	if err != nil || existing == nil {
		return nil, insertErr
	}
	if _, err := d.Exec(
		`UPDATE users SET stack_user_id=$2, updated_at=now() WHERE id=$1 AND stack_user_id IS NULL`,
		existing.ID, stackUserID,
	); err != nil {
		return nil, err
	}
	return d.getUser(`SELECT `+userCols+` FROM users WHERE id=$1`, existing.ID)
}

// IsStackDomainVerified returns true when verified_domains_v2 has a verified
// row for the given Neon user uuid whose domain equals, or is an ancestor of,
// the queried domain. Matches the apex-walkup semantics in
// IsDomainVerifiedForUser so a verified "example.com" covers "api.example.com".
func (d *DB) IsStackDomainVerified(stackUserID, domain string) (bool, error) {
	domain = NormalizeDomain(domain)
	if stackUserID == "" || !ValidDomain(domain) {
		return false, nil
	}
	candidates := []string{domain}
	cur := domain
	for {
		i := strings.Index(cur, ".")
		if i < 0 {
			break
		}
		cur = cur[i+1:]
		if strings.Count(cur, ".") < 1 {
			break
		}
		candidates = append(candidates, cur)
	}
	rows, err := d.Query(
		`SELECT 1 FROM verified_domains_v2
		 WHERE user_id=$1 AND status='verified' AND domain = ANY($2)
		 LIMIT 1`,
		stackUserID, candidates,
	)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), nil
}

// StackUserIDForUser returns the Neon Managed Auth uuid linked to the given
// users.id, or "" when the row has no stack_user_id (legacy local account).
func (d *DB) StackUserIDForUser(userID int64) (string, error) {
	var s *string
	if err := d.QueryRow(`SELECT stack_user_id FROM users WHERE id=$1`, userID).Scan(&s); err != nil {
		return "", err
	}
	if s == nil {
		return "", nil
	}
	return *s, nil
}
