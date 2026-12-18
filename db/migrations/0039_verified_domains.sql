-- Hermite: user-verified domains. Each user may only scan domains they
-- have proven to control via a DNS TXT record on _hermite.<domain>.
--
-- A row begins with status='pending' and a random txt_token. Once a DNS
-- lookup confirms the token on the _hermite.<domain> TXT record, the row
-- flips to status='verified' with verified_at set. The task-creation gate
-- rejects any target domain that is not 'verified' for the caller.

CREATE TABLE IF NOT EXISTS verified_domains (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- The apex domain the user is claiming. Lowercased, no scheme, no port.
    domain      TEXT NOT NULL
                CONSTRAINT verified_domains_domain_nonblank CHECK (btrim(domain) <> '')
                CONSTRAINT verified_domains_domain_lower CHECK (domain = lower(domain))
                CONSTRAINT verified_domains_domain_limits
                CHECK (length(domain) <= 253 AND domain ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'),
    -- Random token the user must publish at _hermite.<domain> as a TXT record.
    txt_token   TEXT NOT NULL
                CONSTRAINT verified_domains_token_nonblank CHECK (btrim(txt_token) <> ''),
    status      TEXT NOT NULL DEFAULT 'pending'
                CONSTRAINT verified_domains_status_valid
                CHECK (status IN ('pending', 'verified', 'revoked')),
    verified_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A domain is claimed by at most one user at a time.
    CONSTRAINT uq_verified_domains_domain UNIQUE (domain)
);

CREATE INDEX IF NOT EXISTS idx_verified_domains_user ON verified_domains (user_id);
CREATE INDEX IF NOT EXISTS idx_verified_domains_status ON verified_domains (user_id, status);
