-- Allow 'stack' as a user source so we can distinguish Neon Managed Auth
-- (Stack Auth) accounts from legacy local / OIDC / SAML ones.
ALTER TABLE users DROP CONSTRAINT users_source_valid;
ALTER TABLE users ADD CONSTRAINT users_source_valid
    CHECK (source IN ('local', 'oidc', 'saml', 'ldap', 'scim', 'stack'));
