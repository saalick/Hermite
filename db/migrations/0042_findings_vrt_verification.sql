-- Phase 3: VRT classification + the replay verification-token gate on findings.
-- Maps CyberStrike's VulnerabilityTable fields (vrt class, verification token)
-- onto Hermite's findings table (merge audit §5.2). All three columns are
-- ADDITIVE and NULLABLE: existing findings rows survive untouched with these
-- columns NULL, which reads as "no VRT class / never gated / not replay-verified".
--
--   vrt_class          canonical Vulnerability Rating Taxonomy class (report/vrt.go);
--                      NULL until classified. Validated in Go, no CHECK.
--   verification_token  the replay verification_token (traffic index) that last
--                      cleared the draft->triaged (pending->confirmed) gate for
--                      this finding; NULL when the finding was never gated.
--   verified_at        when that gate last passed; NULL otherwise.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS vrt_class TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification_token TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_findings_vrt_class ON findings (vrt_class) WHERE vrt_class IS NOT NULL;
