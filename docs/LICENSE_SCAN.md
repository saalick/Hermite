# Dependency License Scan

Phase 0 (AGPL compliance) dependency scan. Hermite is **AGPL-3.0-only**; this
records the licenses of its Go and web dependencies and flags anything that
would be **incompatible** with AGPL-3.0. **Nothing was removed or swapped** —
flags are for a human decision.

**Date:** 2026-12-18
**Tools:** `go-licenses` (Go), `license-checker-rseidelsohn` (web/npm).

> AGPL-3.0 compatibility note: permissive licenses (MIT, BSD, ISC, Apache-2.0,
> 0BSD, BlueOak, CC0) and the copyleft family that is compatible with GPL/AGPLv3
> (LGPL-3.0, MPL-2.0, GPL-3.0, AGPL-3.0) can all be combined into an AGPL-3.0
> work. The licenses that would be a problem are proprietary / "UNLICENSED" /
> custom-restrictive / no-license, or GPL-2.0-**only** (no "or later").

## Result: no AGPL-incompatible dependencies found

Every third-party dependency is either permissive or GPL/AGPL-compatible
copyleft. The only non-permissive entries are the Hermite project modules
themselves (now AGPL-3.0-only) and one Go module `go-licenses` could not
auto-classify, which on inspection is BSD-3-Clause.

---

## Go (`go-licenses csv ./cmd/hermite`, plus hermite-runner and hermite-mcp-server)

74 modules for the main binary; the other binaries add no new third-party
licenses. Distribution:

| License | Count | AGPL-compatible |
|---|---|---|
| MIT | 30 | yes |
| Apache-2.0 | 22 | yes |
| BSD-3-Clause | 18 | yes |
| BSD-2-Clause | 2 | yes |
| AGPL-3.0 | 1 | yes (this is `github.com/hermite-sec/hermite` — Hermite itself) |
| Unknown | 1 | yes — see flag below |

**Flag (resolved, compatible):**
- `modernc.org/mathutil@v1.7.1` — reported `Unknown` by go-licenses only because
  its `LICENSE` lacks an SPDX-recognizable header. On inspection it is the
  standard **BSD-3-Clause** text ("Copyright (c) 2014 The mathutil Authors",
  redistribution + no-endorsement clauses). **Compatible.** No action needed;
  noted so the "Unknown" is not mistaken for a real gap.

(`go-licenses` emitted warnings that `golang.org/x/sys/unix` and
`klauspost/compress` contain assembly it can't traverse for sub-deps — these are
MIT/BSD and not a licensing concern.)

## Web (`license-checker-rseidelsohn --summary`, web/node_modules)

| License | Count | AGPL-compatible |
|---|---|---|
| MIT | 555 | yes |
| ISC | 48 | yes |
| Apache-2.0 | 13 | yes |
| BSD-3-Clause | 10 | yes |
| BSD-2-Clause | 4 | yes |
| BlueOak-1.0.0 | 3 | yes |
| MIT AND ISC | 2 | yes |
| MIT OR Apache-2.0 | 2 | yes |
| CC-BY-4.0 | 2 | yes (browser-data, `caniuse-lite`) |
| MPL-2.0 | 2 | yes (`lightningcss`) |
| LGPL-3.0-or-later | 1 | yes (`@img/sharp-libvips-darwin-arm64`) |
| Apache-2.0 AND LGPL-3.0-or-later AND MIT | 1 | yes (`@img/sharp-wasm32`) |
| MIT* (inferred) | 1 | yes (`geist` font, Vercel — MIT) |
| 0BSD | 1 | yes |
| MIT OR CC0-1.0 | 1 | yes |
| UNLICENSED | 1 | n/a — see flag below |

**Flag (resolved):**
- `hermite-web@2.2.0` — reported `UNLICENSED`; this is the Hermite web project
  itself, now set to `"license": "AGPL-3.0-only"` in `web/package.json` in
  Phase 0. Not a third-party dependency.

**Worth a glance (compatible, no action required):**
- `LGPL-3.0` / `MPL-2.0` (sharp image libs, lightningcss) are weak/file-level
  copyleft and compatible with AGPL-3.0; they impose their own notice/offer
  obligations for those components but do not conflict with shipping Hermite
  under AGPL-3.0.

---

## How to re-run

```bash
# Go
go install github.com/google/go-licenses@latest
go-licenses csv ./cmd/hermite ./cmd/hermite-runner ./cmd/hermite-mcp-server

# Web
cd web && npx --yes license-checker-rseidelsohn --summary
cd web && npx --yes license-checker-rseidelsohn --csv   # per-package detail
```

## Decisions for the maintainer
- **None required to proceed.** No incompatible dependency was found.
- If stricter assurance is wanted later, pin a CI job running both tools and
  fail on any license outside an allowlist.
