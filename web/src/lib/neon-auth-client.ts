// Browser-side Neon Auth client. `createAuthClient()` points at the same-origin
// /api/auth/* mount provisioned in app/api/auth/[...path]/route.ts.
"use client";

import { createAuthClient } from "@neon/auth/next";

export const authClient = createAuthClient();

// Access-token cache. authClient.token() makes an HTTP call to the Neon-Auth
// proxy, so every API hit would pay a round trip without this. Neon JWTs
// expire in 15 min; we refresh with a 60s safety margin.
let cached: { token: string; expiresAt: number } | null = null;

/**
 * Returns a short-lived Ed25519 JWT the Go backend can verify. The call
 * caches for ~14 min and is safe to await on every /api/* request.
 * Returns null when there is no active session.
 */
export async function getNeonAccessToken(): Promise<string | null> {
  const now = Date.now();
  if (cached && cached.expiresAt > now + 60_000) return cached.token;
  // A page fires many API calls at once: share one token request between them.
  inflight ??= fetchNeonToken(now).finally(() => {
    inflight = null;
  });
  return inflight;
}

let inflight: Promise<string | null> | null = null;

// Asks the same-origin Neon Auth mount (GET /api/auth/token) for a JWT.
// authClient.token() is not used: with the React adapter it never sends the
// request, so every backend call went out without a token and got a 401.
async function fetchNeonToken(now: number): Promise<string | null> {
  try {
    const res = await fetch("/api/auth/token", { credentials: "same-origin", cache: "no-store" });
    if (!res.ok) return null;
    const body = (await res.json().catch(() => null)) as { token?: unknown } | null;
    const tok = typeof body?.token === "string" ? body.token : null;
    if (!tok) return null;
    // JWTs are self-describing — parse exp out of the payload to size the cache.
    try {
      const parts = tok.split(".");
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const exp = typeof payload.exp === "number" ? payload.exp * 1000 : now + 14 * 60_000;
      cached = { token: tok, expiresAt: exp };
    } catch {
      cached = { token: tok, expiresAt: now + 14 * 60_000 };
    }
    return tok;
  } catch {
    return null;
  }
}

/** Clears the token cache. Call on sign-out. */
export function clearNeonAccessTokenCache(): void {
  cached = null;
}
