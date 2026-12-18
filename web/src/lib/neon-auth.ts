// Server-side Neon Auth singleton. Uses NEON_AUTH_BASE_URL from the Managed
// Auth branch provisioned via `neon deploy`. Cookies are signed with
// NEON_AUTH_COOKIE_SECRET (32+ bytes; generated with `openssl rand -base64 32`).
import { createNeonAuth } from "@neon/auth/next/server";

if (!process.env.NEON_AUTH_BASE_URL) {
  throw new Error("NEON_AUTH_BASE_URL is not set. Run `neon deploy` and restart.");
}
if (!process.env.NEON_AUTH_COOKIE_SECRET) {
  throw new Error("NEON_AUTH_COOKIE_SECRET is not set (needs 32+ bytes).");
}

export const neonAuth = createNeonAuth({
  baseUrl: process.env.NEON_AUTH_BASE_URL,
  cookies: { secret: process.env.NEON_AUTH_COOKIE_SECRET },
});
