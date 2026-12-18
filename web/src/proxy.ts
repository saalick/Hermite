import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

// Pages that are always reachable while signed-out (login, signup, the
// onboarding flow that runs right after signup, and the setup token page).
const AUTH_PAGES = ["/login", "/setup", "/signup", "/onboarding"];

// Neon Managed Auth's session cookie. Presence here is a fast "probably
// signed in" signal; each page's client-side guard calls authClient.getSession()
// for the authoritative check. We use endsWith so we tolerate any future
// envelope rename (e.g. the local session_data cookie).
const NEON_SESSION_COOKIE = "__Secure-neon-auth.session_token";

function hasNeonSession(request: NextRequest): boolean {
  if (request.cookies.has(NEON_SESSION_COOKIE)) return true;
  // Fallback: scan for any cookie starting with the neon-auth prefix. Helpful
  // if Neon changes cookie naming in a minor version.
  for (const c of request.cookies.getAll()) {
    if (c.name.startsWith("__Secure-neon-auth")) return true;
  }
  return false;
}

export function proxy(request: NextRequest) {
  // Mock demo: no real login; allow every page (the client-side auth guard also allows through).
  if (process.env.NEXT_PUBLIC_MOCK === "1") return NextResponse.next();

  const { pathname } = request.nextUrl;
  const signedIn = hasNeonSession(request);
  const isAuthPage = AUTH_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`));

  // Not signed in and visiting a protected page → send to login.
  if (!signedIn && !isAuthPage) {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  // Signed in while hitting /login or /signup → send to the app.
  // Onboarding pages are also AUTH_PAGES but must stay reachable for a
  // just-signed-in user, so skip them here.
  if (signedIn && isAuthPage && (pathname === "/login" || pathname === "/signup" || pathname === "/setup")) {
    return NextResponse.redirect(new URL("/onboarding/done", request.url));
  }

  return NextResponse.next();
}

export const config = {
  // Skip Next.js internal routes, API routes, favicon, and static files under public/ (images, fonts, etc.)
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|api/|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$).*)",
  ],
};
