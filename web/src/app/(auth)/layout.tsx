import type { ReactNode } from "react";

// AGPL-3.0 section 13: a network-deployed copy must offer its corresponding
// source to users. This footer renders on every unauthenticated page (login,
// signup, setup, onboarding), so a logged-out/remote user can always reach it.
// The backend also serves GET /api/source. Override the link with
// NEXT_PUBLIC_HERMITE_SOURCE_URL (defaults to the Hermite repository).
const SOURCE_URL = process.env.NEXT_PUBLIC_HERMITE_SOURCE_URL ?? "https://github.com/hermite-sec/hermite";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return (
    <>
      {children}
      <footer className="fixed bottom-2 right-3 z-50 text-xs text-muted-foreground">
        <a
          href={SOURCE_URL}
          target="_blank"
          rel="noreferrer"
          className="underline underline-offset-2 hover:text-foreground"
        >
          Source
        </a>
        <span className="mx-1">·</span>
        <span>AGPL-3.0</span>
      </footer>
    </>
  );
}
