"use client";

import { useEffect, useReducer } from "react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

import { initialSetupPageState, setupPageReducer } from "./_state/setup-page.reducer";

export default function SetupPage() {
  const router = useRouter();
  const [state, dispatch] = useReducer(setupPageReducer, initialSetupPageState);
  const { password, confirm, setupToken } = state.form;
  // when the initialization state cannot be fetched, do not default to "not initialized" — that would show the setup form to an
  // instance that already has a password, and following it would overwrite the original. Close the entrance instead.
  const { checking, unavailable, submitting: loading, error } = state.status;

  useEffect(() => {
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        dispatch({
          type: "statusCheckFailed",
          error: err instanceof Error ? err.message : t("Unable to connect to the backend service"),
        });
      })
      .finally(() => dispatch({ type: "statusChecked" }));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      dispatch({ type: "validationFailed", error: t("The two passwords do not match") });
      return;
    }
    if (password.length < 12) {
      dispatch({ type: "validationFailed", error: t("Password must be at least 12 characters") });
      return;
    }
    dispatch({ type: "submitStarted" });
    try {
      const { token } = await api.initPassword(password, setupToken.trim());
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      dispatch({ type: "submitFailed", error: err instanceof Error ? err.message : t("Initialization failed") });
    } finally {
      dispatch({ type: "submitFinished" });
    }
  }

  if (checking) return null;

  return (
    <div className="flex min-h-dvh flex-col bg-background">
      <header className="mx-auto w-full max-w-5xl px-6 pt-10">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo-wordmark.svg" alt="HERMITE" className="h-7 w-auto dark:hidden" />
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/hermite-wordmark-white.png" alt="HERMITE" className="hidden h-7 w-auto dark:block" />
      </header>

      <main className="flex flex-1 items-center justify-center px-6 py-16">
        <div className="w-full max-w-md space-y-12">
          <div className="space-y-5">
            <p className="text-muted-foreground text-xs uppercase tracking-[0.2em]">Setup</p>
            <h1 className="hermite-display text-6xl">
              {unavailable ? t("Backend unavailable.") : t("One last step.")}
            </h1>
            <p className="max-w-sm text-base text-muted-foreground leading-relaxed">
              {unavailable
                ? t(
                    "The backend or database is temporarily unreachable. To avoid overwriting an existing password, setup is paused — restore the service and retry.",
                  )
                : t(
                    "Enter the setup token from the server log and set an admin password. This creates the break-glass account for this instance.",
                  )}
            </p>
          </div>

          {unavailable ? (
            <div className="space-y-6">
              {error && <p className="text-destructive text-sm">{error}</p>}
              <Button
                type="button"
                className="h-12 w-full rounded-none text-sm uppercase tracking-wider"
                onClick={() => window.location.reload()}
              >
                {t("Retry →")}
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-6">
              <div className="space-y-2">
                <Label htmlFor="setup-token" className="text-muted-foreground text-xs uppercase tracking-wider">
                  {t("Setup token")}
                </Label>
                <Input
                  id="setup-token"
                  value={setupToken}
                  onChange={(e) => dispatch({ type: "formFieldChanged", patch: { setupToken: e.target.value } })}
                  placeholder={t("Printed in the server log at startup")}
                  autoFocus
                  autoComplete="off"
                  className="h-11 rounded-none border-x-0 border-t-0 border-b bg-transparent px-0 font-mono text-base shadow-none focus-visible:border-foreground focus-visible:ring-0"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password" className="text-muted-foreground text-xs uppercase tracking-wider">
                  {t("New password")}
                </Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => dispatch({ type: "formFieldChanged", patch: { password: e.target.value } })}
                  placeholder={t("At least 12 characters")}
                  autoComplete="new-password"
                  className="h-11 rounded-none border-x-0 border-t-0 border-b bg-transparent px-0 text-base shadow-none focus-visible:border-foreground focus-visible:ring-0"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="confirm" className="text-muted-foreground text-xs uppercase tracking-wider">
                  {t("Confirm password")}
                </Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => dispatch({ type: "formFieldChanged", patch: { confirm: e.target.value } })}
                  placeholder={t("Enter the password again")}
                  autoComplete="new-password"
                  className="h-11 rounded-none border-x-0 border-t-0 border-b bg-transparent px-0 text-base shadow-none focus-visible:border-foreground focus-visible:ring-0"
                />
              </div>
              {error && <p className="text-destructive text-sm">{error}</p>}
              <Button
                type="submit"
                className="h-12 w-full rounded-none text-sm uppercase tracking-wider"
                disabled={loading || !setupToken.trim() || !password || !confirm}
              >
                {loading ? t("Saving…") : t("Set password and sign in →")}
              </Button>
              <p className="border-t pt-4 text-muted-foreground text-xs leading-relaxed">
                {t(
                  "Traffic capture is off by default. Enable it in System → Settings after setup if you need provable HTTP findings.",
                )}
              </p>
            </form>
          )}
        </div>
      </main>

      <footer className="mx-auto w-full max-w-5xl px-6 pb-8 text-muted-foreground text-xs">
        <p>© {new Date().getFullYear()} Hermite. An autonomous pentesting console.</p>
      </footer>
    </div>
  );
}
