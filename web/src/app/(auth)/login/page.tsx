"use client";

import { useEffect, useState } from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { OnboardingShell } from "@/app/(auth)/_components/onboarding-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { authClient } from "@/lib/neon-auth-client";

const INPUT_CLS =
  "h-10 rounded-xl border-foreground/10 bg-foreground/[0.03] px-3.5 text-[14px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] transition-all duration-200 focus-visible:border-foreground/20 focus-visible:bg-foreground/[0.05] focus-visible:ring-2 focus-visible:ring-foreground/10 focus-visible:ring-offset-0 dark:border-white/10 dark:bg-white/[0.04] dark:focus-visible:border-white/20 dark:focus-visible:bg-white/[0.06] dark:focus-visible:ring-white/10";

const BUTTON_CLS =
  "relative h-11 w-full rounded-full text-[13px] font-medium shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_6px_16px_-4px_rgba(0,0,0,0.3)] transition-all duration-200 hover:translate-y-[-1px] hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.3),0_10px_24px_-6px_rgba(0,0,0,0.4)] active:translate-y-0 active:scale-[0.99]";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(true);

  // If already signed in, bounce straight to the main UI.
  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const { data } = await authClient.getSession();
        if (!alive) return;
        if (data?.user) {
          router.replace("/onboarding/done");
          return;
        }
      } catch {
        /* no session; just show the form */
      } finally {
        if (alive) setChecking(false);
      }
    })();
    return () => {
      alive = false;
    };
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!email.trim()) {
      setError(t("Email is required"));
      return;
    }
    if (!password) {
      setError(t("Password is required"));
      return;
    }
    setSubmitting(true);
    try {
      const { error: signinError } = await authClient.signIn.email({
        email: email.trim(),
        password,
      });
      if (signinError) {
        setError(signinError.message ?? t("Incorrect email or password"));
        return;
      }
      router.replace("/onboarding/done");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Sign in failed"));
    } finally {
      setSubmitting(false);
    }
  }

  if (checking) {
    return (
      <div
        role="status"
        className="flex min-h-dvh items-center justify-center text-muted-foreground"
        suppressHydrationWarning
      >
        {t("Checking session…")}
      </div>
    );
  }

  return (
    <OnboardingShell
      eyebrow={t("Sign in")}
      title={t("Welcome back.")}
      lede={t("Sign in with the email you registered.")}
      topRight={
        <Link href="/signup" className="transition-colors hover:text-foreground">
          Create account
        </Link>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-3">
        <div className="space-y-1.5">
          <Label htmlFor="email" className="text-[11px] text-muted-foreground uppercase tracking-wider">
            {t("Email")}
          </Label>
          <Input
            id="email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            autoFocus
            disabled={submitting}
            autoComplete="email"
            className={INPUT_CLS}
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="password" className="text-[11px] text-muted-foreground uppercase tracking-wider">
            {t("Password")}
          </Label>
          <Input
            id="password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            disabled={submitting}
            autoComplete="current-password"
            className={INPUT_CLS}
          />
        </div>

        {error && (
          <p className="rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-destructive text-sm">
            {error}
          </p>
        )}

        <Button type="submit" disabled={submitting} className={BUTTON_CLS}>
          {submitting ? t("Signing in…") : t("Sign in")}
        </Button>

        <p className="border-foreground/[0.06] border-t pt-4 text-center text-[13px] text-muted-foreground dark:border-white/[0.06]">
          {t("New to Hermite?")}{" "}
          <Link href="/signup" className="text-foreground underline-offset-4 transition hover:underline">
            {t("Create an account")}
          </Link>
        </p>
      </form>
    </OnboardingShell>
  );
}
