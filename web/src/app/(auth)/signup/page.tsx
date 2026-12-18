"use client";

import { useState } from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { OnboardingShell } from "@/app/(auth)/_components/onboarding-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { authClient } from "@/lib/neon-auth-client";

export default function SignupPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!username.trim()) {
      setError(t("Username is required"));
      return;
    }
    if (!email.trim()) {
      setError(t("Email is required"));
      return;
    }
    if (password.length < 10) {
      setError(t("Password must be at least 10 characters"));
      return;
    }
    if (password !== confirm) {
      setError(t("The two passwords do not match"));
      return;
    }
    setSubmitting(true);
    try {
      // Neon Auth / Better Auth email signup. Session cookie is set by the
      // /api/auth handler; no token needs to be stored client-side.
      const { error: signupError } = await authClient.signUp.email({
        email: email.trim(),
        password,
        name: username.trim(),
      });
      if (signupError) {
        setError(signupError.message ?? t("Signup failed"));
        return;
      }
      router.replace("/onboarding/domain");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Signup failed"));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <OnboardingShell
      step={1}
      title={t("Create your account")}
      lede={t("A minute now, and Hermite starts scanning the domains you own.")}
    >
      <form onSubmit={handleSubmit} className="space-y-2.5">
        <div className="space-y-1.5">
          <Label htmlFor="username" className="text-[11px] text-muted-foreground uppercase tracking-wider">
            {t("Username")}
          </Label>
          <Input
            id="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="alice"
            autoFocus
            disabled={submitting}
            autoComplete="username"
            className="h-10 rounded-xl border-foreground/10 bg-foreground/[0.03] px-3.5 text-[14px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] transition-all duration-200 focus-visible:border-foreground/20 focus-visible:bg-foreground/[0.05] focus-visible:ring-2 focus-visible:ring-foreground/10 focus-visible:ring-offset-0 dark:border-white/10 dark:bg-white/[0.04] dark:focus-visible:border-white/20 dark:focus-visible:bg-white/[0.06] dark:focus-visible:ring-white/10"
          />
        </div>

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
            disabled={submitting}
            autoComplete="email"
            className="h-10 rounded-xl border-foreground/10 bg-foreground/[0.03] px-3.5 text-[14px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] transition-all duration-200 focus-visible:border-foreground/20 focus-visible:bg-foreground/[0.05] focus-visible:ring-2 focus-visible:ring-foreground/10 focus-visible:ring-offset-0 dark:border-white/10 dark:bg-white/[0.04] dark:focus-visible:border-white/20 dark:focus-visible:bg-white/[0.06] dark:focus-visible:ring-white/10"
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
            placeholder={t("At least 10 characters")}
            disabled={submitting}
            autoComplete="new-password"
            className="h-10 rounded-xl border-foreground/10 bg-foreground/[0.03] px-3.5 text-[14px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] transition-all duration-200 focus-visible:border-foreground/20 focus-visible:bg-foreground/[0.05] focus-visible:ring-2 focus-visible:ring-foreground/10 focus-visible:ring-offset-0 dark:border-white/10 dark:bg-white/[0.04] dark:focus-visible:border-white/20 dark:focus-visible:bg-white/[0.06] dark:focus-visible:ring-white/10"
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="confirm" className="text-[11px] text-muted-foreground uppercase tracking-wider">
            {t("Confirm password")}
          </Label>
          <Input
            id="confirm"
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            placeholder={t("Re-enter password")}
            disabled={submitting}
            autoComplete="new-password"
            className="h-10 rounded-xl border-foreground/10 bg-foreground/[0.03] px-3.5 text-[14px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] transition-all duration-200 focus-visible:border-foreground/20 focus-visible:bg-foreground/[0.05] focus-visible:ring-2 focus-visible:ring-foreground/10 focus-visible:ring-offset-0 dark:border-white/10 dark:bg-white/[0.04] dark:focus-visible:border-white/20 dark:focus-visible:bg-white/[0.06] dark:focus-visible:ring-white/10"
          />
        </div>

        {error && (
          <p className="rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-destructive text-sm">
            {error}
          </p>
        )}

        <Button
          type="submit"
          disabled={submitting}
          className="relative h-11 w-full rounded-full font-medium text-[13px] shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_6px_16px_-4px_rgba(0,0,0,0.3)] transition-all duration-200 hover:translate-y-[-1px] hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.3),0_10px_24px_-6px_rgba(0,0,0,0.4)] active:translate-y-0 active:scale-[0.99]"
        >
          {submitting ? t("Creating account…") : t("Continue")}
        </Button>

        <p className="border-foreground/[0.06] border-t pt-4 text-center text-[13px] text-muted-foreground dark:border-white/[0.06]">
          {t("Already have an account?")}{" "}
          <Link href="/login" className="text-foreground underline-offset-4 transition hover:underline">
            {t("Sign in")}
          </Link>
        </p>
      </form>
    </OnboardingShell>
  );
}
