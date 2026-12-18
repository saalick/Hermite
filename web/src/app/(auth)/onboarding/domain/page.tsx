"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { CheckIcon, CopyIcon } from "lucide-react";

import { OnboardingShell } from "@/app/(auth)/_components/onboarding-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { authClient } from "@/lib/neon-auth-client";
import type { VerifiedDomain } from "@/lib/types";

type Phase = "add" | "verify" | "verified";

const INPUT_CLS =
  "h-10 rounded-xl border-foreground/10 bg-foreground/[0.03] px-3.5 text-[14px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] transition-all duration-200 focus-visible:border-foreground/20 focus-visible:bg-foreground/[0.05] focus-visible:ring-2 focus-visible:ring-foreground/10 focus-visible:ring-offset-0 dark:border-white/10 dark:bg-white/[0.04] dark:focus-visible:border-white/20 dark:focus-visible:bg-white/[0.06] dark:focus-visible:ring-white/10";

const BUTTON_CLS =
  "relative h-11 w-full rounded-full text-[13px] font-medium shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_6px_16px_-4px_rgba(0,0,0,0.3)] transition-all duration-200 hover:translate-y-[-1px] hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.3),0_10px_24px_-6px_rgba(0,0,0,0.4)] active:translate-y-0 active:scale-[0.99]";

export default function OnboardingDomainPage() {
  const router = useRouter();
  const [phase, setPhase] = useState<Phase>("add");
  const [domainInput, setDomainInput] = useState("");
  const [current, setCurrent] = useState<VerifiedDomain | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<"name" | "value" | null>(null);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const qs = new URLSearchParams(window.location.search);
    if (qs.has("preview")) return;
    let alive = true;
    void (async () => {
      try {
        const { data } = await authClient.getSession();
        if (!alive) return;
        if (!data?.user) router.replace("/signup");
      } catch {
        if (alive) router.replace("/signup");
      }
    })();
    return () => {
      alive = false;
    };
  }, [router]);

  useEffect(() => {
    void (async () => {
      try {
        const existing = await api.listDomains();
        if (existing.length === 0) return;
        const first = existing[0];
        setCurrent(first);
        setPhase(first.status === "verified" ? "verified" : "verify");
      } catch {
        /* ignore */
      }
    })();
  }, []);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const d = domainInput.trim().toLowerCase();
    if (!d) return;
    setSubmitting(true);
    try {
      const row = await api.addDomain(d);
      setCurrent(row);
      setPhase("verify");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Could not add this domain"));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerify() {
    if (!current) return;
    setSubmitting(true);
    setError(null);
    try {
      const row = await api.verifyDomain(current.id);
      setCurrent(row);
      if (row.status === "verified") {
        setPhase("verified");
        setTimeout(() => router.replace("/onboarding/done"), 900);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Verification failed"));
    } finally {
      setSubmitting(false);
    }
  }

  async function copy(text: string, key: "name" | "value") {
    await navigator.clipboard.writeText(text);
    setCopied(key);
    setTimeout(() => setCopied(null), 1400);
  }

  if (phase === "add") {
    return (
      <OnboardingShell
        step={2}
        title={t("Add your first domain")}
        lede={t("Enter the apex domain. Hermite covers every subdomain under it automatically.")}
      >
        <form onSubmit={handleAdd} className="space-y-5">
          <div className="space-y-1.5">
            <Label htmlFor="domain" className="text-[11px] text-muted-foreground uppercase tracking-wider">
              {t("Apex domain")}
            </Label>
            <Input
              id="domain"
              placeholder="example.com"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              autoFocus
              disabled={submitting}
              className={`${INPUT_CLS} font-mono`}
            />
          </div>

          {error && (
            <p className="rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-destructive text-sm">
              {error}
            </p>
          )}

          <Button type="submit" disabled={submitting || !domainInput.trim()} className={BUTTON_CLS}>
            {submitting ? t("Generating challenge…") : t("Continue")}
          </Button>

          <button
            type="button"
            onClick={() => router.replace("/onboarding/done")}
            className="block w-full text-center text-[13px] text-muted-foreground underline-offset-4 transition hover:text-foreground hover:underline"
          >
            {t("Skip for now")}
          </button>
        </form>
      </OnboardingShell>
    );
  }

  if (phase === "verified" && current) {
    return (
      <OnboardingShell step={2} title={t("Verified")} lede={t("Taking you to the final step…")}>
        <div className="flex items-center justify-center gap-3 py-6">
          <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-foreground text-background shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_6px_16px_-4px_rgba(0,0,0,0.3)]">
            <CheckIcon className="h-5 w-5" />
          </span>
          <span className="font-mono text-base">{current.domain}</span>
        </div>
      </OnboardingShell>
    );
  }

  return (
    <OnboardingShell
      step={2}
      title={t("Publish TXT record")}
      lede={t("Add this to your DNS, then press Verify. Propagation can take a few minutes.")}
    >
      <div className="space-y-5">
        <div className="space-y-3 rounded-xl border border-foreground/[0.08] bg-foreground/[0.03] p-4 font-mono text-[13px] shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] backdrop-blur-xl dark:border-white/[0.08] dark:bg-white/[0.03]">
          <RecordRow k={t("Type")} v="TXT" />
          <RecordRow
            k={t("Name")}
            v={current?.txt_name ?? ""}
            onCopy={() => current && copy(current.txt_name, "name")}
            copied={copied === "name"}
          />
          <RecordRow
            k={t("Value")}
            v={current?.txt_value ?? ""}
            onCopy={() => current && copy(current.txt_value, "value")}
            copied={copied === "value"}
          />
          <RecordRow k="TTL" v={t("300 or less")} />
        </div>

        {error && (
          <p className="rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-destructive text-sm">
            {error}
          </p>
        )}

        <div className="space-y-3">
          <Button onClick={handleVerify} disabled={submitting} className={BUTTON_CLS}>
            {submitting ? t("Checking DNS…") : t("Verify ownership")}
          </Button>
          <button
            type="button"
            onClick={() => {
              setCurrent(null);
              setDomainInput("");
              setPhase("add");
              setError(null);
            }}
            className="block w-full text-center text-[13px] text-muted-foreground underline-offset-4 transition hover:text-foreground hover:underline"
          >
            {t("Use a different domain")}
          </button>
          <button
            type="button"
            onClick={() => router.replace("/onboarding/done")}
            className="block w-full text-center text-[12px] text-muted-foreground/70 underline-offset-4 transition hover:text-foreground hover:underline"
          >
            {t("Skip for now")}
          </button>
        </div>
      </div>
    </OnboardingShell>
  );
}

function RecordRow({ k, v, onCopy, copied }: { k: string; v: string; onCopy?: () => void; copied?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 border-foreground/[0.05] border-b pb-3 last:border-0 last:pb-0 dark:border-white/[0.05]">
      <div className="min-w-0 flex-1">
        <div className="text-[10px] text-muted-foreground uppercase tracking-wider">{k}</div>
        <div className="break-all">{v}</div>
      </div>
      {onCopy && (
        <button
          type="button"
          onClick={onCopy}
          className="shrink-0 rounded-md p-1 text-muted-foreground transition-colors hover:bg-foreground/5 hover:text-foreground dark:hover:bg-white/5"
          aria-label="Copy"
        >
          {copied ? <CheckIcon className="h-3.5 w-3.5" /> : <CopyIcon className="h-3.5 w-3.5" />}
        </button>
      )}
    </div>
  );
}
