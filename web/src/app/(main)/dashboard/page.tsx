"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { ArrowRightIcon, ArrowUpRightIcon, CheckIcon, CircleIcon, HelpCircleIcon, PlayIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { authClient } from "@/lib/neon-auth-client";
import { cn } from "@/lib/utils";

type UserBrief = { name?: string; email?: string } | null;
type DomainBrief = { id: string; domain: string; status: string };

export default function DashboardPage() {
  const [user, setUser] = useState<UserBrief>(null);
  const [domains, setDomains] = useState<DomainBrief[] | null>(null);
  // Scans + findings aren't wired to the Neon backend yet. Show 0 for now.
  const scans = 0;
  const issues = 0;

  useEffect(() => {
    void (async () => {
      try {
        const { data } = await authClient.getSession();
        setUser(data?.user ? { name: data.user.name, email: data.user.email } : null);
      } catch {
        /* ignore */
      }
    })();
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        const list = await api.listDomains();
        setDomains(list.map((d) => ({ id: String(d.id), domain: d.domain, status: d.status })));
      } catch {
        setDomains([]);
      }
    })();
  }, []);

  const firstName = (user?.name ?? user?.email?.split("@")[0] ?? "friend")
    .split(/[.\s_-]/)[0]
    .toLowerCase()
    .replace(/^./, (c) => c.toUpperCase());

  // Progress through the 3-step checklist
  const verifiedCount = domains?.filter((d) => d.status === "verified").length ?? 0;
  const didSignup = !!user;
  const didVerify = verifiedCount > 0;
  const didScan = scans > 0;
  const steps = [
    {
      done: didSignup,
      title: "Create your account",
      body: "You're in.",
      href: null as string | null,
      ctaLabel: null as string | null,
    },
    {
      done: didVerify,
      title: "Add a website you own",
      body: "Hermite only scans sites you can prove are yours via a DNS record.",
      href: "/onboarding/domain",
      ctaLabel: "Add a website",
    },
    {
      done: didScan,
      title: "Run your first security scan",
      body: "Point Hermite at a verified website. AI agents look for common vulnerabilities and tell you what they found.",
      href: "/function/tasks",
      ctaLabel: "Run a scan",
    },
  ];
  const nextStep = steps.find((s) => !s.done);
  const complete = steps.filter((s) => s.done).length;

  return (
    <div className="mx-auto w-full max-w-3xl space-y-10 px-6 py-10 sm:py-14">
      {/* Warm welcome */}
      <header className="space-y-2">
        <h1 className="hermite-display text-[42px] leading-[1.05] tracking-tight sm:text-[52px]">
          Welcome, {firstName}.
        </h1>
        <p className="max-w-xl text-[15px] leading-relaxed text-muted-foreground">
          Hermite finds security problems on websites you own — the way a hacker would, but safely. Here's how to get
          rolling.
        </p>
      </header>

      {/* Big checklist card */}
      <section
        className={cn(
          "relative overflow-hidden rounded-2xl p-6 sm:p-8",
          "border border-foreground/[0.08] bg-foreground/[0.03]",
          "shadow-[inset_0_1px_0_rgba(255,255,255,0.03)] backdrop-blur-sm",
          "dark:border-white/[0.08] dark:bg-white/[0.04]",
        )}
      >
        <div className="flex items-end justify-between">
          <p className="text-[11px] uppercase tracking-[0.2em] text-muted-foreground">Get started</p>
          <p className="text-[12px] text-muted-foreground tabular-nums">
            {complete} of {steps.length} done
          </p>
        </div>

        <ol className="mt-5 space-y-2">
          {steps.map((s, i) => (
            <li
              key={s.title}
              className={cn(
                "flex items-start gap-3 rounded-xl p-3 transition-colors",
                !s.done && nextStep?.title === s.title && "bg-foreground/[0.04] dark:bg-white/[0.04]",
              )}
            >
              <span
                className={cn(
                  "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full border",
                  s.done
                    ? "border-foreground bg-foreground text-background"
                    : nextStep?.title === s.title
                      ? "border-foreground text-foreground"
                      : "border-muted-foreground/40 text-muted-foreground/70",
                )}
              >
                {s.done ? <CheckIcon className="h-3 w-3" /> : <span className="text-[10px] tabular-nums">{i + 1}</span>}
              </span>
              <div className="min-w-0 flex-1 space-y-0.5">
                <div
                  className={cn(
                    "text-[14px] font-medium leading-snug",
                    s.done && "text-muted-foreground line-through decoration-muted-foreground/50",
                  )}
                >
                  {s.title}
                </div>
                <div className="text-[13px] leading-snug text-muted-foreground">{s.body}</div>
              </div>
            </li>
          ))}
        </ol>

        {nextStep?.href ? (
          <div className="mt-6">
            <Button
              asChild
              className="relative h-11 w-full rounded-full text-[13px] font-medium shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_6px_16px_-4px_rgba(0,0,0,0.3)] transition-all duration-200 hover:translate-y-[-1px] sm:w-auto sm:px-7"
            >
              <Link href={nextStep.href} prefetch={false}>
                {nextStep.ctaLabel ?? "Continue"}
                <ArrowRightIcon className="h-4 w-4" />
              </Link>
            </Button>
          </div>
        ) : (
          <p className="mt-6 flex items-center gap-2 text-[13px] text-muted-foreground">
            <CheckIcon className="h-4 w-4" />
            You're all set up. New scan any time from the sidebar.
          </p>
        )}
      </section>

      {/* Compact "your numbers" row — demoted below the checklist */}
      <section className="space-y-3">
        <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Your numbers</p>
        <div className="grid grid-cols-3 gap-3">
          <Stat label="Websites" value={verifiedCount} hint="verified" />
          <Stat label="Scans" value={scans} hint="all time" />
          <Stat label="Issues" value={issues} hint="to fix" />
        </div>
      </section>

      {/* Your websites (only if any exist) */}
      {domains && domains.length > 0 && (
        <section className="space-y-3">
          <div className="flex items-end justify-between">
            <p className="text-[11px] uppercase tracking-wider text-muted-foreground">Your websites</p>
            <Link
              href="/domains"
              prefetch={false}
              className="group inline-flex items-center gap-1 text-[13px] text-muted-foreground transition hover:text-foreground"
            >
              Manage
              <ArrowRightIcon className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
            </Link>
          </div>
          <ul className="divide-y divide-foreground/[0.08] overflow-hidden rounded-xl border border-foreground/[0.08] bg-foreground/[0.02] dark:divide-white/[0.08] dark:border-white/[0.08] dark:bg-white/[0.02]">
            {domains.map((d) => (
              <li key={d.id} className="flex items-center justify-between px-4 py-3">
                <div className="flex items-center gap-3">
                  {d.status === "verified" ? (
                    <CheckIcon className="h-4 w-4 text-foreground/70" />
                  ) : (
                    <CircleIcon className="h-4 w-4 text-muted-foreground/60" />
                  )}
                  <span className="font-mono text-[13px]">{d.domain}</span>
                </div>
                <span
                  className={cn(
                    "text-[11px] uppercase tracking-wider",
                    d.status === "verified" ? "text-foreground" : "text-muted-foreground",
                  )}
                >
                  {d.status === "verified" ? "ready" : "set up DNS record"}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* What is this? — plain English explainer for beginners */}
      <section className="space-y-3">
        <p className="flex items-center gap-2 text-[11px] uppercase tracking-wider text-muted-foreground">
          <HelpCircleIcon className="h-3.5 w-3.5" />
          What does this do?
        </p>
        <div className="space-y-3 rounded-xl border border-foreground/[0.06] bg-foreground/[0.02] p-5 text-[14px] leading-relaxed text-muted-foreground dark:border-white/[0.06] dark:bg-white/[0.02]">
          <p>
            <span className="text-foreground">Hermite is an AI pentester.</span> You tell it which website is yours. It
            then explores the site the way a hacker would — looking for broken logins, leaky data, dangerous inputs,
            misconfigured servers — and reports what it finds with proof you can hand to your engineers.
          </p>
          <p>
            Everything is safe:
            <span className="ml-1 text-foreground">it only runs against websites you've proven to own</span> by
            publishing a small DNS record. You can stop a scan at any time, and the AI never sees your private source
            code or user data.
          </p>
        </div>
      </section>

      {/* Help links */}
      <footer className="flex flex-wrap items-center gap-4 border-t border-foreground/[0.06] pt-5 text-[13px] text-muted-foreground dark:border-white/[0.06]">
        <span className="font-medium text-foreground">Need a hand?</span>
        <a
          href="https://github.com/hermite-sec/hermite"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 transition hover:text-foreground"
        >
          Read the docs
          <ArrowUpRightIcon className="h-3 w-3" />
        </a>
        <Link
          href="/onboarding/domain"
          prefetch={false}
          className="inline-flex items-center gap-1 transition hover:text-foreground"
        >
          <PlayIcon className="h-3 w-3" />
          Walk through setup again
        </Link>
        <Link
          href="/dashboard/advanced"
          prefetch={false}
          className="ml-auto inline-flex items-center gap-1 transition hover:text-foreground"
        >
          Advanced view
          <ArrowRightIcon className="h-3 w-3" />
        </Link>
      </footer>
    </div>
  );
}

function Stat({ label, value, hint }: { label: string; value: number | string; hint: string }) {
  return (
    <div className="rounded-xl border border-foreground/[0.06] bg-foreground/[0.02] p-3.5 dark:border-white/[0.06] dark:bg-white/[0.02]">
      <div className="text-[11px] uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-1.5 hermite-display text-[32px] leading-none tracking-tight">{value}</div>
      <div className="mt-0.5 text-[11.5px] text-muted-foreground">{hint}</div>
    </div>
  );
}
