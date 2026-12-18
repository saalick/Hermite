"use client";

import type { ReactNode } from "react";

import Link from "next/link";

import { ArrowUpRightIcon } from "lucide-react";

import { cn } from "@/lib/utils";

const STEPS = [
  { id: 1, label: "Account" },
  { id: 2, label: "Domain" },
  { id: 3, label: "Ready" },
] as const;

export function OnboardingShell({
  step,
  eyebrow,
  title,
  lede,
  topRight,
  children,
}: {
  /** 1-3 to show the signup/domain/ready step ticker. Omit for stepless pages (e.g. /login). */
  step?: 1 | 2 | 3;
  /** Overrides the default eyebrow (STEPS[step-1].label). */
  eyebrow?: string;
  title: ReactNode;
  lede?: ReactNode;
  /** Replaces the top-right "Sign in" link (e.g. on /login we want a "Create account" link instead). */
  topRight?: ReactNode;
  children: ReactNode;
}) {
  const computedEyebrow = eyebrow ?? (step != null ? STEPS[step - 1].label : undefined);
  const defaultTopRight = (
    <Link href="/login" className="transition-colors hover:text-foreground">
      Sign in
    </Link>
  );
  return (
    <div className="relative min-h-dvh overflow-hidden bg-background text-foreground">
      {/* ── Ambient layer: mesh gradient blobs + grain ─────────── */}
      <Ambient />

      {/* ── Masthead ───────────────────────────────────────────── */}
      <header className="relative z-20 mx-auto flex w-full max-w-6xl items-center justify-between px-6 pt-7 lg:px-10 lg:pt-9">
        <Link href="/" aria-label="Hermite" className="inline-flex items-center">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logo-wordmark.svg" alt="HERMITE" className="h-[18px] w-auto dark:hidden" />
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/hermite-wordmark-white.png" alt="HERMITE" className="hidden h-[18px] w-auto dark:block" />
        </Link>
        <nav className="flex items-center gap-7 text-[13px] text-muted-foreground">
          {step != null && <StepTicker current={step} />}
          {topRight ?? defaultTopRight}
          <a
            href="https://github.com/hermite-sec/hermite"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 transition-colors hover:text-foreground"
          >
            Docs
            <ArrowUpRightIcon className="h-3 w-3" />
          </a>
        </nav>
      </header>

      {/* ── Centered body ───────────────────────────────────────── */}
      <main
        className={cn(
          "relative z-10 mx-auto flex min-h-[calc(100dvh-72px)] w-full max-w-[440px] flex-col justify-center px-6 pb-10",
          "fade-in slide-in-from-bottom-2 animate-in duration-700",
        )}
      >
        {/* Heading */}
        <div className="mb-5 space-y-1.5 text-center">
          {computedEyebrow && (
            <p className="text-[11px] text-muted-foreground uppercase tracking-[0.22em]">{computedEyebrow}</p>
          )}
          <h1 className="hermite-display bg-gradient-to-b from-foreground to-foreground/70 bg-clip-text text-[36px] text-transparent leading-[1.05] tracking-tight sm:text-[42px]">
            {title}
          </h1>
          {lede && <p className="mx-auto max-w-sm pt-1 text-[13.5px] text-muted-foreground leading-relaxed">{lede}</p>}
        </div>

        {/* Glass card */}
        <GlassCard>{children}</GlassCard>
      </main>
    </div>
  );
}

/** The proper Apple-style glass pane: multi-layer border, inner highlight,
 *  drop shadow, grain noise, backdrop blur + saturation. */
function GlassCard({ children }: { children: ReactNode }) {
  return (
    <div
      className={cn(
        "group/card relative rounded-[22px]",
        // Outer dim ring (like a hairline bezel)
        "p-px",
        "bg-gradient-to-b from-foreground/[0.14] to-foreground/[0.04] dark:from-white/[0.18] dark:to-white/[0.04]",
        // Drop shadow for lift
        "shadow-[0_20px_60px_-15px_rgba(0,0,0,0.5)] dark:shadow-[0_20px_60px_-15px_rgba(0,0,0,0.8)]",
      )}
    >
      <div
        className={cn(
          "relative overflow-hidden rounded-[21px] p-5 sm:p-6",
          // The glass surface itself
          "bg-background/80 dark:bg-white/[0.02]",
          "backdrop-blur-2xl backdrop-saturate-150",
          // Subtle top-left glow using a gradient background
          "before:pointer-events-none before:absolute before:inset-0 before:rounded-[21px]",
          "before:bg-gradient-to-br before:from-foreground/[0.03] before:via-transparent before:to-transparent",
          "dark:before:from-white/[0.05]",
        )}
      >
        {/* Grain texture overlay for that Apple-y vibrant look */}
        <GrainOverlay />
        <div className="relative z-10">{children}</div>
      </div>
    </div>
  );
}

/** Mesh-gradient style ambient: 3 slow-drifting blurred orbs + base gradient. */
function Ambient() {
  return (
    <>
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 bg-gradient-to-b from-foreground/[0.02] via-transparent to-foreground/[0.04] dark:from-white/[0.03] dark:to-white/[0.02]"
      />
      {/* Drifting blobs */}
      <div
        aria-hidden
        className="pointer-events-none absolute top-[-10%] -left-24 h-[460px] w-[460px] animate-pulse rounded-full bg-foreground/[0.03] blur-[120px] dark:bg-white/[0.08]"
        style={{ animationDuration: "9s" }}
      />
      <div
        aria-hidden
        className="pointer-events-none absolute top-[20%] right-[-10%] h-[520px] w-[520px] animate-pulse rounded-full bg-foreground/[0.03] blur-[140px] dark:bg-white/[0.05]"
        style={{ animationDuration: "11s", animationDelay: "1.5s" }}
      />
      <div
        aria-hidden
        className="pointer-events-none absolute bottom-[-20%] left-[30%] h-[600px] w-[600px] animate-pulse rounded-full bg-foreground/[0.02] blur-[160px] dark:bg-white/[0.06]"
        style={{ animationDuration: "13s", animationDelay: "3s" }}
      />
    </>
  );
}

/** A faint SVG grain layered at low opacity — gives the glass a vibrant feel. */
function GrainOverlay() {
  const dataUrl =
    'url("data:image/svg+xml;utf8,<svg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 200 200%27><filter id=%27n%27><feTurbulence type=%27fractalNoise%27 baseFrequency=%270.9%27 numOctaves=%272%27/><feColorMatrix values=%270 0 0 0 1  0 0 0 0 1  0 0 0 0 1  0 0 0 0.45 0%27/></filter><rect width=%27100%25%27 height=%27100%25%27 filter=%27url(%23n)%27/></svg>")';
  return (
    <div
      aria-hidden
      className="pointer-events-none absolute inset-0 opacity-[0.035] mix-blend-overlay dark:opacity-[0.06]"
      style={{ backgroundImage: dataUrl, backgroundSize: "200px 200px" }}
    />
  );
}

/** Thin step ticker: "01 — 03" with the current step highlighted. */
function StepTicker({ current }: { current: 1 | 2 | 3 }) {
  return (
    <div className="flex items-center gap-3 text-[13px]">
      <span className="font-mono text-foreground tabular-nums">{String(current).padStart(2, "0")}</span>
      <span className="h-px w-8 bg-foreground/15" />
      <span className="font-mono text-muted-foreground tabular-nums">{String(STEPS.length).padStart(2, "0")}</span>
    </div>
  );
}

export { cn };
