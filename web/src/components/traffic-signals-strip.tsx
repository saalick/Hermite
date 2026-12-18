"use client";

// Read-only surfacing of passive signals and canary reflections for a set of
// recorded exchanges (POST /api/traffic/signals). Used by the traffic inspector
// (the selected exchange) and the findings detail page (a finding's bound
// traffic). A signal or reflection is a lead to confirm, not proof; nothing here
// sends or writes.

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { CanaryReflectionHit, TrafficSignal } from "@/lib/types";
import { cn } from "@/lib/utils";

function severityTone(sev: string): string {
  switch (sev.toLowerCase()) {
    case "critical":
    case "high":
      return "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400";
    case "medium":
      return "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400";
    default:
      return "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400";
  }
}

export function TrafficSignalsStrip({ ids, className }: { readonly ids: string[]; readonly className?: string }) {
  const [signals, setSignals] = React.useState<TrafficSignal[]>([]);
  const [canary, setCanary] = React.useState<CanaryReflectionHit[]>([]);
  const [state, setState] = React.useState<"loading" | "error" | "done">("done");

  React.useEffect(() => {
    if (ids.length === 0) {
      setState("done");
      setSignals([]);
      setCanary([]);
      return;
    }
    let alive = true;
    setState("loading");
    api
      .trafficSignals(ids)
      .then((rep) => {
        if (!alive) return;
        setSignals((rep.results ?? []).flatMap((r) => r.signals ?? []));
        setCanary(rep.canary ?? []);
        setState("done");
      })
      .catch(() => {
        if (alive) setState("error");
      });
    return () => {
      alive = false;
    };
  }, [ids]);

  if (state === "loading") {
    return <div className={cn("text-muted-foreground text-xs", className)}>{t("Analyzing signals…")}</div>;
  }
  if (state === "error") {
    return <div className={cn("text-muted-foreground text-xs", className)}>{t("Signal analysis unavailable")}</div>;
  }
  if (signals.length === 0 && canary.length === 0) {
    return (
      <div className={cn("text-muted-foreground text-xs", className)}>{t("No passive signals or reflections")}</div>
    );
  }
  return (
    <div className={cn("flex flex-col gap-2", className)}>
      {signals.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {signals.map((s, i) => (
            <Badge
              key={`${s.rule_id}-${i}`}
              variant="outline"
              className={cn("font-mono text-[11px]", severityTone(s.severity))}
              title={s.evidence || s.title}
            >
              {s.type}
            </Badge>
          ))}
        </div>
      )}
      {canary.length > 0 && (
        <div className="flex flex-col gap-1">
          {canary.map((h, i) => (
            <div key={`${h.response_id}-${i}`} className="flex flex-wrap items-center gap-1.5 text-xs">
              <Badge
                variant="outline"
                className="border-fuchsia-500/30 bg-fuchsia-500/10 text-[11px] text-fuchsia-600 dark:text-fuchsia-400"
              >
                {h.second_order ? t("stored reflection") : t("reflected input")}
              </Badge>
              {h.broke_out && (
                <Badge
                  variant="outline"
                  className="border-red-500/30 bg-red-500/10 text-[11px] text-red-600 dark:text-red-400"
                >
                  {t("markup survived")}
                </Badge>
              )}
              <span className="text-muted-foreground">
                {h.origin_field ? `${h.origin_field} · ` : ""}
                {h.context || ""}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
