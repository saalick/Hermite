"use client";

import { useCallback, useEffect, useState } from "react";

import { CheckCircle2Icon, CircleDashedIcon, CopyIcon, Trash2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { VerifiedDomain } from "@/lib/types";

export default function DomainsPage() {
  const [domains, setDomains] = useState<VerifiedDomain[]>([]);
  const [loading, setLoading] = useState(true);
  const [newDomain, setNewDomain] = useState("");
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setDomains(await api.listDomains());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    setAddError(null);
    if (!newDomain.trim()) return;
    setAdding(true);
    try {
      const d = await api.addDomain(newDomain.trim().toLowerCase());
      setDomains((prev) => [d, ...prev]);
      setNewDomain("");
    } catch (err) {
      setAddError(err instanceof Error ? err.message : t("Could not add domain"));
    } finally {
      setAdding(false);
    }
  }

  async function handleVerify(id: number) {
    setActionBusy(id);
    setActionError(null);
    try {
      const d = await api.verifyDomain(id);
      setDomains((prev) => prev.map((x) => (x.id === id ? d : x)));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t("Verification failed"));
    } finally {
      setActionBusy(null);
    }
  }

  async function handleDelete(id: number) {
    setActionBusy(id);
    try {
      await api.deleteDomain(id);
      setDomains((prev) => prev.filter((x) => x.id !== id));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t("Could not remove domain"));
    } finally {
      setActionBusy(null);
    }
  }

  function copy(text: string) {
    void navigator.clipboard.writeText(text);
  }

  return (
    <div className="mx-auto w-full max-w-3xl space-y-14 px-6 py-16">
      <div className="space-y-5">
        <p className="text-xs uppercase tracking-[0.2em] text-muted-foreground">Access</p>
        <h1 className="hermite-display text-6xl">{t("Verified domains.")}</h1>
        <p className="max-w-xl text-base leading-relaxed text-muted-foreground">
          {t(
            "Hermite only scans targets you have proven to own. Add a domain, publish a DNS TXT record, then run autonomous pentests against it or any subdomain.",
          )}
        </p>
      </div>

      <section className="space-y-4 border-t pt-10">
        <div className="space-y-1">
          <p className="text-xs uppercase tracking-wider text-muted-foreground">01. Add</p>
          <h2 className="font-serif text-2xl">{t("Claim a domain")}</h2>
        </div>
        <form onSubmit={handleAdd} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="new-domain" className="text-xs uppercase tracking-wider text-muted-foreground">
              {t("Apex domain")}
            </Label>
            <Input
              id="new-domain"
              placeholder="example.com"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              disabled={adding}
              className="h-11 rounded-none border-x-0 border-t-0 border-b bg-transparent px-0 font-mono text-base shadow-none focus-visible:border-foreground focus-visible:ring-0"
            />
          </div>
          <Button
            type="submit"
            disabled={adding || !newDomain.trim()}
            className="h-11 rounded-none px-6 text-sm uppercase tracking-wider"
          >
            {adding ? t("Adding…") : t("Add →")}
          </Button>
          {addError && <p className="text-sm text-destructive">{addError}</p>}
        </form>
      </section>

      {actionError && <p className="text-sm text-destructive">{actionError}</p>}

      <section className="space-y-6 border-t pt-10">
        <div className="flex items-end justify-between">
          <div className="space-y-1">
            <p className="text-xs uppercase tracking-wider text-muted-foreground">02. Verify</p>
            <h2 className="font-serif text-2xl">{t("Your claims")}</h2>
          </div>
          <p className="text-xs text-muted-foreground">
            {domains.length === 0 ? t("None yet") : t("{n} total", { n: domains.length })}
          </p>
        </div>

        {loading && <p className="text-sm text-muted-foreground">{t("Loading…")}</p>}

        {!loading && domains.length === 0 && (
          <p className="border-t border-dashed py-16 text-center text-sm text-muted-foreground">
            {t("No domains yet. Add your first one above.")}
          </p>
        )}

        <ul className="divide-y border-t border-b">
          {domains.map((d) => (
            <li key={d.id} className="space-y-4 py-6">
              <div className="flex items-center justify-between gap-4">
                <div className="flex items-baseline gap-4">
                  <span className="font-mono text-xl">{d.domain}</span>
                  {d.status === "verified" ? (
                    <span className="inline-flex items-center gap-1.5 text-xs uppercase tracking-wider">
                      <CheckCircle2Icon className="h-3.5 w-3.5" />
                      {t("Verified")}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 text-xs uppercase tracking-wider text-muted-foreground">
                      <CircleDashedIcon className="h-3.5 w-3.5" />
                      {t("Pending")}
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => handleDelete(d.id)}
                  disabled={actionBusy === d.id}
                  aria-label={t("Remove")}
                  className="text-muted-foreground hover:text-foreground"
                >
                  <Trash2Icon className="h-4 w-4" />
                </button>
              </div>

              {d.status === "verified" ? (
                <p className="text-sm text-muted-foreground">
                  {t("Verified on {date}", {
                    date: d.verified_at ? new Date(d.verified_at).toLocaleString() : "—",
                  })}
                </p>
              ) : (
                <div className="space-y-4">
                  <p className="text-sm leading-relaxed text-muted-foreground">
                    {t("Publish this TXT record on your DNS, then press Verify. Propagation can take a few minutes.")}
                  </p>
                  <div className="space-y-2 border-l-2 pl-4 font-mono text-sm">
                    <div className="flex items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="text-[10px] uppercase tracking-wider text-muted-foreground">{t("Name")}</div>
                        <div className="truncate">{d.txt_name}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => copy(d.txt_name)}
                        className="text-muted-foreground hover:text-foreground"
                        aria-label={t("Copy name")}
                      >
                        <CopyIcon className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <div className="flex items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="text-[10px] uppercase tracking-wider text-muted-foreground">{t("Value")}</div>
                        <div className="truncate">{d.txt_value}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => copy(d.txt_value)}
                        className="text-muted-foreground hover:text-foreground"
                        aria-label={t("Copy value")}
                      >
                        <CopyIcon className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                  <Button
                    onClick={() => handleVerify(d.id)}
                    disabled={actionBusy === d.id}
                    variant="outline"
                    className="h-10 rounded-none px-6 text-xs uppercase tracking-wider"
                  >
                    {actionBusy === d.id ? t("Checking DNS…") : t("Verify →")}
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
