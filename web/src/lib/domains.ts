// Domain-ownership logic for Hermite's Neon-backed verified_domains_v2 table.
// Users prove ownership by publishing a TXT record at _hermite.<domain>; the
// task-creation gate only accepts targets under a verified claim.

import { pool } from "@/lib/db";

import { randomBytes } from "node:crypto";
import { lookup, Resolver } from "node:dns/promises";

export type VerifiedDomainStatus = "pending" | "verified" | "revoked";

export interface VerifiedDomainRow {
  id: string;
  user_id: string;
  domain: string;
  txt_token: string;
  status: VerifiedDomainStatus;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface DomainResponse {
  id: string;
  domain: string;
  status: VerifiedDomainStatus;
  txt_name: string; // _hermite.<domain>
  txt_value: string; // hermite-verify=<token>
  verified_at: string | null;
  created_at: string;
}

const TXT_RECORD_NAME = "_hermite";
const TXT_RECORD_PREFIX = "hermite-verify=";

// Mirrors the CHECK constraint on verified_domains_v2.domain: at least two
// dot-separated labels, [a-z0-9] inner characters plus internal hyphens,
// each label 1-63 chars, overall max 253.
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeDomain(input: string): string {
  return input
    .toLowerCase()
    .trim()
    .replace(/\.$/, "")
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "");
}

export function isValidDomain(d: string): boolean {
  return d.length > 0 && d.length <= 253 && DOMAIN_RE.test(d);
}

export function toResponse(row: VerifiedDomainRow): DomainResponse {
  return {
    id: row.id,
    domain: row.domain,
    status: row.status,
    txt_name: `${TXT_RECORD_NAME}.${row.domain}`,
    txt_value: `${TXT_RECORD_PREFIX}${row.txt_token}`,
    verified_at: row.verified_at,
    created_at: row.created_at,
  };
}

function newTxtToken(): string {
  return randomBytes(16).toString("hex");
}

export async function listDomains(userId: string): Promise<VerifiedDomainRow[]> {
  const r = await pool.query<VerifiedDomainRow>(
    "SELECT id::text, user_id, domain, txt_token, status, verified_at, created_at, updated_at FROM verified_domains_v2 WHERE user_id=$1 ORDER BY created_at DESC",
    [userId],
  );
  return r.rows;
}

export class DomainTakenError extends Error {
  constructor() {
    super("This domain is already claimed by another user.");
    this.name = "DomainTakenError";
  }
}

export async function addDomain(userId: string, rawDomain: string): Promise<VerifiedDomainRow> {
  const domain = normalizeDomain(rawDomain);
  if (!isValidDomain(domain)) {
    throw new Error("Invalid domain. Use the apex form like example.com.");
  }
  try {
    const r = await pool.query<VerifiedDomainRow>(
      `INSERT INTO verified_domains_v2 (user_id, domain, txt_token)
       VALUES ($1, $2, $3)
       RETURNING id::text, user_id, domain, txt_token, status, verified_at, created_at, updated_at`,
      [userId, domain, newTxtToken()],
    );
    return r.rows[0];
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("uq_verified_domains_v2_domain")) throw new DomainTakenError();
    throw err;
  }
}

export async function deleteDomain(userId: string, id: string): Promise<boolean> {
  const r = await pool.query("DELETE FROM verified_domains_v2 WHERE id=$1 AND user_id=$2", [id, userId]);
  return (r.rowCount ?? 0) > 0;
}

export async function getDomain(userId: string, id: string): Promise<VerifiedDomainRow | null> {
  const r = await pool.query<VerifiedDomainRow>(
    "SELECT id::text, user_id, domain, txt_token, status, verified_at, created_at, updated_at FROM verified_domains_v2 WHERE id=$1 AND user_id=$2",
    [id, userId],
  );
  return r.rows[0] ?? null;
}

export class VerificationFailedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VerificationFailedError";
  }
}

// Look up _hermite.<domain> TXT records and check for our verify token.
// Uses the system resolver; a corporate network with no DNS could fail here.
export async function verifyDomain(userId: string, id: string): Promise<VerifiedDomainRow> {
  const row = await getDomain(userId, id);
  if (!row) throw new VerificationFailedError("Domain not found.");
  if (row.status === "verified") return row;

  const host = `${TXT_RECORD_NAME}.${row.domain}`;
  const resolver = new Resolver();
  let records: string[][];
  try {
    records = await resolver.resolveTxt(host);
  } catch (err) {
    const code = (err as { code?: string }).code ?? "ERR";
    throw new VerificationFailedError(`DNS lookup failed for ${host} (${code}).`);
  }
  const want = `${TXT_RECORD_PREFIX}${row.txt_token}`;
  // resolveTxt returns an array of arrays (each inner array is a split TXT value).
  const found = records.some((chunks) => chunks.join("").trim() === want);
  if (!found) {
    throw new VerificationFailedError(`TXT record not found or did not match. Expected: ${want}`);
  }
  const r = await pool.query<VerifiedDomainRow>(
    `UPDATE verified_domains_v2
       SET status='verified', verified_at=now(), updated_at=now()
     WHERE id=$1 AND user_id=$2 AND status='pending'
     RETURNING id::text, user_id, domain, txt_token, status, verified_at, created_at, updated_at`,
    [id, userId],
  );
  return r.rows[0] ?? (await getDomain(userId, id))!;
}

// Suppress "unused import" warning without changing behavior; `lookup` is kept
// here for future diagnostic routes that may want a direct A/AAAA probe.
void lookup;
