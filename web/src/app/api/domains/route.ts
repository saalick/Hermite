// GET  /api/domains          — list the caller's verified_domains_v2 rows
// POST /api/domains          — add a new domain and return a TXT challenge
import { NextResponse } from "next/server";

import { addDomain, DomainTakenError, listDomains, toResponse } from "@/lib/domains";
import { neonAuth } from "@/lib/neon-auth";

export const dynamic = "force-dynamic";

async function currentUserId(): Promise<string | null> {
  const { data } = await neonAuth.getSession();
  return data?.user?.id ?? null;
}

export async function GET() {
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const rows = await listDomains(userId);
  return NextResponse.json({ domains: rows.map(toResponse) });
}

export async function POST(request: Request) {
  const userId = await currentUserId();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  let body: { domain?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }
  if (typeof body.domain !== "string" || !body.domain.trim()) {
    return NextResponse.json({ error: "domain is required" }, { status: 400 });
  }
  try {
    const row = await addDomain(userId, body.domain);
    return NextResponse.json(toResponse(row), { status: 201 });
  } catch (err) {
    if (err instanceof DomainTakenError) {
      return NextResponse.json({ error: err.message }, { status: 409 });
    }
    const msg = err instanceof Error ? err.message : "Could not add this domain";
    return NextResponse.json({ error: msg }, { status: 400 });
  }
}
