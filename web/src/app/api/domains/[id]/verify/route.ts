// POST /api/domains/[id]/verify — resolve _hermite.<domain> TXT, flip status
import { NextResponse } from "next/server";

import { toResponse, VerificationFailedError, verifyDomain } from "@/lib/domains";
import { neonAuth } from "@/lib/neon-auth";

export const dynamic = "force-dynamic";

export async function POST(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { data } = await neonAuth.getSession();
  const userId = data?.user?.id;
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { id } = await params;
  try {
    const row = await verifyDomain(userId, id);
    return NextResponse.json(toResponse(row));
  } catch (err) {
    if (err instanceof VerificationFailedError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    const msg = err instanceof Error ? err.message : "Verification failed";
    return NextResponse.json({ error: msg }, { status: 400 });
  }
}
