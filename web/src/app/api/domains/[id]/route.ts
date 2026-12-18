// DELETE /api/domains/[id]  — remove a domain the caller owns
import { NextResponse } from "next/server";

import { deleteDomain } from "@/lib/domains";
import { neonAuth } from "@/lib/neon-auth";

export const dynamic = "force-dynamic";

export async function DELETE(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { data } = await neonAuth.getSession();
  const userId = data?.user?.id;
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { id } = await params;
  const ok = await deleteDomain(userId, id);
  if (!ok) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return new NextResponse(null, { status: 204 });
}
