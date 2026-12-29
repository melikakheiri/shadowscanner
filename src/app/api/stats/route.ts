import { NextResponse } from "next/server";
import { getDashboardStats } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function GET() {
  const stats = await getDashboardStats();
  return NextResponse.json({ ok: true, stats });
}
