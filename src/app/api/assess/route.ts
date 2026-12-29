import { NextResponse } from "next/server";
import { assessAllFindings } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function POST() {
  try {
    const result = await assessAllFindings();
    return NextResponse.json({ ok: true, ...result });
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 500 }
    );
  }
}
