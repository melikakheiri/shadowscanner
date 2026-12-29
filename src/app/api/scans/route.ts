import { NextResponse } from "next/server";
import { listScans, createScan } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function GET() {
  const scans = await listScans();
  return NextResponse.json({ ok: true, scans });
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as { name: string; targetUrl?: string };
    if (!body.name) {
      return NextResponse.json(
        { ok: false, error: "name is required" },
        { status: 400 }
      );
    }
    const scan = await createScan(body);
    return NextResponse.json({ ok: true, scan });
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 500 }
    );
  }
}
