import { NextResponse } from "next/server";
import { applyHumanDecision } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      findingId: string;
      decision: "confirmed" | "rejected";
      reviewer?: string;
      notes?: string;
    };
    if (!body.findingId || !body.decision) {
      return NextResponse.json(
        { ok: false, error: "findingId and decision are required" },
        { status: 400 }
      );
    }
    if (body.decision !== "confirmed" && body.decision !== "rejected") {
      return NextResponse.json(
        { ok: false, error: "decision must be confirmed or rejected" },
        { status: 400 }
      );
    }
    const updated = await applyHumanDecision(
      body.findingId,
      body.decision,
      body.reviewer ?? "human-reviewer",
      body.notes
    );
    return NextResponse.json({ ok: true, finding: updated });
  } catch (err) {
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 500 }
    );
  }
}
