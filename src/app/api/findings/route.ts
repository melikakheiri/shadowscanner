import { NextResponse } from "next/server";
import { listFindings } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const scanId = searchParams.get("scanId") ?? undefined;
  const quality = searchParams.get("quality") ?? undefined;
  const severity = searchParams.get("severity") ?? undefined;
  const review = searchParams.get("requiresReview");
  const human = searchParams.get("humanDecision") ?? undefined;

  let all = await listFindings(scanId);
  if (quality) all = all.filter((f) => f.evidenceQuality === quality);
  if (severity) all = all.filter((f) => f.severity === severity);
  if (review !== null) {
    const wantReview = review === "true" || review === "1";
    all = all.filter((f) => f.requiresReview === wantReview);
  }
  if (human) all = all.filter((f) => f.humanDecision === human);

  return NextResponse.json({ count: all.length, findings: all });
}
