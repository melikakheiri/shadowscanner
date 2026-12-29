import { NextResponse } from "next/server";
import {
  getFinding,
  listEvidenceForFinding,
  listAssessmentHistory,
} from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function GET(
  _req: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  const finding = await getFinding(id);
  if (!finding) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  const evidence = await listEvidenceForFinding(id);
  const history = await listAssessmentHistory(id);
  return NextResponse.json({ finding, evidence, history });
}
