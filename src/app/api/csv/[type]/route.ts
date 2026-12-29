import { NextResponse } from "next/server";
import { listFindings, listAllEvidence } from "@/lib/db/repositories";
import { buildCsv, CsvReportType } from "@/lib/core/csv-exporter";

export const dynamic = "force-dynamic";

export async function GET(
  _req: Request,
  { params }: { params: Promise<{ type: string }> }
) {
  const { type } = await params;
  const validTypes: CsvReportType[] = [
    "all",
    "complete",
    "needs_review",
    "incomplete",
    "human_confirmed",
    "human_rejected",
  ];
  const reportType = (validTypes as string[]).includes(type)
    ? (type as CsvReportType)
    : "all";

  const findings = await listFindings();
  const evidence = await listAllEvidence();

  const byFinding: Record<string, typeof evidence> = {};
  for (const e of evidence) {
    (byFinding[e.findingId] ||= []).push(e);
  }
  const rows = findings.map((f) => ({
    finding: f,
    evidence: byFinding[f.id] ?? [],
  }));

  const csv = buildCsv(rows, reportType);
  const filename = `shadowscanner_${reportType}_${new Date()
    .toISOString()
    .slice(0, 10)}.csv`;

  return new NextResponse(csv, {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}
