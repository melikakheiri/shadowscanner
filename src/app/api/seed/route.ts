import { NextResponse } from "next/server";
import { db } from "@/db";
import {
  scans,
  findings,
  evidence,
} from "@/db/schema";
import { generateSyntheticDataset } from "@/lib/core/synthetic-data";
import { assessAllFindings } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

function normalizeQualityToInitial(p: string): string {
  // Findings start with MISSING; the assessment will fix them
  return "MISSING";
}

export async function POST(req: Request) {
  try {
    const body = (await req.json().catch(() => ({}))) as { count?: number };
    const count = Math.min(Math.max(body.count ?? 500, 10), 10000);

    // Wipe previous simulated data only (leave human-created data if any)
    await db.delete(evidence);
    await db.delete(findings);
    await db.delete(scans);

    const ds = generateSyntheticDataset({ numFindings: count, numScans: Math.max(1, Math.floor(count / 100)) });

    // Insert scans
    if (ds.scans.length > 0) {
      await db.insert(scans).values(
        ds.scans.map((s) => ({
          id: s.id,
          name: s.name,
          targetUrl: "local://source-code",
          targetType: "source_code",
          engineVersion: "1.0.0",
          status: "completed",
          startedAt: new Date(),
          finishedAt: new Date(),
        }))
      );
    }

    // Insert findings in batches
    const findingRows = ds.findings.map((f) => ({
      scanId: f.scanId,
      engineCode: f.engineCode,
      title: f.title,
      description: f.description,
      severity: f.severity,
      confidence: f.confidence,
      category: f.category,
      cweId: f.cweId,
      location: f.location,
      parameter: f.parameter,
      riskScore: f.riskScore,
      status: f.status,
      validation: f.validation,
      validationSource: "engine",
      evidenceQuality: normalizeQualityToInitial(f.qualityProfile),
      evidenceQualityScore: 0,
      duplicateCount: 0,
      requiresReview: true,
      missingFields: [],
      consistencyStatus: "UNKNOWN",
      isSimulated: true,
    }));

    const insertedFindings: { id: string }[] = [];
    const chunkSize = 500;
    for (let i = 0; i < findingRows.length; i += chunkSize) {
      const chunk = findingRows.slice(i, i + chunkSize);
      const ins = await db
        .insert(findings)
        .values(chunk)
        .returning({ id: findings.id });
      insertedFindings.push(...ins);
    }

    // Map findingIndex → actual inserted id
    const indexToId = new Map<number, string>();
    insertedFindings.forEach((r, idx) => indexToId.set(idx, r.id));

    // Insert evidence
    const evidenceRows = ds.evidence
      .map((e) => {
        const fid = indexToId.get(e.findingIndex);
        if (!fid) return null;
        return {
          findingId: fid,
          evidenceType: e.evidenceType,
          source: e.source,
          sourceVersion: e.sourceVersion,
          title: e.title,
          rawData: null,
          contentSnippet: e.contentSnippet,
          filePath: e.filePath,
          lineNumber: e.lineNumber,
          requestMethod: e.requestMethod,
          requestUrl: e.requestUrl,
          responseCode: e.responseCode,
          timestamp: e.timestamp,
          isTemplate: e.isTemplate,
          hash: e.hash,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);

    // Insert in chunks to avoid payload limits
    const evChunkSize = 500;
    for (let i = 0; i < evidenceRows.length; i += evChunkSize) {
      const chunk = evidenceRows.slice(i, i + evChunkSize);
      await db.insert(evidence).values(chunk);
    }

    // Run full evidence quality assessment
    const assessResult = await assessAllFindings();

    return NextResponse.json({
      ok: true,
      scans: ds.scans.length,
      findings: ds.findings.length,
      evidence: evidenceRows.length,
      ...assessResult,
    });
  } catch (err) {
    console.error("Seed error:", err);
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 500 }
    );
  }
}
