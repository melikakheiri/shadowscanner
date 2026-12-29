import { NextResponse } from "next/server";
import { evaluateAllEngines } from "@/lib/core/offline-validation";
import { insertEngineRun } from "@/lib/db/repositories";

export const dynamic = "force-dynamic";

export async function POST() {
  try {
    const results = await evaluateAllEngines();
    const savedRuns = [];
    for (const r of results) {
      const run = await insertEngineRun({
        engineCode: r.engineCode,
        engineName: r.engineName,
        engineVersion: r.engineVersion,
        finishedAt: new Date(),
        findingsCount: r.tp + r.fp,
        tpCount: r.tp,
        tnCount: r.tn,
        fpCount: r.fp,
        fnCount: r.fn,
        evidenceCompleteness: r.evidenceCompleteness,
        duplicateRate: r.duplicateRate,
        verified: r.verified,
      });
      savedRuns.push(run);
    }
    return NextResponse.json({ ok: true, results, savedRuns: savedRuns.length });
  } catch (err) {
    console.error(err);
    return NextResponse.json(
      { ok: false, error: (err as Error).message },
      { status: 500 }
    );
  }
}
