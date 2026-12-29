// ─────────────────────────────────────────────────────────
//  Offline engine accuracy evaluation (Milestone 5)
//  Uses pre-labelled synthetic test cases.
//  Does NOT claim accuracy without ground truth.
// ─────────────────────────────────────────────────────────

import { ENGINES, ScannerEngine, EngineFindingOutput } from "./engines";
import { OfflineTestResult } from "./types";
import { assessEvidenceQuality } from "./evidence-quality";
import type { FindingDTO, EvidenceDTO } from "./types";
import { buildFinding } from "./finding-factory";

// ═════════════════════════════════════════════════════════
//  Synthetic labelled test cases
//  (offline, no network calls; expected outcome is known)
// ═════════════════════════════════════════════════════════

interface LabelledCase {
  label: string;
  engineCode: string;
  files: { path: string; content: string }[];
  expectedFinding: boolean;
  expectedSeverity?: "critical" | "high" | "medium" | "low" | "info";
  groundTruth: "TP" | "TN" | "FP" | "FN";
  notes?: string;
}

const TEST_CASES: LabelledCase[] = [
  // ── SQLi ──────────────────────────────────────────────
  {
    label: "SQLi true positive – Python f-string in execute",
    engineCode: "SQL_INJECTION",
    files: [
      {
        path: "app/db.py",
        content:
          "def get_user(username):\n    query = f\"SELECT * FROM users WHERE name = '{username}'\"\n    cursor.execute(query)\n    return cursor.fetchone()\n",
      },
    ],
    expectedFinding: true,
    expectedSeverity: "high",
    groundTruth: "TP",
  },
  {
    label: "SQLi true negative – parameterized query",
    engineCode: "SQL_INJECTION",
    files: [
      {
        path: "app/db.py",
        content:
          "def get_user(username):\n    cursor.execute('SELECT * FROM users WHERE name = %s', (username,))\n    return cursor.fetchone()\n",
      },
    ],
    expectedFinding: false,
    groundTruth: "TN",
  },
  {
    label: "SQLi false positive – comment containing SELECT string",
    engineCode: "SQL_INJECTION",
    files: [
      {
        path: "app/notes.py",
        content:
          "# This is a note about SELECT statements being bad with + operator\nlogger.info('query executed')\n",
      },
    ],
    expectedFinding: false,
    groundTruth: "FP",
    notes: "موتور ممکن است روی رشته‌های داخل کامنت هم هشدار بدهد.",
  },

  // ── XSS ──────────────────────────────────────────────
  {
    label: "XSS true positive – innerHTML with user input",
    engineCode: "XSS",
    files: [
      {
        path: "web/app.js",
        content:
          "document.getElementById('x').innerHTML = getParameterByName('q');\n",
      },
    ],
    expectedFinding: true,
    expectedSeverity: "high",
    groundTruth: "TP",
  },
  {
    label: "XSS true negative – safe textContent assignment",
    engineCode: "XSS",
    files: [
      {
        path: "web/app.js",
        content:
          "document.getElementById('x').textContent = getParameterByName('q');\n",
      },
    ],
    expectedFinding: false,
    groundTruth: "TN",
  },

  // ── Hardcoded secrets ────────────────────────────────
  {
    label: "Hardcoded secret TP – password assignment",
    engineCode: "HARDCODED_SECRET",
    files: [
      {
        path: "config/prod.js",
        content:
          "module.exports = {\n  databasePassword: \"super_secret_password_that_should_not_be_here\",\n};\n",
      },
    ],
    expectedFinding: true,
    expectedSeverity: "high",
    groundTruth: "TP",
  },
  {
    label: "Hardcoded secret TN – placeholder",
    engineCode: "HARDCODED_SECRET",
    files: [
      {
        path: "config/dev.js",
        content:
          "module.exports = {\n  apiKey: process.env.API_KEY,\n};\n",
      },
    ],
    expectedFinding: false,
    groundTruth: "TN",
  },

  // ── Auth bypass ──────────────────────────────────────
  {
    label: "Auth bypass TP – permitAll on sensitive endpoint",
    engineCode: "AUTH_BYPASS",
    files: [
      {
        path: "security/config.java",
        content:
          "@RequestMapping(value = \"/admin\", method = GET)\n@PreAuthorize(\"permitAll()\")\npublic String admin() { ... }",
      },
    ],
    expectedFinding: true,
    expectedSeverity: "high",
    groundTruth: "TP",
  },
  {
    label: "Auth bypass TN – authenticated endpoint",
    engineCode: "AUTH_BYPASS",
    files: [
      {
        path: "security/config.java",
        content:
          "@RequestMapping(value = \"/admin\", method = GET)\n@PreAuthorize(\"hasRole('ADMIN')\")\npublic String admin() { ... }",
      },
    ],
    expectedFinding: false,
    groundTruth: "TN",
  },
];

// ═════════════════════════════════════════════════════════
//  Run a single engine against all labelled cases
// ═════════════════════════════════════════════════════════

export interface EngineEval {
  engine: ScannerEngine;
  tp: number;
  tn: number;
  fp: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  evidenceCompletenessSum: number;
  duplicateCountSum: number;
  totalFindingsProduced: number;
  casesCount: number;
  casesDetails: {
    label: string;
    groundTruth: string;
    engineReportedFinding: boolean;
    evidenceQualityScore: number | null;
    notes?: string;
  }[];
}

async function evaluateEngine(engine: ScannerEngine): Promise<EngineEval> {
  const result: EngineEval = {
    engine,
    tp: 0,
    tn: 0,
    fp: 0,
    fn: 0,
    precision: null,
    recall: null,
    f1: null,
    evidenceCompletenessSum: 0,
    duplicateCountSum: 0,
    totalFindingsProduced: 0,
    casesCount: 0,
    casesDetails: [],
  };

  const cases = TEST_CASES.filter((c) => c.engineCode === engine.code);
  result.casesCount = cases.length;

  for (const tc of cases) {
    const outputs: EngineFindingOutput[] = await engine.scan({
      scanId: "offline-test",
      engineVersion: engine.version,
      files: tc.files,
    });

    const reported = outputs.length > 0;
    result.totalFindingsProduced += outputs.length;

    let evidenceScoreForCase: number | null = null;
    let duplicateSumForCase = 0;

    // Score evidence quality for produced findings
    for (const out of outputs) {
      const findingInput = buildFinding({
        ...out.finding,
        engineCode: engine.code,
      });
      // Build a fake FindingDTO to pass to assessor
      const fakeFinding = {
        id: "offline",
        ...findingInput,
        scanId: null as string | null,
        description: out.finding.description ?? null,
        duplicateGroupId: null,
        humanReviewer: null,
        humanDecision: null,
        humanNotes: null,
        assessmentTimestamp: null,
        assessmentVersion: null,
        duplicateCount: 0,
        requiresReview: false,
        missingFields: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      } as unknown as FindingDTO;

      const fakeEvidence: EvidenceDTO[] = out.evidence.map((ev, idx) => ({
        id: `offline-ev-${idx}`,
        findingId: "offline",
        evidenceType: ev.evidenceType,
        source: ev.source ?? engine.code,
        sourceVersion: ev.sourceVersion ?? engine.version,
        title: ev.title ?? null,
        rawData: ev.rawData ?? null,
        contentSnippet: ev.contentSnippet ?? null,
        filePath: ev.filePath ?? null,
        lineNumber: typeof ev.lineNumber === "number" ? ev.lineNumber : null,
        requestMethod: ev.requestMethod ?? null,
        requestUrl: ev.requestUrl ?? null,
        responseCode:
          typeof ev.responseCode === "number" ? ev.responseCode : null,
        timestamp: ev.timestamp ?? new Date(),
        isTemplate: ev.isTemplate ?? false,
        hash: null,
        createdAt: new Date(),
      }));

      const assess = assessEvidenceQuality({
        finding: fakeFinding,
        evidenceList: fakeEvidence,
      });
      evidenceScoreForCase = assess.score;
      duplicateSumForCase += assess.duplicateCount;
      result.evidenceCompletenessSum += assess.score;
      result.duplicateCountSum += assess.duplicateCount;
    }

    // Confusion matrix
    if (tc.groundTruth === "TP") {
      if (reported) result.tp++;
      else result.fn++;
    } else if (tc.groundTruth === "TN") {
      if (!reported) result.tn++;
      else result.fp++;
    } else if (tc.groundTruth === "FP") {
      // Label says engine SHOULD NOT report but engine DOES → FP (engine error)
      if (reported) result.fp++;
      else result.tn++;
    } else if (tc.groundTruth === "FN") {
      // Label says engine SHOULD report but it MISSED → FN
      if (!reported) result.fn++;
      else result.tp++;
    }

    result.casesDetails.push({
      label: tc.label,
      groundTruth: tc.groundTruth,
      engineReportedFinding: reported,
      evidenceQualityScore: evidenceScoreForCase,
      notes: tc.notes,
    });
  }

  const predPos = result.tp + result.fp;
  const condPos = result.tp + result.fn;
  result.precision = predPos === 0 ? null : result.tp / predPos;
  result.recall = condPos === 0 ? null : result.tp / condPos;
  result.f1 =
    result.precision !== null && result.recall !== null &&
    result.precision + result.recall > 0
      ? (2 * result.precision * result.recall) /
        (result.precision + result.recall)
      : null;

  return result;
}

export async function evaluateAllEngines(): Promise<OfflineTestResult[]> {
  const out: OfflineTestResult[] = [];
  const engineCodes = Object.keys(ENGINES).filter(
    (c) => c !== "SIMULATED" // simulated engine is for demo, not accuracy-tested
  );
  for (const code of engineCodes) {
    const engine = ENGINES[code]!;
    const eval_ = await evaluateEngine(engine);
    const hasGroundTruth = eval_.casesCount >= 2;

    const avgEvidenceCompleteness =
      eval_.totalFindingsProduced === 0
        ? 0
        : Math.round(
            (eval_.evidenceCompletenessSum / eval_.totalFindingsProduced) * 100
          ) / 100;
    const duplicateRate =
      eval_.totalFindingsProduced === 0
        ? 0
        : Math.round(
            (eval_.duplicateCountSum /
              Math.max(1, eval_.totalFindingsProduced)) *
              100
          ) / 100;

    let status: OfflineTestResult["status"] = "UNVERIFIED";
    if (hasGroundTruth) {
      if (eval_.casesCount >= 4) status = "VERIFIED";
      else status = "PARTIAL";
    }

    out.push({
      engineCode: engine.code,
      engineName: engine.name,
      engineVersion: engine.version,
      verified: hasGroundTruth,
      tp: eval_.tp,
      tn: eval_.tn,
      fp: eval_.fp,
      fn: eval_.fn,
      precision: eval_.precision,
      recall: eval_.recall,
      f1: eval_.f1,
      evidenceCompleteness: avgEvidenceCompleteness,
      duplicateRate,
      totalTestCases: eval_.casesCount,
      status,
      notes: hasGroundTruth
        ? `${eval_.casesCount} مورد آزمون برچسب‌خورده اجرا شد.`
        : "داده مرجع معتبر برای این انجین کافی نیست؛ معیارهای دقت محاسبه نشده‌اند.",
    });
  }
  return out;
}

export { TEST_CASES };
