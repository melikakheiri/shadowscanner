// Minimal assertion-based test suite for core evidence-quality logic.
// Run with: npx tsx src/lib/core/__tests__/evidence-quality.test.ts

import { assessEvidenceQuality } from "../evidence-quality";
import type { FindingDTO, EvidenceDTO } from "../types";

let passed = 0;
let failed = 0;

function assert<T>(
  name: string,
  actual: T,
  expected: T,
  cmp?: (a: T, b: T) => boolean
) {
  const ok = cmp ? cmp(actual, expected) : actual === expected;
  if (ok) {
    console.log(`  ✓ ${name}`);
    passed++;
  } else {
    console.log(`  ✗ ${name}`);
    console.log(`    expected: ${JSON.stringify(expected)}`);
    console.log(`    actual:   ${JSON.stringify(actual)}`);
    failed++;
  }
}

function makeFinding(
  overrides: Partial<FindingDTO> = {}
): FindingDTO {
  return {
    id: "f1",
    scanId: null,
    engineCode: "TEST",
    title: "Test finding",
    description: "desc",
    severity: "high",
    confidence: 0.75,
    category: "test",
    cweId: "CWE-000",
    location: "test.ts:10",
    parameter: "id",
    riskScore: 7,
    status: "open",
    validation: "pending",
    validationResult: null,
    validationSource: null,
    evidenceQuality: "MISSING",
    evidenceQualityScore: 0,
    assessmentReason: null,
    evidenceSource: null,
    duplicateCount: 0,
    requiresReview: true,
    assessmentTimestamp: null,
    assessmentVersion: null,
    missingFields: [],
    consistencyStatus: "UNKNOWN",
    duplicateGroupId: null,
    humanReviewer: null,
    humanDecision: null,
    humanNotes: null,
    isSimulated: false,
    createdAt: new Date(),
    updatedAt: new Date(),
    ...overrides,
  };
}

function makeEvidence(
  overrides: Partial<EvidenceDTO> = {}
): EvidenceDTO {
  return {
    id: "e1",
    findingId: "f1",
    evidenceType: "code_snippet",
    source: "TEST",
    sourceVersion: "1.0.0",
    title: "test evidence",
    rawData: null,
    contentSnippet: "const x = 1;",
    filePath: "test.ts",
    lineNumber: 10,
    requestMethod: null,
    requestUrl: null,
    responseCode: null,
    timestamp: new Date(),
    isTemplate: false,
    hash: null,
    createdAt: new Date(),
    ...overrides,
  };
}

console.log("\n▸ Evidence quality assessment tests\n");

// 1. No evidence → MISSING
{
  const f = makeFinding();
  const r = assessEvidenceQuality({ finding: f, evidenceList: [] });
  assert("No evidence → MISSING", r.quality, "MISSING");
  assert("No evidence score ≤ 20", r.score <= 20, true);
  assert("No evidence requires review", r.requiresReview, true);
}

// 2. Complete evidence → COMPLETE and high score
{
  const f = makeFinding();
  const ev = makeEvidence();
  const r = assessEvidenceQuality({ finding: f, evidenceList: [ev] });
  assert("Complete evidence is COMPLETE", r.quality, "COMPLETE");
  assert("Complete evidence score ≥ 70", r.score >= 70, true);
  assert("No missing fields when all present", r.missingFields.length, 0);
}

// 3. Template-only evidence
{
  const f = makeFinding();
  const ev = makeEvidence({ isTemplate: true, contentSnippet: "[TEMPLATE]" });
  const r = assessEvidenceQuality({ finding: f, evidenceList: [ev] });
  assert("Template evidence → TEMPLATE_ONLY", r.quality, "TEMPLATE_ONLY");
}

// 4. Duplicate evidence
{
  const f = makeFinding();
  const ev1 = makeEvidence({ id: "e1", hash: "same" });
  const ev2 = makeEvidence({ id: "e2", hash: "same" });
  const r = assessEvidenceQuality({ finding: f, evidenceList: [ev1, ev2] });
  assert("Duplicate detected (count=1)", r.duplicateCount, 1);
}

// 5. High confidence without evidence → contradiction
{
  const f = makeFinding({ confidence: 0.95 });
  const r = assessEvidenceQuality({ finding: f, evidenceList: [] });
  assert("High confidence no evidence → contradictory", r.consistencyStatus === "CONTRADICTORY" || r.quality === "CONTRADICTORY", true);
}

// 6. Human decision is preserved (assessor doesn't override)
{
  const f = makeFinding({
    humanDecision: "confirmed",
    status: "confirmed",
    validation: "validated",
  });
  const r = assessEvidenceQuality({ finding: f, evidenceList: [] });
  // quality assessor still returns a quality, but triage respects human decisions
  assert("Human-decided finding should not auto-require review", r.requiresReview, false);
}

// 7. Critical severity with < 2 evidence → requires review
{
  const f = makeFinding({ severity: "critical" });
  const ev = makeEvidence();
  const r = assessEvidenceQuality({ finding: f, evidenceList: [ev] });
  assert("Critical + 1 evidence → requires review", r.requiresReview, true);
}

// 8. Score between 0 and 100
{
  const cases: Array<[string, FindingDTO, EvidenceDTO[]]> = [
    ["complete", makeFinding(), [makeEvidence(), makeEvidence({ id: "e2", evidenceType: "request", requestMethod: "GET", requestUrl: "/x", source: "X" })]],
    ["none", makeFinding(), []],
    ["template", makeFinding(), [makeEvidence({ isTemplate: true })]],
  ];
  for (const [name, f, ev] of cases) {
    const r = assessEvidenceQuality({ finding: f, evidenceList: ev });
    assert(`Score in [0,100] for ${name}`, r.score >= 0 && r.score <= 100, true);
    assert(`Persian reason present (${name})`, r.reason.length > 0, true);
  }
}

// 9. Independent axes: quality is independent from severity
{
  const complete = makeFinding({ severity: "critical" });
  const low = makeFinding({ severity: "info" });
  const ev = [makeEvidence()];
  const a = assessEvidenceQuality({ finding: complete, evidenceList: ev });
  const b = assessEvidenceQuality({ finding: low, evidenceList: ev });
  assert("Quality score is independent of severity", a.score, b.score);
}

// 10. No finding is confirmed/rejected by evidence count alone
{
  const f = makeFinding();
  const evList = Array.from({ length: 10 }, (_, i) => makeEvidence({ id: `e${i}` }));
  const r = assessEvidenceQuality({ finding: f, evidenceList: evList });
  // COMPLETE is possible but it is NOT "confirmed" – triage sets open/pending
  assert("Many evidence → COMPLETE (not auto-confirmed)", r.quality === "COMPLETE", true);
}

console.log(`\n  Results: ${passed} passed, ${failed} failed\n`);
process.exit(failed > 0 ? 1 : 0);
