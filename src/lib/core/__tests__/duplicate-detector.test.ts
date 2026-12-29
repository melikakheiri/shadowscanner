import { analyseDuplicates } from "../duplicate-detector";
import type { FindingDTO } from "../types";

let passed = 0;
let failed = 0;

function assert<T>(name: string, actual: T, expected: T, cmp?: (a: T, b: T) => boolean) {
  const ok = cmp ? cmp(actual, expected) : actual === expected;
  if (ok) { console.log(`  ✓ ${name}`); passed++; }
  else {
    console.log(`  ✗ ${name}\n    expected: ${JSON.stringify(expected)}\n    actual:   ${JSON.stringify(actual)}`);
    failed++;
  }
}

function makeFinding(overrides: Partial<FindingDTO>): FindingDTO {
  return {
    id: overrides.id ?? "f1",
    scanId: null,
    engineCode: "SQL_INJECTION",
    title: "SQLi",
    description: "desc",
    severity: "high",
    confidence: 0.7,
    category: "injection",
    cweId: "CWE-89",
    location: "app/db.py:10",
    parameter: "id",
    riskScore: 7,
    status: "open",
    validation: "pending",
    validationResult: null,
    validationSource: null,
    evidenceQuality: "COMPLETE",
    evidenceQualityScore: 80,
    assessmentReason: null,
    evidenceSource: null,
    duplicateCount: 0,
    requiresReview: false,
    assessmentTimestamp: null,
    assessmentVersion: null,
    missingFields: [],
    consistencyStatus: "CONSISTENT",
    duplicateGroupId: null,
    humanReviewer: null,
    humanDecision: null,
    humanNotes: null,
    isSimulated: false,
    createdAt: new Date("2024-01-01T00:00:00Z"),
    updatedAt: new Date("2024-01-01T00:00:00Z"),
    ...overrides,
  };
}

console.log("\n▸ Duplicate detector tests\n");

// Exact duplicates (same engine, cwe, location, parameter)
{
  const f1 = makeFinding({ id: "f1", createdAt: new Date("2024-01-01") });
  const f2 = makeFinding({ id: "f2", createdAt: new Date("2024-01-02") });
  const r = analyseDuplicates([f1, f2]);
  assert("Two identical findings form one duplicate group", r.groups.length, 1);
  assert("Total duplicates = 1", r.totalDuplicates, 1);
  assert("Canonical is earlier finding", r.groups[0]!.canonicalId, "f1");
  assert("Member count = 2", r.groups[0]!.memberCount, 2);
}

// Different locations → no duplicate
{
  const f1 = makeFinding({ id: "f1", location: "app/db.py:10", parameter: "id" });
  const f2 = makeFinding({ id: "f2", location: "other/file.py:20", parameter: "q" });
  const r = analyseDuplicates([f1, f2]);
  assert("Different locations → no duplicate groups", r.groups.length, 0);
}

// Different engines → no duplicate
{
  const f1 = makeFinding({ id: "f1", engineCode: "SQL_INJECTION" });
  const f2 = makeFinding({ id: "f2", engineCode: "XSS" });
  const r = analyseDuplicates([f1, f2]);
  assert("Different engines → no duplicate groups", r.groups.length, 0);
}

// Single finding → no group
{
  const f1 = makeFinding({ id: "f1" });
  const r = analyseDuplicates([f1]);
  assert("Single finding → no duplicate groups", r.groups.length, 0);
  assert("totalDuplicates = 0", r.totalDuplicates, 0);
}

// Original records are preserved (all member IDs exist in output)
{
  const f1 = makeFinding({ id: "f1" });
  const f2 = makeFinding({ id: "f2" });
  const f3 = makeFinding({ id: "f3", location: "other.py:20", parameter: "x" });
  const r = analyseDuplicates([f1, f2, f3]);
  const allMembers = r.groups.flatMap((g) => g.memberIds);
  assert("All finding IDs preserved in groups", allMembers.length, 2);
}

// duplicateCounts maps canonicalId to count (non-canonical get 0)
{
  const f1 = makeFinding({ id: "f1", createdAt: new Date("2024-01-01") });
  const f2 = makeFinding({ id: "f2", createdAt: new Date("2024-01-02") });
  const r = analyseDuplicates([f1, f2]);
  assert("Canonical id has duplicateCount 1", r.duplicateCounts["f1"], 1);
  assert("Non-canonical id has duplicateCount 0", r.duplicateCounts["f2"], 0);
}

console.log(`\n  Results: ${passed} passed, ${failed} failed\n`);
process.exit(failed > 0 ? 1 : 0);
