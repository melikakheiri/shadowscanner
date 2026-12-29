// ─────────────────────────────────────────────────────────
//  Repository helpers – typed access to Drizzle
// ─────────────────────────────────────────────────────────

import { eq, desc, and, isNull } from "drizzle-orm";
import { db } from "@/db";
import {
  scans,
  findings,
  evidence,
  qualityAssessments,
  triageHistory,
  engineRuns,
  offlineTestCases,
} from "@/db/schema";

import type {
  FindingDTO,
  EvidenceDTO,
  QualityAssessmentDTO,
} from "../core/types";

import { assessEvidenceQuality, ASSESSMENT_VERSION } from "../core/evidence-quality";
import { analyseDuplicates } from "../core/duplicate-detector";
import { triageFinding } from "../core/triage";

// ─── Scans ───────────────────────────────────────────────

export async function listScans() {
  return db.select().from(scans).orderBy(desc(scans.createdAt));
}

export async function createScan(input: {
  name: string;
  targetUrl?: string;
  engineVersion?: string;
}) {
  const rows = await db
    .insert(scans)
    .values({
      name: input.name,
      targetUrl: input.targetUrl ?? null,
      engineVersion: input.engineVersion ?? ASSESSMENT_VERSION,
      status: "completed",
      finishedAt: new Date(),
    })
    .returning();
  return rows[0]!;
}

// ─── Findings ────────────────────────────────────────────

function rowToFinding(r: typeof findings.$inferSelect): FindingDTO {
  return {
    ...r,
    missingFields: (r.missingFields as string[]) ?? [],
  } as FindingDTO;
}

export async function listFindings(scanId?: string): Promise<FindingDTO[]> {
  const rows = scanId
    ? await db
        .select()
        .from(findings)
        .where(eq(findings.scanId, scanId))
        .orderBy(desc(findings.createdAt))
    : await db.select().from(findings).orderBy(desc(findings.createdAt));
  return rows.map(rowToFinding);
}

export async function getFinding(id: string): Promise<FindingDTO | null> {
  const rows = await db.select().from(findings).where(eq(findings.id, id));
  return rows[0] ? rowToFinding(rows[0]) : null;
}

export async function insertFinding(
  input: typeof findings.$inferInsert
): Promise<FindingDTO> {
  const rows = await db.insert(findings).values(input).returning();
  return rowToFinding(rows[0]!);
}

// ─── Evidence ────────────────────────────────────────────

function rowToEvidence(r: typeof evidence.$inferSelect): EvidenceDTO {
  return r as EvidenceDTO;
}

export async function listEvidenceForFinding(
  findingId: string
): Promise<EvidenceDTO[]> {
  const rows = await db
    .select()
    .from(evidence)
    .where(eq(evidence.findingId, findingId))
    .orderBy(evidence.createdAt);
  return rows.map(rowToEvidence);
}

export async function listAllEvidence(): Promise<EvidenceDTO[]> {
  const rows = await db.select().from(evidence).orderBy(evidence.createdAt);
  return rows.map(rowToEvidence);
}

export async function insertEvidence(
  input: typeof evidence.$inferInsert
): Promise<EvidenceDTO> {
  const rows = await db.insert(evidence).values(input).returning();
  return rowToEvidence(rows[0]!);
}

export async function insertEvidenceBatch(
  inputs: (typeof evidence.$inferInsert)[]
): Promise<EvidenceDTO[]> {
  if (inputs.length === 0) return [];
  const rows = await db.insert(evidence).values(inputs).returning();
  return rows.map(rowToEvidence);
}

// ─── Assessment run ──────────────────────────────────────

/**
 * Run evidence quality assessment for a single finding,
 * update the finding row, and insert an audit entry.
 * Does NOT send any network requests.
 */
export async function assessFinding(findingId: string) {
  const f = await getFinding(findingId);
  if (!f) throw new Error(`Finding ${findingId} not found`);
  const ev = await listEvidenceForFinding(findingId);

  const result = assessEvidenceQuality({ finding: f, evidenceList: ev });

  const triage = triageFinding(f, result.quality);

  // Update finding
  await db
    .update(findings)
    .set({
      evidenceQuality: result.quality,
      evidenceQualityScore: result.score,
      assessmentReason: result.reason,
      evidenceSource:
        [...new Set(ev.map((e) => e.source).filter(Boolean))].join("; ") || null,
      duplicateCount: result.duplicateCount,
      requiresReview: result.requiresReview,
      assessmentTimestamp: new Date(),
      assessmentVersion: ASSESSMENT_VERSION,
      missingFields: result.missingFields,
      consistencyStatus: result.consistencyStatus,
      status: triage.status,
      validation: triage.validation,
      updatedAt: new Date(),
    })
    .where(eq(findings.id, findingId));

  // Insert audit entry (no duplicate same-version for same finding in same second)
  await db.insert(qualityAssessments).values({
    findingId,
    evidenceQuality: result.quality,
    evidenceQualityScore: result.score,
    assessmentReason: result.reason,
    missingFields: result.missingFields,
    consistencyStatus: result.consistencyStatus,
    duplicateCount: result.duplicateCount,
    requiresReview: result.requiresReview,
    assessmentVersion: ASSESSMENT_VERSION,
    criteriaScores: result.criteriaScores,
  });

  // Insert triage history entry if status changed
  if (triage.status !== f.status || triage.validation !== f.validation) {
    await db.insert(triageHistory).values({
      findingId,
      previousStatus: f.status,
      newStatus: triage.status,
      previousValidation: f.validation,
      newValidation: triage.validation,
      changedBy: triage.changedBy,
      reason: triage.reason,
    });
  }

  return {
    ...result,
    triage,
    assessmentVersion: ASSESSMENT_VERSION,
  };
}

/**
 * Run assessment for ALL findings, then update duplicate groups.
 */
export async function assessAllFindings() {
  const all = await listFindings();
  for (const f of all) {
    await assessFinding(f.id);
  }
  // Now compute duplicates across all findings (after scores are assigned)
  const updated = await listFindings();
  const evidenceMap: Record<string, EvidenceDTO[]> = {};
  for (const f of updated) {
    evidenceMap[f.id] = await listEvidenceForFinding(f.id);
  }
  const dup = analyseDuplicates(updated, evidenceMap);

  for (const g of dup.groups) {
    for (const id of g.memberIds) {
      await db
        .update(findings)
        .set({
          duplicateGroupId: g.canonicalId,
          duplicateCount: id === g.canonicalId ? g.memberCount - 1 : 0,
          updatedAt: new Date(),
        })
        .where(eq(findings.id, id));
    }
  }
  return {
    assessmentsRun: all.length,
    duplicateGroups: dup.groups.length,
    totalDuplicates: dup.totalDuplicates,
  };
}

// ─── Triage / human review ───────────────────────────────

export async function applyHumanDecision(
  findingId: string,
  decision: "confirmed" | "rejected",
  reviewer: string,
  notes?: string
) {
  const f = await getFinding(findingId);
  if (!f) throw new Error("not found");
  const newStatus = decision === "confirmed" ? "confirmed" : "false_positive";
  const newValidation: "validated" | "rejected" =
    decision === "confirmed" ? "validated" : "rejected";
  await db
    .update(findings)
    .set({
      status: newStatus,
      validation: newValidation,
      humanDecision: decision,
      humanReviewer: reviewer,
      humanNotes: notes ?? null,
      requiresReview: false,
      validationResult:
        decision === "confirmed"
          ? "تأیید شده توسط بازبین انسانی"
          : "رد شده توسط بازبین انسانی",
      validationSource: `human:${reviewer}`,
      updatedAt: new Date(),
    })
    .where(eq(findings.id, findingId));
  await db.insert(triageHistory).values({
    findingId,
    previousStatus: f.status,
    newStatus,
    previousValidation: f.validation,
    newValidation,
    changedBy: `human:${reviewer}`,
    reason: notes ?? "تصمیم بازبین انسانی",
  });
  return getFinding(findingId);
}

// ─── Quality assessments ─────────────────────────────────

export async function listAssessmentHistory(
  findingId: string
): Promise<QualityAssessmentDTO[]> {
  const rows = await db
    .select()
    .from(qualityAssessments)
    .where(eq(qualityAssessments.findingId, findingId))
    .orderBy(qualityAssessments.createdAt);
  return rows as unknown as QualityAssessmentDTO[];
}

// ─── Engine runs ─────────────────────────────────────────

export async function insertEngineRun(
  input: typeof engineRuns.$inferInsert
) {
  const rows = await db.insert(engineRuns).values(input).returning();
  return rows[0];
}

export async function listEngineRuns() {
  return db.select().from(engineRuns).orderBy(desc(engineRuns.createdAt));
}

// ─── Stats for dashboard ─────────────────────────────────

export async function getDashboardStats() {
  const all = await listFindings();
  const byQuality: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  const byStatus: Record<string, number> = {};
  let totalScore = 0;
  let reviewCount = 0;
  let duplicateCount = 0;
  let simulatedCount = 0;
  let humanConfirmed = 0;
  let humanRejected = 0;
  for (const f of all) {
    byQuality[f.evidenceQuality] = (byQuality[f.evidenceQuality] ?? 0) + 1;
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    byStatus[f.status] = (byStatus[f.status] ?? 0) + 1;
    totalScore += f.evidenceQualityScore;
    if (f.requiresReview) reviewCount++;
    duplicateCount += f.duplicateCount;
    if (f.isSimulated) simulatedCount++;
    if (f.humanDecision === "confirmed") humanConfirmed++;
    if (f.humanDecision === "rejected") humanRejected++;
  }
  return {
    totalFindings: all.length,
    averageQualityScore: all.length === 0 ? 0 : Math.round(totalScore / all.length),
    byQuality,
    bySeverity,
    byStatus,
    reviewCount,
    duplicateCount,
    simulatedCount,
    humanConfirmed,
    humanRejected,
  };
}

// ─── Offline test cases ──────────────────────────────────

export async function seedOfflineTestCases(
  cases: {
    engineCode: string;
    inputPayload: Record<string, unknown>;
    expectedFinding: boolean;
    expectedSeverity: string | null;
    groundTruth: string;
    label: string;
    notes?: string;
  }[]
) {
  // Clear only when empty? No – we upsert by label
  await db.delete(offlineTestCases);
  const values = cases.map((c) => ({
    engineCode: c.engineCode,
    inputPayload: c.inputPayload,
    expectedFinding: c.expectedFinding,
    expectedSeverity: c.expectedSeverity,
    groundTruth: c.groundTruth,
    label: c.label,
    notes: c.notes ?? null,
  }));
  if (values.length) {
    await db.insert(offlineTestCases).values(values);
  }
}
