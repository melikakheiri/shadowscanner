// ─────────────────────────────────────────────────────────
//  backend/core/evidence_quality.py  → TypeScript port
//  Automatic offline evidence quality assessment
//  (Milestone 2 & 3 – no new requests to targets)
// ─────────────────────────────────────────────────────────

import { createHash } from "crypto";
import {
  EvidenceQuality,
  QualityCriterionKey,
  QUALITY_CRITERIA,
  ConsistencyStatus,
  EvidenceDTO,
  FindingDTO,
  QualityAssessmentDTO,
} from "./types";

export const ASSESSMENT_VERSION = "1.0.0";

export interface QualityAssessmentInput {
  finding: FindingDTO;
  evidenceList: EvidenceDTO[];
}

export interface QualityAssessmentResult {
  quality: EvidenceQuality;
  score: number; // 0..100
  reason: string; // Persian, human-readable
  missingFields: string[];
  consistencyStatus: ConsistencyStatus;
  duplicateCount: number;
  requiresReview: boolean;
  duplicateEvidenceIds: string[];
  criteriaScores: Record<QualityCriterionKey, number>; // 0..1 per criterion
}

// ─── Required evidence fields by evidence type ───────────
const REQUIRED_EVIDENCE_FIELDS: Record<string, string[]> = {
  request: ["requestMethod", "requestUrl"],
  response: ["responseCode", "contentSnippet"],
  code_snippet: ["filePath", "lineNumber", "contentSnippet"],
  stack_trace: ["contentSnippet"],
  log_entry: ["contentSnippet", "timestamp"],
  taint_trace: ["contentSnippet", "source"],
  config: ["filePath", "contentSnippet"],
  default: ["evidenceType", "source"],
};

const EXPECTED_FINDING_FIELDS: (keyof FindingDTO)[] = [
  "title",
  "severity",
  "engineCode",
  "location",
  "category",
];

// ─── Helpers ─────────────────────────────────────────────

function shasum(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

function isPresent(v: unknown): boolean {
  if (v === null || v === undefined) return false;
  if (typeof v === "string") return v.trim().length > 0;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v as object).length > 0;
  return true;
}

function detectDuplicates(
  evidenceList: EvidenceDTO[]
): { duplicateIds: string[]; groups: Map<string, string[]> } {
  const groups = new Map<string, string[]>();
  for (const ev of evidenceList) {
    const key =
      ev.hash ??
      shasum(
        JSON.stringify({
          t: ev.evidenceType,
          c: ev.contentSnippet ?? "",
          u: ev.requestUrl ?? "",
          f: ev.filePath ?? "",
          l: ev.lineNumber ?? 0,
        })
      );
    const arr = groups.get(key) ?? [];
    arr.push(ev.id);
    groups.set(key, arr);
  }
  const duplicateIds: string[] = [];
  for (const ids of groups.values()) {
    if (ids.length > 1) {
      // keep first, mark rest as duplicates
      duplicateIds.push(...ids.slice(1));
    }
  }
  return { duplicateIds, groups };
}

function detectContradictions(
  finding: FindingDTO,
  evidenceList: EvidenceDTO[]
): { contradictory: boolean; reasons: string[] } {
  const reasons: string[] = [];

  // Response codes inconsistent with critical vulns? We only flag hard contradictions.
  const codes = evidenceList
    .map((e) => e.responseCode)
    .filter((c): c is number => typeof c === "number");
  if (codes.length >= 2) {
    const uniq = new Set(codes);
    if (uniq.size > 1 && uniq.has(200) && uniq.has(500)) {
      reasons.push("کدهای پاسخ ۲۰۰ و ۵۰۰ به‌طور هم‌زمان در شواهد ثبت شده‌اند.");
    }
  }

  // If severity says critical but evidence contains only INFO-level content
  if (finding.severity === "critical" && evidenceList.length > 0) {
    const nonEmpty = evidenceList.filter(
      (e) => isPresent(e.contentSnippet) || isPresent(e.rawData)
    );
    if (nonEmpty.length === 0) {
      reasons.push("شدت بحرانی ثبت شده اما شواهد دارای محتوای قابل بررسی نیستند.");
    }
  }

  // Confidence > 0.8 but no evidence
  if (finding.confidence >= 0.8 && evidenceList.length === 0) {
    reasons.push(
      "میزان اطمینان بالا (بیش از ۸۰٪) ثبت شده اما هیچ شاهدی برای یافته وجود ندارد."
    );
  }

  // Parameter vs location mismatch (weak signal → review only, not auto-contradiction)
  if (
    finding.parameter &&
    finding.location &&
    !finding.location.includes(finding.parameter) &&
    evidenceList.some((e) => e.evidenceType === "code_snippet")
  ) {
    // Only flag if the location string doesn't mention the parameter AND code snippets exist.
    // This is a soft flag; we count it as inconsistency but not hard contradiction.
  }

  return { contradictory: reasons.length > 0, reasons };
}

function checkConsistency(
  finding: FindingDTO,
  evidenceList: EvidenceDTO[]
): ConsistencyStatus {
  const { contradictory } = detectContradictions(finding, evidenceList);
  if (contradictory) return "CONTRADICTORY";
  if (evidenceList.length === 0) return "UNKNOWN";

  // Check timestamps vs finding creation
  const tsIssues = evidenceList.some(
    (e) => e.timestamp && new Date(e.timestamp) > new Date(Date.now() + 3600 * 1000)
  );
  if (tsIssues) return "INCONSISTENT";

  // Check source/version consistency
  const sources = new Set(evidenceList.map((e) => e.source).filter(Boolean));
  if (sources.size > 0 && evidenceList.some((e) => !e.source)) return "INCONSISTENT";

  return "CONSISTENT";
}

function collectMissingFields(
  finding: FindingDTO,
  evidenceList: EvidenceDTO[]
): string[] {
  const missing: string[] = [];

  for (const field of EXPECTED_FINDING_FIELDS) {
    if (!isPresent(finding[field])) {
      missing.push(`finding.${field}`);
    }
  }

  for (const ev of evidenceList) {
    const required =
      REQUIRED_EVIDENCE_FIELDS[ev.evidenceType] ??
      REQUIRED_EVIDENCE_FIELDS.default;
    for (const rf of required) {
      const val = (ev as unknown as Record<string, unknown>)[rf];
      if (!isPresent(val)) {
        missing.push(`evidence[${ev.id}].${rf}`);
      }
    }
  }

  return [...new Set(missing)];
}

// ─── Per-criterion scoring (0..1) ────────────────────────

function scoreCriteria(
  finding: FindingDTO,
  evidenceList: EvidenceDTO[],
  missing: string[],
  duplicateIds: string[],
  consistency: ConsistencyStatus,
  hasContradiction: boolean
): Record<QualityCriterionKey, number> {
  const totalEvidence = evidenceList.length;
  const uniqueEvidence = totalEvidence - duplicateIds.length;

  // Completeness: evidence quality is about the evidence, not just finding metadata.
  // If there are zero evidence items, completeness is zero by definition.
  // If evidence exists, score combines finding field completeness + evidence field completeness.
  let completeness: number;
  if (evidenceList.length === 0) {
    completeness = 0;
  } else {
    const findingFieldCount = EXPECTED_FINDING_FIELDS.length;
    const evidenceFieldCount = evidenceList.reduce(
      (sum, ev) =>
        sum +
        (REQUIRED_EVIDENCE_FIELDS[ev.evidenceType] ??
          REQUIRED_EVIDENCE_FIELDS.default).length,
      0
    );
    const totalExpectedFields = findingFieldCount + evidenceFieldCount;
    const findingFieldsMissing = missing.filter((m) =>
      m.startsWith("finding.")
    ).length;
    const evidenceFieldsMissing = missing.length - findingFieldsMissing;
    const effectiveMissing =
      findingFieldsMissing + evidenceFieldsMissing;
    completeness =
      totalExpectedFields === 0
        ? 0
        : Math.max(0, (totalExpectedFields - effectiveMissing) / totalExpectedFields);
  }

  // Source identified: fraction of evidence with valid source
  const sourceIdentified =
    totalEvidence === 0
      ? 0
      : evidenceList.filter((e) => isPresent(e.source)).length / totalEvidence;

  // Valid timestamp: fraction with non-future timestamp
  const validTimestamp =
    totalEvidence === 0
      ? 0
      : evidenceList.filter(
          (e) => e.timestamp && new Date(e.timestamp).getTime() <= Date.now()
        ).length / totalEvidence;

  // Consistency
  let consistencyScore = 0.5;
  if (consistency === "CONSISTENT") consistencyScore = 1;
  else if (consistency === "INCONSISTENT") consistencyScore = 0.5;
  else if (consistency === "CONTRADICTORY") consistencyScore = 0;
  else consistencyScore = 0.3; // UNKNOWN (no evidence)

  // No contradiction: if there's no evidence we can't verify, so give 0 (not 1).
  let noContradiction: number;
  if (hasContradiction) noContradiction = 0;
  else if (totalEvidence === 0) noContradiction = 0;
  else noContradiction = 1;

  // No duplicates: ratio of unique evidence; neutral (0.5) when there is no evidence.
  const noDuplicates =
    totalEvidence === 0
      ? 0.5
      : Math.max(0, uniqueEvidence / totalEvidence);

  // Traceability: fraction with filePath + lineNumber or requestUrl
  const traceability =
    totalEvidence === 0
      ? 0
      : evidenceList.filter(
          (e) =>
            (isPresent(e.filePath) && isPresent(e.lineNumber)) ||
            isPresent(e.requestUrl)
        ).length / totalEvidence;

  // Analyzer version: fraction with sourceVersion present
  const analyzerVersion =
    totalEvidence === 0
      ? 0
      : evidenceList.filter((e) => isPresent(e.sourceVersion)).length /
        totalEvidence;

  return {
    completeness,
    sourceIdentified,
    validTimestamp,
    consistency: consistencyScore,
    noContradiction,
    noDuplicates,
    traceability,
    analyzerVersion,
  };
}

function computeWeightedScore(
  criteriaScores: Record<QualityCriterionKey, number>
): number {
  let total = 0;
  for (const key of Object.keys(
    QUALITY_CRITERIA
  ) as QualityCriterionKey[]) {
    total += criteriaScores[key] * QUALITY_CRITERIA[key].weight;
  }
  return Math.round(total * 100);
}

function determineQuality({
  evidenceList,
  missing,
  duplicateIds,
  hasContradiction,
  isTemplateOnly,
  requiresReview,
  score,
}: {
  evidenceList: EvidenceDTO[];
  missing: string[];
  duplicateIds: string[];
  hasContradiction: boolean;
  isTemplateOnly: boolean;
  requiresReview: boolean;
  score: number;
}): EvidenceQuality {
  if (evidenceList.length === 0) return "MISSING";

  if (hasContradiction) return "CONTRADICTORY";

  if (isTemplateOnly) return "TEMPLATE_ONLY";

  if (duplicateIds.length === evidenceList.length && evidenceList.length > 0) {
    return "DUPLICATE";
  }

  if (requiresReview) return "REQUIRES_REVIEW";

  if (missing.length === 0) return "COMPLETE";

  // If more than 40% of expected fields are missing → INCOMPLETE; else still COMPLETE?
  // Use score threshold: if score is below 50, consider INCOMPLETE.
  if (score < 50) return "INCOMPLETE";
  if (missing.length > 0) return "INCOMPLETE";
  if (duplicateIds.length > 0) return "DUPLICATE";

  return "COMPLETE";
}

function buildPersianReason(input: {
  quality: EvidenceQuality;
  score: number;
  finding: FindingDTO;
  evidenceCount: number;
  missing: string[];
  duplicateIds: string[];
  contradictionReasons: string[];
  requiresReview: boolean;
}): string {
  const {
    quality,
    score,
    finding,
    evidenceCount,
    missing,
    duplicateIds,
    contradictionReasons,
    requiresReview,
  } = input;

  const parts: string[] = [];
  parts.push(
    `امتیاز کیفیت شواهد: ${score} از ۱۰۰. ` +
      `تعداد شواهد ثبت‌شده: ${evidenceCount}. ` +
      `وضعیت: ${quality}.`
  );

  if (quality === "MISSING") {
    parts.push("هیچ شاهدی برای این یافته در پایگاه داده ثبت نشده است.");
    if (finding.confidence > 0.7) {
      parts.push(
        `میزان اطمینان انجین (${Math.round(
          finding.confidence * 100
        )}٪) بدون پشتوانه شواهد تعیین شده است.`
      );
    }
  }

  if (quality === "TEMPLATE_ONLY") {
    parts.push("شواهد موجود صرفاً قالب از پیش تولیدشده بوده و محتوای واقعی ندارند.");
  }

  if (quality === "CONTRADICTORY") {
    parts.push("تناقض‌های زیر در شواهد شناسایی شد:");
    contradictionReasons.forEach((r) => parts.push(`- ${r}`));
  }

  if (missing.length > 0) {
    const prettyFields = missing.map((m) => {
      const map: Record<string, string> = {
        "finding.title": "عنوان یافته",
        "finding.severity": "شدت",
        "finding.engineCode": "کد انجین",
        "finding.location": "موقعیت",
        "finding.category": "دسته",
      };
      return map[m] ?? m;
    });
    parts.push(`فیلدهای ناقص: ${prettyFields.slice(0, 10).join("، ")}`);
    if (missing.length > 10) {
      parts.push(`و ${missing.length - 10} مورد دیگر.`);
    }
  }

  if (duplicateIds.length > 0) {
    parts.push(
      `تعداد ${duplicateIds.length} شاهد تکراری شناسایی شد (بدون احتساب در امتیاز).`
    );
  }

  if (requiresReview) {
    parts.push(
      "این یافته به‌دلیل نیاز به قضاوت انسانی در صف بازبینی قرار گرفت."
    );
  }

  if (quality === "COMPLETE") {
    parts.push("تمام فیلدهای مورد انتظار برای شواهد تکمیل شده‌اند.");
  }

  return parts.join(" ");
}

// ─────────────────────────────────────────────────────────
//  Main entry point
// ─────────────────────────────────────────────────────────

export function assessEvidenceQuality(
  input: QualityAssessmentInput
): QualityAssessmentResult {
  const { finding, evidenceList } = input;

  const { duplicateIds } = detectDuplicates(evidenceList);

  // Are all evidence templates?
  const nonTemplateEvidence = evidenceList.filter((e) => !e.isTemplate);
  const isTemplateOnly =
    evidenceList.length > 0 && nonTemplateEvidence.length === 0;

  const { contradictory: hasContradiction, reasons: contradictionReasons } =
    detectContradictions(finding, evidenceList);

  const consistency = checkConsistency(finding, evidenceList);

  const missing = collectMissingFields(finding, evidenceList);

  // Determine if human review is required:
  //  * Hard contradictions always require review
  //  * Critical severity with < 2 evidence, high severity with 0 evidence
  //  * Very high confidence (≥0.9) without evidence
  //  * Human has already set decision → respect it (don't override)
  let requiresReview = false;
  if (hasContradiction) requiresReview = true;
  if (finding.severity === "critical" && evidenceList.length < 2) {
    requiresReview = true;
  }
  if (finding.severity === "high" && evidenceList.length < 1) {
    requiresReview = true;
  }
  if (
    finding.confidence >= 0.9 &&
    (missing.length > 0 || evidenceList.length === 0)
  ) {
    requiresReview = true;
  }
  // If human has already reviewed, defer to their decision
  if (finding.humanDecision) {
    requiresReview = false;
  }

  const criteriaScores = scoreCriteria(
    finding,
    evidenceList,
    missing,
    duplicateIds,
    consistency,
    hasContradiction
  );

  const score = computeWeightedScore(criteriaScores);

  const quality = determineQuality({
    evidenceList,
    missing,
    duplicateIds,
    hasContradiction,
    isTemplateOnly,
    requiresReview,
    score,
  });

  const reason = buildPersianReason({
    quality,
    score,
    finding,
    evidenceCount: evidenceList.length,
    missing,
    duplicateIds,
    contradictionReasons,
    requiresReview,
  });

  return {
    quality,
    score,
    reason,
    missingFields: missing,
    consistencyStatus: consistency,
    duplicateCount: duplicateIds.length,
    requiresReview,
    duplicateEvidenceIds: duplicateIds,
    criteriaScores,
  };
}

// Utility: re-export hash function for reuse
export { shasum };
