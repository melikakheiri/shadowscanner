// ─────────────────────────────────────────────────────────
//  CSV Export (Milestone 7)
//  - UTF-8 with BOM for Excel Persian support
//  - Formula-injection protection (prefix =,+,@,- with ')
//  - Sensitive data redaction
//  - Multiple report types
// ─────────────────────────────────────────────────────────

import { FindingDTO, EvidenceDTO } from "./types";

export const CSV_COLUMNS: { key: string; headerFa: string }[] = [
  { key: "finding_id", headerFa: "شناسه یافته" },
  { key: "scan_id", headerFa: "شناسه اسکن" },
  { key: "title", headerFa: "عنوان" },
  { key: "severity", headerFa: "شدت" },
  { key: "confidence", headerFa: "اطمینان" },
  { key: "category", headerFa: "دسته" },
  { key: "cwe_id", headerFa: "شناسه CWE" },
  { key: "location", headerFa: "موقعیت" },
  { key: "parameter", headerFa: "پارامتر" },
  { key: "risk_score", headerFa: "امتیاز ریسک" },
  { key: "status", headerFa: "وضعیت" },
  { key: "validation", headerFa: "اعتبارسنجی" },
  { key: "validation_result", headerFa: "نتیجه اعتبارسنجی" },
  { key: "validation_source", headerFa: "منبع اعتبارسنجی" },
  { key: "evidence_quality", headerFa: "کیفیت شواهد" },
  { key: "evidence_quality_score", headerFa: "امتیاز کیفیت شواهد" },
  { key: "evidence_summary", headerFa: "خلاصه شواهد" },
  { key: "evidence_count", headerFa: "تعداد شواهد" },
  { key: "evidence_titles", headerFa: "عناوین شواهد" },
  { key: "evidence_source", headerFa: "منبع شواهد" },
  { key: "assessment_reason", headerFa: "علت ارزیابی" },
  { key: "missing_fields", headerFa: "فیلدهای ناقص" },
  { key: "duplicate_count", headerFa: "تعداد تکراری" },
  { key: "requires_review", headerFa: "نیازمند بازبینی" },
  { key: "consistency_status", headerFa: "وضعیت سازگاری" },
  { key: "assessment_timestamp", headerFa: "زمان ارزیابی" },
  { key: "assessment_version", headerFa: "نسخه ارزیابی" },
  { key: "created_at", headerFa: "تاریخ ایجاد" },
  { key: "updated_at", headerFa: "تاریخ به‌روزرسانی" },
];

// ─── Helpers ─────────────────────────────────────────────

function sanitizeCell(value: unknown, redactSecrets = true): string {
  if (value === null || value === undefined) return "";
  let s: string;
  if (value instanceof Date) {
    s = value.toISOString();
  } else if (typeof value === "object") {
    s = JSON.stringify(value);
  } else {
    s = String(value);
  }
  // CSV formula injection protection (Excel / LibreOffice)
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  // Redact common secret patterns
  if (redactSecrets) {
    s = s.replace(
      /(sk_live|sk_test|rk_live|ghp_|gho_|AKIA|aws_secret_access_key["']?\s*[:=]\s*["']?)([A-Za-z0-9_\-]{8,})/gi,
      "$1***REDACTED***"
    );
    s = s.replace(
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----/g,
      "***PRIVATE KEY REDACTED***"
    );
    s = s.replace(
      /(password|passwd|secret)\s*[:=]\s*["']([^"']{4,})["']/gi,
      '$1: "***REDACTED***"'
    );
  }
  // Remove CR/LF that would break CSV rows
  s = s.replace(/\r?\n/g, " ").replace(/\s+/g, " ").trim();
  return s;
}

function escapeCsv(s: string): string {
  if (s.includes('"') || s.includes(",") || s.includes("\n") || s.includes("'")) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export interface CsvRowInput {
  finding: FindingDTO;
  evidence: EvidenceDTO[];
}

function buildRow({ finding, evidence }: CsvRowInput): string[] {
  const evidenceTitles = evidence
    .map((e) => e.title ?? e.evidenceType)
    .join(" | ");
  const evidenceSummary =
    evidence.length === 0
      ? "بدون شاهد"
      : evidence
          .slice(0, 3)
          .map((e) => e.contentSnippet ?? e.evidenceType)
          .join(" || ")
          .slice(0, 500);
  const evidenceSource =
    [...new Set(evidence.map((e) => e.source).filter(Boolean))].join("; ") || "";

  const values: Record<string, unknown> = {
    finding_id: finding.id,
    scan_id: finding.scanId ?? "",
    title: finding.title,
    severity: finding.severity,
    confidence: Math.round(finding.confidence * 100) / 100,
    category: finding.category ?? "",
    cwe_id: finding.cweId ?? "",
    location: finding.location ?? "",
    parameter: finding.parameter ?? "",
    risk_score: finding.riskScore,
    status: finding.status,
    validation: finding.validation,
    validation_result: finding.validationResult ?? "",
    validation_source: finding.validationSource ?? "",
    evidence_quality: finding.evidenceQuality,
    evidence_quality_score: finding.evidenceQualityScore,
    evidence_summary: evidenceSummary,
    evidence_count: evidence.length,
    evidence_titles: evidenceTitles,
    evidence_source: evidenceSource,
    assessment_reason: finding.assessmentReason ?? "",
    missing_fields: (finding.missingFields ?? []).join("; "),
    duplicate_count: finding.duplicateCount,
    requires_review: finding.requiresReview ? "بله" : "خیر",
    consistency_status: finding.consistencyStatus,
    assessment_timestamp: finding.assessmentTimestamp
      ? new Date(finding.assessmentTimestamp).toISOString()
      : "",
    assessment_version: finding.assessmentVersion ?? "",
    created_at: finding.createdAt
      ? new Date(finding.createdAt).toISOString()
      : "",
    updated_at: finding.updatedAt
      ? new Date(finding.updatedAt).toISOString()
      : "",
  };

  return CSV_COLUMNS.map((c) => sanitizeCell(values[c.key]));
}

export type CsvReportType =
  | "all"
  | "complete"
  | "needs_review"
  | "incomplete"
  | "human_confirmed"
  | "human_rejected";

export function buildCsv(
  rows: CsvRowInput[],
  reportType: CsvReportType = "all"
): string {
  let filtered = rows;
  switch (reportType) {
    case "complete":
      filtered = rows.filter((r) => r.finding.evidenceQuality === "COMPLETE");
      break;
    case "needs_review":
      filtered = rows.filter((r) => r.finding.requiresReview);
      break;
    case "incomplete":
      filtered = rows.filter(
        (r) =>
          r.finding.evidenceQuality === "INCOMPLETE" ||
          r.finding.evidenceQuality === "MISSING"
      );
      break;
    case "human_confirmed":
      filtered = rows.filter((r) => r.finding.humanDecision === "confirmed");
      break;
    case "human_rejected":
      filtered = rows.filter((r) => r.finding.humanDecision === "rejected");
      break;
    case "all":
    default:
      break;
  }

  // Prevent duplicate rows by finding ID
  const seen = new Set<string>();
  filtered = filtered.filter((r) => {
    if (seen.has(r.finding.id)) return false;
    seen.add(r.finding.id);
    return true;
  });

  const header = CSV_COLUMNS.map((c) => c.headerFa);
  const lines = [header.map((h) => escapeCsv(sanitizeCell(h))).join(",")];
  for (const row of filtered) {
    lines.push(buildRow(row).map(escapeCsv).join(","));
  }
  const body = lines.join("\r\n");
  // UTF-8 BOM for Excel Persian compatibility
  return "\uFEFF" + body + "\r\n";
}
