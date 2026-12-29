// ─────────────────────────────────────────────────────────
//  Core domain types for ShadowScanner
// ─────────────────────────────────────────────────────────

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus =
  | "open"
  | "confirmed"
  | "false_positive"
  | "uncertain"
  | "resolved";
export type ValidationState =
  | "pending"
  | "validated"
  | "rejected"
  | "needs_review";
export type ConsistencyStatus =
  | "CONSISTENT"
  | "INCONSISTENT"
  | "CONTRADICTORY"
  | "UNKNOWN";

// ─── Evidence quality states (Milestone 2) ───────────────
export type EvidenceQuality =
  | "COMPLETE"
  | "INCOMPLETE"
  | "MISSING"
  | "DUPLICATE"
  | "CONTRADICTORY"
  | "TEMPLATE_ONLY"
  | "REQUIRES_REVIEW";

export const EVIDENCE_QUALITY_ORDER: EvidenceQuality[] = [
  "COMPLETE",
  "INCOMPLETE",
  "REQUIRES_REVIEW",
  "DUPLICATE",
  "CONTRADICTORY",
  "TEMPLATE_ONLY",
  "MISSING",
];

export const EVIDENCE_QUALITY_COLORS: Record<EvidenceQuality, string> = {
  COMPLETE: "#00ff88",
  INCOMPLETE: "#ffd93d",
  REQUIRES_REVIEW: "#ff9f43",
  DUPLICATE: "#6c5ce7",
  CONTRADICTORY: "#ff4757",
  TEMPLATE_ONLY: "#95afc0",
  MISSING: "#57606f",
};

export const EVIDENCE_QUALITY_LABELS_FA: Record<EvidenceQuality, string> = {
  COMPLETE: "کامل",
  INCOMPLETE: "ناقص",
  MISSING: "فاقد شاهد",
  DUPLICATE: "تکراری",
  CONTRADICTORY: "متناقض",
  TEMPLATE_ONLY: "فقط قالب",
  REQUIRES_REVIEW: "نیازمند بازبینی",
};

// ─── Scoring criteria weights (Milestone 3) ──────────────
export const QUALITY_CRITERIA = {
  completeness: {
    weight: 0.22,
    labelFa: "کامل بودن اطلاعات",
    descriptionFa: "آیا تمام فیلدهای مورد انتظار شاهد تکمیل شده‌اند؟",
  },
  sourceIdentified: {
    weight: 0.18,
    labelFa: "مشخص بودن منبع شواهد",
    descriptionFa: "آیا منبع تولیدکننده شواهد (انجین/ابزار) مشخص و معتبر است؟",
  },
  validTimestamp: {
    weight: 0.1,
    labelFa: "وجود زمان ثبت معتبر",
    descriptionFa: "آیا زمان ثبت شواهد دارای مقدار معتبر و منطقی است؟",
  },
  consistency: {
    weight: 0.18,
    labelFa: "سازگاری اطلاعات",
    descriptionFa: "آیا داده‌های شواهد مختلف با یکدیگر سازگار هستند؟",
  },
  noContradiction: {
    weight: 0.12,
    labelFa: "نبود تناقض",
    descriptionFa: "آیا شواهد تناقضی با یکدیگر یا با توصیف یافته ندارند؟",
  },
  noDuplicates: {
    weight: 0.08,
    labelFa: "نبود داده‌های تکراری",
    descriptionFa: "آیا شواهد از تکرار غیرضروری عاری هستند؟",
  },
  traceability: {
    weight: 0.07,
    labelFa: "قابلیت ردیابی",
    descriptionFa: "آیا می‌شاهد را تا منبع اصلی و فایل/خط مربوطه ردیابی کرد؟",
  },
  analyzerVersion: {
    weight: 0.05,
    labelFa: "مشخص بودن نسخه تحلیلگر",
    descriptionFa: "آیا نسخه انجین/تحلیلگر ثبت شده است؟",
  },
} as const;

export type QualityCriterionKey = keyof typeof QUALITY_CRITERIA;

// ─── Engine / Analyzer metadata ──────────────────────────
export interface EngineInfo {
  code: string;
  name: string;
  version: string;
  description?: string;
  findingsGenerated: number;
}

// ─── Finding DTO (matches DB row shape) ──────────────────
export interface FindingDTO {
  id: string;
  scanId: string | null;
  engineCode: string;
  title: string;
  description: string | null;
  severity: Severity;
  confidence: number;
  category: string | null;
  cweId: string | null;
  location: string | null;
  parameter: string | null;
  riskScore: number;
  status: FindingStatus;
  validation: ValidationState;
  validationResult: string | null;
  validationSource: string | null;
  evidenceQuality: EvidenceQuality;
  evidenceQualityScore: number;
  assessmentReason: string | null;
  evidenceSource: string | null;
  duplicateCount: number;
  requiresReview: boolean;
  assessmentTimestamp: Date | null;
  assessmentVersion: string | null;
  missingFields: string[];
  consistencyStatus: ConsistencyStatus;
  duplicateGroupId: string | null;
  humanReviewer: string | null;
  humanDecision: string | null;
  humanNotes: string | null;
  isSimulated: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export interface EvidenceDTO {
  id: string;
  findingId: string;
  evidenceType: string;
  source: string | null;
  sourceVersion: string | null;
  title: string | null;
  rawData: Record<string, unknown> | null;
  contentSnippet: string | null;
  filePath: string | null;
  lineNumber: number | null;
  requestMethod: string | null;
  requestUrl: string | null;
  responseCode: number | null;
  timestamp: Date | null;
  isTemplate: boolean;
  hash: string | null;
  createdAt: Date;
}

export interface QualityAssessmentDTO {
  id: string;
  findingId: string;
  evidenceQuality: EvidenceQuality;
  evidenceQualityScore: number;
  assessmentReason: string | null;
  missingFields: string[];
  consistencyStatus: ConsistencyStatus;
  duplicateCount: number;
  requiresReview: boolean;
  assessmentVersion: string;
  criteriaScores: Record<string, number>;
  createdAt: Date;
}

// ─── Offline validation types (Milestone 5) ──────────────
export interface OfflineTestResult {
  engineCode: string;
  engineName: string;
  engineVersion: string;
  verified: boolean;
  tp: number;
  tn: number;
  fp: number;
  fn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  evidenceCompleteness: number;
  duplicateRate: number;
  totalTestCases: number;
  status: "VERIFIED" | "UNVERIFIED" | "PARTIAL";
  notes: string;
}
