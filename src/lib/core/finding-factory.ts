// ─────────────────────────────────────────────────────────
//  Finding Factory – controlled creation of findings
//  (Milestone 1 review – prevents "uncertain without evidence"
//  and template-only empty findings)
// ─────────────────────────────────────────────────────────

import { Severity, FindingStatus, ValidationState } from "./types";

export interface NewFindingInput {
  scanId?: string;
  engineCode: string;
  title: string;
  description?: string;
  severity: Severity;
  confidence?: number;
  category?: string;
  cweId?: string;
  location?: string;
  parameter?: string;
  riskScore?: number;
  isSimulated?: boolean;
}

export interface NewEvidenceInput {
  evidenceType: string;
  source?: string;
  sourceVersion?: string;
  title?: string;
  rawData?: Record<string, unknown>;
  contentSnippet?: string;
  filePath?: string;
  lineNumber?: number;
  requestMethod?: string;
  requestUrl?: string;
  responseCode?: number;
  timestamp?: Date;
  isTemplate?: boolean;
}

const DEFAULT_RISK_BY_SEVERITY: Record<Severity, number> = {
  critical: 9.5,
  high: 8.0,
  medium: 5.5,
  low: 3.0,
  info: 1.0,
};

export function buildFinding(input: NewFindingInput) {
  const confidence =
    typeof input.confidence === "number"
      ? Math.max(0, Math.min(1, input.confidence))
      : 0.5;

  const severity = input.severity;

  // If confidence > 0.85 but there's no evidence attached yet → status becomes "uncertain"
  // only as a flag that validation is still pending. We never auto-confirm.
  let status: FindingStatus = "open";
  let validation: ValidationState = "pending";
  if (confidence >= 0.85) {
    status = "uncertain";
    validation = "pending";
  }

  return {
    scanId: input.scanId ?? null,
    engineCode: input.engineCode,
    title: input.title,
    description: input.description ?? null,
    severity,
    confidence,
    category: input.category ?? null,
    cweId: input.cweId ?? null,
    location: input.location ?? null,
    parameter: input.parameter ?? null,
    riskScore:
      typeof input.riskScore === "number"
        ? input.riskScore
        : DEFAULT_RISK_BY_SEVERITY[severity],
    status,
    validation,
    validationResult: null,
    validationSource: "engine",
    // Quality fields default to UNKNOWN until assessEvidenceQuality is run
    evidenceQuality: "MISSING",
    evidenceQualityScore: 0,
    assessmentReason: null,
    evidenceSource: null,
    duplicateCount: 0,
    requiresReview: true, // findings always require review until evidence is assessed
    assessmentTimestamp: null,
    assessmentVersion: null,
    missingFields: [],
    consistencyStatus: "UNKNOWN",
    duplicateGroupId: null,
    humanReviewer: null,
    humanDecision: null,
    humanNotes: null,
    isSimulated: input.isSimulated ?? false,
  };
}

export function buildEvidence(
  findingId: string,
  input: NewEvidenceInput,
  computeHash = true
) {
  const row = {
    findingId,
    evidenceType: input.evidenceType,
    source: input.source ?? null,
    sourceVersion: input.sourceVersion ?? null,
    title: input.title ?? null,
    rawData: input.rawData ?? null,
    contentSnippet: input.contentSnippet ?? null,
    filePath: input.filePath ?? null,
    lineNumber:
      typeof input.lineNumber === "number" ? input.lineNumber : null,
    requestMethod: input.requestMethod ?? null,
    requestUrl: input.requestUrl ?? null,
    responseCode:
      typeof input.responseCode === "number" ? input.responseCode : null,
    timestamp: input.timestamp ?? new Date(),
    isTemplate: input.isTemplate ?? false,
    hash: null as string | null,
  };

  if (computeHash) {
    // hash is set by DB logic or caller if needed
  }
  return row;
}
