// ─────────────────────────────────────────────────────────
//  FindingTriage – updates finding status based on
//  evidence quality and human input
//  (Milestone 1 review – independent from vuln severity)
// ─────────────────────────────────────────────────────────

import {
  FindingDTO,
  EvidenceQuality,
  FindingStatus,
  ValidationState,
} from "./types";

export interface TriageDecision {
  status: FindingStatus;
  validation: ValidationState;
  reason: string;
  changedBy: string;
  humanOverride: boolean;
}

/**
 * Determine triage status. Evidence quality, severity, and validation result
 * are treated as INDEPENDENT axes as required in Milestone 2.
 */
export function triageFinding(
  finding: FindingDTO,
  evidenceQuality: EvidenceQuality
): TriageDecision {
  // Human decisions ALWAYS win and are never overwritten automatically
  if (finding.humanDecision) {
    return {
      status: finding.status,
      validation: finding.validation,
      reason: "تصمیم بازبین انسانی محفوظ است و توسط سیستم بازنویسی نمی‌شود.",
      changedBy: "human",
      humanOverride: true,
    };
  }

  let status: FindingStatus = finding.status;
  let validation: ValidationState = finding.validation;
  let reason = "";

  switch (evidenceQuality) {
    case "MISSING":
      status = "uncertain";
      validation = "pending";
      reason = "یافته بدون شاهد است؛ وضعیت اولیه «نامطمئن» و نیازمند گردآوری شواهد.";
      break;
    case "TEMPLATE_ONLY":
      status = "uncertain";
      validation = "pending";
      reason = "شواهد صرفاً قالب هستند؛ یافته نیازمند تکمیل شواهد واقعی.";
      break;
    case "CONTRADICTORY":
      status = "uncertain";
      validation = "needs_review";
      reason = "وجود تناقض در شواهد؛ نیازمند بررسی انسانی.";
      break;
    case "DUPLICATE":
      // Duplicate evidence does NOT invalidate the finding; keep it open but note it
      status = finding.status === "open" ? "open" : finding.status;
      validation = "pending";
      reason = "بخشی از شواهد تکراری است؛ یافته مستقل باقی می‌ماند.";
      break;
    case "REQUIRES_REVIEW":
      status = "uncertain";
      validation = "needs_review";
      reason = "یافته بر اساس معیارهای کیفی در صف بازبینی انسانی قرار گرفت.";
      break;
    case "INCOMPLETE":
      status = "open";
      validation = "pending";
      reason = "شواهد ناقص هستند؛ امکان تأیید یا رد خودکار وجود ندارد.";
      break;
    case "COMPLETE":
      status = "open";
      validation = "pending";
      reason =
        "شواهد کامل هستند، اما کیفیت شواهد به‌تنهایی به‌معنای تأیید آسیب‌پذیری نیست. تصمیم نهایی نیازمند اعتبارسنجی یا بازبینی است.";
      break;
  }

  return {
    status,
    validation,
    reason,
    changedBy: "quality_assessor",
    humanOverride: false,
  };
}
