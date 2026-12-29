// ─────────────────────────────────────────────────────────
//  Ollama Assistant – Milestone 9
//  * Explains EXISTING evidence quality (in Persian)
//  * Summarizes reports
//  * Explains contradictions / review needs
//  * Provides general defensive recommendations
//  * Does NOT fabricate validation results
//  * Falls back to rule-based assistant if Ollama is unavailable
// ─────────────────────────────────────────────────────────

import {
  FindingDTO,
  EvidenceDTO,
  EvidenceQuality,
  EVIDENCE_QUALITY_LABELS_FA,
} from "./types";

export const DEFAULT_OLLAMA_MODEL =
  process.env.OLLAMA_MODEL || "llama3.2:latest";
export const OLLAMA_BASE_URL =
  process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434";

export interface AssistantContext {
  finding?: FindingDTO;
  evidence?: EvidenceDTO[];
  mode:
    | "explain_quality"
    | "summarize"
    | "explain_contradictions"
    | "explain_review_need"
    | "defensive_recommendations"
    | "limitations";
  engineAccuracy?: {
    engineCode: string;
    precision: number | null;
    recall: number | null;
  };
}

export interface AssistantResponse {
  text: string;
  model: string;
  usedOllama: boolean;
  timestamp: string;
}

// ─── Rule-based fallback (Persian) ───────────────────────

function ruleBasedExplainQuality(
  finding: FindingDTO,
  evidence: EvidenceDTO[]
): string {
  const label = EVIDENCE_QUALITY_LABELS_FA[finding.evidenceQuality];
  const lines: string[] = [];
  lines.push(
    `یافته «${finding.title}» از نظر کیفیت شواهد در وضعیت «${label}» قرار دارد و امتیاز آن ${finding.evidenceQualityScore} از ۱۰۰ است.`
  );
  if (finding.evidenceQuality === "MISSING") {
    lines.push("هیچ شاهدی برای این یافته ثبت نشده است.");
    lines.push(
      "توجه: این امتیاز به‌معنای احتمال واقعی بودن یا نبودن آسیب‌پذیری نیست، بلکه صرفاً کیفیت شواهد گردآوری‌شده را نشان می‌دهد."
    );
  } else if (finding.evidenceQuality === "COMPLETE") {
    lines.push(
      `تعداد ${evidence.length} شاهد با اطلاعات کامل ثبت شده است. با این حال تکمیل بودن شواهد به‌خودی‌خود به‌معنای تأیید آسیب‌پذیری نیست و اعتبارسنجی نهایی باید توسط بازبین یا تست تکمیلی انجام شود.`
    );
  } else if (finding.evidenceQuality === "INCOMPLETE") {
    const miss = finding.missingFields ?? [];
    if (miss.length > 0) {
      lines.push(
        `فیلدهای ناقص عبارتند از: ${miss.slice(0, 8).join("، ")}${
          miss.length > 8 ? ` و ${miss.length - 8} مورد دیگر` : ""
        }.`
      );
    } else {
      lines.push(
        "بخشی از اطلاعات مورد انتظار در شواهد ثبت نشده است، اما تناقضی هم مشاهده نمی‌شود."
      );
    }
  } else if (finding.evidenceQuality === "CONTRADICTORY") {
    lines.push(
      "شواهد ثبت‌شده با یکدیگر یا با توصیف یافته تناقض دارند و تصمیم‌گیری خودکار ممکن نیست."
    );
  } else if (finding.evidenceQuality === "DUPLICATE") {
    lines.push(
      `تعداد ${finding.duplicateCount} مورد از شواهد تکراری هستند. این موضوع بر استقلال یافته تاثیری ندارد اما از شمارش چندباره امتیاز جلوگیری شده است.`
    );
  } else if (finding.evidenceQuality === "TEMPLATE_ONLY") {
    lines.push(
      "شواهد موجود فقط قالب‌های از پیش تولیدشده هستند و هیچ محتوای واقعی از هدف در آن‌ها دیده نمی‌شود."
    );
  } else if (finding.evidenceQuality === "REQUIRES_REVIEW") {
    lines.push(
      "این یافته بر اساس معیارهای کیفی نیازمند بازبینی انسانی است. علت ممکن است شدت بالا همراه با شواهد کم، یا وجود تناقض باشد."
    );
  }
  if (finding.requiresReview) {
    lines.push(
      "پیشنهاد می‌شود این یافته در اولویت بازبینی دستی قرار گیرد."
    );
  }
  return lines.join("\n");
}

function ruleBasedSummarize(findings: FindingDTO[]): string {
  const total = findings.length;
  const byQuality: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  for (const f of findings) {
    byQuality[f.evidenceQuality] = (byQuality[f.evidenceQuality] ?? 0) + 1;
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
  }
  const lines: string[] = [];
  lines.push(`در مجموع ${total} یافته در این گزارش وجود دارد.`);
  lines.push("توزیع بر اساس کیفیت شواهد:");
  for (const k of Object.keys(byQuality)) {
    const fa =
      EVIDENCE_QUALITY_LABELS_FA[k as EvidenceQuality] ?? k;
    lines.push(`  - ${fa}: ${byQuality[k]}`);
  }
  lines.push("توزیع بر اساس شدت:");
  for (const s of ["critical", "high", "medium", "low", "info"]) {
    if (bySeverity[s]) lines.push(`  - ${s}: ${bySeverity[s]}`);
  }
  const reviewNeeded = findings.filter((f) => f.requiresReview).length;
  lines.push(
    `${reviewNeeded} یافته نیازمند بازبینی انسانی هستند.`
  );
  lines.push(
    "توجه: امتیاز کیفیت شواهد با احتمال واقعی بودن آسیب‌پذیری تفاوت دارد و نباید به‌جای اعتبارسنجی تلقی شود."
  );
  return lines.join("\n");
}

function ruleBasedExplainContradictions(
  finding: FindingDTO,
  evidence: EvidenceDTO[]
): string {
  const lines: string[] = [];
  lines.push(`تحلیل تناقض برای یافته «${finding.title}»:`);
  if (finding.consistencyStatus !== "CONTRADICTORY") {
    lines.push("هیچ تناقض سخت‌افزاری در شواهد شناسایی نشد.");
    return lines.join("\n");
  }
  const codes = evidence
    .map((e) => e.responseCode)
    .filter((c): c is number => typeof c === "number");
  if (codes.includes(200) && codes.includes(500)) {
    lines.push(
      "- کدهای پاسخ ۲۰۰ و ۵۰۰ به‌طور همزمان ثبت شده‌اند. این می‌تواند به‌معنای رفتار متغیر سامانه یا خطا در ثبت شواهد باشد."
    );
  }
  if (finding.confidence > 0.8 && evidence.length === 0) {
    lines.push(
      "- میزان اطمینان انجین بالای ۸۰٪ است اما هیچ شاهدی برای یافته وجود ندارد. این یک تناقض ساختاری است."
    );
  }
  lines.push(
    "پیشنهاد: برای تصمیم‌گیری قطعی این یافته به بازبین انسانی ارجاع شود."
  );
  return lines.join("\n");
}

function ruleBasedExplainReviewNeed(finding: FindingDTO): string {
  const lines: string[] = [];
  lines.push(
    `یافته «${finding.title}» به دلایل زیر نیازمند بازبینی انسانی است:`
  );
  if (finding.severity === "critical" || finding.severity === "high") {
    lines.push(`- شدت ${finding.severity} بالاست و پیامد آن حساس است.`);
  }
  if (finding.evidenceQuality !== "COMPLETE") {
    lines.push(
      `- کیفیت شواهد در وضعیت «${EVIDENCE_QUALITY_LABELS_FA[finding.evidenceQuality]}» قرار دارد.`
    );
  }
  if (finding.consistencyStatus === "CONTRADICTORY") {
    lines.push("- شواهد تناقض دارند و قضاوت خودکار قابل اتکا نیست.");
  }
  lines.push(
    "بازبین می‌بایست صحت یافته را با منابع معتبر (مانند کد منبع واقعی، لاگ‌ها یا تست دستی) تأیید کند."
  );
  return lines.join("\n");
}

function ruleBasedDefensiveRecs(finding: FindingDTO): string {
  const cwe = finding.cweId ?? "";
  const lines: string[] = [];
  lines.push("توصیه‌های عمومی دفاعی:");
  if (cwe === "CWE-89") {
    lines.push("- از کوئری‌های پارامتری / Prepared Statement استفاده کنید.");
    lines.push("- ورودی‌ها را قبل از ارسال به دیتابیس با لیست سفید اعتبارسنجی کنید.");
    lines.push("- از دسترسی‌های حداقلی برای کاربر دیتابیس استفاده کنید.");
  } else if (cwe === "CWE-79") {
    lines.push("- هرگز HTML خام را از ورودی کاربر در DOM تزریق نکنید.");
    lines.push("- از Context-Aware Output Encoding استفاده کنید.");
    lines.push("- CSP (Content-Security-Policy) به‌صورت strict فعال کنید.");
  } else if (cwe === "CWE-798") {
    lines.push("- رمزها و کلیدها را از کد منبع خارج و در محیط امن (Secret Manager) ذخیره کنید.");
    lines.push("- از متغیرهای محیطی استفاده کنید و به هیچ‌وجه آن‌ها را در کنترل نسخه commit نکنید.");
    lines.push("- تمام رمزهای لو رفته را فوراً بچرخانید (rotate).");
  } else if (cwe === "CWE-287") {
    lines.push("- مکانیزم احراز هویت برای endpointهای حساس اجباری شود.");
    lines.push("- از الگوهای استاندارد (OAuth2 / OIDC) استفاده کنید.");
    lines.push("- تنظیمات امنیتی را با تست‌های یکپارچگی پوشش دهید.");
  } else {
    lines.push("- تمام ورودی‌های کاربر را اعتبارسنجی و خنثی‌سازی کنید.");
    lines.push("- اصل دسترسی کمینه (Least Privilege) را رعایت کنید.");
    lines.push("- لاگ‌های امنیتی را متمرکز و پایش‌پذیر نگه دارید.");
  }
  lines.push(
    "توجه: این توصیه‌ها عمومی هستند و حتماً باید متناسب با بافت پروژه توسط کارشناس امنیت تأیید شوند."
  );
  return lines.join("\n");
}

function ruleBasedLimitations(): string {
  return [
    "محدودیت‌های تحلیل:",
    "- این سیستم تحلیل استاتیک روی کد منبع انجام می‌دهد و تحلیل پویا (DAST) اجرا نمی‌کند.",
    "- هیچ درخواست فعالی به اهداف خارجی ارسال نمی‌شود (طبق سیاست پروژه).",
    "- امتیاز کیفیت شواهد، معیاری برای کیفیت گِردآوری مدارک است و احتمال واقعی بودن آسیب‌پذیری نیست.",
    "- انجین‌ها می‌توانند False Positive یا False Negative داشته باشند؛ معیارهای دقت فقط در صورت وجود داده مرجع معتبر نمایش داده می‌شوند.",
    "- تصمیم نهایی در مورد هر یافته باید توسط بازبین انسانی و بر اساس شواهد واقعی گرفته شود.",
  ].join("\n");
}

// ─── Ollama call (non-blocking / best-effort) ────────────

async function tryOllama(prompt: string): Promise<string | null> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    const resp = await fetch(`${OLLAMA_BASE_URL}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: DEFAULT_OLLAMA_MODEL,
        prompt,
        stream: false,
        options: { temperature: 0.3 },
      }),
      signal: controller.signal,
    });
    clearTimeout(timeout);
    if (!resp.ok) return null;
    const data = (await resp.json()) as { response?: string };
    return data.response?.trim() ?? null;
  } catch {
    return null;
  }
}

// ─── Public API ──────────────────────────────────────────

export async function askAssistant(
  ctx: AssistantContext,
  // All findings list for summarize mode (optional)
  allFindings: FindingDTO[] = []
): Promise<AssistantResponse> {
  let ruleText = "";
  const f = ctx.finding;
  const ev = ctx.evidence ?? [];
  switch (ctx.mode) {
    case "explain_quality":
      ruleText = f ? ruleBasedExplainQuality(f, ev) : "یافته‌ای مشخص نشده است.";
      break;
    case "summarize":
      ruleText = ruleBasedSummarize(allFindings);
      break;
    case "explain_contradictions":
      ruleText = f ? ruleBasedExplainContradictions(f, ev) : "یافته‌ای مشخص نشده است.";
      break;
    case "explain_review_need":
      ruleText = f ? ruleBasedExplainReviewNeed(f) : "یافته‌ای مشخص نشده است.";
      break;
    case "defensive_recommendations":
      ruleText = f ? ruleBasedDefensiveRecs(f) : ruleBasedLimitations();
      break;
    case "limitations":
      ruleText = ruleBasedLimitations();
      break;
  }

  const systemPrompt =
    "شما دستیار تحلیل امنیتی ShadowScanner هستید. " +
    "پاسخ‌ها را به زبان فارسی (رسمی، کوتاه و دقیق) بدهید. " +
    "هرگز نتیجه اعتبارسنجی جدیدی تولید نکن و فقط اطلاعات موجود را توضیح بده. " +
    "به تعداد و کیفیت شواهد و نتیجه ارزیابی موجود پایبند باش.\n\n";
  const userPrompt =
    ctx.mode === "summarize"
      ? `گزارش شامل ${allFindings.length} یافته است. خلاصه‌ای از وضعیت کیفیت شواهد و توزیع شدت ارائه بده:\n${ruleText}`
      : `بر اساس اطلاعات زیر پاسخ بده:\n${ruleText}`;

  const ollamaText = await tryOllama(systemPrompt + userPrompt);
  return {
    text: ollamaText ?? ruleText,
    model: ollamaText ? DEFAULT_OLLAMA_MODEL : "rule-based-fallback",
    usedOllama: Boolean(ollamaText),
    timestamp: new Date().toISOString(),
  };
}
