// ─────────────────────────────────────────────────────────
//  Engine registry & base interface
//  Engines operate on SOURCE CODE provided as input strings.
//  Per rule #9: NO network requests, NO active testing against targets.
// ─────────────────────────────────────────────────────────

import { NewFindingInput, NewEvidenceInput } from "../finding-factory";
import { Severity } from "../types";

export interface EngineScanContext {
  scanId: string;
  engineVersion: string;
  // Source code files as { path: string; content: string }
  files?: { path: string; content: string }[];
}

export interface EngineFindingOutput {
  finding: Omit<NewFindingInput, "scanId">;
  evidence: Omit<NewEvidenceInput, "findingId">[];
}

export interface ScannerEngine {
  code: string;
  name: string;
  version: string;
  description: string;
  scan(ctx: EngineScanContext): Promise<EngineFindingOutput[]>;
}

// ─── Helpers ─────────────────────────────────────────────
export function makeEvidence(
  type: string,
  partial: Partial<NewEvidenceInput> &
    Pick<NewEvidenceInput, "contentSnippet" | "filePath" | "lineNumber">
): Omit<NewEvidenceInput, "findingId"> {
  const base: Omit<NewEvidenceInput, "findingId"> = {
    evidenceType: type,
    source: undefined,
    sourceVersion: undefined,
    title: undefined,
    rawData: undefined,
    requestMethod: undefined,
    requestUrl: undefined,
    responseCode: undefined,
    timestamp: new Date(),
    isTemplate: false,
    ...partial,
  };
  return base;
}

export function makeFinding(
  partial: Omit<NewFindingInput, "scanId" | "engineCode"> & {
    engineCode?: string;
  }
): Omit<NewFindingInput, "scanId"> {
  return {
    confidence: 0.7,
    ...partial,
    engineCode: partial.engineCode ?? "",
  } as Omit<NewFindingInput, "scanId">;
}

// ─── Regex-based source code scanners (offline/static) ───
const SQL_INJECTION_PATTERNS = [
  /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b[^;]*?\+/gi,
  /execute\(\s*["']\s*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*\$?\{/gi,
  /cursor\.execute\([^,]+%\s*\w/gi,
];

const XSS_PATTERNS = [
  /innerHTML\s*=\s*[^,;]*(?:request|params|query|body|user)/gi,
  /document\.write\s*\(\s*[^)]*(?:location|search|hash)/gi,
  /dangerouslySetInnerHTML/gi,
  /v-html\s*=\s*/gi,
];

const HARDCODED_SECRET_PATTERNS = [
  /(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"']{6,}["']/gi,
  /AWS_SECRET_ACCESS_KEY\s*[:=]/gi,
  /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g,
];

const AUTH_BYPASS_PATTERNS = [
  /@RequestMapping[^)]*permitAll/gi,
  /\.hasAnyAuthority\(\s*["'][^"']*["']\s*\)/gi,
  /jwt\.verify\([^)]*,\s*\{.*algorithm:\s*["']none["']/gi,
];

function findMatches(
  content: string,
  patterns: RegExp[],
  filePath: string
): { lineNumber: number; snippet: string }[] {
  const lines = content.split(/\r?\n/);
  const hits: { lineNumber: number; snippet: string }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    for (const p of patterns) {
      if (p.test(line)) {
        hits.push({
          lineNumber: i + 1,
          snippet: line.trim().slice(0, 240),
        });
        break;
      }
    }
  }
  return hits;
}

// ─── SQL Injection engine ────────────────────────────────
const sqlInjectionEngine: ScannerEngine = {
  code: "SQL_INJECTION",
  name: "SQL Injection Static Analyzer",
  version: "1.0.0",
  description:
    "تشخیص تزریق SQL در کد منبع با الگوهای رایج (offline، بدون ارسال درخواست).",
  async scan(ctx) {
    const out: EngineFindingOutput[] = [];
    for (const file of ctx.files ?? []) {
      const hits = findMatches(file.content, SQL_INJECTION_PATTERNS, file.path);
      for (const h of hits) {
        out.push({
          finding: makeFinding({
            title: "احتمال تزریق SQL",
            description: `استفاده از الحاق رشته در کوئری SQL در فایل ${file.path}`,
            severity: "high",
            confidence: 0.75,
            category: "injection",
            cweId: "CWE-89",
            location: `${file.path}:${h.lineNumber}`,
            riskScore: 8.0,
            engineCode: "SQL_INJECTION",
          }),
          evidence: [
            makeEvidence("code_snippet", {
              source: "SQL_INJECTION",
              sourceVersion: ctx.engineVersion,
              contentSnippet: h.snippet,
              filePath: file.path,
              lineNumber: h.lineNumber,
              title: "کد آسیب‌پذیر",
            }),
          ],
        });
      }
    }
    return out;
  },
};

// ─── XSS engine ─────────────────────────────────────────
const xssEngine: ScannerEngine = {
  code: "XSS",
  name: "Cross-Site Scripting Analyzer",
  version: "1.0.0",
  description: "تشخیص الگوهای XSS در کد سمت کلاینت و سرور.",
  async scan(ctx) {
    const out: EngineFindingOutput[] = [];
    for (const file of ctx.files ?? []) {
      const hits = findMatches(file.content, XSS_PATTERNS, file.path);
      for (const h of hits) {
        out.push({
          finding: makeFinding({
            title: "احتمال Cross-Site Scripting (XSS)",
            severity: "high",
            confidence: 0.7,
            category: "xss",
            cweId: "CWE-79",
            location: `${file.path}:${h.lineNumber}`,
            riskScore: 7.0,
            engineCode: "XSS",
          }),
          evidence: [
            makeEvidence("code_snippet", {
              source: "XSS",
              sourceVersion: ctx.engineVersion,
              contentSnippet: h.snippet,
              filePath: file.path,
              lineNumber: h.lineNumber,
            }),
          ],
        });
      }
    }
    return out;
  },
};

// ─── Hardcoded secrets engine ────────────────────────────
const hardcodedSecretsEngine: ScannerEngine = {
  code: "HARDCODED_SECRET",
  name: "Hardcoded Secret Scanner",
  version: "1.0.0",
  description: "شناسایی رمزها و کلیدهای سخت‌کد شده در سورس‌کد.",
  async scan(ctx) {
    const out: EngineFindingOutput[] = [];
    for (const file of ctx.files ?? []) {
      const hits = findMatches(file.content, HARDCODED_SECRET_PATTERNS, file.path);
      for (const h of hits) {
        // Mask secret in snippet
        const masked = h.snippet.replace(
          /(["'])([^"']{6,})(["'])/g,
          "$1***REDACTED***$3"
        );
        out.push({
          finding: makeFinding({
            title: "رمز یا کلاینت سخت‌کد شده در کد منبع",
            severity: "high",
            confidence: 0.85,
            category: "secrets",
            cweId: "CWE-798",
            location: `${file.path}:${h.lineNumber}`,
            riskScore: 7.5,
            engineCode: "HARDCODED_SECRET",
          }),
          evidence: [
            makeEvidence("code_snippet", {
              source: "HARDCODED_SECRET",
              sourceVersion: ctx.engineVersion,
              contentSnippet: masked,
              filePath: file.path,
              lineNumber: h.lineNumber,
              title: "محل رمز سخت‌کد (مقدار حساس پوشانده شد)",
            }),
          ],
        });
      }
    }
    return out;
  },
};

// ─── Auth bypass engine ──────────────────────────────────
const authBypassEngine: ScannerEngine = {
  code: "AUTH_BYPASS",
  name: "Authentication Bypass Analyzer",
  version: "1.0.0",
  description: "تشخیص تنظیمات ضعیف احراز هویت.",
  async scan(ctx) {
    const out: EngineFindingOutput[] = [];
    for (const file of ctx.files ?? []) {
      const hits = findMatches(file.content, AUTH_BYPASS_PATTERNS, file.path);
      for (const h of hits) {
        out.push({
          finding: makeFinding({
            title: "احتمال دور زدن احراز هویت",
            severity: "high",
            confidence: 0.65,
            category: "auth",
            cweId: "CWE-287",
            location: `${file.path}:${h.lineNumber}`,
            riskScore: 7.2,
            engineCode: "AUTH_BYPASS",
          }),
          evidence: [
            makeEvidence("code_snippet", {
              source: "AUTH_BYPASS",
              sourceVersion: ctx.engineVersion,
              contentSnippet: h.snippet,
              filePath: file.path,
              lineNumber: h.lineNumber,
            }),
          ],
        });
      }
    }
    return out;
  },
};

// ─── Engine that produces simulated/template-only findings (for audit) ─
const simulatedEngine: ScannerEngine = {
  code: "SIMULATED",
  name: "Simulated/Example Engine",
  version: "0.1.0",
  description:
    "این انجین یافته‌های شبیه‌سازی‌شده با شواهد ناقص یا قالبی تولید می‌کند (فقط برای آزمایش).",
  async scan(ctx) {
    const out: EngineFindingOutput[] = [];
    // A finding with template-only evidence
    out.push({
      finding: makeFinding({
        title: "یافته آزمایشی با شواهد قالبی",
        severity: "medium",
        confidence: 0.5,
        category: "test",
        location: "sample/test.ts:10",
        engineCode: "SIMULATED",
        isSimulated: true,
      }),
      evidence: [
        makeEvidence("code_snippet", {
          source: "SIMULATED",
          sourceVersion: ctx.engineVersion,
          contentSnippet: "[TEMPLATE] Placeholder evidence",
          filePath: "sample/test.ts",
          lineNumber: 10,
          isTemplate: true,
        }),
      ],
    });
    // A finding with NO evidence
    out.push({
      finding: makeFinding({
        title: "یافته آزمایشی بدون شواهد",
        severity: "critical",
        confidence: 0.95, // too high confidence with no evidence
        category: "test",
        location: "sample/test2.ts:42",
        engineCode: "SIMULATED",
        isSimulated: true,
      }),
      evidence: [],
    });
    // A finding with duplicate evidence
    out.push({
      finding: makeFinding({
        title: "یافته آزمایشی با شواهد تکراری",
        severity: "low",
        confidence: 0.4,
        category: "test",
        location: "sample/test3.ts:7",
        engineCode: "SIMULATED",
        isSimulated: true,
      }),
      evidence: [
        makeEvidence("code_snippet", {
          source: "SIMULATED",
          sourceVersion: ctx.engineVersion,
          contentSnippet: "const x = 1;",
          filePath: "sample/test3.ts",
          lineNumber: 7,
        }),
        makeEvidence("code_snippet", {
          source: "SIMULATED",
          sourceVersion: ctx.engineVersion,
          contentSnippet: "const x = 1;",
          filePath: "sample/test3.ts",
          lineNumber: 7,
        }),
      ],
    });
    return out;
  },
};

// ─── Registry ────────────────────────────────────────────
export const ENGINES: Record<string, ScannerEngine> = {
  SQL_INJECTION: sqlInjectionEngine,
  XSS: xssEngine,
  HARDCODED_SECRET: hardcodedSecretsEngine,
  AUTH_BYPASS: authBypassEngine,
  SIMULATED: simulatedEngine,
};

export const ENGINE_LIST: ScannerEngine[] = Object.values(ENGINES);

export function getEngine(code: string): ScannerEngine | undefined {
  return ENGINES[code];
}

export const ALL_ENGINE_CODES = Object.keys(ENGINES);
