// ─────────────────────────────────────────────────────────
//  Synthetic data generator (Milestone 10)
//  Produces realistic test data with variety of quality states
// ─────────────────────────────────────────────────────────

import { randomBytes } from "crypto";
import type { Severity } from "./types";

const ENGINES = ["SQL_INJECTION", "XSS", "HARDCODED_SECRET", "AUTH_BYPASS"] as const;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const CWE_MAP: Record<string, string> = {
  SQL_INJECTION: "CWE-89",
  XSS: "CWE-79",
  HARDCODED_SECRET: "CWE-798",
  AUTH_BYPASS: "CWE-287",
};
const CATEGORIES: Record<string, string> = {
  SQL_INJECTION: "injection",
  XSS: "xss",
  HARDCODED_SECRET: "secrets",
  AUTH_BYPASS: "auth",
};
const TITLES: Record<string, string[]> = {
  SQL_INJECTION: [
    "تزریق SQL در جستجوی کاربر",
    "تزریق SQL در پارامتر ID",
    "الحاق رشته در کوئری گزارشات",
    "استفاده ناایمن از execute در DAO",
  ],
  XSS: [
    "XSS در بخش نظرات",
    "XSS در پروفایل کاربر",
    "تزریق HTML در جستجو",
    "innerHTML بدون خنثی‌سازی",
  ],
  HARDCODED_SECRET: [
    "رمز پایگاه داده در کد منبع",
    "API Key سخت‌کد شده",
    "کلید خصوصی در ریپو",
  ],
  AUTH_BYPASS: [
    "دسترسی بدون احراز هویت به پنل ادمین",
    "JWT با الگوریتم none",
    "permitAll روی endpoint حساس",
  ],
};

const SAMPLE_FILE_PATHS = [
  "src/controllers/user.ts",
  "src/routes/auth.js",
  "app/dao/order.py",
  "backend/models/product.js",
  "lib/db/postgres.js",
  "src/web/search.tsx",
  "src/pages/profile.tsx",
  "config/prod.yml",
  "server/api/admin.js",
  "internal/auth/jwt.go",
];

function pick<T>(arr: readonly T[]): T {
  return arr[Math.floor(Math.random() * arr.length)]!;
}

function randInt(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

export interface GeneratedScan {
  id: string;
  name: string;
}

export interface GeneratedFinding {
  scanId: string;
  engineCode: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  category: string;
  cweId: string;
  location: string;
  parameter: string;
  riskScore: number;
  isSimulated: boolean;
  status: string;
  validation: string;
  // A "quality profile" determines what kind of evidence is attached
  qualityProfile:
    | "complete"
    | "incomplete"
    | "missing"
    | "duplicate"
    | "contradictory"
    | "template_only";
}

export interface GeneratedEvidence {
  findingIndex: number; // local index within the batch
  evidenceType: string;
  source: string;
  sourceVersion: string;
  title: string;
  contentSnippet: string | null;
  filePath: string | null;
  lineNumber: number | null;
  requestMethod: string | null;
  requestUrl: string | null;
  responseCode: number | null;
  timestamp: Date;
  isTemplate: boolean;
  hash: string;
}

export interface GeneratedDataset {
  scans: GeneratedScan[];
  findings: GeneratedFinding[];
  evidence: GeneratedEvidence[];
}

function hashFor(input: string): string {
  return randomBytes(4).toString("hex");
}

export function generateSyntheticDataset(opts: {
  numFindings?: number;
  numScans?: number;
} = {}): GeneratedDataset {
  const numFindings = opts.numFindings ?? 1000;
  const numScans = opts.numScans ?? Math.max(1, Math.floor(numFindings / 100));

  const scans: GeneratedScan[] = [];
  for (let i = 0; i < numScans; i++) {
    scans.push({
      id: crypto.randomUUID(),
      name: `اسکن آزمایشی #${i + 1} (${new Date().toISOString().slice(0, 10)})`,
    });
  }

  const findings: GeneratedFinding[] = [];
  const evidence: GeneratedEvidence[] = [];

  const qualityProfiles: GeneratedFinding["qualityProfile"][] = [
    "complete", // 30%
    "complete",
    "complete",
    "incomplete", // 20%
    "incomplete",
    "missing", // 15%
    "duplicate", // 15%
    "template_only", // 10%
    "contradictory", // 10%
  ];

  for (let i = 0; i < numFindings; i++) {
    const engine = pick(ENGINES);
    const severity = pick(SEVERITIES);
    const title = pick(TITLES[engine] ?? TITLES.SQL_INJECTION);
    const filePath = pick(SAMPLE_FILE_PATHS);
    const line = randInt(1, 400);
    const qualityProfile = pick(qualityProfiles);
    const scan = pick(scans);

    // For contradictory findings: assign high confidence but with no evidence,
    // or conflicting response codes.
    const confidence =
      qualityProfile === "contradictory" && Math.random() > 0.5
        ? 0.95
        : Math.round((0.3 + Math.random() * 0.6) * 100) / 100;

    const riskScore = {
      critical: 9.2,
      high: 7.8,
      medium: 5.5,
      low: 3.2,
      info: 1.2,
    }[severity];

    const parameter = pick([
      "id",
      "q",
      "search",
      "user",
      "name",
      "redirect",
      "url",
      "input",
    ]);

    let evidenceCount = 0;
    let isTemplate = false;
    let addDuplicate = false;
    let contradictorySignals = false;

    switch (qualityProfile) {
      case "complete":
        evidenceCount = randInt(2, 4);
        break;
      case "incomplete":
        evidenceCount = randInt(1, 2);
        break;
      case "missing":
        evidenceCount = 0;
        break;
      case "duplicate":
        evidenceCount = 2;
        addDuplicate = true;
        break;
      case "template_only":
        evidenceCount = 1;
        isTemplate = true;
        break;
      case "contradictory":
        evidenceCount = 2;
        contradictorySignals = true;
        break;
    }

    findings.push({
      scanId: scan.id,
      engineCode: engine,
      title,
      description: `${title} شناسایی شده در ${filePath}`,
      severity,
      confidence,
      category: CATEGORIES[engine] ?? "general",
      cweId: CWE_MAP[engine] ?? "",
      location: `${filePath}:${line}`,
      parameter,
      riskScore,
      isSimulated: true,
      status: "open",
      validation: "pending",
      qualityProfile,
    });

    const findingIndex = findings.length - 1;

    for (let e = 0; e < evidenceCount; e++) {
      const evType = e === 0 ? "code_snippet" : pick(["code_snippet", "request", "response", "log_entry"]);
      const snippet = isTemplate
        ? "[TEMPLATE] Placeholder evidence – generated for testing"
        : `// Sample ${engine} finding at line ${line}\nvulnerableCode("${parameter}");`;

      let responseCode: number | null = null;
      if (evType === "response") {
        if (contradictorySignals && e === 1) {
          responseCode = 500;
        } else if (contradictorySignals && e === 0) {
          responseCode = 200;
        } else {
          responseCode = pick([200, 200, 403, 500]);
        }
      }

      const ev: GeneratedEvidence = {
        findingIndex,
        evidenceType: evType,
        source: engine,
        sourceVersion: "1.0.0",
        title: evType === "code_snippet" ? "کد آسیب‌پذیر" : evType,
        contentSnippet: snippet,
        filePath: evType === "code_snippet" ? filePath : null,
        lineNumber: evType === "code_snippet" ? line : null,
        requestMethod: evType === "request" ? pick(["GET", "POST", "PUT"]) : null,
        requestUrl:
          evType === "request" || evType === "response"
            ? `https://example.com/api/v1/${parameter}`
            : null,
        responseCode,
        timestamp: new Date(Date.now() - randInt(0, 60 * 60 * 1000)),
        isTemplate,
        hash: hashFor(`${findingIndex}-${e}-${Math.random()}`),
      };
      evidence.push(ev);
    }

    // Add an extra duplicate piece of evidence (same content)
    if (addDuplicate && evidenceCount > 0) {
      const orig = evidence[evidence.length - 1]!;
      evidence.push({
        ...orig,
        findingIndex,
        hash: orig.hash,
      });
    }
  }

  return { scans, findings, evidence };
}
