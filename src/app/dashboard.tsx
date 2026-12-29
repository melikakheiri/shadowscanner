"use client";

import { useEffect, useMemo, useState } from "react";
import {
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import {
  EVIDENCE_QUALITY_COLORS,
  EVIDENCE_QUALITY_LABELS_FA,
  type EvidenceQuality,
  type FindingDTO,
  type EvidenceDTO,
} from "@/lib/core/types";

interface Stats {
  totalFindings: number;
  averageQualityScore: number;
  byQuality: Record<string, number>;
  bySeverity: Record<string, number>;
  byStatus: Record<string, number>;
  reviewCount: number;
  duplicateCount: number;
  simulatedCount: number;
  humanConfirmed: number;
  humanRejected: number;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ff4757",
  high: "#ff9f43",
  medium: "#ffd93d",
  low: "#6c5ce7",
  info: "#95afc0",
};

const SEVERITY_LABELS_FA: Record<string, string> = {
  critical: "بحرانی",
  high: "بالا",
  medium: "متوسط",
  low: "پایین",
  info: "اطلاعاتی",
};

function formatDate(d: string | Date | null | undefined): string {
  if (!d) return "—";
  try {
    return new Date(d).toLocaleString("fa-IR", {
      dateStyle: "short",
      timeStyle: "short",
    });
  } catch {
    return String(d);
  }
}

function QualityBadge({ quality }: { quality: EvidenceQuality }) {
  const color = EVIDENCE_QUALITY_COLORS[quality];
  return (
    <span
      className="badge"
      style={{ color, borderColor: color, background: `${color}18` }}
    >
      {EVIDENCE_QUALITY_LABELS_FA[quality]}
    </span>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const color =
    SEVERITY_COLORS[severity] ?? SEVERITY_COLORS.info;
  return (
    <span
      className="badge"
      style={{ color, borderColor: color, background: `${color}18` }}
    >
      {SEVERITY_LABELS_FA[severity] ?? severity}
    </span>
  );
}

interface Props {
  initialStats: Stats;
  initialFindings: FindingDTO[];
  initialEvidenceCount: number;
}

export default function Dashboard({ initialStats, initialFindings }: Props) {
  const [stats, setStats] = useState<Stats>(initialStats);
  const [findings, setFindings] = useState<FindingDTO[]>(initialFindings);
  const [selectedFinding, setSelectedFinding] = useState<FindingDTO | null>(null);
  const [findingEvidence, setFindingEvidence] = useState<EvidenceDTO[]>([]);
  const [findingHistory, setFindingHistory] = useState<unknown[]>([]);
  const [loading, setLoading] = useState(false);
  const [filterQuality, setFilterQuality] = useState<string>("");
  const [filterSeverity, setFilterSeverity] = useState<string>("");
  const [filterReview, setFilterReview] = useState<string>("");
  const [search, setSearch] = useState("");
  const [assistantReply, setAssistantReply] = useState<
    | {
        text: string;
        model: string;
        usedOllama: boolean;
      }
    | null
  >(null);
  const [assistantLoading, setAssistantLoading] = useState(false);

  async function refresh() {
    setLoading(true);
    try {
      const [sRes, fRes] = await Promise.all([
        fetch("/api/stats").then((r) => r.json()),
        fetch("/api/findings").then((r) => r.json()),
      ]);
      setStats(sRes.stats);
      setFindings(fRes.findings);
    } finally {
      setLoading(false);
    }
  }

  async function seedDatabase(count: number) {
    if (!confirm(`آیا مایل به تولید ${count} یافته آزمایشی هستید؟ (داده‌های قبلی شبیه‌سازی پاک می‌شوند)`)) return;
    setLoading(true);
    try {
      const res = await fetch("/api/seed", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ count }),
      });
      const json = await res.json();
      console.log("Seed result:", json);
      await refresh();
    } finally {
      setLoading(false);
    }
  }

  async function runAssessment() {
    setLoading(true);
    try {
      await fetch("/api/assess", { method: "POST" });
      await refresh();
    } finally {
      setLoading(false);
    }
  }

  async function runEngineEval() {
    setLoading(true);
    try {
      const res = await fetch("/api/engines/evaluate", { method: "POST" });
      const json = await res.json();
      alert(
        `ارزیابی آفلاین انجین‌ها کامل شد. ${json.results?.length ?? 0} انجین ارزیابی شد. برای جزئیات به گزارش ENGINE_QUALITY_REPORT_FA.md مراجعه کنید.`
      );
    } finally {
      setLoading(false);
    }
  }

  async function openFinding(id: string) {
    const res = await fetch(`/api/findings/${id}`);
    const json = await res.json();
    setSelectedFinding(json.finding);
    setFindingEvidence(json.evidence ?? []);
    setFindingHistory(json.history ?? []);
  }

  async function applyDecision(decision: "confirmed" | "rejected") {
    if (!selectedFinding) return;
    await fetch("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        findingId: selectedFinding.id,
        decision,
        reviewer: "human-reviewer",
        notes: "تصمیم از طریق داشبورد",
      }),
    });
    await openFinding(selectedFinding.id);
    await refresh();
  }

  async function askAssistantFor(
    mode:
      | "explain_quality"
      | "summarize"
      | "explain_contradictions"
      | "explain_review_need"
      | "defensive_recommendations"
      | "limitations"
  ) {
    setAssistantLoading(true);
    setAssistantReply(null);
    try {
      const res = await fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode, findingId: selectedFinding?.id }),
      });
      const json = await res.json();
      setAssistantReply(json.result);
    } finally {
      setAssistantLoading(false);
    }
  }

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (filterQuality && f.evidenceQuality !== filterQuality) return false;
      if (filterSeverity && f.severity !== filterSeverity) return false;
      if (filterReview === "true" && !f.requiresReview) return false;
      if (filterReview === "false" && f.requiresReview) return false;
      if (
        search &&
        !`${f.title} ${f.location ?? ""} ${f.engineCode} ${f.cweId ?? ""}`
          .toLowerCase()
          .includes(search.toLowerCase())
      )
        return false;
      return true;
    });
  }, [findings, filterQuality, filterSeverity, filterReview, search]);

  const qualityChartData = useMemo(() => {
    return Object.entries(stats.byQuality).map(([k, v]) => ({
      name: EVIDENCE_QUALITY_LABELS_FA[k as EvidenceQuality] ?? k,
      value: v,
      key: k,
    }));
  }, [stats.byQuality]);

  const severityChartData = useMemo(() => {
    return Object.entries(stats.bySeverity).map(([k, v]) => ({
      name: SEVERITY_LABELS_FA[k] ?? k,
      value: v,
      key: k,
    }));
  }, [stats.bySeverity]);

  const avgScore = stats.averageQualityScore;
  const avgScoreColor =
    avgScore >= 75
      ? EVIDENCE_QUALITY_COLORS.COMPLETE
      : avgScore >= 50
      ? EVIDENCE_QUALITY_COLORS.INCOMPLETE
      : avgScore >= 25
      ? EVIDENCE_QUALITY_COLORS.CONTRADICTORY
      : EVIDENCE_QUALITY_COLORS.MISSING;

  return (
    <div className="min-h-screen px-4 md:px-8 py-8 relative overflow-x-hidden">
      {/* Decorative scan line */}
      <div className="scan-line" />

      {/* Header */}
      <header className="mb-8 float-3d">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl md:text-5xl font-extrabold tracking-tight neon-text flicker">
              ShadowScanner
            </h1>
            <p className="mt-2 text-sm md:text-base text-[#6e8a7c]">
              داشبورد ارزیابی هوشمند کیفیت شواهد یافته‌های امنیتی · نسخه ۱.۰.۰
            </p>
          </div>
          <div className="flex flex-wrap gap-2 items-center">
            <button
              className="btn-neon"
              onClick={() => seedDatabase(500)}
              disabled={loading}
            >
              {loading ? <span className="loader" /> : "🪴 ۵۰۰ رکورد آزمایشی"}
            </button>
            <button
              className="btn-neon"
              onClick={() => seedDatabase(5000)}
              disabled={loading}
            >
              {loading ? <span className="loader" /> : "🌱 ۵۰۰۰ رکورد"}
            </button>
            <button
              className="btn-neon"
              onClick={() => seedDatabase(10000)}
              disabled={loading}
            >
              {loading ? <span className="loader" /> : "🧪 ۱۰,۰۰۰ رکورد"}
            </button>
            <button className="btn-neon" onClick={runAssessment} disabled={loading}>
              {loading ? <span className="loader" /> : "🔍 اجرای ارزیابی"}
            </button>
            <button
              className="btn-neon"
              onClick={runEngineEval}
              disabled={loading}
              title="اجرای آزمون آفلاین انجین‌ها"
            >
              {loading ? <span className="loader" /> : "⚙️ ارزیابی انجین‌ها"}
            </button>
            <button className="btn-neon" onClick={refresh} disabled={loading}>
              {loading ? <span className="loader" /> : "🔄 به‌روزرسانی"}
            </button>
          </div>
        </div>
      </header>

      {/* CSV Export bar */}
      <div className="card p-4 mb-6">
        <div className="flex flex-wrap items-center gap-3 justify-between">
          <div>
            <div className="text-sm text-[var(--neon)] font-bold mb-1">
              خروجی CSV (UTF-8 BOM – سازگار با اکسل و فارسی)
            </div>
            <div className="text-xs text-[var(--text-dim)]">
              شش گزارش مجزا: همه یافته‌ها، کامل، نیازمند بازبینی، ناقص، تأییدشده، ردشده
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {[
              { t: "all", label: "همه یافته‌ها" },
              { t: "complete", label: "شواهد کامل" },
              { t: "needs_review", label: "نیازمند بازبینی" },
              { t: "incomplete", label: "شواهد ناقص" },
              { t: "human_confirmed", label: "تأییدشده توسط بازبین" },
              { t: "human_rejected", label: "ردشده توسط بازبین" },
            ].map((x) => (
              <a key={x.t} href={`/api/csv/${x.t}`} className="btn-neon" style={{ textDecoration: "none" }}>
                ⬇ {x.label}
              </a>
            ))}
          </div>
        </div>
      </div>

      {/* Stats grid */}
      <div
        className="grid gap-4 mb-6 stat-grid"
        style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}
      >
        <StatCard
          title="کل یافته‌ها"
          value={stats.totalFindings.toLocaleString("fa-IR")}
          color="#00ff88"
        />
        <StatCard
          title="میانگین امتیاز کیفیت شواهد"
          value={`${avgScore} / ۱۰۰`}
          color={avgScoreColor}
        >
          <div className="quality-bar mt-2">
            <div
              className="quality-bar-fill"
              style={{
                width: `${avgScore}%`,
                background: avgScoreColor,
                color: avgScoreColor,
              }}
            />
          </div>
        </StatCard>
        <StatCard
          title="نیازمند بازبینی"
          value={stats.reviewCount.toLocaleString("fa-IR")}
          color="#ff9f43"
        />
        <StatCard
          title="شواهد تکراری (غیراصلی)"
          value={stats.duplicateCount.toLocaleString("fa-IR")}
          color="#6c5ce7"
        />
        <StatCard
          title="تأییدشده توسط بازبین"
          value={stats.humanConfirmed.toLocaleString("fa-IR")}
          color="#00ff88"
        />
        <StatCard
          title="ردشده توسط بازبین"
          value={stats.humanRejected.toLocaleString("fa-IR")}
          color="#ff4757"
        />
      </div>

      {/* Charts */}
      <div className="grid gap-4 mb-6" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))" }}>
        <div className="card p-5">
          <h3 className="neon-text font-bold mb-3 text-lg">توزیع کیفیت شواهد</h3>
          <div style={{ width: "100%", height: 260 }}>
            <ResponsiveContainer>
              <PieChart>
                <Pie
                  data={qualityChartData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={90}
                  label={(entry) => entry.name}
                  labelLine={false}
                >
                  {qualityChartData.map((e) => (
                    <Cell
                      key={e.key}
                      fill={
                        EVIDENCE_QUALITY_COLORS[e.key as EvidenceQuality] ??
                        "#6e8a7c"
                      }
                      stroke="#030806"
                    />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: "#0a1a14",
                    border: "1px solid #00ff8855",
                    borderRadius: 8,
                    color: "#d5fff0",
                  }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card p-5">
          <h3 className="neon-text font-bold mb-3 text-lg">توزیع شدت آسیب‌پذیری‌ها</h3>
          <div style={{ width: "100%", height: 260 }}>
            <ResponsiveContainer>
              <BarChart data={severityChartData}>
                <XAxis dataKey="name" stroke="#6e8a7c" tick={{ fontSize: 12 }} />
                <YAxis stroke="#6e8a7c" />
                <Tooltip
                  contentStyle={{
                    background: "#0a1a14",
                    border: "1px solid #00ff8855",
                    borderRadius: 8,
                    color: "#d5fff0",
                  }}
                />
                <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                  {severityChartData.map((e) => (
                    <Cell
                      key={e.key}
                      fill={SEVERITY_COLORS[e.key] ?? "#6e8a7c"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="card p-4 mb-4">
        <div className="flex flex-wrap gap-3 items-center">
          <input
            type="text"
            placeholder="جستجو (عنوان، محل، انجین، CWE)…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ flex: "1 1 280px", minWidth: 200 }}
          />
          <select
            value={filterQuality}
            onChange={(e) => setFilterQuality(e.target.value)}
          >
            <option value="">همه وضعیت‌های کیفی</option>
            {Object.entries(EVIDENCE_QUALITY_LABELS_FA).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
          >
            <option value="">همه شدت‌ها</option>
            {Object.entries(SEVERITY_LABELS_FA).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          <select
            value={filterReview}
            onChange={(e) => setFilterReview(e.target.value)}
          >
            <option value="">همه (بازبینی)</option>
            <option value="true">فقط نیازمند بازبینی</option>
            <option value="false">بدون نیاز به بازبینی</option>
          </select>
          <span className="text-sm text-[var(--text-dim)] mr-auto">
            {filteredFindings.length.toLocaleString("fa-IR")} یافته از {findings.length.toLocaleString("fa-IR")}
          </span>
        </div>
      </div>

      {/* Findings table */}
      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table>
            <thead>
              <tr>
                <th>وضعیت شواهد</th>
                <th>امتیاز</th>
                <th>عنوان</th>
                <th className="hide-mobile">انجین</th>
                <th>شدت</th>
                <th className="hide-mobile">CWE</th>
                <th className="hide-mobile">محل</th>
                <th>تکرار</th>
                <th>بازبینی</th>
                <th className="hide-mobile">آخرین ارزیابی</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {filteredFindings.slice(0, 200).map((f) => (
                <tr key={f.id} className="cursor-pointer" onClick={() => openFinding(f.id)}>
                  <td><QualityBadge quality={f.evidenceQuality as EvidenceQuality} /></td>
                  <td>
                    <div style={{ minWidth: 80 }}>
                      <div className="mono text-xs mb-1" style={{ color: "#d5fff0" }}>
                        {f.evidenceQualityScore}
                      </div>
                      <div className="quality-bar" style={{ width: 80 }}>
                        <div
                          className="quality-bar-fill"
                          style={{
                            width: `${f.evidenceQualityScore}%`,
                            background:
                              EVIDENCE_QUALITY_COLORS[f.evidenceQuality as EvidenceQuality] ?? "#6e8a7c",
                            color: EVIDENCE_QUALITY_COLORS[f.evidenceQuality as EvidenceQuality] ?? "#6e8a7c",
                          }}
                        />
                      </div>
                    </div>
                  </td>
                  <td>
                    <div className="font-semibold text-[0.92rem]">{f.title}</div>
                    {f.assessmentReason && (
                      <div className="text-xs text-[var(--text-dim)] mt-1 max-w-md line-clamp-2">
                        {f.assessmentReason}
                      </div>
                    )}
                  </td>
                  <td className="mono text-xs text-[var(--neon)]">{f.engineCode}</td>
                  <td><SeverityBadge severity={f.severity} /></td>
                  <td className="mono text-xs">{f.cweId ?? "—"}</td>
                  <td className="mono text-xs text-[var(--text-dim)] hide-mobile">
                    <div className="max-w-[180px] truncate">{f.location ?? "—"}</div>
                  </td>
                  <td className="text-center">
                    {f.duplicateCount > 0 ? (
                      <span className="badge" style={{ color: "#6c5ce7", borderColor: "#6c5ce7", background: "#6c5ce720" }}>
                        {f.duplicateCount}
                      </span>
                    ) : (
                      <span className="text-[var(--text-dim)] text-xs">—</span>
                    )}
                  </td>
                  <td>
                    {f.humanDecision ? (
                      <span
                        className="badge"
                        style={{
                          color: f.humanDecision === "confirmed" ? "#00ff88" : "#ff4757",
                          borderColor: f.humanDecision === "confirmed" ? "#00ff88" : "#ff4757",
                        }}
                      >
                        {f.humanDecision === "confirmed" ? "تأیید شد" : "رد شد"}
                      </span>
                    ) : f.requiresReview ? (
                      <span className="badge" style={{ color: "#ff9f43", borderColor: "#ff9f43", background: "#ff9f4320" }}>
                        نیازمند
                      </span>
                    ) : (
                      <span className="text-[var(--text-dim)] text-xs">—</span>
                    )}
                  </td>
                  <td className="text-xs text-[var(--text-dim)] hide-mobile">
                    {formatDate(f.assessmentTimestamp)}
                  </td>
                  <td>
                    <button
                      className="btn-neon"
                      style={{ padding: "0.25rem 0.6rem", fontSize: "0.75rem" }}
                      onClick={(e) => {
                        e.stopPropagation();
                        openFinding(f.id);
                      }}
                    >
                      جزئیات
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {filteredFindings.length > 200 && (
          <div className="p-3 text-center text-xs text-[var(--text-dim)]">
            برای نمایش سریع‌تر، فقط ۲۰۰ یافته اول نمایش داده می‌شود. از فیلترها برای محدود کردن استفاده کنید یا خروجی CSV را دانلود کنید.
          </div>
        )}
        {filteredFindings.length === 0 && (
          <div className="p-10 text-center text-[var(--text-dim)]">
            هنوز یافته‌ای وجود ندارد. برای شروع از دکمه‌های «۵۰۰ رکورد آزمایشی» استفاده کنید.
          </div>
        )}
      </div>

      {/* Finding detail modal */}
      {selectedFinding && (
        <div
          className="modal-overlay"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setSelectedFinding(null);
              setAssistantReply(null);
            }
          }}
        >
          <div className="modal-content">
            <div className="flex items-start justify-between mb-4 gap-4">
              <div>
                <h2 className="text-2xl font-bold neon-text">{selectedFinding.title}</h2>
                <div className="flex flex-wrap gap-2 mt-2 items-center">
                  <QualityBadge quality={selectedFinding.evidenceQuality as EvidenceQuality} />
                  <SeverityBadge severity={selectedFinding.severity} />
                  <span className="mono text-xs text-[var(--neon)]">{selectedFinding.engineCode}</span>
                  {selectedFinding.cweId && (
                    <span className="mono text-xs text-[var(--text-dim)]">{selectedFinding.cweId}</span>
                  )}
                </div>
              </div>
              <button
                className="btn-neon btn-danger"
                onClick={() => {
                  setSelectedFinding(null);
                  setAssistantReply(null);
                }}
              >
                بستن ✕
              </button>
            </div>

            <div className="grid gap-3 md:grid-cols-2 mb-4 text-sm">
              <Info label="شناسه" value={<span className="mono text-xs">{selectedFinding.id}</span>} />
              <Info label="امتیاز کیفیت شواهد" value={<span className="font-bold" style={{ color: "#00ff88" }}>{selectedFinding.evidenceQualityScore} / ۱۰۰</span>} />
              <Info label="موقعیت" value={<span className="mono text-xs">{selectedFinding.location ?? "—"}</span>} />
              <Info label="پارامتر" value={<span className="mono text-xs">{selectedFinding.parameter ?? "—"}</span>} />
              <Info label="وضعیت سازگاری" value={selectedFinding.consistencyStatus ?? "—"} />
              <Info label="تعداد تکرار" value={selectedFinding.duplicateCount} />
              <Info label="نیازمند بازبینی" value={selectedFinding.requiresReview ? "بله" : "خیر"} />
              <Info label="زمان آخرین ارزیابی" value={formatDate(selectedFinding.assessmentTimestamp)} />
              <Info label="نسخه ارزیابی" value={selectedFinding.assessmentVersion ?? "—"} />
              <Info label="منبع شواهد" value={selectedFinding.evidenceSource ?? "—"} />
            </div>

            {selectedFinding.assessmentReason && (
              <div className="mb-4 p-3 rounded-lg border border-[var(--border)]" style={{ background: "rgba(0,255,136,0.05)" }}>
                <div className="text-xs text-[var(--neon)] font-bold mb-1">علت ارزیابی:</div>
                <div className="text-sm leading-7">{selectedFinding.assessmentReason}</div>
              </div>
            )}

            {selectedFinding.missingFields && selectedFinding.missingFields.length > 0 && (
              <div className="mb-4">
                <div className="text-xs text-[#ff9f43] font-bold mb-2">فیلدهای ناقص:</div>
                <div className="flex flex-wrap gap-1">
                  {selectedFinding.missingFields.map((m) => (
                    <span
                      key={m}
                      className="mono text-[10px] px-2 py-1 rounded border"
                      style={{
                        color: "#ff9f43",
                        borderColor: "#ff9f4355",
                        background: "#ff9f4312",
                      }}
                    >
                      {m}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* Evidence */}
            <div className="mb-4">
              <h3 className="neon-text font-bold mb-2">شواهد ({findingEvidence.length})</h3>
              {findingEvidence.length === 0 ? (
                <div className="text-sm text-[var(--text-dim)] p-3 border border-dashed rounded-lg" style={{ borderColor: "#ff475755", background: "#ff475708" }}>
                  هیچ شاهدی برای این یافته ثبت نشده است.
                </div>
              ) : (
                <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                  {findingEvidence.map((ev) => (
                    <div key={ev.id} className="p-3 rounded border border-[var(--border)]" style={{ background: "rgba(0,255,136,0.03)" }}>
                      <div className="flex flex-wrap items-center gap-2 mb-1 text-xs">
                        <span className="badge" style={{ color: "#00d4ff", borderColor: "#00d4ff" }}>{ev.evidenceType}</span>
                        <span className="mono text-[var(--neon)]">{ev.source ?? "?"}</span>
                        {ev.sourceVersion && <span className="mono text-[var(--text-dim)]">v{ev.sourceVersion}</span>}
                        {ev.isTemplate && (
                          <span className="badge" style={{ color: "#95afc0", borderColor: "#95afc0" }}>
                            قالبی
                          </span>
                        )}
                        {ev.filePath && <span className="mono text-[var(--text-dim)]">{ev.filePath}:{ev.lineNumber ?? ""}</span>}
                      </div>
                      {ev.contentSnippet && (
                        <pre className="mono text-[11px] p-2 rounded bg-black/40 overflow-x-auto whitespace-pre-wrap border border-[var(--border)]">
                          {ev.contentSnippet}
                        </pre>
                      )}
                      {ev.requestUrl && (
                        <div className="mono text-[11px] mt-1 text-[var(--text-dim)]">
                          {ev.requestMethod ?? ""} {ev.requestUrl}
                          {ev.responseCode ? ` → ${ev.responseCode}` : ""}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* History */}
            {findingHistory.length > 0 && (
              <div className="mb-4">
                <h3 className="neon-text font-bold mb-2">تاریخچه تغییرات ({findingHistory.length})</h3>
                <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
                  {(findingHistory as Array<{
                    id: string;
                    previousStatus?: string;
                    newStatus: string;
                    previousValidation?: string;
                    newValidation?: string;
                    changedBy: string;
                    reason?: string;
                    createdAt: string;
                  }>).map((h) => (
                    <div key={h.id} className="text-xs p-2 rounded border border-[var(--border)]">
                      <div className="flex flex-wrap gap-2 items-center">
                        <span className="mono text-[var(--neon)]">{h.changedBy}</span>
                        {h.previousStatus && <span className="text-[var(--text-dim)]">{h.previousStatus}</span>}
                        <span>→</span>
                        <span className="font-bold">{h.newStatus}</span>
                        <span className="text-[var(--text-dim)] mr-auto">{formatDate(h.createdAt)}</span>
                      </div>
                      {h.reason && <div className="mt-1 text-[var(--text-dim)]">{h.reason}</div>}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Human triage buttons */}
            {!selectedFinding.humanDecision && (
              <div className="flex gap-2 mb-4">
                <button className="btn-neon" onClick={() => applyDecision("confirmed")}>
                  ✓ تأیید انسانی
                </button>
                <button
                  className="btn-neon btn-danger"
                  onClick={() => applyDecision("rejected")}
                >
                  ✕ رد انسانی
                </button>
              </div>
            )}

            {/* Assistant */}
            <div className="mt-2 pt-4 border-t border-[var(--border)]">
              <h3 className="neon-text font-bold mb-2">دستیار هوشمند</h3>
              <div className="flex flex-wrap gap-2 mb-3">
                <button className="btn-neon" onClick={() => askAssistantFor("explain_quality")} disabled={assistantLoading}>
                  توضیح کیفیت
                </button>
                <button className="btn-neon" onClick={() => askAssistantFor("explain_contradictions")} disabled={assistantLoading}>
                  تناقض‌ها
                </button>
                <button className="btn-neon" onClick={() => askAssistantFor("explain_review_need")} disabled={assistantLoading}>
                  چرا بازبینی؟
                </button>
                <button className="btn-neon" onClick={() => askAssistantFor("defensive_recommendations")} disabled={assistantLoading}>
                  توصیه‌های دفاعی
                </button>
                <button className="btn-neon" onClick={() => askAssistantFor("summarize")} disabled={assistantLoading}>
                  خلاصه کل گزارش
                </button>
                <button className="btn-neon" onClick={() => askAssistantFor("limitations")} disabled={assistantLoading}>
                  محدودیت‌ها
                </button>
              </div>
              {assistantLoading && (
                <div className="text-sm text-[var(--text-dim)] flex items-center gap-2">
                  <span className="loader" /> در حال پردازش…
                </div>
              )}
              {assistantReply && (
                <div className="p-3 rounded-lg border" style={{ borderColor: "#00ff8855", background: "rgba(0,255,136,0.05)" }}>
                  <div className="text-xs text-[var(--neon)] mb-1 flex items-center gap-2">
                    <span>مدل: {assistantReply.model}</span>
                    <span className="text-[var(--text-dim)]">
                      {assistantReply.usedOllama ? "(Ollama)" : "(بازگشت به دستیار قاعده‌ای)"}
                    </span>
                  </div>
                  <div className="text-sm whitespace-pre-line leading-7">{assistantReply.text}</div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <footer className="mt-10 text-center text-xs text-[var(--text-dim)] pb-6">
        ShadowScanner v1.0.0 · موتور ارزیابی کیفیت شواهد · بدون ارسال درخواست به اهداف خارجی ·
        <span className="mono mx-1">ASSESSMENT_VERSION</span>
        از کیفیت شواهد از شدت / اطمینان مستقل است.
      </footer>
    </div>
  );
}

function StatCard({
  title,
  value,
  color,
  children,
}: {
  title: string;
  value: string | number;
  color: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="card p-5 card-3d">
      <div className="text-xs text-[var(--text-dim)] mb-2 font-semibold uppercase tracking-wider">
        {title}
      </div>
      <div className="text-2xl md:text-3xl font-extrabold mono" style={{ color }}>
        {value}
      </div>
      {children}
    </div>
  );
}

function Info({
  label,
  value,
}: {
  label: string;
  value: React.ReactNode;
}) {
  return (
    <div>
      <div className="text-[10px] text-[var(--text-dim)] uppercase tracking-wider font-semibold mb-1">
        {label}
      </div>
      <div className="text-sm">{value}</div>
    </div>
  );
}
