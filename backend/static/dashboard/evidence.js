/*
 * داشبورد کیفیت شواهد — مرحله ۸.
 * همه آمار مستقیماً از بک‌اند (/api/evidence-quality/*) خوانده می‌شود.
 * هیچ عددی در سمت کلاینت ساخته یا شبیه‌سازی نمی‌شود.
 */
(function () {
  "use strict";

  var BASE = "/api/evidence-quality";
  var QUALITY_FA = {
    COMPLETE: "شواهد کامل", INCOMPLETE: "شواهد ناقص", MISSING: "بدون شاهد",
    DUPLICATE: "شواهد تکراری", CONTRADICTORY: "شواهد متناقض",
    TEMPLATE_ONLY: "فقط قالب آماده", REQUIRES_REVIEW: "نیازمند بازبینی انسانی",
    NOT_ASSESSED: "ارزیابی نشده"
  };
  var COLOR = {
    COMPLETE: "#22c55e", INCOMPLETE: "#f5a524", MISSING: "#ef4444", DUPLICATE: "#a855f7",
    CONTRADICTORY: "#f43f5e", TEMPLATE_ONLY: "#38bdf8", REQUIRES_REVIEW: "#eab308",
    NOT_ASSESSED: "#64748b"
  };
  var SEV_FA = { critical: "بحرانی", high: "بالا", medium: "متوسط", low: "کم", info: "اطلاعاتی" };
  var VAL_FA = { validated: "تأییدشده", rejected: "ردشده", uncertain: "بدون تصمیم" };
  var SRC_FA = {
    runtime_capture: "ضبط زنده", template: "قالب آماده", source_code: "سورس‌کد",
    database: "پایگاه‌داده", mixed: "ترکیبی", unknown: "نامشخص"
  };

  var state = { findings: [], limit: 100, selected: null };

  function $(id) { return document.getElementById(id); }
  function fa(v) {
    if (v === null || v === undefined || v === "") return "—";
    return String(v).replace(/\d/g, function (d) { return "۰۱۲۳۴۵۶۷۸۹"[Number(d)]; });
  }
  function esc(s) {
    return String(s === null || s === undefined ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function dt(v) {
    if (!v) return "—";
    var d = new Date(v);
    if (isNaN(d.getTime())) return "—";
    return fa(d.getFullYear()) + "/" + fa(String(d.getMonth() + 1).padStart(2, "0")) + "/" +
      fa(String(d.getDate()).padStart(2, "0")) + " " + fa(String(d.getHours()).padStart(2, "0")) + ":" +
      fa(String(d.getMinutes()).padStart(2, "0"));
  }
  function msg(text) { $("msg").textContent = text; }

  function getJSON(url) {
    return fetch(url, { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    });
  }

  function badge(text, color) {
    return '<span class="badge" style="color:' + color + '">' + esc(text) + "</span>";
  }

  /* ── آمار ── */
  function loadSummary() {
    return getJSON(BASE + "/summary").then(function (s) {
      var total = s.total_findings || 0;
      var kpis = [
        { l: "کل یافته‌ها", v: fa(total), h: "" },
        { l: "میانگین امتیاز کیفیت", v: s.average_quality_score === null ? "—" : fa(s.average_quality_score), h: "کیفیت مستندات، نه احتمال آسیب‌پذیری" },
        { l: "نیازمند بازبینی", v: fa(s.requires_review), h: "تصمیم خودکار ممکن نیست" },
        { l: "موارد تکراری", v: fa(s.duplicate_evidence_total), h: "هیچ رکوردی حذف نشده" },
        { l: "نسخه ارزیابی", v: fa(s.assessment_version), h: "" }
      ];
      $("kpis").innerHTML = kpis.map(function (k) {
        return '<div class="kpi"><div class="l">' + esc(k.l) + '</div><div class="v">' + k.v +
          '</div><div class="h">' + esc(k.h) + "</div></div>";
      }).join("");
      $("note").textContent = s.note_fa || "";

      var order = ["COMPLETE", "INCOMPLETE", "MISSING", "DUPLICATE", "CONTRADICTORY", "TEMPLATE_ONLY", "REQUIRES_REVIEW"];
      var max = 1;
      order.forEach(function (k) { max = Math.max(max, (s.by_status || {})[k] || 0); });
      $("bars").innerHTML = order.map(function (k) {
        var v = (s.by_status || {})[k] || 0;
        var h = Math.max(3, Math.round((v / max) * 100));
        var c = COLOR[k];
        return '<div><div style="font-size:.64rem;color:' + c + '">' + fa(v) + "</div>" +
          '<div style="height:104px;width:100%;display:flex;align-items:flex-end;justify-content:center">' +
          '<div class="bar" style="height:' + h + "%;background:linear-gradient(180deg," + c +
          ",rgba(57,255,136,.12));box-shadow:0 0 16px -4px " + c + '" title="' + esc(QUALITY_FA[k]) + ": " + fa(v) + '"></div></div>' +
          '<div style="font-size:.58rem;opacity:.62;text-align:center">' + esc(QUALITY_FA[k]) + "</div>" +
          '<div style="font-size:.56rem;opacity:.4">' + (total ? fa(((v / total) * 100).toFixed(1)) + "٪" : "—") + "</div></div>";
      }).join("");

      var sel = $("fQuality");
      if (!sel.options.length) {
        sel.innerHTML = '<option value="">همه وضعیت‌های کیفیت</option>' + order.concat(["NOT_ASSESSED"]).map(function (k) {
          return '<option value="' + k + '">' + esc(QUALITY_FA[k]) + "</option>";
        }).join("");
      }
      msg("آخرین به‌روزرسانی: " + dt(new Date().toISOString()));
    }).catch(function (e) { msg("خطا در دریافت آمار: " + e.message); });
  }

  /* ── فهرست CSV ── */
  function loadCsvLinks() {
    var sets = [
      ["all", "تمام یافته‌ها"], ["complete_evidence", "شواهد کامل"], ["requires_review", "نیازمند بازبینی"],
      ["incomplete_evidence", "شواهد ناقص"], ["reviewer_validated", "تأییدشده توسط بازبین"],
      ["reviewer_rejected", "ردشده توسط بازبین"]
    ];
    $("csv").innerHTML = sets.map(function (s) {
      return '<a class="btn" href="' + BASE + "/export.csv?dataset=" + s[0] + '" download>' + esc(s[1]) + "</a>";
    }).join("");
  }

  /* ── یافته‌ها ── */
  function filters() {
    var p = new URLSearchParams();
    if ($("fQuality").value) p.set("quality", $("fQuality").value);
    if ($("fSeverity").value) p.set("severity", $("fSeverity").value);
    if ($("fValidation").value) p.set("validation", $("fValidation").value);
    if ($("fReview").value) p.set("requires_review", $("fReview").value);
    if ($("fSearch").value.trim()) p.set("search", $("fSearch").value.trim());
    return p.toString();
  }

  function loadFindings() {
    return getJSON(BASE + "/findings?" + filters()).then(function (d) {
      state.findings = (d.items || d.findings || []).map(function (f) {
        return Object.assign({}, f, f.assessment || {});
      });
      render();
    }).catch(function (e) { msg("خطا در دریافت یافته‌ها: " + e.message); });
  }

  function render() {
    var rows = state.findings.slice(0, state.limit);
    $("count").textContent = fa(rows.length) + " از " + fa(state.findings.length) + " ردیف";
    $("tbl").querySelector("tbody").innerHTML = rows.map(function (f) {
      var q = f.evidence_quality || "NOT_ASSESSED";
      var c = COLOR[q] || "#94a3b8";
      return "<tr data-id='" + esc(f.id) + "' style='cursor:pointer'>" +
        "<td><div>" + esc(f.title) + "</div><div class='mono'>" + esc(f.location || "") + "</div></td>" +
        "<td>" + badge(SEV_FA[f.severity] || f.severity, f.severity === "critical" ? "#ff4d6d" : f.severity === "high" ? "#f5a524" : "#39ff88") + "</td>" +
        "<td>" + badge(QUALITY_FA[q] || q, c) + "</td>" +
        "<td class='mono'>" + fa(Math.round(f.evidence_quality_score || 0)) + "</td>" +
        "<td style='max-width:320px'><div style='font-size:.68rem;opacity:.72;line-height:1.7'>" + esc(f.assessment_reason || "ارزیابی نشده") + "</div>" +
        ((f.missing_fields || []).length ? "<div class='mono' style='color:#f5a524'>ناقص: " + esc((f.missing_fields || []).slice(0, 3).join(", ")) + "</div>" : "") + "</td>" +
        "<td class='mono'>" + fa(f.duplicate_count || 0) + "</td>" +
        "<td>" + badge(VAL_FA[f.validation] || f.validation || "uncertain", f.validation === "validated" ? "#22c55e" : f.validation === "rejected" ? "#ff4d6d" : "#f5a524") +
        (f.requires_review ? "<div style='font-size:.6rem;color:#f5a524;margin-top:.2rem'>نیازمند بازبینی</div>" : "") + "</td>" +
        "<td class='mono'>" + dt(f.assessment_timestamp) + "<div>v" + esc(f.assessment_version || "—") + "</div></td>" +
        "<td style='font-size:.68rem'>" + esc(SRC_FA[f.evidence_source] || f.evidence_source || "—") + "</td>" +
        "<td><button class='btn' data-open='" + esc(f.id) + "'>جزئیات</button></td></tr>";
    }).join("");
  }

  function openFinding(id) {
    state.selected = id;
    $("detail").innerHTML = "در حال بارگذاری…";
    getJSON(BASE + "/assistant?finding_id=" + encodeURIComponent(id) + "&use_llm=false").then(function (a) {
      $("detail").innerHTML =
        "<div class='row' style='margin-bottom:.5rem'>" + badge("موتور: " + (a.engine || "—"), "#39ff88") +
        badge("مدل: " + (a.model || "—"), "#38bdf8") + "</div>" +
        "<pre>" + esc(a.text || "") + "</pre>";
      $("answer").textContent = a.text || "";
      $("model").textContent = "model: " + (a.model || "—");
      $("engine").textContent = "engine: " + (a.engine || "—");
    }).catch(function (e) { $("detail").textContent = "خطا: " + e.message; });
  }

  function run(force) {
    msg(force ? "در حال ارزیابی مجدد…" : "در حال ارزیابی…");
    fetch(BASE + "/assess?force=" + (force ? "true" : "false"), { method: "POST" })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        msg("ارزیابی انجام شد — کل: " + fa(d.total) + " · به‌روزشده: " + fa(d.updated) +
          " · بدون تغییر: " + fa(d.skipped_up_to_date) + " · خطا: " + fa(d.failed));
        return Promise.all([loadSummary(), loadFindings()]);
      })
      .catch(function (e) { msg("خطا در ارزیابی: " + e.message); });
  }

  /* ── رویدادها ── */
  $("assess").addEventListener("click", function () { run(false); });
  $("force").addEventListener("click", function () { run(true); });
  $("more").addEventListener("click", function () { state.limit += 100; render(); });
  ["fQuality", "fSeverity", "fValidation", "fReview"].forEach(function (id) {
    $(id).addEventListener("change", function () { state.limit = 100; loadFindings(); });
  });
  var timer = null;
  $("fSearch").addEventListener("input", function () {
    clearTimeout(timer);
    timer = setTimeout(function () { state.limit = 100; loadFindings(); }, 350);
  });
  $("tbl").addEventListener("click", function (e) {
    var btn = e.target.closest("[data-open]");
    var tr = e.target.closest("tr[data-id]");
    if (btn) { openFinding(btn.getAttribute("data-open")); return; }
    if (tr) { openFinding(tr.getAttribute("data-id")); }
  });
  $("ask").addEventListener("click", function () {
    var q = $("q").value.trim();
    if (!q) return;
    $("answer").textContent = "در حال تولید پاسخ…";
    var url = BASE + "/assistant?question=" + encodeURIComponent(q) +
      (state.selected ? "&finding_id=" + encodeURIComponent(state.selected) : "");
    getJSON(url).then(function (a) {
      $("answer").textContent = a.text || "";
      $("model").textContent = "model: " + (a.model || "—");
      $("engine").textContent = "engine: " + (a.engine || "—");
      if (a.degraded) $("answer").textContent += "\n\n(پاسخ با موتور قاعده‌ای تولید شد)";
    }).catch(function (e) { $("answer").textContent = "خطا: " + e.message; });
  });

  loadCsvLinks();
  loadSummary();
  loadFindings();
})();
