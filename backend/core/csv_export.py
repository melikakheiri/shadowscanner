"""
خروجی CSV ارتقایافته — مرحله ۷.

الزامات پیاده‌شده:
  • سازگار با Excel و پشتیبانی کامل فارسی با UTF-8 BOM
  • جلوگیری از CSV Formula Injection (= + - @ TAB CR)
  • پوشاندن (redaction) اطلاعات حساس
  • جلوگیری از ردیف‌های تکراری، بدون حذف یافته‌های مستقل
  • نمایش علت ارزیابی هر یافته
  • شش خروجی جداگانه

`render_csv` قدیمی در `core/reports.py` دست‌نخورده باقی مانده تا سازگاری با
نسخه قبل حفظ شود؛ این ماژول به‌صورت افزودنی استفاده می‌شود.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from core.evidence_quality import (
    CONSISTENCY_LABEL_FA,
    QUALITY_LABEL_FA,
    SOURCE_LABEL_FA,
    _as_dict,
    _text,
)

CSV_VERSION = "2.0.0"
UTF8_BOM = "\ufeff"

COLUMNS: tuple[str, ...] = (
    "finding_id",
    "scan_id",
    "title",
    "severity",
    "confidence",
    "category",
    "cwe_id",
    "location",
    "parameter",
    "risk_score",
    "status",
    "validation",
    "validation_result",
    "validation_source",
    "evidence_quality",
    "evidence_quality_score",
    "evidence_summary",
    "evidence_count",
    "evidence_titles",
    "evidence_source",
    "assessment_reason",
    "missing_fields",
    "duplicate_count",
    "requires_review",
    "consistency_status",
    "assessment_timestamp",
    "assessment_version",
    "created_at",
    "updated_at",
)

DATASETS: tuple[str, ...] = (
    "all",
    "complete_evidence",
    "requires_review",
    "incomplete_evidence",
    "reviewer_validated",
    "reviewer_rejected",
)

DATASET_LABEL_FA: dict[str, str] = {
    "all": "تمام یافته‌ها",
    "complete_evidence": "یافته‌های دارای شواهد کامل",
    "requires_review": "یافته‌های نیازمند بازبینی",
    "incomplete_evidence": "یافته‌های دارای شواهد ناقص",
    "reviewer_validated": "تأییدشده توسط بازبین",
    "reviewer_rejected": "ردشده توسط بازبین",
}

DATASET_FILENAME: dict[str, str] = {
    "all": "findings_all.csv",
    "complete_evidence": "findings_complete_evidence.csv",
    "requires_review": "findings_requires_review.csv",
    "incomplete_evidence": "findings_incomplete_evidence.csv",
    "reviewer_validated": "findings_reviewer_validated.csv",
    "reviewer_rejected": "findings_reviewer_rejected.csv",
}

# ── پوشاندن اطلاعات حساس ──────────────────────
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(api[_-]?key|apikey|secret|token|password|passwd|pwd|authorization|cookie|set-cookie|private[_-]?key|access[_-]?key|session[_-]?id)\b(\s*[:=]\s*)([^\s,;\"']{4,})"), r"\1\2[REDACTED]"),
    (re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED-CARD]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[REDACTED-IP]"),
)

_INJECTION_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def redact_sensitive(value: Any) -> str:
    text = "" if value is None else str(value)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def csv_safe(value: Any) -> str:
    """
    محافظت در برابر CSV Formula Injection + redaction.
    پیشوند `'` باعث می‌شود Excel مقدار را متن بگیرد، نه فرمول.
    """
    text = redact_sensitive(value)
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if text[:1] in _INJECTION_PREFIXES:
        return "'" + text
    return text


def _join(values: Iterable[Any], sep: str = " | ") -> str:
    return sep.join(_text(v) for v in values if _text(v))


def build_row(finding: Any, assessment: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """ساخت یک ردیف استاندارد از یافته + ارزیابی کیفیت شواهد."""
    data = _as_dict(finding)
    assessment = dict(assessment or {})

    evidences = data.get("evidences") or data.get("evidence") or []
    evidence_count = len(evidences) if isinstance(evidences, Sequence) else 0
    titles = [
        _text(ev.get("title") if isinstance(ev, Mapping) else getattr(ev, "title", ""))
        for ev in (evidences if isinstance(evidences, Sequence) else [])
    ]

    validation = _text(data.get("validation")) or "uncertain"
    validation_label = {"validated": "تأییدشده", "rejected": "ردشده", "uncertain": "نامشخص"}.get(
        validation, validation
    )
    quality = _text(assessment.get("evidence_quality")) or _text(data.get("evidence_quality"))
    consistency = _text(assessment.get("consistency_status")) or _text(data.get("consistency_status"))
    source = _text(assessment.get("evidence_source")) or _text(data.get("evidence_source"))

    row: dict[str, Any] = {
        "finding_id": _text(data.get("id")) or _text(data.get("finding_id")),
        "scan_id": _text(data.get("scan_id")),
        # فیلدهای متنی آزاد پیش از ذخیره در ردیف پوشانده (redact) می‌شوند تا
        # هیچ سکرتی حتی در مسیرهای JSON هم نشت نکند.
        "title": redact_sensitive(_text(data.get("title"))),
        "severity": _text(data.get("severity")),
        "confidence": _text(data.get("confidence")),
        "category": _text(data.get("category")),
        "cwe_id": _text(data.get("cwe_id")),
        "location": redact_sensitive(_text(data.get("location"))),
        "parameter": redact_sensitive(_text(data.get("parameter"))),
        "risk_score": data.get("risk_score") if data.get("risk_score") is not None else "",
        "status": _text(data.get("status")) or "open",
        "validation": validation,
        "validation_result": validation_label,
        # منبع اعتبارسنجی: تصمیم انسانی یا «بدون تصمیم»
        "validation_source": "human_reviewer" if validation in ("validated", "rejected") else "none",
        "evidence_quality": quality,
        "evidence_quality_score": (
            assessment.get("evidence_quality_score")
            if assessment.get("evidence_quality_score") is not None
            else data.get("evidence_quality_score") or ""
        ),
        "evidence_summary": redact_sensitive(
            _text(data.get("evidence_summary")) or _text(assessment.get("evidence_summary"))
        ),
        "evidence_count": evidence_count,
        "evidence_titles": redact_sensitive(_join(titles[:10])),
        "evidence_source": SOURCE_LABEL_FA.get(source, source),
        "assessment_reason": redact_sensitive(
            _text(assessment.get("assessment_reason")) or _text(data.get("assessment_reason"))
        ),
        "missing_fields": _join(assessment.get("missing_fields") or data.get("missing_fields") or []),
        "duplicate_count": (
            assessment.get("duplicate_count")
            if assessment.get("duplicate_count") is not None
            else data.get("duplicate_count") or 0
        ),
        "requires_review": bool(
            assessment.get("requires_review")
            if "requires_review" in assessment
            else data.get("requires_review")
        ),
        "consistency_status": CONSISTENCY_LABEL_FA.get(consistency, consistency),
        "assessment_timestamp": _text(assessment.get("assessment_timestamp")) or _iso(data.get("assessment_timestamp")),
        "assessment_version": _text(assessment.get("assessment_version")) or _text(data.get("assessment_version")),
        "created_at": _iso(data.get("created_at")),
        "updated_at": _iso(data.get("updated_at")),
    }
    return row


def _iso(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return str(value.isoformat())
    return _text(value)


def matches_dataset(row: Mapping[str, Any], dataset: str) -> bool:
    quality = _text(row.get("evidence_quality")).upper()
    validation = _text(row.get("validation")).lower()
    requires_review = row.get("requires_review")
    if isinstance(requires_review, str):
        requires_review = requires_review.lower() in ("true", "1", "yes", "بله")
    if dataset == "all":
        return True
    if dataset == "complete_evidence":
        return quality == "COMPLETE"
    if dataset == "requires_review":
        return bool(requires_review)
    if dataset == "incomplete_evidence":
        return quality in ("INCOMPLETE", "MISSING", "TEMPLATE_ONLY", "CONTRADICTORY", "DUPLICATE")
    if dataset == "reviewer_validated":
        return validation == "validated"
    if dataset == "reviewer_rejected":
        return validation == "rejected"
    return True


def render_csv_v2(
    findings: Iterable[Any],
    *,
    dataset: str = "all",
    assessments: Mapping[str, Mapping[str, Any]] | None = None,
) -> str:
    """
    ساخت CSV کامل با BOM. ردیف‌های کاملاً تکراری حذف می‌شوند ولی
    یافته‌های مستقل (finding_id متفاوت) همه حفظ می‌شوند.
    """
    if dataset not in DATASETS:
        dataset = "all"
    lookup = assessments or {}

    rows: list[dict[str, Any]] = []
    seen_signatures: set[str] = set()
    for finding in findings:
        data = _as_dict(finding)
        fid = _text(data.get("id")) or _text(data.get("finding_id"))
        assessment = lookup.get(fid)
        row = build_row(data, assessment)
        if not matches_dataset(row, dataset):
            continue
        # امضای محتوا بدون finding_id → فقط ردیف‌های «کاملاً یکسان» جمع می‌شوند
        signature = "|".join(csv_safe(row.get(c, "")) for c in COLUMNS if c != "finding_id")
        if signature in seen_signatures:
            row["duplicate_count"] = int(row.get("duplicate_count") or 0) + 1
            continue
        seen_signatures.add(signature)
        rows.append(row)

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(list(COLUMNS))
    for row in rows:
        writer.writerow([csv_safe(row.get(col, "")) for col in COLUMNS])

    return UTF8_BOM + buffer.getvalue()


def render_all_datasets(
    findings: Iterable[Any],
    *,
    assessments: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, dict[str, str]]:
    """تولید هر شش خروجی — همه از یک داده یکسان و بدون ساخت عدد جدید."""
    materialized = [_as_dict(f) for f in findings]
    out: dict[str, dict[str, str]] = {}
    for dataset in DATASETS:
        content = render_csv_v2(materialized, dataset=dataset, assessments=assessments)
        out[dataset] = {
            "dataset": dataset,
            "label_fa": DATASET_LABEL_FA[dataset],
            "filename": DATASET_FILENAME[dataset],
            "row_count": max(0, content.count("\r\n") - 1),
            "content": content,
        }
    return out
