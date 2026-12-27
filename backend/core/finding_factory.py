"""
کارخانه ساخت یافته — همان کاری که در OpenHack لایه‌های
validator/judge/proof انجام می‌دادند، اینجا قطعی و بدون مدل زبانی است:

    severity  ← روبریك ثابت (core.severity_rubric)
    cwe/cvss  ← روبریك ثابت
    PoC       ← قالب آماده (core.poc_templates)

تحلیلگرهای جدید فقط شواهد را پاس می‌دهند و این تابع بقیه را پر می‌کند.
"""

from __future__ import annotations

from collections.abc import Iterable

from analyzers.base import (
    Confidence,
    EvidenceResult,
    FindingResult,
    Severity,
)
from core.poc_templates import render_poc
from core.severity_rubric import get_rubric


def make_finding(
    *,
    title: str,
    category: str,
    location: str,
    description: str,
    target: str = "",
    impact: str | None = None,
    remediation: str | None = None,
    cwe_id: str = "",
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    parameter: str = "",
    http_method: str = "",
    evidence_summary: str = "",
    evidence: Iterable[EvidenceResult] | None = None,
    cvss_score: float | None = None,
    cvss_vector: str | None = None,
    poc_payload: str = "",
    include_poc: bool = True,
    is_exploited: bool = False,
) -> FindingResult:
    """
    یک FindingResult استاندارد می‌سازد که روبریك و PoC را به ارث دارد.

    نکته: `is_exploited` فقط از سوی اسکنر پنتست (تست فعال روی اپ در حال اجرا)
    True می‌شود؛ در اسکن سورس/پسیو همیشه False می‌ماند.
    """
    rubric = get_rubric(
        category,
        cwe_id or None,
        default_severity=severity,
        default_confidence=confidence,
    )

    items: list[EvidenceResult] = list(evidence or [])

    if include_poc:
        poc_text = render_poc(
            cwe_id=rubric.cwe_id,
            target=target or location,
            param=parameter,
            payload=poc_payload,
            title=title,
        )
        items.append(
            EvidenceResult(
                ev_type="poc",
                title="PoC (اجرا نشده — فقط برای بازتولید دستی)",
                payload=poc_payload,
                raw_data=poc_text,
                extra_data={
                    "cwe_id": rubric.cwe_id,
                    "executed": False,
                    "language": "bash",
                },
            )
        )

    return FindingResult(
        title=title,
        description=description,
        severity=severity or rubric.severity,
        confidence=confidence or rubric.confidence,
        category=rubric.category,
        impact=impact or rubric.impact,
        remediation=remediation or rubric.remediation,
        location=location,
        cwe_id=rubric.cwe_id,
        cvss_score=cvss_score if cvss_score is not None else rubric.cvss_score,
        cvss_vector=cvss_vector if cvss_vector is not None else rubric.cvss_vector,
        parameter=parameter,
        http_method=http_method,
        evidence_summary=evidence_summary,
        is_exploited=is_exploited,
        risk_score=0.0,
        evidence=items,
    )
