"""
دستیار توضیح کیفیت شواهد — مرحله ۹.

قواعد:
  • از Ollama «فقط» برای توضیح قابل‌فهم و فارسی اطلاعات موجود استفاده می‌شود.
  • مدل زبانی هرگز بدون مدرک، نتیجه اعتبارسنجی تولید نمی‌کند؛ اگر متن مدل
    شامل ادعای تأیید/رد باشد، آن بخش حذف و با پاسخ قاعده‌ای جایگزین می‌شود.
  • در صورت قطع اتصال Ollama، به دستیار قاعده‌ای بازگشت می‌شود (بدون شکست).
  • نام مدل استفاده‌شده همیشه در خروجی برگردانده می‌شود.
  • هیچ درخواستی به اهداف اسکن ارسال نمی‌شود؛ فقط به Ollama محلی (اختیاری).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from core.evidence_quality import (
    CONSISTENCY_LABEL_FA,
    QUALITY_LABEL_FA,
    SOURCE_LABEL_FA,
    _as_dict,
    _text,
)
from core.llm import ask_ollama, redact_secrets

RULE_BASED_ENGINE = "rule-based-fallback"
OLLAMA_ENGINE = "ollama"

DEFAULT_MODEL = os.environ.get("SHADOWSCAN_OLLAMA_MODEL", "llama3.2")

# الگوهای «ادعای بدون مدرک» که مدل زبانی نباید تولید کند
_VERDICT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(this|the)\s+(finding|vulnerability|issue)\s+is\s+(confirmed|verified|real|exploitable)\b"),
    re.compile(r"(?i)\b(is|are)\s+(definitely|certainly|100%)\s+(a\s+)?(false\s+positive|vulnerable)\b"),
    re.compile(r"(این|این یافته|آسیب‌پذیری)\s*(قطعاً|حتماً|یقیناً)\s*(واقعی|تأیید|معتبر|رد)"),
    re.compile(r"(?i)\bguaranteed\s+(to\s+be\s+)?(vulnerable|safe|exploitable)\b"),
)

GENERAL_DEFENSE_ADVICE_FA: tuple[str, ...] = (
    "ورودی‌ها را در سمت سرور اعتبارسنجی کنید و از پارامتری‌سازی کوئری‌ها استفاده کنید.",
    "خروجی‌ها را بر اساس بافت (HTML/JS/URL) کدگذاری کنید تا از تزریق جلوگیری شود.",
    "اعتبارنامه‌ها را از کد خارج کرده و در مدیریت سکرت متمرکز نگه دارید.",
    "کمینه‌سازی دسترسی: فقط آنچه لازم است باز بماند (CORS، متدهای HTTP، مسیرها).",
    "برای هر تغییر، لاگ قابل ردیابی با زمان و منبع ثبت کنید تا شواهد کامل بماند.",
)

LIMITATION_NOTES_FA: tuple[str, ...] = (
    "این دستیار فقط داده‌های ذخیره‌شده را توضیح می‌دهد و هیچ درخواست جدیدی به هدف ارسال نمی‌کند.",
    "امتیاز کیفیت شواهد، احتمال واقعی بودن آسیب‌پذیری نیست.",
    "تصمیم نهایی تأیید یا رد یک یافته فقط با بازبینی انسانی ممکن است.",
    "اگر Ollama در دسترس نباشد، پاسخ از موتور قاعده‌ای تولید می‌شود و نام آن نمایش داده می‌شود.",
)


@dataclass
class AssistantAnswer:
    text: str
    engine: str
    model: str
    grounded: bool
    citations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    advice_fa: list[str] = field(default_factory=list)
    limitations_fa: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "engine": self.engine,
            "engine_label_fa": "مدل زبانی محلی (Ollama)" if self.engine == OLLAMA_ENGINE else "دستیار قاعده‌ای (بدون مدل زبانی)",
            "model": self.model,
            "grounded": self.grounded,
            "citations": list(self.citations),
            "warnings": list(self.warnings),
            "advice_fa": list(self.advice_fa),
            "limitations_fa": list(self.limitations_fa),
        }


def _quality_summary(assessment: Mapping[str, Any]) -> str:
    quality = _text(assessment.get("evidence_quality")).upper()
    score = assessment.get("evidence_quality_score")
    source = _text(assessment.get("evidence_source"))
    consistency = _text(assessment.get("consistency_status"))
    duplicates = int(assessment.get("duplicate_count") or 0)
    missing = assessment.get("missing_fields") or []
    lines = [
        f"وضعیت کیفیت شواهد «{QUALITY_LABEL_FA.get(quality, quality or 'نامشخص')}» است.",
        f"امتیاز کیفیت مستندات {score} از ۱۰۰ است (این عدد احتمال واقعی بودن آسیب‌پذیری نیست).",
        f"منبع شواهد: {SOURCE_LABEL_FA.get(source, source or 'نامشخص')}.",
        f"سازگاری اطلاعات: {CONSISTENCY_LABEL_FA.get(consistency, consistency or 'نامشخص')}.",
    ]
    if duplicates:
        lines.append(f"{duplicates} مورد تکراری شناسایی شد؛ هیچ رکوردی حذف نشده است.")
    if missing:
        lines.append("اطلاعات مفقود: " + "، ".join(_text(m) for m in list(missing)[:8]) + ".")
    reason = _text(assessment.get("assessment_reason"))
    if reason:
        lines.append("دلیل ارزیابی: " + reason)
    contradictions = assessment.get("contradictions") or []
    if contradictions:
        lines.append("تناقض‌های شناسایی‌شده:")
        lines.extend(f"  - {_text(c)}" for c in contradictions[:5])
    review_reasons = assessment.get("review_reasons") or []
    if assessment.get("requires_review"):
        lines.append("چرا به بازبینی انسانی نیاز است:")
        lines.extend(f"  - {_text(r)}" for r in review_reasons[:5])
    return "\n".join(lines)


def build_evidence_prompt(question: str, assessment: Mapping[str, Any], finding: Mapping[str, Any]) -> str:
    """پرامپت Ollama — فقط توضیح داده موجود، بدون اجازه نتیجه‌گیری اعتبارسنجی."""
    payload = {
        "finding": {
            "id": _text(finding.get("id"))[:8],
            "title": _text(finding.get("title")),
            "category": _text(finding.get("category")),
            "cwe_id": _text(finding.get("cwe_id")),
            "location": _text(finding.get("location")),
            "severity": _text(finding.get("severity")),
            "validation": _text(finding.get("validation")) or "uncertain",
            "status": _text(finding.get("status")) or "open",
        },
        "assessment": {
            "evidence_quality": _text(assessment.get("evidence_quality")),
            "evidence_quality_score": assessment.get("evidence_quality_score"),
            "evidence_source": _text(assessment.get("evidence_source")),
            "consistency_status": _text(assessment.get("consistency_status")),
            "duplicate_count": assessment.get("duplicate_count"),
            "missing_fields": list(assessment.get("missing_fields") or []),
            "requires_review": bool(assessment.get("requires_review")),
            "assessment_reason": _text(assessment.get("assessment_reason")),
            "contradictions": list(assessment.get("contradictions") or []),
        },
    }
    return "\n".join(
        [
            "تو دستیار ShadowScanner هستی. فقط و فقط داده‌های زیر را به فارسی ساده توضیح بده.",
            "قانون‌های سخت:",
            "۱) هیچ نتیجه اعتبارسنجی (تأیید/رد آسیب‌پذیری) تولید نکن؛ این کار فقط با بازبین انسانی ممکن است.",
            "۲) اگر داده کافی نیست، صادقانه بگو «داده کافی نیست».",
            "۳) هیچ مقدار سکرت، توکن یا رمز را تکرار نکن.",
            "۴) امتیاز کیفیت شواهد را به‌عنوان احتمال واقعی بودن آسیب‌پذیری معرفی نکن.",
            "",
            "## داده‌های ثبت‌شده",
            json.dumps(payload, ensure_ascii=False),
            "",
            f"پرسش کاربر: {question}",
        ]
    )


def sanitize_model_text(text: str) -> tuple[str, list[str]]:
    """حذف ادعاهای بدون مدرک از پاسخ مدل زبانی."""
    warnings: list[str] = []
    cleaned = text or ""
    for pattern in _VERDICT_PATTERNS:
        if pattern.search(cleaned):
            warnings.append(
                "پاسخ مدل شامل ادعای تأیید/رد بدون مدرک بود؛ آن بخش حذف شد و با توضیح قاعده‌ای جایگزین گردید."
            )
            cleaned = pattern.sub("[ادعای بدون مدرک حذف شد]", cleaned)
    cleaned = redact_secrets(cleaned)
    return cleaned.strip(), warnings


def rule_based_answer(
    assessment: Mapping[str, Any],
    finding: Mapping[str, Any],
    *,
    question: str = "",
    model: str = "",
    reason: str = "",
) -> AssistantAnswer:
    """پاسخ قاعده‌ای — همیشه در دسترس، بدون هیچ سرویس بیرونی."""
    quality = _text(assessment.get("evidence_quality")).upper()
    validation = _text(finding.get("validation")) or "uncertain"
    validation_fa = {"validated": "تأییدشده توسط بازبین", "rejected": "ردشده توسط بازبین"}.get(
        validation, "هنوز توسط بازبین تصمیم‌گیری نشده"
    )

    parts: list[str] = []
    if question:
        parts.append(f"پرسش شما: {question}")
    parts.append(_quality_summary(assessment))
    parts.append(f"وضعیت اعتبارسنجی انسانی: {validation_fa}.")
    if quality in ("MISSING", "TEMPLATE_ONLY"):
        parts.append(
            "برای تصمیم‌گیری، لازم است شاهد واقعی (درخواست و پاسخ ثبت‌شده) جمع‌آوری شود؛ "
            "در حال حاضر هیچ مشاهده‌ای پشتیبان این یافته نیست."
        )
    elif quality == "CONTRADICTORY":
        parts.append("پیش از هر اقدامی، تناقض‌های بالا باید توسط بازبین بررسی و رفع شود.")
    elif quality == "DUPLICATE":
        parts.append(
            "شواهد تکراری هستند؛ نماینده گروه نگه داشته شده و بقیه رکوردها حذف نشده‌اند "
            "تا سابقه اصلی از بین نرود."
        )
    elif quality == "COMPLETE":
        parts.append("مستندات کامل و سازگار است؛ با این حال تأیید نهایی همچنان با بازبین انسانی است.")
    parts.append("توصیه‌های عمومی دفاعی:")
    parts.extend(f"  - {item}" for item in GENERAL_DEFENSE_ADVICE_FA)
    parts.append("محدودیت‌های این تحلیل:")
    parts.extend(f"  - {item}" for item in LIMITATION_NOTES_FA)
    if reason:
        parts.append(f"توضیح: {reason}")

    return AssistantAnswer(
        text="\n".join(parts),
        engine=RULE_BASED_ENGINE,
        model=model or RULE_BASED_ENGINE,
        grounded=True,
        citations=[
            f"evidence_quality={quality}",
            f"evidence_source={_text(assessment.get('evidence_source'))}",
            f"consistency_status={_text(assessment.get('consistency_status'))}",
            f"validation={validation}",
        ],
        advice_fa=list(GENERAL_DEFENSE_ADVICE_FA),
        limitations_fa=list(LIMITATION_NOTES_FA),
    )


async def explain_assessment(
    question: str,
    assessment: Mapping[str, Any],
    finding: Mapping[str, Any] | None = None,
    *,
    base_url: str | None = None,
    model: str | None = None,
    client: Any = None,
    timeout: float = 30.0,
) -> AssistantAnswer:
    """
    توضیح وضعیت کیفیت شواهد. اگر Ollama در دسترس نباشد یا پاسخ نامعتبر بدهد،
    به‌صورت خودکار به دستیار قاعده‌ای بازمی‌گردد (بدون شکست اجرا).
    """
    finding_data = _as_dict(finding) if finding is not None else {}
    url = base_url if base_url is not None else os.environ.get("SHADOWSCAN_OLLAMA_URL", "")
    used_model = model or os.environ.get("SHADOWSCAN_OLLAMA_MODEL", DEFAULT_MODEL)

    if not _text(url):
        return rule_based_answer(
            assessment,
            finding_data,
            question=question,
            reason="SHADOWSCAN_OLLAMA_URL تنظیم نشده؛ بنابراین هیچ درخواستی ارسال نشد و پاسخ قاعده‌ای تولید شد.",
        )

    prompt = build_evidence_prompt(question, assessment, finding_data)
    try:
        result = await ask_ollama(
            question=prompt,
            context={"findings": []},
            base_url=url,
            model=used_model,
            timeout=timeout,
            client=client,
        )
    except Exception as exc:  # noqa: BLE001
        return rule_based_answer(
            assessment,
            finding_data,
            question=question,
            reason=f"خطای غیرمنتظره در ارتباط با Ollama: {type(exc).__name__}",
        )

    if not result.get("ok"):
        return rule_based_answer(
            assessment,
            finding_data,
            question=question,
            model=_text(result.get("model")) or used_model,
            reason=f"اتصال به Ollama برقرار نشد ({_text(result.get('error'))})؛ پاسخ قاعده‌ای جایگزین شد.",
        )

    text, warnings = sanitize_model_text(_text(result.get("text")))
    if not text:
        return rule_based_answer(
            assessment, finding_data, question=question, model=used_model,
            reason="پاسخ Ollama خالی بود؛ پاسخ قاعده‌ای جایگزین شد.",
        )

    grounded_block = _quality_summary(assessment)
    final_text = (
        f"{text}\n\n── داده‌های مستند (منبع حقیقت) ──\n{grounded_block}"
        if warnings
        else text
    )

    return AssistantAnswer(
        text=final_text,
        engine=OLLAMA_ENGINE,
        model=_text(result.get("model")) or used_model,
        grounded=True,
        citations=[f"ollama:{used_model}", "evidence_assessment:database"],
        warnings=warnings,
        advice_fa=list(GENERAL_DEFENSE_ADVICE_FA),
        limitations_fa=list(LIMITATION_NOTES_FA),
    )


def explain_many(assessments: Sequence[Mapping[str, Any]]) -> str:
    """خلاصه‌سازی دسته‌ای گزارش‌ها — فقط قاعده‌ای و بدون مدل زبانی."""
    total = len(assessments)
    if not total:
        return "هیچ یافته‌ای برای خلاصه‌سازی وجود ندارد."
    buckets: dict[str, int] = {}
    review = 0
    duplicates = 0
    score_sum = 0.0
    for item in assessments:
        key = _text(item.get("evidence_quality")).upper() or "UNKNOWN"
        buckets[key] = buckets.get(key, 0) + 1
        review += 1 if item.get("requires_review") else 0
        duplicates += int(item.get("duplicate_count") or 0)
        try:
            score_sum += float(item.get("evidence_quality_score") or 0.0)
        except (TypeError, ValueError):
            pass
    lines = [
        f"خلاصه کیفیت شواهد برای {total} یافته:",
    ]
    for key in sorted(buckets, key=lambda k: -buckets[k]):
        lines.append(f"  • {QUALITY_LABEL_FA.get(key, key)}: {buckets[key]} مورد")
    lines.append(f"  • نیازمند بازبینی انسانی: {review} مورد")
    lines.append(f"  • مجموع موارد تکراری: {duplicates} (هیچ رکوردی حذف نشده است)")
    lines.append(f"  • میانگین امتیاز کیفیت مستندات: {round(score_sum / total, 2)} از ۱۰۰")
    lines.append("این میانگین، درصد آسیب‌پذیری واقعی نیست.")
    return "\n".join(lines)
