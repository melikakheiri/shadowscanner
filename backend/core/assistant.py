"""
دستیار قاعده‌ای — معادل «OpenHack Assistant» در OpenHack، ولی بدون مدل زبانی.

این ماژول هیچ API، کلید یا سرویس بیرونی لازم ندارد:
    ۱) ورودی کاربر با یک «پارسر کلمات کلیدی» به یک intent تبدیل می‌شود.
    ۲) پاسخ از داده‌های واقعی دیتابیس (یافته‌ها/تری‌اژ/اسکن‌ها) ساخته می‌شود.
    ۳) خروجی هم «متن فارسی» است و هم «داده ساخت‌یافته» برای UI.

قوانین:
  • هیچ کلید/سکرتی در پاسخ‌ها نوشته نمی‌شود.
  • دستیار هیچ اقدامی (شروع اسکن، تغییر تریاژ) را خودش انجام نمی‌دهد؛
    فقط راهنما می‌دهد و لینک/پیشنهاد می‌دهد. (در OpenHack هم اقدام‌ها پشت
    کارت تأیید کاربر بودند.)
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

# ──────────────────────────────────────────────
# intent ها
# ──────────────────────────────────────────────
INTENT_SUMMARY = "summary"
INTENT_CRITICAL = "critical"
INTENT_SEVERITY = "severity"
INTENT_CATEGORY = "category"
INTENT_FINDINGS = "findings"
INTENT_FINDING_DETAIL = "finding_detail"
INTENT_SCANS = "scans"
INTENT_SOURCE_SCANS = "source_scans"
INTENT_RULES = "rules"
INTENT_HELP = "help"
INTENT_START_SCAN = "start_scan"
INTENT_TRIAGE = "triage"
INTENT_HOW_TO_FIX = "how_to_fix"
INTENT_UNKNOWN = "unknown"

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# کلمه‌های کلیدی فارسی/انگلیسی → شدت
SEVERITY_WORDS: dict[str, tuple[str, ...]] = {
    "critical": ("critical", "بحرانی", "کریتیکال", "خیلی خطرناک", "خطرناک"),
    "high": ("high", "بالا", "مهم", "پرریسک", "high-risk"),
    "medium": ("medium", "متوسط", "میانه"),
    "low": ("low", "کم", "پایین"),
    "info": ("info", "informational", "اطلاعاتی"),
}

# کلمه‌های کلیدی → دسته یافته
CATEGORY_WORDS: dict[str, tuple[str, ...]] = {
    "sqli": ("sqli", "sql", "sql injection", "sqli injection", "تزریق sql", "اس کیو ال"),
    "xss": ("xss", "cross site", "cross-site", "اسکریپت"),
    "hardcoded_secret": ("secret", "credential", "api key", "کلید", "رمز", "سکرت", "توکن", "اعتبارنامه"),
    "command_injection": ("command injection", "rce", "exec", "اجرای دستور", "کامند"),
    "path_traversal": ("path traversal", "lfi", "تراورسال", "خواندن فایل"),
    "insecure_deserialization": ("deserialization", "pickle", "unserialize", "دیزریالایز"),
    "weak_crypto": ("weak crypto", "md5", "sha1", "هش ضعیف", "رمزنگاری ضعیف"),
    "tls": ("tls", "ssl", "گواهی", "certificate"),
    "cors": ("cors",),
    "headers": ("header", "هدر"),
}

CATEGORY_LABELS: dict[str, str] = {
    "sqli": "SQL Injection",
    "xss": "XSS",
    "hardcoded_secret": "سکرت ثابت / اعتبارنامه",
    "command_injection": "Command Injection",
    "path_traversal": "Path Traversal",
    "insecure_deserialization": "Deserialization ناامن",
    "weak_crypto": "رمزنگاری ضعیف",
    "tls": "TLS",
    "cors": "CORS",
    "headers": "هدرهای امنیتی",
}

SEVERITY_LABEL: dict[str, str] = {
    "critical": "بحرانی",
    "high": "بالا",
    "medium": "متوسط",
    "low": "کم",
    "info": "اطلاعاتی",
}

SEVERITY_HINT: dict[str, str] = {
    "critical": "ابتدا این موارد را اصلاح کنید: اجرای کد/دستور یا دور زدن احراز هویت بدون پیش‌شرط.",
    "high": "این موارد اثر سنگین دارند ولی معمولاً پیش‌شرط یا تعامل کاربر لازم دارند.",
    "medium": "اثر محدودترند؛ در برنامه اصلاح بعدی رسیدگی کنید.",
    "low": "سخت‌سازی و دفاع لایه‌ای؛ اولویت پایین‌تر.",
    "info": "اطلاعاتی؛ اقدام فوری لازم نیست.",
}

STATUS_LABEL = {"open": "باز", "resolved": "حل‌شده", "dismissed": "ردشده"}
VALIDATION_LABEL = {"validated": "تأییدشده", "rejected": "ردشده", "uncertain": "نامشخص"}

# الگوی شناسه کوتاه (۸ کاراکتر hex) برای پرسش «جزئیات یک یافته»
HEX_ID = re.compile(r"\b([0-9a-f]{8})\b", re.IGNORECASE)


@dataclass
class ParsedQuestion:
    """نتیجه تحلیل ورودی کاربر."""

    intent: str
    severity: str | None = None
    category: str | None = None
    finding_id: str | None = None
    status: str | None = None
    limit: int = 5


@dataclass
class AssistantAnswer:
    """پاسخ دستیار: متن برای نمایش + داده ساخت‌یافته برای UI."""

    intent: str
    text: str
    items: list[dict] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    links: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "intent": self.intent,
            "text": self.text,
            "items": self.items,
            "suggestions": self.suggestions,
            "links": self.links,
        }


DEFAULT_SUGGESTIONS: tuple[str, ...] = (
    "یافته‌های بحرانی چیست؟",
    "چند یافته باز دارم؟",
    "سکرت‌ها را نشان بده",
    "آخرین اسکن‌ها",
    "چطور اسکن سورس شروع کنم؟",
    "راهنمایی کن",
)


# ──────────────────────────────────────────────
# PARSE
# ──────────────────────────────────────────────
def _strip_zwnj(value: str) -> str:
    """حذف نیم‌فاصله/فاصله‌ی مجازی تا تطبیق کلمه‌ها نشکند (مثل «تری‌اژ»)."""
    return value.replace("\u200c", "").replace("‌", "")


def _normalize(text: str) -> str:
    """یکسان‌سازی ساده: حروف عربی → فارسی، کوچک‌سازی حروف لاتین."""
    return (
        (text or "")
        .replace("ي", "ی")
        .replace("ك", "ک")
        .strip()
        .lower()
    )


def _has(text: str, *needles: str) -> bool:
    """آیا یکی از کلمه‌ها در متن هست؟ (با چشم‌پوشی از نیم‌فاصله)"""
    haystack = _strip_zwnj(text)
    return any(_strip_zwnj(needle) in haystack for needle in needles)


def parse_question(question: str) -> ParsedQuestion:
    """
    ورودی کاربر را به یک intent + فیلترها تبدیل می‌کند.

    ترتیب اولویت (مهم است):
        ۱) زیرموضوع‌های صریح: قواعد، اسکن سورس، اسکن، تریاژ، راهنمای شروع
        ۲) «چند / خلاصه / آمار» → summary  (قبل از «یافته» تا «چند یافته باز دارم؟» خلاصه شود)
        ۳) شناسه یافته (۸ کاراکتر hex) → جزئیات یافته
        ۴) «راه اصلاح»
        ۵) فیلترهایی که روی یافته‌ها اعمال می‌شوند (شدت/دسته/وضعیت) → severity
        ۶) «یافته/باگ» عمومی → findings
        ۷) پرسش‌های عمومی (خلاصه/آمار) → summary
        ۸) بقیه → unknown
    """
    text = _normalize(question)

    if not text:
        return ParsedQuestion(intent=INTENT_HELP)

    severity: str | None = None

    for sev, words in SEVERITY_WORDS.items():
        if _has(text, *words):
            severity = sev
            break

    category: str | None = None

    for cat, words in CATEGORY_WORDS.items():
        if _has(text, *words):
            category = cat
            break

    status: str | None = None

    if _has(text, "حل شده", "resolved", "بسته"):
        status = "resolved"
    elif _has(text, "رد شده", "dismissed"):
        status = "dismissed"
    elif _has(text, "باز", "open", "بازگشایی", "بازکردن"):
        status = "open"

    # ۱) موضوع‌های صریح (نه فهرست یافته‌ها)
    if _has(text, "قاعده", "قواعد", "rule", "rules"):
        return ParsedQuestion(intent=INTENT_RULES, severity=severity, category=category)

    wants_list = _has(
        text,
        "آخرین", "لیست", "تاریخچه", "last", "list", "history",
        "نشان بده", "نشون بده", "show", "چند تا اسکن", "اسکن ها", "اسکن‌ها", "اسکنها", "scans",
    )

    if _has(text, "سورس", "source", "source scan", "source scanning"):
        if _has(text, "اسکن", "scan") or wants_list:
            return ParsedQuestion(intent=INTENT_SOURCE_SCANS, severity=severity, category=category, limit=5)

    if _has(text, "اسکن وب", "web scan", "اسکن‌های وب", "اسکن های وب"):
        if wants_list or _has(text, "نشان", "show", "لیست", "list"):
            return ParsedQuestion(intent=INTENT_SCANS, severity=severity, category=category, limit=5)

    if _has(text, "اسکن", "scan"):
        if _has(text, "چطور ", "چگونه", "how to", "how do", "شروع", "start", "راهنما", "کنم"):
            return ParsedQuestion(intent=INTENT_START_SCAN, severity=severity, category=category)
        if wants_list:
            return ParsedQuestion(intent=INTENT_SCANS, severity=severity, category=category, limit=5)

    if _has(text, "چطور ", "چگونه", "how to", "how do", "راهنمایی", "راهنما", "help", "کمک"):
        return ParsedQuestion(intent=INTENT_HELP, severity=severity, category=category)

    # ۲) خلاصه/آمار — قبل از «یافته»
    if _has(text, "چند", "how many", "خلاصه", "summary", "آمار", "امار", "stat", "overview", "وضعیت کلی"):
        return ParsedQuestion(intent=INTENT_SUMMARY, severity=severity, category=category, status=status)

    # ۳) شناسه یافته
    id_match = HEX_ID.search(text)

    if id_match and _has(text, "یافته", "finding", "جزئیات", "detail", "id"):
        return ParsedQuestion(
            intent=INTENT_FINDING_DETAIL,
            finding_id=id_match.group(1),
            severity=severity,
            category=category,
        )

    # ۴) راه اصلاح
    if _has(text, "اصلاح", "fix", "رفع", "remediation", "توصیه", "چیکار کنم", "چه کار کنم"):
        return ParsedQuestion(intent=INTENT_HOW_TO_FIX, severity=severity, category=category)

    # ۵) تری‌اژ (فقط وقتی «تری‌اژ» صریح باشد)
    if _has(text, "تری‌اژ", "triage"):
        return ParsedQuestion(intent=INTENT_TRIAGE, severity=severity, category=category, status=status)

    # ۶) فیلترها روی یافته‌ها
    if severity and _has(text, "یافته", "finding", "باگ", "bug", "نشان", "نشون", "لیست", "list", "show"):
        intent = INTENT_CRITICAL if severity == "critical" else INTENT_SEVERITY
        return ParsedQuestion(
            intent=intent,
            severity=severity,
            category=category,
            status=status,
            limit=5,
        )

    if category:
        return ParsedQuestion(
            intent=INTENT_SEVERITY,
            severity=severity,
            category=category,
            status=status,
            limit=5,
        )

    if _has(text, "یافته", "finding", "باگ", "bug", "نتایج", "results"):
        return ParsedQuestion(
            intent=INTENT_FINDINGS,
            severity=severity,
            category=category,
            status=status,
            limit=10,
        )

    if severity:
        intent = INTENT_CRITICAL if severity == "critical" else INTENT_SEVERITY
        return ParsedQuestion(intent=intent, severity=severity, status=status, limit=5)

    # ۷) خلاصه عمومی
    if _has(text, "وضعیت", "status"):
        return ParsedQuestion(intent=INTENT_SUMMARY)

    return ParsedQuestion(intent=INTENT_UNKNOWN, severity=severity, category=category, status=status)


# ──────────────────────────────────────────────
# HELPERS برای ساخت پاسخ
# ──────────────────────────────────────────────
def _item_from_finding(row: dict) -> dict:
    """خلاصه امن یک یافته برای نمایش در گفتگو."""
    return {
        "finding_id": row.get("finding_id"),
        "title": row.get("title") or "",
        "severity": row.get("severity") or "info",
        "category": row.get("category") or "",
        "cwe_id": row.get("cwe_id") or "",
        "location": row.get("location") or "",
        "status": row.get("status") or "open",
        "validation": row.get("validation") or "uncertain",
        "note": (row.get("note") or "")[:400],
        "scan_id": row.get("scan_id"),
        "risk_score": row.get("risk_score") or 0,
    }


def _bullets(rows: Iterable[dict], limit: int = 5) -> str:
    lines: list[str] = []

    for row in list(rows)[:limit]:
        sev = SEVERITY_LABEL.get(row.get("severity") or "", row.get("severity") or "")
        cwe = row.get("cwe_id") or ""
        loc = row.get("location") or ""
        lines.append(f"• [{sev}] {row.get('title', '')} — {loc} ({cwe})")

    return "\n".join(lines)


def _counts_by_severity(rows: Iterable[dict]) -> dict[str, int]:
    counts: dict[str, int] = {severity: 0 for severity in SEVERITIES}

    for row in rows:
        key = str(row.get("severity") or "info").lower()

        if key in counts:
            counts[key] += 1

    return counts


def _sort_by_severity(rows: Iterable[dict]) -> list[dict]:
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    return sorted(
        rows,
        key=lambda row: (
            order.get(str(row.get("severity") or "info").lower(), len(SEVERITIES)),
            -float(row.get("risk_score") or 0),
        ),
    )


def _match_hex(rows: Iterable[dict], short_id: str) -> dict | None:
    for row in rows:
        finding_id = str(row.get("finding_id") or "")

        if finding_id.lower().startswith(short_id.lower()):
            return row

    return None


# ──────────────────────────────────────────────
# ANSWER
# ──────────────────────────────────────────────
def build_answer(
    parsed: ParsedQuestion,
    *,
    findings: Iterable[dict] = (),
    scans: Iterable[dict] = (),
    source_scans: Iterable[dict] = (),
    rules_count: int = 0,
) -> AssistantAnswer:
    """
    پاسخ را از داده‌های واقعی می‌سازد.
    findings: لیست دیکشنری‌های تریاژ (همان خروجی /api/triage/)
    scans / source_scans: ردیف‌های اسکن (dict)
    """
    rows = [_item_from_finding(row) for row in findings]
    scan_rows = list(scans)
    source_rows = list(source_scans)

    if parsed.intent == INTENT_SUMMARY:
        counts = _counts_by_severity(rows)
        open_count = sum(1 for row in rows if row["status"] == "open")
        validated = sum(1 for row in rows if row["validation"] == "validated")
        lines = [
            f"در مجموع {len(rows)} یافته ثبت شده که {open_count} مورد باز است و {validated} مورد تأییدشده.",
            "",
            "توزیع شدت:",
            f"• بحرانی: {counts['critical']} · بالا: {counts['high']} · متوسط: {counts['medium']} · کم: {counts['low']}",
            "",
            f"اسکن‌های وب: {len(scan_rows)} · اسکن‌های سورس: {len(source_rows)}",
        ]

        if counts["critical"] or counts["high"]:
            lines += ["", "پیشنهاد: از «یافته‌های بحرانی چیست؟» شروع کنید."]

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            suggestions=["یافته‌های بحرانی چیست؟", "یافته‌های باز را نشان بده", "آخرین اسکن‌های سورس"],
            links=[{"label": "باز کردن اینباکس یافته‌ها", "href": "#/findings"}],
        )

    if parsed.intent == INTENT_CRITICAL:
        parsed.severity = "critical"

    if parsed.intent in (INTENT_SEVERITY, INTENT_CATEGORY, INTENT_FINDINGS, INTENT_CRITICAL):
        filtered = rows

        if parsed.severity:
            filtered = [row for row in filtered if row["severity"] == parsed.severity]

        if parsed.category:
            filtered = [row for row in filtered if row["category"] == parsed.category]

        if parsed.status:
            filtered = [row for row in filtered if row["status"] == parsed.status]

        filtered = _sort_by_severity(filtered)

        label_parts: list[str] = []

        if parsed.severity:
            label_parts.append(SEVERITY_LABEL.get(parsed.severity, parsed.severity))

        if parsed.category:
            label_parts.append(CATEGORY_LABELS.get(parsed.category, parsed.category))

        if parsed.status:
            label_parts.append(STATUS_LABEL.get(parsed.status, parsed.status))

        label = " · ".join(label_parts) or "همه"

        if not filtered:
            text = f"یافته‌ای با این فیلترها ({label}) پیدا نشد. 🎉"

            if parsed.severity == "critical":
                text += "\nنکته: این یعنی هیچ یافته بحرانی ثبت نشده است؛ برای مرور بقیه از «یافته‌ها» استفاده کنید."

            return AssistantAnswer(
                intent=parsed.intent,
                text=text,
                suggestions=list(DEFAULT_SUGGESTIONS[1:4]),
                links=[{"label": "اینباکس یافته‌ها", "href": "#/findings"}],
            )

        limit = max(1, min(int(parsed.limit or 5), 10))
        shown = filtered[:limit]
        lines = [f"{len(filtered)} یافته با فیلتر «{label}» پیدا شد:"]

        if parsed.severity and parsed.severity in SEVERITY_HINT:
            lines.append(SEVERITY_HINT[parsed.severity])

        lines.append("")
        lines.append(_bullets(shown, limit))

        if len(filtered) > limit:
            lines.append(f"… و {len(filtered) - limit} مورد دیگر (در اینباکس کامل ببینید).")

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            items=shown,
            suggestions=["وضعیت این یافته‌ها را نشان بده", "راه اصلاح بده", "آخرین اسکن‌ها"],
            links=[{"label": "فیلترهای اینباکس", "href": "#/findings"}],
        )

    if parsed.intent == INTENT_FINDING_DETAIL:
        found = _match_hex(rows, parsed.finding_id or "")

        if found is None:
            return AssistantAnswer(
                intent=parsed.intent,
                text=f"یافته‌ای با شناسه «{parsed.finding_id}» پیدا نکردم. شناسه کوتاه (۸ کاراکتر) را از لیست یافته‌ها بردارید.",
                suggestions=list(DEFAULT_SUGGESTIONS[:3]),
                links=[{"label": "اینباکس یافته‌ها", "href": "#/findings"}],
            )

        lines = [
            f"یافته {found['finding_id'][:8]}:",
            f"عنوان: {found['title']}",
            f"شدت: {SEVERITY_LABEL.get(found['severity'], found['severity'])} · دسته: {CATEGORY_LABELS.get(found['category'], found['category'])} · {found['cwe_id']}",
            f"محل: {found['location']}",
            f"وضعیت تری‌اژ: {STATUS_LABEL.get(found['status'], found['status'])} · اعتبارسنجی: {VALIDATION_LABEL.get(found['validation'], found['validation'])}",
        ]

        if found["note"]:
            lines.append(f"یادداشت: {found['note']}")

        lines += ["", "برای دیدن شواهد و PoC، این یافته را در اینباکس باز کنید."]

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            items=[found],
            suggestions=["راه اصلاح بده", "یافته‌های بحرانی چیست؟"],
            links=[{"label": "باز کردن اینباکس", "href": "#/findings"}],
        )

    if parsed.intent == INTENT_HOW_TO_FIX:
        filtered = rows

        if parsed.severity:
            filtered = [row for row in filtered if row["severity"] == parsed.severity]

        if parsed.category:
            filtered = [row for row in filtered if row["category"] == parsed.category]

        top = _sort_by_severity([row for row in filtered if row["status"] == "open"])[:3]

        if not top:
            return AssistantAnswer(
                intent=parsed.intent,
                text="یافته بازی برای اصلاح پیدا نکردم. اگر فیلتر مشخصی نداده‌اید، از «یافته‌های باز را نشان بده» شروع کنید.",
                suggestions=list(DEFAULT_SUGGESTIONS[:3]),
                links=[{"label": "اینباکس یافته‌ها", "href": "#/findings"}],
            )

        from core.severity_rubric import get_rubric  # وارد کردن محلی برای جلوگیری از چرخه

        lines = ["برای این موارد باز پیشنهاد اصلاح دارم:", ""]

        for row in top:
            rubric = get_rubric(row["category"], row["cwe_id"] or None)
            remediation = (row.get("remediation") or rubric.remediation or "").strip()
            lines.append(f"• {row['title']} ({row['location']})")
            lines.append(f"  ← {remediation[:400]}")

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            items=top,
            suggestions=["این یافته‌ها را بشه حل‌شده علامت زد؟", "یافته‌های بحرانی چیست؟"],
            links=[{"label": "اینباکس یافته‌ها", "href": "#/findings"}],
        )

    if parsed.intent == INTENT_SCANS:
        if not scan_rows:
            return AssistantAnswer(
                intent=parsed.intent,
                text="هنوز اسکن وبی ثبت نشده است. از صفحه «اسکن‌های وب» هدف را انتخاب کنید و با تأیید مجوز اسکن را شروع کنید.",
                links=[{"label": "اسکن‌های وب", "href": "#/scans"}],
            )

        lines = [f"{len(scan_rows)} اسکن وب ثبت شده است:"]

        for scan in scan_rows[:5]:
            profile = (scan.get("config") or {}).get("profile") or "safe"
            lines.append(
                f"• {str(scan.get('id', ''))[:8]} · {scan.get('status')} · پروفایل {profile}"
            )

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            suggestions=["اسکن سورس آخرین را نشان بده", "یافته‌های بحرانی چیست؟"],
            links=[{"label": "اسکن‌های وب", "href": "#/scans"}],
        )

    if parsed.intent == INTENT_SOURCE_SCANS:
        if not source_rows:
            return AssistantAnswer(
                intent=parsed.intent,
                text="هنوز اسکن سورسی ثبت نشده است. از صفحه «اسکن سورس‌کد» مسیر یک پروژه را وارد کنید (بدون نیاز به API، فقط قواعد ثابت).",
                links=[{"label": "اسکن سورس‌کد", "href": "#/source"}],
            )

        lines = [f"{len(source_rows)} اسکن سورس ثبت شده است:"]

        for scan in source_rows[:5]:
            summary = ((scan.get("config") or {}).get("source") or {})
            count = summary.get("findings")
            files = summary.get("files_scanned")
            lines.append(
                f"• {str(scan.get('id', ''))[:8]} · {scan.get('status')} · "
                f"{(str(count) if count is not None else '—')} یافته در {(str(files) if files is not None else '—')} فایل"
            )

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            suggestions=["قواعد اسکن سورس چیست؟", "یافته‌های باز را نشان بده"],
            links=[{"label": "اسکن سورس‌کد", "href": "#/source"}],
        )

    if parsed.intent == INTENT_RULES:
        return AssistantAnswer(
            intent=parsed.intent,
            text=(
                f"انجین سورس‌کد {rules_count} قاعده ثابت دارد که روی Python، JavaScript/TypeScript، "
                "PHP، Java و Go اجرا می‌شوند؛ کد فقط خوانده می‌شود و هرگز اجرا نمی‌شود.\n\n"
                "برای دیدن فهرست کامل قواعد، مسیر /api/source-scans/rules را باز کنید."
            ),
            suggestions=["چطور اسکن سورس شروع کنم؟", "یافته‌های سورس را نشان بده"],
            links=[{"label": "اسکن سورس‌کد", "href": "#/source"}],
        )

    if parsed.intent == INTENT_START_SCAN:
        return AssistantAnswer(
            intent=parsed.intent,
            text=(
                "برای شروع اسکن، دو مسیر دارید:\n\n"
                "۱) اسکن سورس‌کد (رایگان و فوری): از صفحه «اسکن سورس‌کد» مسیر پروژه را وارد کنید، "
                "نام تأییدکننده مجوز را بنویسید و تیک تأیید را بزنید.\n"
                "۲) اسکن وب: از صفحه «هدف‌ها» هدف را با دامنه و مسیرهای مجاز بسازید، سپس در «اسکن‌های وب» "
                "پروفایل را انتخاب کنید. پروفایل safe به‌طور پیش‌فرض فقط پسیو است.\n\n"
                "هیچ کلید API یا سرویس ابری لازم نیست."
            ),
            suggestions=list(DEFAULT_SUGGESTIONS[:4]),
            links=[
                {"label": "اسکن سورس‌کد", "href": "#/source"},
                {"label": "اسکن‌های وب", "href": "#/scans"},
            ],
        )

    if parsed.intent == INTENT_TRIAGE:
        counts = {status: 0 for status in STATUS_LABEL}

        for row in rows:
            counts[row["status"]] = counts.get(row["status"], 0) + 1

        lines = [
            "وضعیت تری‌اژ یافته‌ها:",
            f"• باز: {counts.get('open', 0)} · حل‌شده: {counts.get('resolved', 0)} · ردشده: {counts.get('dismissed', 0)}",
            "",
            "برای تغییر وضعیت، یافته را در اینباکس باز کنید و یکی از دکمه‌های تری‌اژ را بزنید. "
            "دستیار خودش وضعیتی را تغییر نمی‌دهد (همان قانون OpenHack: اقدام‌ها با تأیید کاربر).",
        ]

        return AssistantAnswer(
            intent=parsed.intent,
            text="\n".join(lines),
            suggestions=["یافته‌های باز را نشان بده", "یافته‌های بحرانی چیست؟"],
            links=[{"label": "اینباکس یافته‌ها", "href": "#/findings"}],
        )

    if parsed.intent == INTENT_HELP:
        return AssistantAnswer(
            intent=parsed.intent,
            text=(
                "من دستیار محلی ShadowScanner هستم و بدون مدل زبانی کار می‌کنم؛ پاسخ‌ها را از "
                "داده‌های همین دیتابیس می‌سازم. می‌توانید از من بپرسید:\n\n"
                "• «یافته‌های بحرانی چیست؟»\n"
                "• «چند یافته باز دارم؟»\n"
                "• «سکرت‌ها را نشان بده»\n"
                "• «راه اصلاح بده»\n"
                "• «آخرین اسکن‌های سورس»\n"
                "• «چطور اسکن شروع کنم؟»"
            ),
            suggestions=list(DEFAULT_SUGGESTIONS),
        )

    return AssistantAnswer(
        intent=INTENT_UNKNOWN,
        text=(
            "سؤال را متوجه نشدم. می‌توانید این‌طور بپرسید:\n"
            "• «یافته‌های بحرانی چیست؟»\n"
            "• «چند یافته باز دارم؟»\n"
            "• «سکرت‌ها را نشان بده»\n"
            "• «چطور اسکن شروع کنم؟»"
        ),
        suggestions=list(DEFAULT_SUGGESTIONS[:4]),
    )


# ──────────────────────────────────────────────
# API برای فرانت‌اند: پرسش‌های پیشنهادی
# ──────────────────────────────────────────────
def suggested_questions() -> list[str]:
    """پرسش‌های پیشنهادی برای شروع گفتگو."""
    return list(DEFAULT_SUGGESTIONS)
