"""
تست‌های آفلاین دستیار قاعده‌ای (فاز ۶) — بدون شبکه، دیتابیس یا API.

اجرا (از پوشه backend):
    python tests/test_assistant.py
    python -m unittest discover -s tests -p "test_assistant.py" -v
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from core.assistant import (  # noqa: E402
    DEFAULT_SUGGESTIONS,
    INTENT_CRITICAL,
    INTENT_FINDING_DETAIL,
    INTENT_FINDINGS,
    INTENT_HELP,
    INTENT_HOW_TO_FIX,
    INTENT_RULES,
    INTENT_SCANS,
    INTENT_SEVERITY,
    INTENT_SOURCE_SCANS,
    INTENT_START_SCAN,
    INTENT_SUMMARY,
    INTENT_TRIAGE,
    INTENT_UNKNOWN,
    SEVERITIES,
    build_answer,
    parse_question,
    suggested_questions,
)

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


# ──────────────────────────────────────────────
# داده نمونه (همان شکل خروجی /api/triage/)
# ──────────────────────────────────────────────
FINDINGS = [
    {
        "finding_id": "aaa11111-0000-0000-0000-000000000001",
        "title": "SQL Injection در پارامتر id",
        "severity": "critical",
        "category": "sqli",
        "cwe_id": "CWE-89",
        "location": "src/users.py:12",
        "status": "open",
        "validation": "validated",
        "note": "تأیید دستی",
        "risk_score": 88.0,
        "scan_id": "scan-1",
    },
    {
        "finding_id": "bbb22222-0000-0000-0000-000000000002",
        "title": "سکرت ثابت در سورس",
        "severity": "high",
        "category": "hardcoded_secret",
        "cwe_id": "CWE-798",
        "location": "src/config.js:3",
        "status": "open",
        "validation": "uncertain",
        "note": "",
        "risk_score": 55.0,
        "scan_id": "scan-1",
    },
    {
        "finding_id": "ccc33333-0000-0000-0000-000000000003",
        "title": "هش ضعیف MD5",
        "severity": "medium",
        "category": "weak_crypto",
        "cwe_id": "CWE-327",
        "location": "src/auth.py:7",
        "status": "resolved",
        "validation": "validated",
        "note": "",
        "risk_score": 30.0,
        "scan_id": "scan-1",
    },
    {
        "finding_id": "ddd44444-0000-0000-0000-000000000004",
        "title": "XSS بازتابی",
        "severity": "high",
        "category": "xss",
        "cwe_id": "CWE-79",
        "location": "web/app.js:9",
        "status": "open",
        "validation": "uncertain",
        "note": "",
        "risk_score": 52.0,
        "scan_id": "scan-2",
    },
]

SCANS = [
    {"id": "scan-1", "status": "completed", "config": {"profile": "safe"}},
    {"id": "scan-2", "status": "completed", "config": {"profile": "lab-active"}},
]

SOURCE_SCANS = [
    {
        "id": "src-1",
        "status": "completed",
        "config": {
            "path": "/app",
            "source": {"files_scanned": 12, "findings": 4, "limited": False},
        },
    }
]


def ask(question: str, **overrides):
    """پرسش → پاسخ با داده نمونه."""
    parsed = parse_question(question)
    payload = {
        "findings": FINDINGS,
        "scans": SCANS,
        "source_scans": SOURCE_SCANS,
        "rules_count": 35,
    }
    payload.update(overrides)
    return parsed, build_answer(parsed, **payload)


# ──────────────────────────────────────────────
def test_parsing() -> None:
    cases = [
        ("یافته‌های بحرانی چیست؟", INTENT_CRITICAL),
        ("asdfgh qwerty zxcv", INTENT_UNKNOWN),  # ورودی بی‌معنی
        ("critical findings", INTENT_CRITICAL),
        ("چند یافته باز دارم؟", INTENT_SUMMARY),
        ("خلاصه وضعیت", INTENT_SUMMARY),
        ("سکرت‌ها را نشان بده", INTENT_SEVERITY),
        ("یافته‌های SQL Injection", INTENT_SEVERITY),
        ("قواعد اسکن سورس چیست؟", INTENT_RULES),
        ("آخرین اسکن‌های سورس", INTENT_SOURCE_SCANS),
        ("آخرین اسکن‌ها", INTENT_SCANS),
        ("راه اصلاح بده", INTENT_HOW_TO_FIX),
        ("تری‌اژ یافته‌ها", INTENT_TRIAGE),
        ("چطور اسکن شروع کنم؟", INTENT_START_SCAN),
        ("راهنمایی کن", INTENT_HELP),
        ("", INTENT_HELP),
    ]

    for question, expected in cases:
        parsed = parse_question(question)
        check(f"parse: «{question[:26]}» → {expected}", parsed.intent == expected, f"got={parsed.intent}")

    parsed = parse_question("یافته‌های باز را نشان بده")
    check("parse: وضعیت باز تشخیص داده شد", parsed.status == "open", f"status={parsed.status}")
    check("parse: intent یافته‌ها", parsed.intent in (INTENT_FINDINGS, INTENT_SEVERITY), f"got={parsed.intent}")

    parsed = parse_question("یافته‌های بالا را نشان بده")
    check("parse: شدت بالا", parsed.severity == "high", f"sev={parsed.severity}")

    parsed = parse_question("جزئیات یافته aaa11111 را بده")
    check("parse: شناسه کوتاه یافته", parsed.intent == INTENT_FINDING_DETAIL and parsed.finding_id == "aaa11111")

    parsed = parse_question("md5 را نشان بده")
    check("parse: دسته weak_crypto", parsed.category == "weak_crypto", f"cat={parsed.category}")


def test_summary() -> None:
    _, answer = ask("چند یافته باز دارم؟")

    check("خلاصه: intent درست", answer.intent == INTENT_SUMMARY)
    check("خلاصه: تعداد کل یافته‌ها", "4" in answer.text or "۴" in answer.text, answer.text[:80])
    check("خلاصه: اشاره به یافته باز", "باز" in answer.text)
    check("خلاصه: توزیع شدت", "بحرانی" in answer.text and "متوسط" in answer.text)
    check("خلاصه: لینک به اینباکس", any(link["href"] == "#/findings" for link in answer.links))
    check("خلاصه: پاسخ خالی نیست", bool(answer.text.strip()))


def test_severity_filter() -> None:
    _, answer = ask("یافته‌های بحرانی چیست؟")

    check("بحرانی: intent پاسخ حفظ شد", answer.intent == INTENT_CRITICAL, f"got={answer.intent}")
    check("بحرانی: فقط یک مورد", len(answer.items) == 1, f"items={len(answer.items)}")
    check("بحرانی: همان یافته SQLi", answer.items and answer.items[0]["cwe_id"] == "CWE-89")
    check("بحرانی: متن شامل عنوان", "SQL Injection" in answer.text)
    check("بحرانی: راهنمای اولویت", "اجرای کد" in answer.text or "پیش‌شرط" not in answer.text)
    check("بحرانی: هیچ یافته غیربحرانی در items نیست",
          all(item["severity"] == "critical" for item in answer.items))

    _, answer = ask("یافته‌های بالا را نشان بده")
    check("بالا: دو مورد", len(answer.items) == 2, f"items={len(answer.items)}")
    check("بالا: همه high هستند", all(item["severity"] == "high" for item in answer.items))

    _, answer = ask("یافته‌های کم را نشان بده")
    check("شدت بدون داده: پیام مناسب", "پیدا نشد" in answer.text, answer.text[:60])


def test_category() -> None:
    _, answer = ask("سکرت‌ها را نشان بده")

    check("سکرت: intent پاسخ حفظ شد", answer.intent == INTENT_SEVERITY, f"got={answer.intent}")
    check("سکرت: یک مورد", len(answer.items) == 1, f"items={len(answer.items)}")
    check("سکرت: دسته درست", answer.items and answer.items[0]["category"] == "hardcoded_secret")
    check("سکرت: متن شامل سکرت", "سکرت" in answer.text or "Secret" in answer.text)

    _, answer = ask("یافته‌های SQL را نشان بده")
    check("SQL: دسته درست", len(answer.items) == 1 and answer.items[0]["category"] == "sqli")


def test_open_only() -> None:
    _, answer = ask("یافته‌های باز را نشان بده")

    check("باز: سه مورد", len(answer.items) == 3, f"items={len(answer.items)}")
    check("باز: یافته حل‌شده حذف شد",
          all(item["status"] == "open" for item in answer.items))
    check("باز: مرتب‌سازی بر اساس شدت",
          answer.items[0]["severity"] == "critical")
    check("باز: متن تعداد را می‌گوید", "3" in answer.text or "۳" in answer.text)


def test_finding_detail() -> None:
    _, answer = ask("جزئیات یافته aaa11111 را بده")

    check("جزئیات: intent", answer.intent == INTENT_FINDING_DETAIL)
    check("جزئیات: یافته درست", "SQL Injection" in answer.text)
    check("جزئیات: محل در متن", "src/users.py:12" in answer.text)
    check("جزئیات: وضعیت تری‌اژ", "باز" in answer.text and "تأییدشده" in answer.text)
    check("جزئیات: یادداشت", "تأیید دستی" in answer.text)

    _, answer = ask("جزئیات یافته ffff9999 را بده")
    check("جزئیات: شناسه ناموجود → پیام روشن", "پیدا نکردم" in answer.text)


def test_how_to_fix() -> None:
    _, answer = ask("راه اصلاح بده")

    check("اصلاح: intent", answer.intent == INTENT_HOW_TO_FIX)
    check("اصلاح: حداکثر سه مورد", 1 <= len(answer.items) <= 3, f"items={len(answer.items)}")
    check("اصلاح: فقط موارد باز", all(item["status"] == "open" for item in answer.items))
    check("اصلاح: متن شامل پیشنهاد", "←" in answer.text)
    check("اصلاح: اولویت با بحرانی", answer.items[0]["severity"] == "critical")

    _, answer = ask("راه اصلاح بده", findings=[row for row in FINDINGS if row["status"] != "open"])
    check("اصلاح بدون مورد باز → پیام روشن", "پیدا نکردم" in answer.text)


def test_rules_and_scans() -> None:
    _, answer = ask("قواعد اسکن سورس چیست؟")
    check("قواعد: intent", answer.intent == INTENT_RULES)
    check("قواعد: تعداد قواعد در متن", "35" in answer.text or "۳۵" in answer.text)
    check("قواعد: اشاره به زبان‌ها", "Python" in answer.text and "Go" in answer.text)

    _, answer = ask("آخرین اسکن‌های سورس")
    check("اسکن سورس: intent", answer.intent == INTENT_SOURCE_SCANS)
    check("اسکن سورس: مسیر/تعداد در متن", "src-1" in answer.text and ("4" in answer.text or "۴" in answer.text))

    _, answer = ask("آخرین اسکن‌ها")
    check("اسکن وب: intent", answer.intent == INTENT_SCANS)
    check("اسکن وب: پروفایل در متن", "safe" in answer.text and "lab-active" in answer.text)

    _, answer = ask("آخرین اسکن‌های سورس", source_scans=[])
    check("بدون اسکن سورس → پیام روشن", "ثبت نشده" in answer.text)


def test_start_scan_and_triage() -> None:
    _, answer = ask("چطور اسکن شروع کنم؟")

    check("شروع اسکن: intent", answer.intent == INTENT_START_SCAN)
    check("شروع اسکن: تأکید بر بدون API", "API" in answer.text or "کلید" in answer.text)
    check("شروع اسکن: لینک به فرم‌ها", any(link["href"] == "#/source" for link in answer.links))
    check("شروع اسکن: اشاره به مجوز", "مجوز" in answer.text)

    _, answer = ask("تری‌اژ یافته‌ها")
    check("تری‌اژ: intent", answer.intent == INTENT_TRIAGE)
    check("تری‌اژ: شمارش وضعیت‌ها", "باز" in answer.text and "حل‌شده" in answer.text)
    check("تری‌اژ: عدم تغییر وضعیت توسط دستیار", "خودش وضعیتی را تغییر نمی‌دهد" in answer.text)


def test_unknown_and_help() -> None:
    _, answer = ask("asdfgh qwerty zxcv")
    check("نامفهوم: intent", answer.intent == INTENT_UNKNOWN)
    check("نامفهوم: پیشنهاد نمونه سؤال", "بپرسید" in answer.text or "متوجه" in answer.text)
    check("نامفهوم: پیشنهادها موجود", bool(answer.suggestions))

    _, answer = ask("راهنمایی کن")
    check("راهنما: intent", answer.intent == INTENT_HELP)
    check("راهنما: نمونه‌ها", "یافته‌های بحرانی" in answer.text)

    check("پرسش‌های پیشنهادی", len(suggested_questions()) == len(DEFAULT_SUGGESTIONS) and len(DEFAULT_SUGGESTIONS) >= 4)


def test_no_leak_and_shape() -> None:
    _, answer = ask("یافته‌های بحرانی چیست؟")
    payload = answer.as_dict()

    check("ساختار پاسخ کامل است",
          {"intent", "text", "items", "suggestions", "links"} <= set(payload.keys()))
    check("پاسخ فقط‌خواندنی است (کلید تغییر وضعیت ندارد)",
          not any(key in payload for key in ("status", "action", "execute")))

    serialized = str(payload)

    for forbidden in ("api_key", "secret_key", "password=", "github_pat_", "AKIA"):
        check(f"پاسخ شامل «{forbidden}» نیست", forbidden not in serialized)

    for severity in SEVERITIES:
        parsed = type(parse_question(""))("summary")
        parsed.severity = severity
        built = build_answer(parsed, findings=FINDINGS)
        check(f"ساخت پاسخ برای شدت {severity}", isinstance(built.text, str))

    # بدون داده
    _, empty = ask("یافته‌های بحرانی چیست؟", findings=[], scans=[], source_scans=[])
    check("بدون داده: پاسخ کرش نمی‌کند", "پیدا نشد" in empty.text or "یافته‌ای" in empty.text)

    _, summary = ask("خلاصه", findings=[], scans=[], source_scans=[])
    check("خلاصه بدون داده", "0" in summary.text or "۰" in summary.text)


def test_dashboard_wiring() -> None:
    dashboard = BACKEND_DIR / "static" / "dashboard"
    html = (dashboard / "index.html").read_text(encoding="utf-8")
    js = (dashboard / "app.js").read_text(encoding="utf-8")
    css = (dashboard / "styles.css").read_text(encoding="utf-8")
    main_py = (BACKEND_DIR / "main.py").read_text(encoding="utf-8")

    check("داشبورد: آیتم ناوبری دستیار", 'data-view="assistant"' in html)
    check("داشبورد: مسیر #/assistant", "#/assistant" in html)
    check("داشبورد: JS endpoint دستیار را صدا می‌زند", "/api/assistant/ask" in js and "/api/assistant/suggestions" in js)
    check("داشبورد: handlerهای دستیار", "action === 'ask-assistant'" in js and "action === 'ask-suggestion'" in js)
    check("داشبورد: پاک‌کردن گفتگو", "action === 'clear-chat'" in js)
    check("داشبورد: استایل گفتگو", ".chat-log" in css and ".chat-msg" in css)
    check("داشبورد: خروجی دستیار esc می‌شود", "${esc(message.text)}" in js)
    check("main.py: روت دستیار ثبت شد", "assistant_router" in main_py and '"/api/assistant"' in main_py)


# ──────────────────────────────────────────────
def run_all() -> int:
    RESULTS.clear()

    test_parsing()
    test_summary()
    test_severity_filter()
    test_category()
    test_open_only()
    test_finding_detail()
    test_how_to_fix()
    test_rules_and_scans()
    test_start_scan_and_triage()
    test_unknown_and_help()
    test_no_leak_and_shape()
    test_dashboard_wiring()

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")

    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")

    return 1 if failed else 0


class AssistantOfflineTests(unittest.TestCase):
    """python -m unittest discover -s tests -p "test_assistant.py" -v"""

    def test_assistant_offline(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های دستیار ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
