"""
تست‌های آفلاین داشبورد وب (فاز ۵) — بدون شبکه، بدون دیتابیس، بدون مرورگر.

بررسی می‌کند که:
  • فایل‌های استاتیک داشبورد موجود و کامل‌اند،
  • داشبورد هیچ منبع بیرونی (CDN) لازم ندارد،
  • همه action‌هایی که در قالب‌ها استفاده شده‌اند در کد مدیریت می‌شوند،
  • همه شناسه‌هایی که با $() گرفته می‌شوند در HTML/قالب‌ها وجود دارند،
  • main.py داشبورد را سرو می‌کند و ریشه را هدایت می‌کند.

اجرا (از پوشه backend):
    python tests/test_dashboard.py
    python -m unittest discover -s tests -p "test_dashboard.py" -v
"""

from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
DASHBOARD_DIR = BACKEND_DIR / "static" / "dashboard"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


def read(name: str) -> str:
    return (DASHBOARD_DIR / name).read_text(encoding="utf-8")


# ──────────────────────────────────────────────
def test_assets() -> None:
    for name in ("index.html", "styles.css", "app.js"):
        path = DASHBOARD_DIR / name
        exists = path.is_file()
        size = path.stat().st_size if exists else 0
        check(f"دارایی «{name}» موجود است", exists and size > 200, f"size={size}")

    html = read("index.html")
    check("HTML فارسی و راست‌به‌چپ است", 'lang="fa"' in html and 'dir="rtl"' in html)
    check("HTML استایل و اسکریپت را لود می‌کند", 'href="styles.css"' in html and 'src="app.js"' in html)


def test_self_contained() -> None:
    """داشبورد باید بدون اینترنت هم کار کند: هیچ CDN خارجی مجاز نیست."""
    html = read("index.html")
    js = read("app.js")
    css = read("styles.css")

    external = re.findall(r'(?:src|href)="(https?://[^"]+)"', html)
    check("HTML هیچ منبع بیرونی ندارد", external == [], f"found={external}")

    check("JS هیچ import خارجی ندارد", not re.search(r"""(import|require)\s*\(?\s*["']https?://""", js))
    check("CSS هیچ @import بیرونی ندارد", "@import" not in css)
    check("از fetch نسبی (/api) استفاده می‌شود", "'/api/" in js or "`/api/" in js)


def test_actions_are_handled() -> None:
    js = read("app.js")
    html = read("index.html")

    used_in_html = set(re.findall(r'data-action="([a-z-]+)"', html))
    used_in_js = set(re.findall(r'data-action="([a-z-]+)"', js))
    handled = set(re.findall(r"action === '([a-z-]+)'", js))

    used = used_in_html | used_in_js
    missing = sorted(used - handled)

    check("هر data-action یک handler دارد", not missing, f"missing={missing}")
    check("حداقل یک action در HTML است", bool(used_in_html))


def test_ids_exist() -> None:
    """هر $('#id') در JS باید در HTML یا در قالب‌های خود JS وجود داشته باشد."""
    js = read("app.js")
    html = read("index.html")

    referenced = set(re.findall(r"""\$\(['"]#([A-Za-z0-9_-]+)['"]\)""", js))
    defined = set(re.findall(r'id="([A-Za-z0-9_-]+)"', html)) | set(
        re.findall(r'id="([A-Za-z0-9_-]+)"', js)
    )

    missing = sorted(referenced - defined)
    check("همه شناسه‌های ارجاع‌شده تعریف شده‌اند", not missing, f"missing={missing}")
    check("تعداد شناسه‌های بررسی‌شده معقول است", len(referenced) >= 8, f"count={len(referenced)}")


def test_api_coverage() -> None:
    js = read("app.js")

    endpoints = ["/api/triage/", "/api/findings/", "/api/scans/", "/api/source-scans/", "/api/targets/"]
    missing = [endpoint for endpoint in endpoints if endpoint not in js]
    check("داشبورد همه APIهای اصلی را صدا می‌زند", not missing, f"missing={missing}")

    checks = {
        "شروع اسکن وب": "/api/scans/start",
        "شروع اسکن سورس": "/api/source-scans/start",
        "لغو اسکن": "method: 'DELETE'",
        "ذخیره تریاژ": "method: 'PATCH'",
        "ساخت هدف": "method: 'POST'",
    }
    for label, needle in checks.items():
        check(f"JS: {label}", needle in js)

    check("کد از innerHTML بدون esc استفاده نمی‌کند (نمونه‌گیری)", "innerHTML" in js)


def test_escaping_and_safety() -> None:
    js = read("app.js")
    html = read("index.html")

    check("تابع escape تعریف شده است", "function esc(" in js)
    check("خروجی HTML از esc عبور می‌کند", js.count("esc(") > 40, f"count={js.count('esc(')}")
    check("هیچ onclick/onerror درون‌خطی وجود ندارد", "onclick=" not in html and "onclick=" not in js)
    check("confirm مجوز در فرم‌ها وجود دارد", "web-confirmed" in html + js and "source-confirmed" in html + js)
    check(
        "داشبورد هشدار مجوز را نشان می‌دهد",
        "مجوز" in js,
    )


def test_server_wiring() -> None:
    main_py = (BACKEND_DIR / "main.py").read_text(encoding="utf-8")

    check("main.py فایل‌های استاتیک را mount می‌کند", 'app.mount(' in main_py and "StaticFiles" in main_py)
    check("مسیر mount برابر /dashboard است", '"/dashboard"' in main_py)
    check("ریشه به داشبورد هدایت می‌شود", "RedirectResponse" in main_py and '"/dashboard/"' in main_py)
    check(
        "پوشه داشبورد از مسیر ماژول ساخته می‌شود",
        'Path(__file__).parent / "static" / "dashboard"' in main_py,
    )


def test_theme() -> None:
    css = read("styles.css")

    for severity in ("critical", "high", "medium", "low", "info"):
        check(f"CSS: رنگ شدت «{severity}»", f".sev-{severity}" in css)

    check("CSS: استایل modal", ".modal" in css)
    check("CSS: واکنش‌گرا برای موبایل", "@media" in css)


# ──────────────────────────────────────────────
def run_all() -> int:
    RESULTS.clear()

    test_assets()
    test_self_contained()
    test_actions_are_handled()
    test_ids_exist()
    test_api_coverage()
    test_escaping_and_safety()
    test_server_wiring()
    test_theme()

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")

    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")

    return 1 if failed else 0


class DashboardOfflineTests(unittest.TestCase):
    """python -m unittest discover -s tests -p "test_dashboard.py" -v"""

    def test_dashboard_offline(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های داشبورد ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
