"""تست‌های بازبینی امنیتی: مسیرهای middleware، کلید WebSocket، تزریق آرگومان git، سقف‌های سخت، هماهنگی نسخه‌ها."""

from __future__ import annotations

import os
import re
import sys
import traceback

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(BACKEND_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from api.routes.ws import ws_key_ok  # noqa: E402
from config import get_settings  # noqa: E402
from core.api_auth import ApiKeyMiddleware, is_docs_path, is_public_path, normalize_path  # noqa: E402
from core.limits import HARD_MAX_RATE_LIMIT, engine_limits  # noqa: E402
from core.source_git import valid_base  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


def test_paths() -> None:
    check("مسیر: نرمال‌سازی dot-segment", normalize_path("/dashboard/../api/scans/") == "/api/scans", normalize_path("/dashboard/../api/scans/"))
    check("مسیر: اسلش انتهایی و query حذف می‌شود", normalize_path("/api/health/?x=1") == "/api/health")
    check("مسیر: فقط health و dashboard عمومی‌اند", is_public_path("/api/health") and is_public_path("/dashboard/app.js") and not is_public_path("/api/scans/") and not is_public_path("/dashboardx") and not is_public_path("//api/scans"))
    check("مسیر: docs با کلید تنظیم‌شده عمومی نیست", is_docs_path("/docs") and is_docs_path("/openapi.json") and not is_public_path("/docs"))

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def run(path, headers):
        sent = []

        async def send(message):
            sent.append(message)

        await ApiKeyMiddleware(app, "secret")({"type": "http", "path": path, "headers": headers, "client": ("1.1.1.1", 1)}, None, send)
        return sent[0]["status"]

    import asyncio

    check("middleware: /dashboard/../api/scans بدون کلید → 401", asyncio.run(run("/dashboard/../api/scans/", [])) == 401)
    check("middleware: /docs بدون کلید → 401", asyncio.run(run("/docs", [])) == 401)
    check("middleware: health بدون کلید → 200", asyncio.run(run("/api/health", [])) == 200)
    check("middleware: کلید درست → 200", asyncio.run(run("/api/scans/", [(b"x-api-key", b"secret")])) == 200)


def test_ws_and_limits() -> None:
    check("ws: بدون تنظیم کلید → مجاز (حالت توسعه)", ws_key_ok("", None) and ws_key_ok(None, None))
    check("ws: با کلید تنظیم‌شده، بدون ارائه → رد", not ws_key_ok("secret", None) and not ws_key_ok("secret", "wrong") and ws_key_ok("secret", "secret"))
    limits = engine_limits({"rate_limit": 10_000, "max_workers": 1000, "crawl": {"max_depth": 99, "max_urls": 5000}}, {"max_crawl_urls": 5000}, allow_active_checks=True)
    check("limits: سقف سخت rate/workers/depth/urls", limits["rate_limit"] == HARD_MAX_RATE_LIMIT and limits["max_concurrency"] == 50 and limits["crawl"]["max_depth"] == 10 and limits["crawl"]["max_urls"] == 200, str(limits))
    check("git: ref معتبر قبول و تزریق رد می‌شود", valid_base("main") and valid_base("release/1.2") and not valid_base("--output=/x") and not valid_base("a;rm -rf") and not valid_base("..") and not valid_base(""))


def test_cohesion() -> None:
    settings = get_settings()
    pyproject = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    main_py = open(os.path.join(BACKEND_DIR, "main.py"), encoding="utf-8").read()
    check("نسخه: config == pyproject", f'version = "{settings.app_version}"' in pyproject, settings.app_version)
    check("نسخه: main.py از settings می‌خواند", 'version=settings.app_version' in main_py and "0.2.0" not in main_py)
    env = open(os.path.join(ROOT, ".env.example"), encoding="utf-8").read()
    check("env.example: کلیدهای امنیتی مستند شده‌اند", all(k in env for k in ("API_KEY=", "SECRET_KEY=", "CORS_ORIGINS=", "OLLAMA_URL=")))
    check("pyproject: alembic در وابستگی‌ها", "alembic" in pyproject)
    ci = open(os.path.join(ROOT, ".github/workflows/tests.yml"), encoding="utf-8").read()
    check("CI: همه‌ی تست‌های آفلاین + e2e با PostgreSQL", 'discover -s tests -p "test_*.py"' in ci and "e2e_smoke.py" in ci and "pgserver" in ci)
    warnings = settings.security_warnings()
    check("هشدار امنیتی: پیش‌فرض‌ها گزارش می‌شوند بدون افشای مقدار", isinstance(warnings, list) and not any("shadowscan123" in w for w in warnings), str(warnings))
    html = open(os.path.join(BACKEND_DIR, "static/dashboard/index.html"), encoding="utf-8").read()
    check("داشبورد: برچسب نسخه به‌روز و بدون «فاز ۵»", "نسخه‌ی" in html and "فاز ۵" not in html)


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_paths, test_ws_and_limits, test_cohesion):
        try:
            fn()
        except Exception:
            RESULTS.append((fn.__name__, False, traceback.format_exc(limit=2)))
            print(traceback.format_exc(limit=2))
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    return 1 if failed else 0


import unittest  # noqa: E402


class SecurityReviewTests(unittest.TestCase):
    def test_security_review(self) -> None:
        self.assertEqual(run_all(), 0)


if __name__ == "__main__":
    sys.exit(run_all())
