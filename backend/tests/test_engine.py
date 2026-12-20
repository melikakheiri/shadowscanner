"""
تست‌های آفلاین انجین — بدون شبکه، بدون دیتابیس، بدون هیچ API یا سرویس بیرونی.

اجرا (از پوشه backend) — هر دو روش کار می‌کند:
    python tests/test_engine.py
    python -m unittest discover -s tests -p "test_engine.py" -v

هیچ وابستگی بیرونی لازم نیست (نه pip install، نه دیتابیس، نه اینترنت)؛
فقط کتابخانه استاندارد پایتون.

اگر همه تست‌ها سبز شدند، انجین قاعده‌ای فاز ۱ و ۲ سالم است.
"""

from __future__ import annotations

import asyncio
import html
import os
import sys
from types import SimpleNamespace
from urllib.parse import unquote

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from analyzers.base import Confidence, ScanContext, Severity  # noqa: E402
from analyzers.content_discovery import ContentDiscoveryAnalyzer  # noqa: E402
from analyzers.http_methods import HttpMethodsAnalyzer  # noqa: E402
from analyzers.info_disclosure import SensitiveFileExposureAnalyzer  # noqa: E402
from analyzers.open_redirect import OpenRedirectAnalyzer  # noqa: E402
from analyzers.sqli import SqlInjectionAnalyzer  # noqa: E402
from analyzers.xss import ReflectedXssAnalyzer  # noqa: E402
from core.engagement import (  # noqa: E402
    MARKER_HEADER,
    AuthorizationError,
    merge_marker_headers,
    require_authorization,
)
from core.finding_factory import make_finding  # noqa: E402
from core.poc_templates import POC_DISCLAIMER, render_poc  # noqa: E402
from core.severity_rubric import get_rubric, severity_rank  # noqa: E402

TARGET = "http://target.test/"
RESULTS: list[tuple[str, bool, str]] = []


# ── ابزارهای تست ──────────────────────────────
class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class ScopeViolation(ValueError):
    """معادل خطای ScopeGuard در کلاینت واقعی."""


class FakeSession:
    """جایگزین ScopedHTTPClient: هیچ درخواست شبکه‌ای ارسال نمی‌کند."""

    def __init__(self, handler, profile=None):
        self.handler = handler
        self.profile = profile or SimpleNamespace(name="lab-active", allow_active_checks=True)
        self.calls: list[tuple[str, str]] = []

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url))
        return self.handler("GET", url)

    async def request(self, method, url, **kwargs):
        self.calls.append((method.upper(), url))
        return self.handler(method.upper(), url)


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    mark = "✔" if condition else "✘"
    line = f"{mark} {name}"
    if not condition and detail:
        line += f"  — {detail}"
    print(line)


def ctx(target: str = TARGET, **kwargs) -> ScanContext:
    return ScanContext(target_url=target, base_url=target, **kwargs)


# ── تست‌ها ────────────────────────────────────
def test_rubric() -> None:
    check("روبریك: SQLi بحرانی است", get_rubric("sqli").severity == Severity.CRITICAL)
    check("روبریك: XSS بالا است", get_rubric("xss").severity == Severity.HIGH)
    check("روبریك: Open Redirect متوسط", get_rubric("open_redirect").severity == Severity.MEDIUM)
    check("روبریك: CWE پیش‌فرض از دسته", get_rubric("sqli").cwe_id == "CWE-89")
    unknown = get_rubric("made-up-category", "CWE-79")
    check("روبریك: دسته ناشناس از CWE شدت می‌گیرد", unknown.severity == Severity.HIGH)
    check("روبریك: رتبه شدت", severity_rank(Severity.CRITICAL) == 0)

    poc = render_poc("CWE-89", TARGET, "id", "'")
    check("قالب PoC متغیرها را پر می‌کند", "target.test" in poc and "id" in poc)
    check("قالب PoC هشدار مجوز دارد", POC_DISCLAIMER[:20] in poc)

    finding = make_finding(
        title="نمونه",
        category="sqli",
        location=TARGET,
        target=TARGET,
        description="توضیح",
        parameter="id",
    )
    check("کارخانه: شدت از روبریك", finding.severity == Severity.CRITICAL)
    check("کارخانه: CWE پر شد", finding.cwe_id == "CWE-89")
    check(
        "کارخانه: PoC ضمیمه شد و اجرا نشده",
        any(
            e.ev_type == "poc" and e.extra_data.get("executed") is False
            for e in finding.evidence
        ),
    )


async def test_info_disclosure() -> None:
    env_body = (
        "APP_KEY=base64:AbCdEf\n"
        "DB_PASSWORD=super-secret-password\n"
        "SECRET_KEY=xyz123\n"
        "DATABASE_URL=postgres://user:pass@db:5432/app\n"
    )

    def handler(method, url):
        if url.endswith("/.env"):
            return FakeResponse(200, env_body)
        return FakeResponse(404, "not found")

    session = FakeSession(handler)
    findings = await SensitiveFileExposureAnalyzer().analyze(TARGET, ctx(), session)
    check("افشای .env شناسایی شد", len(findings) == 1, f"count={len(findings)}")

    if findings:
        finding = findings[0]
        check("شدت افشای فایل بالا است", finding.severity == Severity.HIGH)
        check("CWE افشای فایل", finding.cwe_id == "CWE-538")
        check("اطمینان بالا", finding.confidence == Confidence.CERTAIN)
        check(
            "مقدار سکرت در شواهد ذخیره نشد",
            all("super-secret-password" not in (e.response_data or "") for e in finding.evidence),
        )
        check("PoC ضمیمه شد", any(e.ev_type == "poc" for e in finding.evidence))

    # soft-404: اپ برای هر مسیری همان صفحه را برمی‌گرداند ⇒ نباید یافته بسازد
    def soft_404(method, url):
        return FakeResponse(200, "<html><body><div id='app'>SPA</div></body></html>")

    soft = await SensitiveFileExposureAnalyzer().analyze(TARGET, ctx(), FakeSession(soft_404))
    check("soft-404 باعث یافته کاذب نمی‌شود", len(soft) == 0, f"count={len(soft)}")


async def test_http_methods() -> None:
    def handler(method, url):
        if method == "OPTIONS":
            return FakeResponse(200, "", {"Allow": "GET, POST, TRACE"})
        if method == "TRACE":
            return FakeResponse(200, "TRACE / HTTP/1.1\r\nHost: target.test\r\n\r\n")
        return FakeResponse(404)

    session = FakeSession(handler)
    findings = await HttpMethodsAnalyzer().analyze(TARGET, ctx(), session)
    trace = [f for f in findings if "TRACE" in f.title]
    check("فعال بودن TRACE شناسایی شد", len(trace) == 1, f"count={len(trace)}")

    if trace:
        check("TRACE: شدت متوسط", trace[0].severity == Severity.MEDIUM)
        check("TRACE: با درخواست تأیید شد", trace[0].confidence == Confidence.CERTAIN)
        check("TRACE: CWE-693", trace[0].cwe_id == "CWE-693")

    def risky(method, url):
        if method == "OPTIONS":
            return FakeResponse(200, "", {"Allow": "GET, POST, PUT, DELETE"})
        return FakeResponse(404)

    findings = await HttpMethodsAnalyzer().analyze(TARGET, ctx(), FakeSession(risky))
    check(
        "متدهای تغییر‌دهنده شناسایی شد",
        any("متدهای HTTP" in f.title for f in findings),
        f"count={len(findings)}",
    )


async def test_sqli() -> None:
    api_url = "http://target.test/api?search=1"

    def handler(method, url):
        decoded = unquote(url)
        if "search='" in decoded:
            return FakeResponse(
                200,
                "You have an error in your SQL syntax; check the manual "
                "that corresponds to your MySQL server version",
            )
        return FakeResponse(200, "results: 12 items found")

    session = FakeSession(handler)
    context = ctx(discovered_params={api_url: ["search"]})
    findings = await SqlInjectionAnalyzer().analyze(TARGET, context, session)
    check("SQLi با خطای دیتابیس شناسایی شد", len(findings) == 1, f"count={len(findings)}")

    if findings:
        finding = findings[0]
        check("SQLi: شدت بحرانی", finding.severity == Severity.CRITICAL)
        check("SQLi: پارامتر درست", finding.parameter == "search")
        check("SQLi: CWE-89", finding.cwe_id == "CWE-89")
        check("SQLi: PoC ضمیمه شد", any(e.ev_type == "poc" for e in finding.evidence))

    # بدون پارامتر کشف‌شده اجرا نمی‌شود
    analyzer = SqlInjectionAnalyzer()
    check("SQLi بدون پارامتر اجرا نمی‌شود", await analyzer.should_run(ctx()) is False)

    # پروفایل safe اجازه تست فعال نمی‌دهد ⇒ هیچ درخواستی ارسال نشود
    safe_session = FakeSession(
        handler, profile=SimpleNamespace(name="safe", allow_active_checks=False)
    )
    findings = await SqlInjectionAnalyzer().analyze(
        TARGET, ctx(discovered_params={api_url: ["search"]}), safe_session
    )
    check(
        "پروفایل safe تست فعال نمی‌فرستد",
        findings == [] and safe_session.calls == [],
        f"calls={len(safe_session.calls)}",
    )


async def test_xss() -> None:
    api_url = "http://target.test/search?q=1"

    def raw_reflection(method, url):
        value = unquote(url).split("q=")[-1]
        return FakeResponse(200, f"<html><body>Results for: {value}</body></html>")

    findings = await ReflectedXssAnalyzer().analyze(
        TARGET, ctx(discovered_params={api_url: ["q"]}), FakeSession(raw_reflection)
    )
    check("XSS بازتابی شناسایی شد", len(findings) == 1, f"count={len(findings)}")

    if findings:
        finding = findings[0]
        check("XSS: شدت بالا", finding.severity == Severity.HIGH)
        check("XSS: CWE-79", finding.cwe_id == "CWE-79")
        check("XSS: پارامتر درست", finding.parameter == "q")

    def escaped_reflection(method, url):
        value = unquote(url).split("q=")[-1]
        return FakeResponse(200, f"<html><body>Results for: {html.escape(value)}</body></html>")

    findings = await ReflectedXssAnalyzer().analyze(
        TARGET, ctx(discovered_params={api_url: ["q"]}), FakeSession(escaped_reflection)
    )
    check("بازتاب کدگذاری‌شده یافته نمی‌سازد", len(findings) == 0, f"count={len(findings)}")


async def test_open_redirect() -> None:
    login_url = "http://target.test/login?next=/home"

    def out_of_scope(method, url):
        if "example.invalid" in unquote(url):
            raise ScopeViolation("Host out of scope: example.invalid")
        return FakeResponse(200, "login page")

    findings = await OpenRedirectAnalyzer().analyze(
        TARGET, ctx(discovered_params={login_url: ["next"]}), FakeSession(out_of_scope)
    )
    check("Open Redirect (خروج از Scope) شناسایی شد", len(findings) == 1, f"count={len(findings)}")

    if findings:
        check("Open Redirect: شدت متوسط", findings[0].severity == Severity.MEDIUM)
        check("Open Redirect: CWE-601", findings[0].cwe_id == "CWE-601")
        check("Open Redirect: اطمینان قطعی", findings[0].confidence == Confidence.CERTAIN)

    def location_header(method, url):
        if "example.invalid" in unquote(url):
            return FakeResponse(302, "", {"Location": "https://example.invalid/poc"})
        return FakeResponse(200, "login page")

    findings = await OpenRedirectAnalyzer().analyze(
        TARGET, ctx(discovered_params={login_url: ["next"]}), FakeSession(location_header)
    )
    check("Open Redirect با هدر Location شناسایی شد", len(findings) == 1, f"count={len(findings)}")

    analyzer = OpenRedirectAnalyzer()
    check(
        "بدون پارامتر مقصد اجرا نمی‌شود",
        await analyzer.should_run(ctx(discovered_params={"http://target.test/a?id=1": ["id"]}))
        is False,
    )


async def test_content_discovery() -> None:
    page = """
    <html><body>
      <a href="/page?id=7&lang=fa">page</a>
      <a href="https://evil.example/away">external</a>
      <script src="/static/app.js"></script>
      <form method="post" action="/login"><input name="username"><input name="password"></form>
    </body></html>
    """

    session = FakeSession(lambda method, url: FakeResponse(200, page))
    context = ctx()
    findings = await ContentDiscoveryAnalyzer().analyze(TARGET, context, session)

    check("کشف محتوا یافته نمی‌سازد", findings == [])
    check(
        "لینک‌های داخلی کشف شدند",
        "http://target.test/page?id=7&lang=fa" in context.discovered_urls,
    )
    check(
        "لینک‌های بیرونی نادیده گرفته شدند",
        all("evil.example" not in u for u in context.discovered_urls),
    )
    check(
        "پارامترهای لینک استخراج شدند",
        context.discovered_params.get("http://target.test/page?id=7&lang=fa") == ["id", "lang"],
    )
    check("فرم کشف شد", len(context.discovered_forms) == 1)
    check(
        "پارامترهای فرم GET ثبت شد",
        isinstance(context.discovered_params, dict),
    )


def test_engagement() -> None:
    try:
        require_authorization(authorized_by="مدیر", confirmed=False, target=TARGET)
        ok = False
    except AuthorizationError:
        ok = True
    check("بدون تأیید مجوز خطا می‌دهد", ok)

    try:
        require_authorization(authorized_by="  ", confirmed=True, target=TARGET)
        ok = False
    except AuthorizationError:
        ok = True
    check("بدون نام تأییدکننده خطا می‌دهد", ok)

    engagement = require_authorization(
        authorized_by="مدیر سیستم", confirmed=True, target=TARGET
    )
    check("شناسه engagement ساخته شد", engagement.id.startswith("shs-"))
    check("مجوز ثبت شد", engagement.confirmed is True)

    merged = merge_marker_headers(
        {MARKER_HEADER: "spoofed", "X-Other": "1"}, engagement.id
    )
    check("هدر نشانگر مقدار جعلی را بازنویسی می‌کند", merged[MARKER_HEADER] == engagement.id)
    check("هدرهای دیگر حفظ می‌شوند", merged.get("X-Other") == "1")


async def run_all() -> int:
    """
    همه تست‌ها را اجرا می‌کند و کد خروج را برمی‌گرداند (۰ = موفق).
    خروجی چاپ‌شده هم برای اسکریپت و هم برای unittest مفید است.
    """
    RESULTS.clear()

    test_rubric()
    await test_info_disclosure()
    await test_http_methods()
    await test_sqli()
    await test_xss()
    await test_open_redirect()
    await test_content_discovery()
    test_engagement()

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")

    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")

    return 1 if failed else 0


async def main() -> None:
    sys.exit(await run_all())


try:
    import unittest
except ImportError:  # pragma: no cover - پایتون بدون unittest (نادر)
    unittest = None  # type: ignore[assignment]

if unittest is not None:

    class EngineOfflineTests(unittest.TestCase):
        """
        پوشش unittest تا دستور زیر هم کار کند:
            python -m unittest discover -s tests -p "test_engine.py" -v
        """

        def test_offline_engine(self) -> None:
            code = asyncio.run(run_all())
            self.assertEqual(code, 0, "برخی از تست‌های آفلاین ناموفق بودند")


if __name__ == "__main__":
    asyncio.run(main())
