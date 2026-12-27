"""
تست‌های آفلاین «تکمیل فیچرهای ناقص» — بدون شبکه، بدون دیتابیس.

پوشش:
  • core/limits (rate_limit / max_workers / crawl از تنظیمات)
  • لغو واقعی (CancellationFlag، cancel_check در ScopedHTTPClient)
  • ScopedHTTPClient: rate-limit، شمارنده درخواست، تزریق احراز هویت، ریدایرکت خارج از Scope
  • اثر انگشت (fingerprint) و diff
  • احراز هویت هدف (cookie/header/basic/form) و API key
  • گزارش HTML/JSON/CSV/SARIF
  • تست فعال روی فرم‌های POST (sqli/xss)
  • کرال‌کننده (robots/sitemap، عمق، سقف) و Recon (fingerprint هدرها، DNS)
  • LLM محلی اختیاری (Ollama) و CLI

اجرا (از پوشه backend):
    python tests/test_completion.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import traceback
import unittest
from types import SimpleNamespace

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from analyzers.base import ScanContext  # noqa: E402
from analyzers.crawler import (  # noqa: E402
    CrawlerAnalyzer,
    extract_forms,
    extract_links,
    parse_robots_sitemaps,
    parse_sitemap,
)
from analyzers.recon import ReconAnalyzer, fingerprint, resolve_dns  # noqa: E402
from analyzers.sqli import SqlInjectionAnalyzer  # noqa: E402
from analyzers.xss import ReflectedXssAnalyzer  # noqa: E402
from core.api_auth import ApiKeyMiddleware, check_api_key, extract_key, is_public_path  # noqa: E402
from core.auth_flow import AuthFlowError, apply_auth, config_to_flow, login, validate_auth_config  # noqa: E402
from core.cancellation import (  # noqa: E402
    CancellationFlag,
    ScanCancelled,
    evaluate_cancel_check,
    register_flag,
    request_cancel,
)
from core.fingerprint import (  # noqa: E402
    compute_fingerprint,
    diff_fingerprints,
    merge_scan_ids,
    normalize_location,
)
from core.limits import LimitError, engine_limits  # noqa: E402
from core.llm import ask_ollama, build_explain_prompt, redact_secrets  # noqa: E402
from core.orchestrator import SCAN_TYPE_PHASES, phases_for  # noqa: E402
from core.probe_utils import describe_request, iter_targets  # noqa: E402
from core.reports import render_csv, render_html, render_json, render_sarif, report_summary  # noqa: E402
from core.scan_policy import ScopeGuard, ScopeViolation, get_scan_profile  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


def section(fn):
    try:
        fn()
    except Exception:
        RESULTS.append((fn.__name__, False, traceback.format_exc(limit=2)))
        print(f"✘ {fn.__name__} raised\n{traceback.format_exc(limit=2)}")


TARGET = "http://target.test/"


class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class FakeSession:
    """session ساختگی با get()/request() و پروفایل lab-active."""

    def __init__(self, handler, scan_config: dict | None = None, allow_active: bool = True):
        self.handler = handler
        self.calls: list[tuple] = []
        self.profile = SimpleNamespace(name="lab-active" if allow_active else "safe", allow_active_checks=allow_active)
        self.scan_config = scan_config or {}

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return self.handler("GET", url, kwargs)

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, kwargs)


def ctx(**kwargs) -> ScanContext:
    return ScanContext(target_url=TARGET, base_url=TARGET, **kwargs)


# ──────────────────────────────────────────────
def test_limits() -> None:
    limits = engine_limits(None, None)
    check("limits: مقادیر پیش‌فرض", limits["rate_limit"] == 10 and limits["max_concurrency"] == 5 and limits["crawl"]["max_depth"] == 2)

    limits = engine_limits({"rate_limit": 2, "max_workers": 3, "crawl": {"max_depth": 4}}, {"rate_limit": 99})
    check("limits: config بر settings اولویت دارد", limits["rate_limit"] == 2 and limits["max_concurrency"] == 3 and limits["crawl"]["max_depth"] == 4)

    limits = engine_limits({}, {"rate_limit": 7, "max_workers": 2, "max_crawl_depth": 3})
    check("limits: از settings خوانده می‌شود", limits["rate_limit"] == 7 and limits["max_concurrency"] == 2 and limits["crawl"]["max_depth"] == 3)

    passive = engine_limits({}, {"max_crawl_urls": 50}, allow_active_checks=False)
    check("limits: پروفایل پسیو سقف کوچکتر کرال دارد", passive["crawl"]["max_urls"] == 10)

    try:
        engine_limits({"rate_limit": -1})
        check("limits: مقدار منفی رد می‌شود", False)
    except LimitError:
        check("limits: مقدار منفی رد می‌شود", True)


def test_cancellation() -> None:
    flag = CancellationFlag()
    check("cancel: پرچم در ابتدا لغو نشده", not flag.cancelled)
    flag.cancel()
    check("cancel: پرچم لغو می‌شود", flag.cancelled)

    async def run():
        try:
            await flag.check()
            return False
        except ScanCancelled:
            return True

    check("cancel: check() خطای ScanCancelled می‌دهد", asyncio.run(run()))
    check("cancel: evaluate با تابع sync", asyncio.run(evaluate_cancel_check(lambda: True)))
    check("cancel: evaluate با تابع async", asyncio.run(evaluate_cancel_check(lambda: _async_true())))
    check("cancel: evaluate با None", not asyncio.run(evaluate_cancel_check(None)))

    register_flag("s1", flag)
    check("cancel: request_cancel پرچم همین پروسه را لغو می‌کند", request_cancel("s1"))
    check("cancel: request_cancel برای اسکن ناشناخته False", not request_cancel("nope"))


async def _async_true():
    return True


def test_phases_for_scan_type() -> None:
    check("scan_type: full هر سه فاز", phases_for("full") == ["discovery", "analysis", "vuln_testing"])
    check("scan_type: passive بدون تست فعال", phases_for("passive") == ["discovery", "analysis"])
    check("scan_type: quick فقط analysis", phases_for("quick") == ["analysis"])
    check("scan_type: نامشخص → full", phases_for("weird") == SCAN_TYPE_PHASES["full"])
    check("scan_type: source فاز وب ندارد", phases_for("source") == [])


def test_fingerprint() -> None:
    a = compute_fingerprint(target_url="http://t.test/", category="sqli", cwe_id="CWE-89", location="http://t.test/search?q=1", parameter="q", http_method="GET")
    b = compute_fingerprint(target_url="http://T.TEST", category="SQLI", cwe_id="cwe-89", location="http://t.test/search/?z=2&q=3", parameter="Q", http_method="get")
    c = compute_fingerprint(target_url="http://t.test/", category="sqli", cwe_id="CWE-89", location="http://t.test/other", parameter="q", http_method="GET")
    check("fingerprint: پایدار در برابر تفاوت‌های بی‌اهمیت", a == b and len(a) == 16, f"{a} {b}")
    check("fingerprint: محل متفاوت → اثر متفاوت", a != c)
    check("fingerprint: نرمال‌سازی path:line", normalize_location("/root/backend/app/x/y.py:12") == "backend/app/x/y.py:12")
    check("fingerprint: نرمال‌سازی URL", normalize_location("http://A.test/p/?x=1#f") == "a.test/p")
    check("fingerprint: سقف seen_in_scans", len(merge_scan_ids([str(i) for i in range(200)], "new")) == 100)
    d = diff_fingerprints(["1", "2", "3"], ["2", "3", "4"])
    check("fingerprint: diff جدید/تکراری/برطرف‌شده", d["new"] == 1 and d["recurring"] == 2 and d["resolved"] == 1, str(d))
    check("fingerprint: diff بدون اسکن قبلی", diff_fingerprints(["1"], [])["new"] == 1)


def test_auth_flow() -> None:
    cfg = validate_auth_config("cookie", {"cookies": {"session": "abc"}})
    check("auth: cookie معتبر", cfg["auth_type"] == "cookie" and cfg["cookies"] == {"session": "abc"})

    cfg = validate_auth_config("FORM", {"login_url": "http://t.test/login", "username": "u", "password": "p"})
    check("auth: form فیلدهای پیش‌فرض می‌گیرد", cfg["form_fields"] == {"username_field": "username", "password_field": "password"})

    for bad in (("nope", {}), ("basic", {"username": "u"}), ("form", {"login_url": "x"})):
        try:
            validate_auth_config(*bad)
            check(f"auth: رد پیکربندی نامعتبر {bad[0]}", False)
        except AuthFlowError:
            check(f"auth: رد پیکربندی نامعتبر {bad[0]}", True)

    check("auth: apply_auth خالی", apply_auth(None) == ({}, {}))

    class CookieClient:
        def __init__(self):
            self.cookies = {}
            self.sent = None

        async def request(self, method, url, **kwargs):
            self.sent = (method, url, kwargs)
            self.cookies = {"session": "zzz"}
            return FakeResponse(302, "")

        async def get(self, url, **kw):
            return await self.request("GET", url, **kw)

    client = CookieClient()
    state = asyncio.run(login(client, config_to_flow({"auth_type": "form", "login_url": "http://t.test/login", "username": "u", "password": "p"})))
    check("auth: form-login کوکی نشست را می‌گیرد", state["cookies"].get("session") == "zzz")
    check("auth: form-login بدنه‌ی درست می‌فرستد", client.sent[2]["data"] == {"username": "u", "password": "p"})

    state = asyncio.run(login(None, config_to_flow({"auth_type": "basic", "username": "u", "password": "p"})))
    check("auth: basic هدر Authorization می‌سازد", state["headers"]["Authorization"].startswith("Basic "))

    state = asyncio.run(login(None, config_to_flow({"auth_type": "header", "headers": {"Authorization": "Bearer x"}})))
    check("auth: header دولوپ می‌شود", state["headers"] == {"Authorization": "Bearer x"})

    class FailingClient:
        async def request(self, *a, **k):
            return FakeResponse(401, "")

        async def get(self, *a, **k):
            return FakeResponse(401, "")

    try:
        asyncio.run(login(FailingClient(), config_to_flow({"auth_type": "form", "login_url": "http://t.test/login", "username": "u", "password": "p"})))
        check("auth: لاگین ناموفق خطا می‌دهد", False)
    except AuthFlowError:
        check("auth: لاگین ناموفق خطا می‌دهد", True)


def test_api_auth() -> None:
    check("api_key: خالی = حالت توسعه", check_api_key("", None) and check_api_key(None, "x"))
    check("api_key: کلید درست", check_api_key("secret", "secret"))
    check("api_key: کلید غلط", not check_api_key("secret", "nope") and not check_api_key("secret", None))
    check("api_key: استخراج از هدرها", extract_key([("x-api-key", "abc")]) == "abc" and extract_key([("Authorization", "Bearer xyz")]) == "xyz")
    check("api_key: مسیرهای عمومی", is_public_path("/api/health") and is_public_path("/dashboard/") and is_public_path("/") and not is_public_path("/api/scans/"))

    calls = []

    async def app(scope, receive, send):
        calls.append(scope["path"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def collect(scope, headers, key="secret"):
        sent = []

        async def send(message):
            sent.append(message)

        scope = {**scope, "headers": headers}
        await ApiKeyMiddleware(app, key)(scope, None, send)
        return sent

    scope = {"type": "http", "path": "/api/scans/", "client": ("1.2.3.4", 1)}
    sent = asyncio.run(collect(scope, []))
    check("api_key: middleware بدون کلید 401 می‌دهد", sent[0]["status"] == 401 and not calls)
    sent = asyncio.run(collect(scope, [(b"x-api-key", b"secret")]))
    check("api_key: middleware با کلید درست عبور می‌دهد", sent[0]["status"] == 200 and calls == ["/api/scans/"])
    asyncio.run(collect({**scope, "path": "/api/health"}, []))
    check("api_key: مسیر عمومی بدون کلید عبور می‌کند", calls[-1] == "/api/health")
    asyncio.run(collect({**scope, "path": "/api/targets/"}, [], key=""))
    check("api_key: بدون تنظیم API_KEY همه عبور می‌کنند", calls[-1] == "/api/targets/")


def test_reports() -> None:
    findings = [
        {"id": "1", "severity": "high", "category": "sqli", "cwe_id": "CWE-89", "title": "<script>alert(1)</script>", "location": "/root/backend/app/db.py:10", "description": "d", "risk_score": 80, "evidences": [{"type": "code", "title": "line", "response_data": "cursor.execute('...' + q)"}], "remediation": "=SUM(1,2)", "impact": "i"},
        {"id": "2", "severity": "info", "category": "headers", "cwe_id": None, "title": "missing header", "location": "http://t.test/", "description": "d", "risk_score": 10},
    ]
    scan = {"id": "11111111-2222-3333-4444-555555555555", "target_id": "t", "scan_type": "source", "status": "completed", "config": {"path": "/root/backend"}}

    summary = report_summary(scan, findings)
    check("report: خلاصه شدت", summary["by_severity"] == {"high": 1, "info": 1} and summary["total"] == 2)

    data = json.loads(render_json(scan, findings))
    check("report: JSON معتبر و مرتب‌شده", data["findings"][0]["severity"] == "high" and data["tool"]["name"] == "ShadowScanner")

    csv_text = render_csv(findings)
    check("report: CSV با BOM و فرمول‌گیری", csv_text.startswith("\ufeff") and "'=SUM(1,2)" in csv_text)

    html_text = render_html(scan, findings)
    check("report: HTML مقادیر را escape می‌کند", "<script>alert(1)</script>" not in html_text and "&lt;script&gt;" in html_text)
    check("report: HTML فارسی و RTL", 'dir="rtl"' in html_text and "lang=\"fa\"" in html_text)

    sarif = render_sarif(scan, findings, root="/root/backend")
    run = sarif["runs"][0]
    first = run["results"][0]
    check("report: SARIF نسخه 2.1.0", sarif["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "ShadowScanner")
    check("report: SARIF محل و خط", first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/db.py" and first["locations"][0]["physicalLocation"]["region"]["startLine"] == 10, json.dumps(first["locations"]))
    check("report: SARIF ruleId و level", first["ruleId"] == "CWE-89" and first["level"] == "error")
    check("report: SARIF قواعد یکتا", {r["id"] for r in run["tool"]["driver"]["rules"]} == {"CWE-89", "headers"})


def test_post_forms_in_active_checks() -> None:
    context = ctx(
        discovered_forms=[{"url": "http://target.test/contact", "method": "POST", "params": ["message", "body"]}],
    )
    targets = iter_targets(context)
    check("post: فرم POST در اهداف تست است", len(targets) == 2 and targets[0]["method"] == "POST" and targets[0]["param"] == "message")
    check("post: فرم بدون روش POST نادیده گرفته می‌شود", iter_targets(ctx(discovered_forms=[{"url": "x", "method": "GET", "params": ["a"]}])) == [])

    seen = []

    def handler(method, url, kwargs):
        data = kwargs.get("data") or {}
        seen.append((method, url, data.get("message")))
        if method == "POST" and "'" in str(data.get("message", "")):
            return FakeResponse(200, "You have an error in your SQL syntax")
        if method == "POST":
            return FakeResponse(200, f"<html>Results for: {data.get('message')}</html>")
        return FakeResponse(404)

    session = FakeSession(handler)
    findings = asyncio.run(SqlInjectionAnalyzer().analyze(TARGET, context, session))
    check("sqli: should_run با فرم POST", asyncio.run(SqlInjectionAnalyzer().should_run(context)))
    check("sqli: تزریق در فرم POST کشف می‌شود", len(findings) == 1 and findings[0].http_method == "POST" and findings[0].parameter == "message", f"{len(findings)} {seen}")
    check("sqli: شواهد درخواست POST را نشان می‌دهد", findings and "POST http://target.test/contact" in findings[0].evidence[0].request_data)

    safe = FakeSession(handler, allow_active=False)
    check("sqli: پروفایل safe با فرم POST هم درخواست نمی‌فرستد", asyncio.run(SqlInjectionAnalyzer().analyze(TARGET, context, safe)) == [] and safe.calls == [])

    xss = asyncio.run(ReflectedXssAnalyzer().analyze(TARGET, context, FakeSession(handler)))
    check("xss: بازتاب در فرم POST کشف می‌شود", len(xss) == 1 and xss[0].http_method == "POST", f"{len(xss)}")

    check("post: describe_request برای POST", describe_request(targets[0], "'").startswith("POST http://target.test/contact"))


def test_crawler() -> None:
    links = extract_links("http://target.test/page", '<a href="/a">a</a><a href="sub">s</a><a href="https://other.test/x">o</a><a href="mailto:a@b">m</a><a href="#f">f</a><img src="/img.png">')
    check("crawler: فقط لینک‌های همان میزبان", links == ["http://target.test/a", "http://target.test/sub", "http://target.test/img.png"], str(links))
    forms = extract_forms("http://target.test/", "<form method='post' action='/x'><input name='a'><textarea name='b'></textarea></form><form><input name='c'></form>")
    check("crawler: استخراج فرم‌ها", forms[0]["method"] == "POST" and forms[0]["params"] == ["a", "b"] and forms[1]["method"] == "GET")
    check("crawler: robots sitemap", parse_robots_sitemaps("Sitemap: http://t.test/s.xml\n") == ["http://t.test/s.xml"])
    check("crawler: sitemap loc", parse_sitemap("<loc>http://t.test/a</loc>") == ["http://t.test/a"])

    pages = {
        "/": '<a href="/a">a</a><a href="/b">b</a><a href="https://other.test/x">ext</a>',
        "/a": '<a href="/a/p?x=1">p</a><form method="post" action="/a/submit"><input name="msg"></form>',
        "/a/p": "deep",
        "/b": '<a href="/b/c">c</a>',
        "/b/c": "deeper",
        "/robots.txt": "User-agent: *\nSitemap: http://target.test/sitemap.xml",
        "/sitemap.xml": "<urlset><loc>http://target.test/from-sitemap</loc></urlset>",
    }

    def handler(method, url, kwargs):
        from urllib.parse import urlsplit

        return FakeResponse(200, pages.get(urlsplit(url).path, ""))

    session = FakeSession(handler, {"crawl": {"max_depth": 2, "max_urls": 20}})
    context = ctx()
    asyncio.run(CrawlerAnalyzer().analyze(TARGET, context, session))
    from urllib.parse import urlsplit as _u
    fetched = {_u(u).path for _, u, _ in session.calls}
    check("crawler: عمق ۲ پیمایش می‌شود", {"/", "/a", "/b", "/a/p", "/b/c"} <= fetched, str(fetched))
    check("crawler: sitemap به منابع اضافه می‌شود", "http://target.test/from-sitemap" in context.discovered_urls)
    check("crawler: پارامترهای کشف‌شده", any(p == ["x"] for p in context.discovered_params.values()), str(context.discovered_params))
    check("crawler: فرم POST کشف می‌شود", any(f["method"] == "POST" for f in context.discovered_forms))
    check("crawler: هرگز میزبان بیرونی درخواست نمی‌گیرد", not any("other.test" in u for _, u, _ in session.calls))

    shallow = FakeSession(handler, {"crawl": {"max_depth": 1, "max_urls": 20}})
    asyncio.run(CrawlerAnalyzer().analyze(TARGET, ctx(), shallow))
    fetched1 = {_u(u).path for _, u, _ in shallow.calls}
    check("crawler: عمق ۱ لایه‌ی دوم را نمی‌خواند", "/b/c" not in fetched1 and "/b" in fetched1, str(fetched1))
    check("crawler: action فرم‌ها مثل لینک پیمایش نمی‌شود", "/a/submit" not in fetched, str(fetched))

    off = FakeSession(handler, {"crawl": {"enabled": False}})
    check("crawler: قابل خاموش‌کردن", asyncio.run(CrawlerAnalyzer().analyze(TARGET, ctx(), off)) == [] and off.calls == [])


def test_recon() -> None:
    profile = fingerprint({"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.2", "cf-ray": "abc", "Content-Type": "text/html"}, "wp-content")
    names = [t["name"] for t in profile["technologies"]]
    check("recon: فناوری از هدر و بدنه", {"Nginx", "PHP", "Cloudflare", "WordPress"} <= set(names), str(names))
    check("recon: WAF شناسایی می‌شود", profile["waf_detected"] == "Cloudflare")
    check("recon: بدون WAF", fingerprint({"server": "Apache/2.4"})["waf_detected"] == "")

    class FakeResolver:
        def resolve(self, host, kind, lifetime=2.0):
            if kind == "MX":
                return [SimpleNamespace(exchange="mail.example.com.")]
            if kind == "TXT":
                return [SimpleNamespace(to_text=lambda: "v=spf1 -all")]
            raise Exception("no answer")

    records = resolve_dns("example.test", resolver=FakeResolver())
    check("recon: MX از resolver", records["MX"] == ["mail.example.com."], str(records))
    check("recon: بدون resolver خطا نمی‌دهد", resolve_dns("example.invalid")["A"] == [])

    def handler(method, url, kwargs):
        return FakeResponse(200, "<html>wp-content</html>", {"server": "nginx", "x-powered-by": "PHP/8", "cf-ray": "abc"})

    context = ctx()
    findings = asyncio.run(ReconAnalyzer().analyze(TARGET, context, FakeSession(handler)))
    check("recon: فیلدهای context پر می‌شوند", context.waf_detected == "Cloudflare" and context.technologies and context.server_info["server"] == "nginx" and isinstance(context.dns_records, dict))
    check("recon: یافته‌های info", len(findings) == 2 and all(f.severity.value == "info" for f in findings))


def test_llm() -> None:
    check("llm: redact سکرت", "sk-123" not in redact_secrets("password=sk-123 token: abc") and "[REDACTED]" in redact_secrets("password=sk-123"))
    prompt = build_explain_prompt("چرا؟", {"findings": [{"id": "abcdef12", "severity": "high", "title": "SQLi", "evidence_summary": "api_key=SECRET123"}]}, [{"role": "user", "content": "token=abc"}])
    check("llm: پرامپت بدون سکرت", "SECRET123" not in prompt and "abc=" not in prompt and "SQLi" in prompt)

    class FakeClient:
        def __init__(self, status, data=None, raise_=False):
            self.status, self.data, self.raise_ = status, data, raise_

        async def post(self, url, json=None):
            if self.raise_:
                raise RuntimeError("boom")
            return SimpleNamespace(status_code=self.status, json=lambda: self.data or {})

    ok = asyncio.run(ask_ollama("q", {}, base_url="http://ollama:11434", model="m", client=FakeClient(200, {"message": {"content": "پاسخ", "model": "m"}})))
    check("llm: پاسخ موفق", ok["ok"] and ok["text"] == "پاسخ")
    check("llm: خطای سرور → ok=False", not asyncio.run(ask_ollama("q", {}, base_url="http://x", model="m", client=FakeClient(500)))["ok"])
    check("llm: خطای شبکه → ok=False", not asyncio.run(ask_ollama("q", {}, base_url="http://x", model="m", client=FakeClient(200, raise_=True)))["ok"])


def test_cli() -> None:
    from cli import ApiError, build_parser, main

    parser = build_parser()
    args = parser.parse_args(["--api-key", "k", "scan", "start", "--target-id", "abc", "--authorized-by", "t", "--watch"])
    check("cli: پارس آرگومان‌ها", args.authorized_by == "t" and args.watch and args.api_key == "k")
    check("cli: start بدون مجوز رد می‌شود", main(["--api", "http://127.0.0.1:9", "scan", "start", "--target-id", "abc"]) == 2)
    check("cli: خطای اتصال → کد 1", main(["--api", "http://127.0.0.1:9", "scan", "types"]) == 1)
    check("cli: ApiError متن دارد", "HTTP 404" in str(ApiError(404, "x")))


def test_wiring() -> None:
    main_py = (os.path.join(BACKEND_DIR, "main.py"))
    with open(main_py, encoding="utf-8") as handle:
        text = handle.read()
    for router in ("auth_configs", "reports", "fingerprints", "engagements", "ws_router"):
        check(f"wiring: main.py روت {router} را ثبت می‌کند", router in text)
    check("wiring: API key middleware", "ApiKeyMiddleware" in text)
    check("wiring: CORS از تنظیمات", "cors_origin_list" in text)
    compose = open(os.path.join(os.path.dirname(BACKEND_DIR), "docker-compose.yml"), encoding="utf-8").read()
    check("wiring: env_file اختیاری در compose", "required: false" in compose)
    for name in ("README.md", "LICENSE", "pyproject.toml", ".github/workflows/tests.yml", "Makefile"):
        check(f"wiring: {name} وجود دارد", os.path.exists(os.path.join(os.path.dirname(BACKEND_DIR), name)))
    target = open(os.path.join(BACKEND_DIR, "test_target.py"), encoding="utf-8").read()
    check("wiring: هدف آزمایشگاهی مسیرهای آسیب‌پذیر دارد", all(p in target for p in ("/search", "/login", "/api/items", "/contact")))
    requirements = open(os.path.join(BACKEND_DIR, "requirements.txt"), encoding="utf-8").read()
    check("wiring: dnspython و websockets حالا مصرف می‌شوند", "dnspython" in requirements and "websockets" in requirements)


# ──────────────────────────────────────────────
def test_scoped_http() -> None:
    import httpx

    from core.scoped_http import ScopedHTTPClient

    seen = []

    def transport_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/redir":
            return httpx.Response(302, headers={"location": "http://evil.test/x"})
        if request.url.path == "/in":
            return httpx.Response(302, headers={"location": "/final"})
        return httpx.Response(200, text="ok")

    scope = ScopeGuard.from_target("http://target.test/")
    profile = get_scan_profile({"profile": "safe"})

    async def run():
        async with ScopedHTTPClient(scope, profile, transport=httpx.MockTransport(transport_handler)) as client:
            await client.get("http://target.test/a")
            client.set_auth({"headers": {"Authorization": "Bearer tok"}, "cookies": {"sid": "1"}})
            await client.get("http://target.test/b")
            client.cancel_check = lambda: True
            try:
                await client.get("http://target.test/c")
                return "no-raise", client.requests_sent
            except ScanCancelled:
                return "cancelled", client.requests_sent

    outcome, sent = asyncio.run(run())
    check("http: شمارنده درخواست‌ها", sent == 2, str(sent))
    check("http: cancel_check قبل از ارسال لغو می‌کند", outcome == "cancelled" and len(seen) == 2)
    check("http: هدر نشست لاگین تزریق می‌شود", seen[1].headers.get("authorization") == "Bearer tok")
    check("http: هدر نشانگر engagement", seen[1].headers.get("x-shadowscan-engagement") is None)
    check("http: کوکی نشست", seen[1].headers.get("cookie", "").startswith("sid=1"))

    async def redirects():
        async with ScopedHTTPClient(scope, profile, transport=httpx.MockTransport(transport_handler)) as client:
            try:
                await client.get("http://target.test/redir")
                return "no-raise"
            except ScopeViolation:
                return "scope"

    check("http: ریدایرکت خارج از Scope رد می‌شود", asyncio.run(redirects()) == "scope")

    async def internal():
        async with ScopedHTTPClient(scope, profile, transport=httpx.MockTransport(transport_handler)) as client:
            response = await client.get("http://target.test/in")
            return response.status_code, client.requests_sent

    check("http: ریدایرکت داخلی دنبال می‌شود", asyncio.run(internal()) == (200, 2))

    async def limited():
        async with ScopedHTTPClient(scope, profile, transport=httpx.MockTransport(transport_handler), rate_limit=50) as client:
            start = time.perf_counter()
            for _ in range(4):
                await client.get("http://target.test/r")
            return time.perf_counter() - start

    elapsed = asyncio.run(limited())
    check("http: rate-limit فاصله‌ی درخواست‌ها را رعایت می‌کند", elapsed >= 0.045, f"{elapsed:.3f}s")


try:
    import httpx  # noqa: F401

    _HAS_HTTPX = True
except Exception:  # pragma: no cover
    _HAS_HTTPX = False


def run_all() -> int:
    RESULTS.clear()
    for fn in (
        test_limits,
        test_cancellation,
        test_phases_for_scan_type,
        test_fingerprint,
        test_auth_flow,
        test_api_auth,
        test_reports,
        test_post_forms_in_active_checks,
        test_crawler,
        test_recon,
        test_llm,
        test_cli,
        test_wiring,
    ):
        section(fn)
    if _HAS_HTTPX:
        section(test_scoped_http)
    else:
        print("ℹ httpx نصب نیست؛ تست‌های ScopedHTTPClient رد شد")

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")
    return 1 if failed else 0


class CompletionOfflineTests(unittest.TestCase):
    def test_completion_offline(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های تکمیل فیچرها ناموفق بودند")


if __name__ == "__main__":
    import unittest  # noqa: E402

    sys.exit(run_all())
