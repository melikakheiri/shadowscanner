"""تست‌های دور پنجم: SSRF داخلی/متادیتا، رمزهای پیش‌فرض، نشت نسخه‌ی دیتابیس، نشانه‌های DoS، h2c، Stored XSS."""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import traceback
from types import SimpleNamespace
from urllib.parse import unquote

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
    sys.path.insert(0, os.path.join(BACKEND_DIR, "tests"))

from naive_server import start  # noqa: E402

from analyzers.base import ScanContext  # noqa: E402
from analyzers.default_creds import DefaultCredentialsAnalyzer  # noqa: E402
from analyzers.h2c import H2cSmugglingAnalyzer  # noqa: E402
from analyzers.limits_check import LimitsCheckAnalyzer  # noqa: E402
from analyzers.sqli_version import SqlVersionLeakAnalyzer, extract_leak  # noqa: E402
from analyzers.ssrf_internal import SsrfInternalAnalyzer, redact_values  # noqa: E402
from analyzers.xss_stored import StoredXssAnalyzer  # noqa: E402
from core.scan_policy import ScopeGuard, get_scan_profile  # noqa: E402
from core.scoped_http import ScopedHTTPClient  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []
TARGET = "http://target.test/"


def check(name, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code, self.text, self.headers = status_code, text, headers or {}


class FakeSession:
    def __init__(self, handler, allow_active=True):
        self.handler, self.calls = handler, []
        self.profile = SimpleNamespace(name="lab-active" if allow_active else "safe", allow_active_checks=allow_active)
        self.scan_config = {}

    async def get(self, url, **kw):
        self.calls.append(("GET", url, kw))
        return self.handler("GET", url, kw)

    async def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return self.handler(method, url, kw)


def ctx(**kw) -> ScanContext:
    return ScanContext(target_url=TARGET, base_url=TARGET, **kw)


def run(coro):
    return asyncio.run(coro)


def test_ssrf_internal() -> None:
    check("redact: مقدار پاک می‌شود", "[REDACTED]" in redact_values('"ami-id": "ami-0123456789abcdef"') and "ami-0123456789" not in redact_values('"ami-id": "ami-0123456789abcdef"'))

    def handler(method, url, kw):
        q = unquote(url)
        if "169.254.169.254" in q:
            return FakeResponse(200, '{"ami-id": "ami-0123456789abcdef", "instance-id": "i-0abc"}')
        return FakeResponse(200, "ok")

    f = run(SsrfInternalAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/fetch?url=x": ["url"]}), FakeSession(handler)))
    check("ssrf_internal: متادیتای AWS → بحرانی/قطعی", len(f) == 1 and f[0].severity.value == "critical" and f[0].cwe_id == "CWE-918", str([x.title for x in f]))
    check("ssrf_internal: مقدار متادیتا در شواهد نیست", f and "ami-0123456789abcdef" not in f[0].evidence[1].response_data, f[0].evidence[1].response_data if f else "")
    clean = run(SsrfInternalAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/fetch?url=x": ["url"]}), FakeSession(lambda m, u, k: FakeResponse(200, "ok"))))
    check("ssrf_internal: بدون دسترسی داخلی → بدون یافته", clean == [])


def test_default_creds() -> None:
    def handler(method, url, kw):
        data = kw.get("data") or {}
        headers = kw.get("headers") or {}
        if method == "POST":
            if data.get("username") == "admin" and data.get("password") == "admin":
                return FakeResponse(302, "", {"Set-Cookie": "session=ok", "Location": "/home"})
            return FakeResponse(200, "Invalid credentials")
        if "/manager/html" in url:
            if headers.get("Authorization", "").endswith("YWRtaW46YWRtaW4="):
                return FakeResponse(200, "<html>tomcat</html>")
            return FakeResponse(401, "", {"WWW-Authenticate": "Basic"})
        return FakeResponse(200, "ok")

    forms = [{"url": "http://target.test/login", "method": "POST", "params": ["username", "password"]}]
    s = FakeSession(handler)
    f = run(DefaultCredentialsAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_urls=["http://target.test/manager/html"]), s))
    titles = [x.title for x in f]
    check("default_creds: فرم admin/admin", any("admin / admin" in t for t in titles), str(titles))
    check("default_creds: Basic auth روی /manager/html", any("manager/html" in t for t in titles), str(titles))
    check("default_creds: همه بحرانی/قطعی", all(x.severity.value == "critical" and x.cwe_id == "CWE-798" for x in f))
    check("default_creds: رمز در شواهد ستاره‌دار است", all("***" in ev.request_data for x in f for ev in x.evidence if ev.ev_type == "request"))

    def locking(method, url, kw):
        return FakeResponse(423, "Account locked") if method == "POST" else FakeResponse(200, "ok")

    s2 = FakeSession(locking)
    run(DefaultCredentialsAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), s2))
    check("default_creds: توقف با نشانه‌ی قفل", len([c for c in s2.calls if c[0] == "POST"]) == 2, str(len(s2.calls)))


def test_sqli_version() -> None:
    check("leak: user@host", extract_leak("XPATH syntax error: '~root@localhost'") == "root@localhost")
    check("leak: نسخه", extract_leak("ERROR: invalid input syntax for type integer: \"PostgreSQL 15.4\"") == "15.4")

    def handler(method, url, kw):
        if "EXTRACTVALUE" in unquote(url):
            return FakeResponse(200, "XPATH syntax error: '~8.0.32~root@localhost'")
        return FakeResponse(200, "ok")

    f = run(SqlVersionLeakAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/search?q=1": ["q"]}), FakeSession(handler)))
    check("sqli_version: نسخه/کاربر دیتابیس لو رفت", len(f) == 1 and f[0].severity.value == "critical" and f[0].cwe_id == "CWE-89", str([x.title for x in f]))


def test_limits() -> None:
    def handler(method, url, kw):
        return FakeResponse(200, "ok")

    forms = [{"url": "http://target.test/import", "method": "POST", "params": ["xml"]}]
    f = run(LimitsCheckAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_params={"http://target.test/search?q=1": ["q"]}), FakeSession(handler)))
    titles = [x.title for x in f]
    check("limits: ۴ نشانه‌ی نبود محدودیت", len(f) == 4 and any("۱ مگابایتی" in t for t in titles) and any("موجودیت" in t for t in titles), str(titles))

    def strict(method, url, kw):
        content = str(kw.get("content") or "")
        if len(content) > 100_000:
            return FakeResponse(413, "too large")
        if "<!ENTITY" in content:
            return FakeResponse(400, "DTD disallowed")
        return FakeResponse(200, "ok")

    f2 = run(LimitsCheckAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_params={"http://target.test/search?q=1": ["q"]}), FakeSession(strict)))
    check("limits: سرور سخت‌گیرانه → بدون یافته‌ی بدنه/XML", not any("1 مگابایتی" in x.title or "موجودیت" in x.title for x in f2), str([x.title for x in f2]))


def test_h2c() -> None:
    port = 0
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    thread, stop = start(port)
    try:
        async def go():
            async with ScopedHTTPClient(ScopeGuard.from_target(f"http://127.0.0.1:{port}/"), get_scan_profile({"profile": "lab-active"}), rate_limit=None) as client:
                return await H2cSmugglingAnalyzer().analyze(f"http://127.0.0.1:{port}/", ScanContext(target_url=f"http://127.0.0.1:{port}/", base_url=f"http://127.0.0.1:{port}/"), client)
        f = run(go())
        check("h2c: سرور با 101 → بالا/قطعی", len(f) == 1 and f[0].severity.value == "high" and f[0].cwe_id == "CWE-444", str([x.title for x in f]))
    finally:
        stop.set()
        thread.join(timeout=2)


def test_stored_xss() -> None:
    store: dict = {}

    def handler(method, url, kw):
        if method == "POST":
            store.update(kw.get("data") or {})
            return FakeResponse(200, "saved")
        if url.endswith("/comments"):
            return FakeResponse(200, f"<html>{store.get('message', '')}</html>")
        return FakeResponse(200, "<html>home</html>")

    forms = [{"url": "http://target.test/comment", "method": "POST", "params": ["message"]}]
    f = run(StoredXssAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_urls=["http://target.test/comments"]), FakeSession(handler)))
    check("stored xss: نمایش خام → بالا", len(f) == 1 and f[0].severity.value == "high" and f[0].cwe_id == "CWE-79", str([x.title for x in f]))
    check("stored xss: payload بی‌آزار است (فقط <u>)", "<u>" in store.get("message", "") and "<script" not in store.get("message", ""))

    def escaping(method, url, kw):
        if method == "POST":
            store.update(kw.get("data") or {})
            return FakeResponse(200, "saved")
        if url.endswith("/comments"):
            return FakeResponse(200, f"<html>{store.get('message', '').replace('<', '&lt;')}</html>")
        return FakeResponse(200, "<html>home</html>")

    f2 = run(StoredXssAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_urls=["http://target.test/comments"]), FakeSession(escaping)))
    check("stored xss: کدگذاری‌شده → بدون یافته", f2 == [], str([x.title for x in f2]))


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_ssrf_internal, test_default_creds, test_sqli_version, test_limits, test_h2c, test_stored_xss):
        try:
            fn()
        except Exception:
            RESULTS.append((fn.__name__, False, traceback.format_exc(limit=2)))
            print(f"✘ {fn.__name__} raised\n{traceback.format_exc(limit=2)}")
    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    return 1 if failed else 0


import unittest  # noqa: E402


class Analyzers5Tests(unittest.TestCase):
    def test_analyzers5(self) -> None:
        self.assertEqual(run_all(), 0)


if __name__ == "__main__":
    sys.exit(run_all())
