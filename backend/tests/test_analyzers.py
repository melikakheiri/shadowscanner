"""
تست‌های آفلاین آنالایزرهای جدید: JWT، CSRF، Command Injection، Path Traversal، Host Header.
بدون شبکه و دیتابیس؛ session ساختگی الگوی پاسخ سرور را شبیه‌سازی می‌کند.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import traceback
from types import SimpleNamespace

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from analyzers.base import ScanContext  # noqa: E402
from analyzers.csrf import CsrfAnalyzer, has_csrf_token, samesite_protection  # noqa: E402
from analyzers.host_header import PROBE_HOST, HostHeaderInjectionAnalyzer  # noqa: E402
from analyzers.jwt import (  # noqa: E402
    JwtAnalyzer,
    decode_token,
    extract_tokens,
    guess_secret,
    sign_hs,
    tampered_variant,
    unsigned_variant,
)
from analyzers.path_traversal import PathTraversalAnalyzer  # noqa: E402
from core.poc_templates import has_template  # noqa: E402
from core.severity_rubric import get_rubric  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []
TARGET = "http://target.test/"


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class FakeSession:
    def __init__(self, handler, allow_active=True):
        self.handler = handler
        self.calls = []
        self.profile = SimpleNamespace(name="lab-active" if allow_active else "safe", allow_active_checks=allow_active)
        self.scan_config = {}

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return self.handler("GET", url, kwargs)

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, kwargs)


def ctx(**kwargs) -> ScanContext:
    return ScanContext(target_url=TARGET, base_url=TARGET, **kwargs)


def make_token(secret="secret", role="user"):
    header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"  # {"alg":"HS256","typ":"JWT"}
    payload = __import__("base64").urlsafe_b64encode(json.dumps({"sub": "1", "role": role}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.{sign_hs(payload, header, secret, 'HS256')}"


# ──────────────────────────────────────────────
def test_jwt_helpers() -> None:
    token = make_token("secret")
    header, payload = decode_token(token)
    check("jwt: دیکد هدر/پیلود", header.get("alg") == "HS256" and payload.get("role") == "user")
    check("jwt: رمز ضعیف حدس زده می‌شود", guess_secret(token) == "secret")
    check("jwt: رمز قوی حدس زده نمی‌شود", guess_secret(make_token("xK9#pL2$mQ7vZ8wR4tN6bY1c")) is None)
    check("jwt: استخراج از متن", extract_tokens(f"abc {token} def", "no token") == [token])
    check("jwt: نسخه‌ی alg=none", decode_token(unsigned_variant(token))[0].get("alg") == "none" and unsigned_variant(token).endswith("."))
    check("jwt: پیلود دستکاری‌شده امضای اصلی را دارد", tampered_variant(token).split(".")[2] == token.split(".")[2])
    check("jwt: رمز قوی حدس زده نمی‌شود (۲)", guess_secret(make_token("correct horse battery staple")) is None)


def test_jwt_analyzer() -> None:
    token = make_token("secret")
    me_url = "http://target.test/me"

    def handler(method, url, kwargs):
        cookie = (kwargs.get("headers") or {}).get("Cookie", "")
        if url == TARGET:
            return FakeResponse(200, "<html>home</html>", {"Set-Cookie": f"jwt_tok={token}; Path=/; HttpOnly"})
        if url == me_url:
            if "jwt_tok=" not in cookie or cookie.endswith("jwt_tok=") or 'jwt_tok=""' in cookie:
                return FakeResponse(401, "unauthenticated")
            if "jwt_tok=" in cookie and cookie != f"jwt_tok={token}":
                value = cookie.split("=", 1)[1]
                if value.endswith(".") or decode_token(value)[1].get("role") == "admin":
                    return FakeResponse(200, "<html>user:tester</html>")  # آسیب‌پذیر: امضا بررسی نمی‌شود
            return FakeResponse(200, "<html>user:tester</html>")
        return FakeResponse(404, "")

    session = FakeSession(handler)
    findings = asyncio.run(JwtAnalyzer().analyze(TARGET, ctx(discovered_urls=[me_url]), session))
    titles = [f.title for f in findings]
    check("jwt: رمز ضعیف گزارش شد", any("رمز امضای ضعیف" in t for t in titles), str(titles))
    check("jwt: پذیرش alg=none گزارش شد", any("alg=none" in t for t in findings_titles(findings)), str(titles))
    check("jwt: شدت بحرانی برای alg=none", all(f.severity.value == "critical" for f in findings if "alg=none" in f.title))
    check("jwt: CWE-347 و دسته jwt", all(f.cwe_id == "CWE-347" and f.category == "jwt" for f in findings))
    check("jwt: مقدار توکن در شواهد ذخیره نشد", all(token not in json.dumps(ev.extra_data or {}) + (ev.raw_data or "") + (ev.response_data or "") for f in findings for ev in f.evidence))

    safe = FakeSession(handler, allow_active=False)
    passive = asyncio.run(JwtAnalyzer().analyze(TARGET, ctx(discovered_urls=[me_url]), safe))
    check("jwt: پروفایل safe فقط بررسی پسیو (رمز ضعیف، بدون alg=none)", any("رمز" in f.title for f in passive) and not any("alg=none" in f.title for f in passive), str([f.title for f in passive]))
    check("jwt: در پروفایل safe فقط یک درخواست", len(safe.calls) == 1, str(len(safe.calls)))

    empty = FakeSession(lambda m, u, k: FakeResponse(200, "<html>no tokens</html>"))
    check("jwt: بدون توکن → بدون یافته", asyncio.run(JwtAnalyzer().analyze(TARGET, ctx(), empty)) == [])

    none_token = "eyJhbGciOiJub25lIn0." + __import__("base64").urlsafe_b64encode(b'{"sub":"1"}').decode().rstrip("=") + "."
    none_session = FakeSession(lambda m, u, k: FakeResponse(200, f"token {none_token}", {}))
    none_findings = asyncio.run(JwtAnalyzer().analyze(TARGET, ctx(), none_session))
    check("jwt: توکن صادرشده با alg=none → بحرانی/قطعی", len(none_findings) == 1 and none_findings[0].severity.value == "critical" and none_findings[0].confidence.value == "certain", str([f.title for f in none_findings]))


def findings_titles(findings):
    return [f.title for f in findings]


def test_csrf() -> None:
    check("csrf: تشخیص نام توکن", has_csrf_token(["csrf_token", "amount"]) and has_csrf_token(["__RequestVerificationToken"]) and not has_csrf_token(["amount", "to"]))
    check("csrf: samesite all/partial/none", samesite_protection([{"name": "session", "samesite": "Lax"}]) == "all" and samesite_protection([{"name": "session", "samesite": "Lax"}, {"name": "sessionid", "samesite": ""}]) == "partial" and samesite_protection([{"name": "sessionid", "samesite": ""}]) == "none")

    forms = [{"url": "http://target.test/transfer", "method": "POST", "params": ["to", "amount"]}]
    token_form = [{"url": "http://target.test/transfer", "method": "POST", "params": ["to", "amount", "csrf_token"]}]

    session = FakeSession(lambda m, u, k: FakeResponse(200, "", {"Set-Cookie": "session=abc; Path=/"}))
    findings = asyncio.run(CsrfAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), session))
    check("csrf: فرم بدون توکن و بدون SameSite → متوسط", len(findings) == 1 and findings[0].severity.value == "medium" and findings[0].cwe_id == "CWE-352", str([(f.title, f.severity) for f in findings]))
    check("csrf: هیچ POST ارسال نمی‌شود", all(c[0] == "GET" for c in session.calls))

    lax = FakeSession(lambda m, u, k: FakeResponse(200, "", {"Set-Cookie": "session=abc; SameSite=Lax"}))
    low = asyncio.run(CsrfAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), lax))
    check("csrf: بدون توکن ولی با SameSite → کم", len(low) == 1 and low[0].severity.value == "low")

    ok = asyncio.run(CsrfAnalyzer().analyze(TARGET, ctx(discovered_forms=token_form), session))
    check("csrf: فرم با توکن → بدون یافته", ok == [])
    check("csrf: should_run فقط با فرم POST", asyncio.run(CsrfAnalyzer().should_run(ctx(discovered_forms=token_form))) and not asyncio.run(CsrfAnalyzer().should_run(ctx())))


def test_command_injection() -> None:
    import analyzers.command_injection as ci

    old = ci.THRESHOLD_SECONDS
    ci.THRESHOLD_SECONDS = 0.15
    try:
        from urllib.parse import unquote

        def handler(method, url, kwargs):
            url = unquote(url)
            value = ""
            if "sleep" in url:
                time.sleep(0.3)
            if "etc/passwd" in url and "cat" in url:
                return FakeResponse(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
            if "sleep" in url:
                value = "slow"
            return FakeResponse(200, f"pong {value}")

        params = {"http://target.test/ping": ["host"]}
        session = FakeSession(handler)
        findings = asyncio.run(ci.CommandInjectionAnalyzer().analyze(TARGET, ctx(discovered_params=params), session))
        titles = [f.title for f in findings]
        check("cmd: بازتاب /etc/passwd → بحرانی قطعی", any("Command Injection" in t for t in titles) and findings[0].severity.value == "critical" and "root:x:0:0" in findings[0].evidence[1].response_data, str(titles))
        check("cmd: CWE-78", all(f.cwe_id == "CWE-78" for f in findings))

        def clean(method, url, kwargs):
            return FakeResponse(200, "pong 127.0.0.1")

        clean_session = FakeSession(clean)
        check("cmd: پاسخ عادی → بدون یافته", asyncio.run(ci.CommandInjectionAnalyzer().analyze(TARGET, ctx(discovered_params=params), clean_session)) == [])

        slow_only = FakeSession(lambda m, u, k: (time.sleep(0.3), FakeResponse(200, "slow"))[1] if "sleep" in u else FakeResponse(200, "pong"))
        time_findings = asyncio.run(ci.CommandInjectionAnalyzer().analyze(TARGET, ctx(discovered_params=params), slow_only))
        check("cmd: time-based با دو payload → اطمینان firm", len(time_findings) == 1 and time_findings[0].confidence.value == "firm", str([(f.title, f.confidence) for f in time_findings]))

        safe = FakeSession(handler, allow_active=False)
        check("cmd: پروفایل safe درخواست نمی‌فرستد", asyncio.run(ci.CommandInjectionAnalyzer().analyze(TARGET, ctx(discovered_params=params), safe)) == [] and safe.calls == [])
    finally:
        ci.THRESHOLD_SECONDS = old


def test_path_traversal() -> None:
    from urllib.parse import unquote

    def handler(method, url, kwargs):
        if "etc/passwd" in unquote(url):
            return FakeResponse(200, "root:x:0:0:root:/root:/bin/bash")
        return FakeResponse(200, "file contents")

    params = {"http://target.test/download": ["file"]}
    findings = asyncio.run(PathTraversalAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(handler)))
    check("traversal: کشف شد", len(findings) == 1 and findings[0].cwe_id == "CWE-22" and findings[0].severity.value == "critical", str([f.title for f in findings]))
    check("traversal: شواهد فایل", "root:x:0:0" in findings[0].evidence[1].response_data)

    clean = asyncio.run(PathTraversalAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(lambda m, u, k: FakeResponse(200, "file contents"))))
    check("traversal: پاسخ عادی → بدون یافته", clean == [])

    post_ctx = ctx(discovered_forms=[{"url": "http://target.test/fetch", "method": "POST", "params": ["path"]}])
    def post_handler(method, url, kwargs):
        data = kwargs.get("data") or {}
        return FakeResponse(200, "root:x:0:0:root" if "etc/passwd" in str(data.get("path")) else "ok")
    post = asyncio.run(PathTraversalAnalyzer().analyze(TARGET, post_ctx, FakeSession(post_handler)))
    check("traversal: فرم POST هم تست می‌شود", len(post) == 1 and post[0].http_method == "POST", str([f.title for f in post]))


def test_host_header() -> None:
    def handler(method, url, kwargs):
        headers = kwargs.get("headers") or {}
        host = headers.get("X-Forwarded-Host") or headers.get("Host") or "target.test"
        return FakeResponse(200, f"<a href='https://{host}/reset?token=abc'>reset</a>")

    findings = asyncio.run(HostHeaderInjectionAnalyzer().analyze(TARGET, ctx(), FakeSession(handler)))
    check("host: بازتاب X-Forwarded-Host → بالا", len(findings) == 1 and findings[0].severity.value == "high" and findings[0].cwe_id == "CWE-644", str([f.title for f in findings]))
    check("host: شواهد بازتاب", PROBE_HOST in findings[0].evidence[1].response_data)

    clean = asyncio.run(HostHeaderInjectionAnalyzer().analyze(TARGET, ctx(), FakeSession(lambda m, u, k: FakeResponse(200, "static"))))
    check("host: بدون بازتاب → بدون یافته", clean == [])

    safe = FakeSession(handler, allow_active=False)
    check("host: پروفایل safe درخواست نمی‌فرستد", asyncio.run(HostHeaderInjectionAnalyzer().analyze(TARGET, ctx(), safe)) == [] and safe.calls == [])


def test_rubric_and_poc() -> None:
    for category, cwe in (("jwt", "CWE-347"), ("csrf", "CWE-352"), ("host_header_injection", "CWE-644"), ("command_injection", "CWE-78"), ("path_traversal", "CWE-22")):
        rubric = get_rubric(category)
        check(f"rubric: {category}", rubric.category == category and rubric.cwe_id == cwe and rubric.remediation, str(rubric))
        check(f"poc: قالب {cwe}", has_template(cwe))


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_jwt_helpers, test_jwt_analyzer, test_csrf, test_command_injection, test_path_traversal, test_host_header, test_rubric_and_poc):
        try:
            fn()
        except Exception:
            RESULTS.append((fn.__name__, False, traceback.format_exc(limit=2)))
            print(f"✘ {fn.__name__} raised\n{traceback.format_exc(limit=2)}")
    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")
    return 1 if failed else 0


import unittest  # noqa: E402


class NewAnalyzersOfflineTests(unittest.TestCase):
    def test_new_analyzers(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های آنالایزرهای جدید ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
