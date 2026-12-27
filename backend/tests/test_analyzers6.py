"""تست‌های دور ششم: اثبات RCE با فایل echo، Command Injection با callback، نام جدول‌ها، نشانه‌ی Slowloris."""

from __future__ import annotations

import asyncio
import os
import re
import sys
import traceback
import urllib.request
from types import SimpleNamespace
from urllib.parse import unquote

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
    sys.path.insert(0, os.path.join(BACKEND_DIR, "tests"))

from naive_server import start  # noqa: E402

from analyzers.base import ScanContext  # noqa: E402
from analyzers.cmd_blind import BlindCommandInjectionAnalyzer  # noqa: E402
from analyzers.slowloris import SlowlorisIndicatorAnalyzer  # noqa: E402
from analyzers.sqli_schema import SqlSchemaProofAnalyzer  # noqa: E402
from analyzers.upload_proof import UploadRceProofAnalyzer  # noqa: E402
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

    @staticmethod
    async def _call(handler, *args):
        import inspect

        result = handler(*args)
        return await result if inspect.isawaitable(result) else result

    async def get(self, url, **kw):
        self.calls.append(("GET", url, kw))
        return await self._call(self.handler, "GET", url, kw)

    async def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return await self._call(self.handler, method, url, kw)


def ctx(**kw) -> ScanContext:
    return ScanContext(target_url=TARGET, base_url=TARGET, **kw)


def run(coro):
    return asyncio.run(coro)


def test_upload_rce() -> None:
    uploads = {}

    def handler(method, url, kw):
        if method == "POST":
            f = (kw.get("files") or {}).get("file")
            if not f:
                return FakeResponse(400, "no file")
            uploads[f[0]] = f[1]
            return FakeResponse(200, f'{{"path": "/uploads/{f[0]}"}}')
        name = url.rsplit("/", 1)[1]
        if name in uploads:
            content = uploads.pop(name)
            m = re.search(rb'echo "([^"]+)"', content)
            return FakeResponse(200, m.group(1).decode() if m else "")
        return FakeResponse(404)

    forms = [{"url": "http://target.test/upload", "method": "POST", "params": ["file"]}]
    s = FakeSession(handler)
    f = run(UploadRceProofAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), s))
    check("rce: نشانگر اجرا شد → بحرانی/قطعی", len(f) == 1 and f[0].severity.value == "critical" and f[0].cwe_id == "CWE-434", str([x.title for x in f]))
    check("rce: فایل فقط echo است (بدون ورودی/فرمان)", f and all(x in f[0].evidence[1].raw_data for x in ("echo", "SHADOWSCAN-RCE")) and "$_GET" not in f[0].evidence[1].raw_data and "system(" not in f[0].evidence[1].raw_data)
    check("rce: تلاش برای حذف فایل (DELETE)", any(c[0] == "DELETE" for c in s.calls))
    check("rce: فایل بعد از اجرا دیگر در دسترس نیست (unlink)", all("shadowscan-rce" not in k for k in uploads))

    def no_exec(method, url, kw):
        if method == "POST":
            f = (kw.get("files") or {}).get("file")
            uploads[f[0]] = f[1]
            return FakeResponse(200, f'{{"path": "/uploads/{f[0]}"}}')
        name = url.rsplit("/", 1)[1]
        return FakeResponse(200, uploads.get(name, b"").decode())  # به‌صورت متن سرو می‌شود، نه اجرا

    f2 = run(UploadRceProofAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), FakeSession(no_exec)))
    check("rce: سروری که فایل را اجرا نمی‌کند → بدون یافته", f2 == [], str([x.title for x in f2]))


def test_cmd_blind() -> None:
    async def handler(method, url, kw):
        q = unquote(url)
        m = re.search(r"(http://[\w.\-]+:\d+/ssrf-[0-9a-f]+)", q)
        if m:
            try:
                await asyncio.to_thread(lambda: urllib.request.urlopen(m.group(1), timeout=5).read())
            except Exception:
                pass
            return FakeResponse(200, "pong")
        return FakeResponse(200, "pong")

    f = run(BlindCommandInjectionAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/ping?host=1": ["host"]}), FakeSession(handler)))
    check("cmd_blind: callback → بحرانی/قطعی CWE-78", len(f) == 1 and f[0].severity.value == "critical" and f[0].cwe_id == "CWE-78", str([x.title for x in f]))
    check("cmd_blind: هیچ payload شل/عکس ندارد", all(x not in str(f[0].evidence[0].request_data).lower() for x in ("/dev/tcp", "nc -e", "bash -i", "python -c")))
    clean = run(BlindCommandInjectionAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/ping?host=1": ["host"]}), FakeSession(lambda m, u, k: FakeResponse(200, "pong"))))
    check("cmd_blind: بدون callback → بدون یافته", clean == [])


def test_sqli_schema() -> None:
    TABLES = ["users", "orders", "sessions"]

    def handler(method, url, kw):
        q = unquote(url)
        m = re.search(r"LIMIT\+?(\d+),1", q)
        if "information_schema" in q and m:
            i = int(m.group(1))
            return FakeResponse(200, f"XPATH syntax error: '~{TABLES[i]}~'") if i < len(TABLES) else FakeResponse(200, "ok")
        if "COUNT(*)" in q:
            return FakeResponse(200, "XPATH syntax error: '~1337~'")
        return FakeResponse(200, "ok")

    f = run(SqlSchemaProofAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/search?q=1": ["q"]}), FakeSession(handler)))
    check("schema: نام جدول‌ها + تعداد سطر", len(f) == 1 and "1337" in f[0].evidence[0].raw_data and "users" in f[0].evidence[0].raw_data, str([x.title for x in f]))
    check("schema: هیچ داده‌ی سطر در شواهد نیست", f and not re.search(r"password|@gmail|@example", f[0].evidence[0].raw_data, re.I))


def test_dump_redaction() -> None:
    def handler(method, url, kw):
        q = unquote(url)
        if "GROUP_CONCAT(column_name)" in q:
            return FakeResponse(200, "XPATH syntax error: '~id,username,password,email~'")
        if "CONCAT_WS" in q:
            import re as _r
            m = _r.search(r"LIMIT\+?(\d+),1", q)
            ROWS = ["1|alice|5f4dcc3b5aa765d61d8327deb882cf99|alice@example.com", "2|bob|e99a18c428cb38d5f260853678922e03|bob@example.com"]
            i = int(m.group(1)) if m else 0
            return FakeResponse(200, f"XPATH syntax error: '~{ROWS[i]}~'") if i < len(ROWS) else FakeResponse(200, "ok")
        if "information_schema" in q:
            return FakeResponse(200, "XPATH syntax error: '~users~'")
        if "COUNT(*)" in q:
            return FakeResponse(200, "XPATH syntax error: '~2~'")
        return FakeResponse(200, "ok")

    class CfgSession(FakeSession):
        def __init__(self, h):
            super().__init__(h)
            self.scan_config = {"sqli_dump": {"rows": 5}}

    f = run(SqlSchemaProofAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/search?q=1": ["q"]}), CfgSession(handler)))
    dump = [x for x in f if "خواندن واقعی" in x.title]
    check("dump: دو سطر واقعی خوانده شد", len(dump) == 1 and "rows=2" in dump[0].evidence_summary, str([x.title for x in f]))
    raw = dump[0].evidence[0].raw_data if dump else ""
    check("dump: ستون password قرمز، id/username/email خوانده شد", "[REDACTED]" in raw and "alice" in raw and "5f4dcc3b5aa765d61d8327deb882cf99" not in raw, raw)
    check("dump: یافته به‌عنوان داده‌ی حساس علامت خورده", bool(dump) and dump[0].evidence[0].extra_data.get("sensitive_data") is True)

    class NoDumpSession(FakeSession):
        def __init__(self, h):
            super().__init__(h)
            self.scan_config = {}

    f2 = run(SqlSchemaProofAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/search?q=1": ["q"]}), NoDumpSession(handler)))
    check("dump: بدون فعال‌سازی sqli_dump هیچ سطری خوانده نمی‌شود", not any("خواندن واقعی" in x.title for x in f2), str([x.title for x in f2]))


def test_slowloris() -> None:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    thread, stop = start(port)
    try:
        async def go():
            async with ScopedHTTPClient(ScopeGuard.from_target(f"http://127.0.0.1:{port}/"), get_scan_profile({"profile": "lab-active"}), rate_limit=None) as client:
                return await SlowlorisIndicatorAnalyzer().analyze(f"http://127.0.0.1:{port}/", ScanContext(target_url=f"http://127.0.0.1:{port}/", base_url=f"http://127.0.0.1:{port}/"), client)
        f = run(go())
        check("slowloris: با ۲ اتصال ناقص درخواست عادی پاسخ می‌گیرد (بدون DoS) → یافته‌ی اطلاعاتی", len(f) == 1 and f[0].severity.value in ("low", "info"), str([(x.title, x.severity) for x in f]))
    finally:
        stop.set()
        thread.join(timeout=2)


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_upload_rce, test_cmd_blind, test_sqli_schema, test_dump_redaction, test_slowloris):
        try:
            fn()
        except Exception:
            RESULTS.append((fn.__name__, False, traceback.format_exc(limit=2)))
            print(f"✘ {fn.__name__} raised\n{traceback.format_exc(limit=2)}")
    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    return 1 if failed else 0


import unittest  # noqa: E402


class Analyzers6Tests(unittest.TestCase):
    def test_analyzers6(self) -> None:
        self.assertEqual(run_all(), 0)


if __name__ == "__main__":
    sys.exit(run_all())
