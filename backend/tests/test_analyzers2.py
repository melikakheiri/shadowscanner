"""
تست‌های آفلاین دور سوم: SSRF، XXE، CRLF، IDOR، File Upload، SQLi time-based، DOM XSS.
بدون شبکه (SSRF با listener محلی و شبیه‌سازی fetch توسط session ساختگی).
"""

from __future__ import annotations

import asyncio
import os
import sys
import time
import traceback
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit, parse_qsl

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from analyzers.base import ScanContext  # noqa: E402
from analyzers.crlf import CrlfInjectionAnalyzer, crlf_url  # noqa: E402
from analyzers.file_upload import CONTENT, FileUploadAnalyzer  # noqa: E402
from analyzers.idor import IdorAnalyzer, id_params, next_value  # noqa: E402

from analyzers.ssrf import SsrfAnalyzer  # noqa: E402
from analyzers.xxe import XxeAnalyzer  # noqa: E402
from analyzers.xss_dom import DomXssAnalyzer, dom_risks  # noqa: E402
from core.poc_templates import has_template  # noqa: E402
from core.severity_rubric import get_rubric  # noqa: E402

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
        self.handler = handler
        self.calls = []
        self.profile = SimpleNamespace(name="lab-active" if allow_active else "safe", allow_active_checks=allow_active)
        self.scan_config = {}

    @staticmethod
    async def _call(handler, *args):
        import inspect

        result = handler(*args)
        return await result if inspect.isawaitable(result) else result

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return await self._call(self.handler, "GET", url, kwargs)

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return await self._call(self.handler, method, url, kwargs)


def ctx(**kw) -> ScanContext:
    return ScanContext(target_url=TARGET, base_url=TARGET, **kw)


def _fetch_sync(url: str) -> str:
    import urllib.request

    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read().decode("utf-8", "replace")


# ──────────────────────────────────────────────
async def test_ssrf() -> None:
    params = {"http://target.test/fetch": ["url"]}

    async def echo_server(method, url, kwargs):
        decoded = unquote(url)
        if "ssrf-" in decoded:
            callback = decoded.split("url=", 1)[1].split("&", 1)[0]
            return FakeResponse(200, await asyncio.to_thread(_fetch_sync, callback))  # سرور آسیب‌پذیر: fetch و بازتاب
        return FakeResponse(200, "ok")

    findings = asyncio.run(SsrfAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(echo_server)))
    check("ssrf: بازتاب listener → قطعی", len(findings) == 1 and findings[0].confidence.value == "certain" and findings[0].cwe_id == "CWE-918", str([f.title for f in findings]))

    async def blind_server(method, url, kwargs):
        decoded = unquote(url)
        if "ssrf-" in decoded:
            callback = decoded.split("url=", 1)[1].split("&", 1)[0]
            try:
                await asyncio.to_thread(_fetch_sync, callback)
            except Exception:
                pass
            return FakeResponse(200, "done")
        return FakeResponse(200, "ok")

    blind = asyncio.run(SsrfAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(blind_server)))
    check("ssrf: blind → tentative با ثبت hit", len(blind) == 1 and blind[0].confidence.value == "tentative", str([(f.title, f.confidence) for f in blind]))

    async def file_server(method, url, kwargs):
        return FakeResponse(200, "root:x:0:0:root:/root:/bin/bash" if "file:///etc/passwd" in unquote(url) else "ok")

    via_file = asyncio.run(SsrfAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(file_server)))
    check("ssrf: file:///etc/passwd → قطعی", len(via_file) == 1 and "passwd" in via_file[0].description, str([f.title for f in via_file]))

    safe = FakeSession(echo_server, allow_active=False)
    check("ssrf: پروفایل safe درخواست نمی‌فرستد", asyncio.run(SsrfAnalyzer().analyze(TARGET, ctx(discovered_params=params), safe)) == [] and safe.calls == [])


def test_xxe() -> None:
    forms = [{"url": "http://target.test/import", "method": "POST", "params": ["xml"]}]

    async def handler(method, url, kwargs):
        content = str(kwargs.get("content") or "")
        if "file:///etc/passwd" in content:
            return FakeResponse(200, "imported: root:x:0:0:root:/root:/bin/bash")
        if "SYSTEM \"http://" in content:
            callback = content.split('SYSTEM "', 1)[1].split('"', 1)[0]
            try:
                await asyncio.to_thread(_fetch_sync, callback)
            except Exception:
                pass
            return FakeResponse(200, "imported")
        return FakeResponse(400, "bad xml")

    findings = asyncio.run(XxeAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), FakeSession(handler)))
    check("xxe: موجودیت file:// → قطعی/بالا", len(findings) == 1 and findings[0].confidence.value == "certain" and findings[0].cwe_id == "CWE-611", str([(f.title, f.confidence) for f in findings]))

    async def blind_handler(method, url, kwargs):
        content = str(kwargs.get("content") or "")
        if 'SYSTEM "http://' in content:
            callback = content.split('SYSTEM "', 1)[1].split('"', 1)[0]
            try:
                await asyncio.to_thread(_fetch_sync, callback)
            except Exception:
                pass
            return FakeResponse(200, "imported")
        return FakeResponse(400, "bad xml")

    blind = asyncio.run(XxeAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), FakeSession(blind_handler)))
    check("xxe: blind → tentative", len(blind) == 1 and blind[0].confidence.value == "tentative", str([(f.title, f.confidence) for f in blind]))
    safe = FakeSession(handler, allow_active=False)
    check("xxe: پروفایل safe درخواست نمی‌فرستد", asyncio.run(XxeAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), safe)) == [] and safe.calls == [])


def test_crlf() -> None:
    url = "http://target.test/redirect?to=/home&x=1"
    check("crlf: ساخت URL با یک بار encode", crlf_url(url, "to") == "http://target.test/redirect?to=/home%0d%0aX-ShadowScan-Probe%3A1&x=1", crlf_url(url, "to"))

    def handler(method, u, kwargs):
        if "%0d%0a" in u:
            return FakeResponse(302, "redirect", {"Location": "/home", "X-ShadowScan-Probe": "1"})
        return FakeResponse(302, "redirect", {"Location": "/home"})

    findings = asyncio.run(CrlfInjectionAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/redirect?to=/home&x=1": ["to", "x"]}), FakeSession(handler)))
    check("crlf: تزریق هدر → بالا/قطعی", len(findings) == 1 and findings[0].severity.value == "high" and findings[0].cwe_id == "CWE-93", str([f.title for f in findings]))

    reflect = asyncio.run(CrlfInjectionAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/redirect?to=/home&x=1": ["to"]}), FakeSession(lambda m, u, k: FakeResponse(200, "to: /home\r\nX-ShadowScan-Probe: 1" if "%0d%0a" in u else "to: /home"))))
    check("crlf: فقط بازتاب → کم/نامشخص", len(reflect) == 1 and reflect[0].severity.value == "low", str([(f.severity, f.confidence) for f in reflect]))
    clean = asyncio.run(CrlfInjectionAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/redirect?to=/home": ["to"]}), FakeSession(lambda m, u, k: FakeResponse(400, "bad request" if "%0d%0a" in u else "ok"))))
    check("crlf: سرور امن → بدون یافته", clean == [])


def test_idor() -> None:
    check("idor: تشخیص پارامتر شناسه", bool(id_params("http://t/orders?id=1")) and not id_params("http://t/search?q=1"))
    check("idor: مقدار بعدی", next_value("1") == "2" and next_value("abc") == "abc1" and len(next_value("123e4567-e89b-12d3-a456-426614174000")) == 36)

    def handler(method, url, kwargs):
        value = dict(parse_qsl(urlsplit(url).query)).get("id", "")
        return FakeResponse(200, f'{{"id": "{value}", "item": "book-{value}", "owner": "user{value}"}}')

    findings = asyncio.run(IdorAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/orders?id=1": ["id"]}), FakeSession(handler)))
    check("idor: شیء دیگر برگشت → tentative/متوسط", len(findings) == 1 and findings[0].confidence.value == "tentative" and findings[0].cwe_id == "CWE-639", str([f.title for f in findings]))

    def protected(method, url, kwargs):
        return FakeResponse(200, '{"id": "1"}') if "id=1" in url else FakeResponse(403, "forbidden")

    check("idor: دسترسی کنترل‌شده → بدون یافته", asyncio.run(IdorAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/orders?id=1": ["id"]}), FakeSession(protected))) == [])


def test_file_upload() -> None:
    uploads = {}

    def handler(method, url, kwargs):
        if method == "POST":
            files = kwargs.get("files") or {}
            upload = files.get("file") or files.get("upload")
            if not upload:
                return FakeResponse(400, "no file")
            name, content = upload[0], upload[1]
            uploads[name] = content
            return FakeResponse(200, f'{{"path": "/uploads/{name}"}}')
        if url.endswith(tuple(uploads)):
            return FakeResponse(200, uploads[url.rsplit("/", 1)[1]].decode())
        return FakeResponse(404, "not found")

    forms = [{"url": "http://target.test/upload", "method": "POST", "params": ["file"]}]
    findings = asyncio.run(FileUploadAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), FakeSession(handler)))
    check("upload: .php پذیرفته و قابل خواندن → بالا", len(findings) == 1 and findings[0].severity.value == "high" and findings[0].cwe_id == "CWE-434", str([(f.title, f.severity) for f in findings]))

    def txt_only(method, url, kwargs):
        if method == "POST":
            upload = (kwargs.get("files") or {}).get("file")
            if upload and upload[0].endswith(".php"):
                return FakeResponse(415, "unsupported")
            uploads[upload[0]] = upload[1]
            return FakeResponse(200, f'{{"path": "/uploads/{upload[0]}"}}')
        if url.endswith(tuple(uploads)):
            return FakeResponse(200, uploads[url.rsplit("/", 1)[1]].decode())
        return FakeResponse(404)

    low = asyncio.run(FileUploadAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), FakeSession(txt_only)))
    check("upload: فقط .txt → کم", len(low) == 1 and low[0].severity.value == "low", str([(f.title, f.severity) for f in low]))
    check("upload: محتوای فایل تست متن ساده است", CONTENT.startswith(b"shadowscan") and b"<?" not in CONTENT)


def test_sqli_time() -> None:
    import analyzers.sqli_time as st

    old = st.THRESHOLD_SECONDS
    st.THRESHOLD_SECONDS = 0.15
    try:
        def handler(method, url, kwargs):
            if "pg_sleep" in unquote(url):
                time.sleep(0.3)
            return FakeResponse(200, "result")

        findings = asyncio.run(st.SqlTimeBasedAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/report?q=1": ["q"]}), FakeSession(handler)))
        check("sqli_time: تاخیر → بحرانی", len(findings) == 1 and findings[0].severity.value == "critical" and findings[0].cwe_id == "CWE-89", str([f.title for f in findings]))
        clean = asyncio.run(st.SqlTimeBasedAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/report?q=1": ["q"]}), FakeSession(lambda m, u, k: FakeResponse(200, "result"))))
        check("sqli_time: بدون تاخیر → بدون یافته", clean == [])
    finally:
        st.THRESHOLD_SECONDS = old


def test_dom_xss() -> None:
    page = "<html><script>var q = location.hash.substring(1); document.getElementById('x').innerHTML = q;</script></html>"
    risks = dom_risks(page)
    check("dom: source→sink", len(risks) == 1 and "location.hash" in risks[0]["sources"] and "innerhtml" in risks[0]["sinks"], str(risks))
    check("dom: صفحه‌ی امن", dom_risks("<script>var a = 1; console.log(a);</script>") == [])

    def handler(method, url, kwargs):
        return FakeResponse(200, page if "/spa" in url else "<html>ok</html>")

    findings = asyncio.run(DomXssAnalyzer().analyze(TARGET, ctx(page_bodies={"http://target.test/spa": page}), FakeSession(handler)))
    check("dom: یافته متوسط/نامشخص", len(findings) == 1 and findings[0].severity.value == "medium" and findings[0].cwe_id == "CWE-79", str([f.title for f in findings]))
    clean = asyncio.run(DomXssAnalyzer().analyze(TARGET, ctx(), FakeSession(lambda m, u, k: FakeResponse(200, "<html>ok</html>"))))
    check("dom: بدون ریسک → بدون یافته", clean == [])


def test_rubric_poc() -> None:
    for category, cwe, sev in (("ssrf", "CWE-918", "critical"), ("xxe", "CWE-611", "high"), ("crlf_injection", "CWE-93", "high"), ("idor", "CWE-639", "medium"), ("file_upload", "CWE-434", "high"), ("dom_xss", "CWE-79", "medium")):
        r = get_rubric(category)
        check(f"rubric/poc: {category}", r.cwe_id == cwe and r.severity.value == sev and has_template(cwe) or cwe == "CWE-79", str(r))


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_ssrf, test_xxe, test_crlf, test_idor, test_file_upload, test_sqli_time, test_dom_xss, test_rubric_poc):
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


class Analyzers3OfflineTests(unittest.TestCase):
    def test_analyzers3(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های دور سوم ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
