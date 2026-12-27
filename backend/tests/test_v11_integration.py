"""
تست یکپارچهٔ v1.1 (Phase 4/5) — اجرای واقعی آنالایزرها روی اپ‌های ASGI کنترل‌شده.

هر آنالایزر روی یک اپ «آسیب‌پذیر» و یک اپ «امن» (داخل همین پروسه، بدون شبکهٔ بیرونی)
اجرا می‌شود و بودن/نبودن یافتهٔ واقعی (category/CWE) assert می‌شود؛ نه فقط اجرا شدن.
تست‌های فعال (upload/cmd_blind) همچنین غیرمخرب‌بودن را اثبات می‌کنند: محتوای آپلود فقط
echo نشانگر است و حذف می‌شود؛ payloadهای blind فقط callback به listener اسکنر می‌فرستند.

اجرا (از پوشه backend):  python tests/test_v11_integration.py
"""

from __future__ import annotations

import asyncio
import html
import os
import re
import subprocess
import sys
import unittest
from types import SimpleNamespace

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import httpx  # noqa: E402
from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse  # noqa: E402

from analyzers.base import ScanContext  # noqa: E402
from analyzers.cmd_blind import BlindCommandInjectionAnalyzer  # noqa: E402
from analyzers.command_injection import CommandInjectionAnalyzer  # noqa: E402
from analyzers.idor import IdorAnalyzer  # noqa: E402
from analyzers.open_redirect import OpenRedirectAnalyzer  # noqa: E402
from analyzers.path_traversal import PathTraversalAnalyzer  # noqa: E402
from analyzers.sqli import SqlInjectionAnalyzer  # noqa: E402
from analyzers.ssrf import SsrfAnalyzer  # noqa: E402
from analyzers.upload_proof import UploadRceProofAnalyzer  # noqa: E402
from analyzers.xss import ReflectedXssAnalyzer  # noqa: E402
from analyzers.xxe import XxeAnalyzer  # noqa: E402

PASSWD_TEXT = "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/usr/sbin/nologin\n"
SQL_ERROR_TEXT = (
    "You have an error in your SQL syntax; check the manual that corresponds "
    "to your MySQL server version for the right syntax to use near ''' at line 1 (SQLSTATE[42000])"
)
ITEMS = {
    "1": {"id": "1", "owner": "alice", "secret": "ALICE-SECRET-1"},
    "2": {"id": "2", "owner": "bob", "secret": "BOB-SECRET-222"},
}
BAD_EXTS = {"php", "phtml", "jsp", "asp", "aspx", "phar"}


def make_app(vulnerable: bool) -> FastAPI:
    app = FastAPI()
    state = {"uploads": {}, "upload_history": [], "deleted": [], "executed": [], "fetched": []}
    app.state.lab = state

    @app.get("/search")
    async def search(q: str = ""):
        if vulnerable:
            if "'" in q:
                return PlainTextResponse(SQL_ERROR_TEXT, status_code=500)
            if "1=2" in q:
                return HTMLResponse("<html><body>0 results</body></html>")
            return HTMLResponse(f"<html><body>Results for: {q}</body></html>")
        return HTMLResponse("<html><body>results</body></html>")

    @app.get("/redir")
    async def redir(next: str = "/"):
        if vulnerable:
            return RedirectResponse(next, status_code=302)
        target = next if (next.startswith("/") and not next.startswith("//")) else "/"
        return RedirectResponse(target, status_code=302)

    @app.get("/file")
    async def file(path: str = "public.txt"):
        if vulnerable:
            if ".." in path or "passwd" in path or "secret" in path:
                return PlainTextResponse(PASSWD_TEXT)
            return PlainTextResponse("hello")
        if os.path.basename(path) == "public.txt":
            return PlainTextResponse("hello")
        return PlainTextResponse("not found", status_code=404)

    @app.get("/api/items")
    async def items(id: str = "1"):
        if vulnerable:
            return JSONResponse(ITEMS.get(id, {"id": id, "owner": "?", "secret": "UNKNOWN-0000"}))
        if id != "1":
            return JSONResponse({"detail": "forbidden"}, status_code=403)
        return JSONResponse(ITEMS["1"])

    @app.post("/xml")
    async def xml(request: Request):
        body = (await request.body()).decode("utf-8", "replace")
        if not vulnerable:
            return PlainTextResponse("<ok/>")
        match = re.search(r'SYSTEM\s+"([^"]+)"', body)
        if not match:
            return PlainTextResponse("<ok/>")
        uri = match.group(1)
        if uri.startswith("file://"):
            return PlainTextResponse(PASSWD_TEXT if uri == "file:///etc/passwd" else "other file")
        if uri.startswith("http"):
            try:
                async with httpx.AsyncClient(timeout=3, follow_redirects=False) as client:
                    resp = await client.get(uri)
                    return PlainTextResponse(resp.text)
            except Exception:
                return PlainTextResponse("<ok/>")
        return PlainTextResponse("<ok/>")

    @app.get("/ping")
    async def ping(host: str = "127.0.0.1"):
        if vulnerable:
            state["executed"].append(host)
            env = dict(os.environ)
            env["no_proxy"] = (env.get("no_proxy", "") + ",127.0.0.1,localhost").strip(",")
            try:
                # to_thread: بلاک نشدن event loop تا listener اسکنر بتواند callback را جواب دهد
                out = await asyncio.to_thread(
                    lambda: subprocess.run(
                        f"echo START {host} END",
                        shell=True,
                        capture_output=True,
                        text=True,
                        timeout=3,
                        env=env,
                    )
                )
                return PlainTextResponse(out.stdout + out.stderr)
            except subprocess.TimeoutExpired:
                return PlainTextResponse("timeout")
        if not re.fullmatch(r"[A-Za-z0-9.\-]+", host or ""):
            return PlainTextResponse("invalid host", status_code=400)
        out = subprocess.run(["echo", host], capture_output=True, text=True, timeout=3)
        return PlainTextResponse(out.stdout)

    @app.get("/fetch")
    async def fetch(url: str = ""):
        if vulnerable:
            state["fetched"].append(url)
            try:
                async with httpx.AsyncClient(timeout=3, follow_redirects=False) as client:
                    resp = await client.get(url)
                    return PlainTextResponse(resp.text[:2000])
            except Exception as exc:
                return PlainTextResponse(f"fetch error {type(exc).__name__}", status_code=502)
        return PlainTextResponse("blocked", status_code=400)

    @app.post("/upload")
    async def upload(request: Request):
        form = await request.form()
        for key in ("file", "upload", "attachment"):
            uploaded = form.get(key)
            if uploaded is None or not hasattr(uploaded, "filename"):
                continue
            filename = uploaded.filename or ""
            ext = filename.rsplit(".", 1)[-1].lower()
            if not vulnerable and ext in BAD_EXTS:
                return PlainTextResponse("extension rejected", status_code=400)
            content = await uploaded.read()
            state["uploads"][filename] = content
            state["upload_history"].append((filename, content))
            return PlainTextResponse(f"uploaded to uploads/{filename}")
        return PlainTextResponse("no file", status_code=400)

    @app.get("/uploads/{name}")
    async def get_upload(name: str):
        content = state["uploads"].get(name)
        if content is None:
            return PlainTextResponse("not found", status_code=404)
        text = content.decode("utf-8", "replace")
        marker = re.search(r"SHADOWSCAN-RCE-[0-9a-f]+", text)
        if marker:
            return PlainTextResponse(marker.group(0))  # شبیه‌سازی اجرای فایل: فقط نشانگر چاپ می‌شود
        return PlainTextResponse(text)

    @app.delete("/uploads/{name}")
    async def delete_upload(name: str):
        if name in state["uploads"]:
            del state["uploads"][name]
            state["deleted"].append(name)
        return PlainTextResponse("deleted")

    return app


class ASGISession:
    """سشن واقعی httpx روی ASGITransport — همان قرارداد ScopedHTTPClient را تقلید می‌کند."""

    def __init__(self, app: FastAPI):
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            timeout=5.0,
            follow_redirects=False,
        )
        self.profile = SimpleNamespace(name="lab-active", allow_active_checks=True)
        self.scan_config: dict = {}
        self.requests_sent = 0

    async def get(self, url, **kwargs):
        self.requests_sent += 1
        return await self._client.get(url, **kwargs)

    async def post(self, url, **kwargs):
        self.requests_sent += 1
        return await self._client.post(url, **kwargs)

    async def request(self, method, url, **kwargs):
        self.requests_sent += 1
        return await self._client.request(method, url, **kwargs)

    async def aclose(self):
        await self._client.aclose()


def make_ctx(params=None, forms=None) -> ScanContext:
    ctx = ScanContext(target_url="http://testserver/", base_url="http://testserver/")
    ctx.discovered_params = params or {}
    ctx.discovered_forms = forms or []
    return ctx


async def run_analyzer(analyzer_cls, app: FastAPI, ctx: ScanContext):
    analyzer = analyzer_cls()
    if not await analyzer.should_run(ctx):
        raise AssertionError(f"{analyzer_cls.__name__}.should_run() returned False for lab context")
    session = ASGISession(app)
    try:
        return await analyzer.analyze("http://testserver/", ctx, session)
    finally:
        await session.aclose()


def categories(findings) -> set:
    return {getattr(f, "category", "") for f in findings}


class AnalyzerIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_sqli_error_based(self):
        ctx = make_ctx(params={"http://testserver/search?q=test": ["q"]})
        vuln = await run_analyzer(SqlInjectionAnalyzer, make_app(True), ctx)
        self.assertIn("sqli", categories(vuln))
        secure = await run_analyzer(SqlInjectionAnalyzer, make_app(False), ctx)
        self.assertNotIn("sqli", categories(secure))

    async def test_xss_reflected(self):
        ctx = make_ctx(params={"http://testserver/search?q=test": ["q"]})
        vuln = await run_analyzer(ReflectedXssAnalyzer, make_app(True), ctx)
        self.assertIn("xss", categories(vuln))
        secure = await run_analyzer(ReflectedXssAnalyzer, make_app(False), ctx)
        self.assertNotIn("xss", categories(secure))

    async def test_open_redirect(self):
        ctx = make_ctx(params={"http://testserver/redir?next=/home": ["next"]})
        vuln = await run_analyzer(OpenRedirectAnalyzer, make_app(True), ctx)
        self.assertIn("open_redirect", categories(vuln))
        secure = await run_analyzer(OpenRedirectAnalyzer, make_app(False), ctx)
        self.assertNotIn("open_redirect", categories(secure))

    async def test_path_traversal(self):
        ctx = make_ctx(params={"http://testserver/file?path=public.txt": ["path"]})
        vuln = await run_analyzer(PathTraversalAnalyzer, make_app(True), ctx)
        self.assertIn("path_traversal", categories(vuln))
        secure = await run_analyzer(PathTraversalAnalyzer, make_app(False), ctx)
        self.assertNotIn("path_traversal", categories(secure))

    async def test_xxe_file_and_callback(self):
        ctx = make_ctx(params={"http://testserver/xml": ["data"]})
        vuln = await run_analyzer(XxeAnalyzer, make_app(True), ctx)
        self.assertIn("xxe", categories(vuln))
        secure = await run_analyzer(XxeAnalyzer, make_app(False), ctx)
        self.assertNotIn("xxe", categories(secure))

    async def test_idor(self):
        ctx = make_ctx(params={"http://testserver/api/items?id=1": ["id"]})
        vuln = await run_analyzer(IdorAnalyzer, make_app(True), ctx)
        self.assertIn("idor", categories(vuln))
        secure = await run_analyzer(IdorAnalyzer, make_app(False), ctx)
        self.assertNotIn("idor", categories(secure))

    async def test_command_injection_passwd_reflection(self):
        ctx = make_ctx(params={"http://testserver/ping?host=127.0.0.1": ["host"]})
        vuln = await run_analyzer(CommandInjectionAnalyzer, make_app(True), ctx)
        self.assertIn("command_injection", categories(vuln))
        secure = await run_analyzer(CommandInjectionAnalyzer, make_app(False), ctx)
        self.assertNotIn("command_injection", categories(secure))

    async def test_ssrf_callback(self):
        ctx = make_ctx(params={"http://testserver/fetch?url=http://127.0.0.1/": ["url"]})
        vuln = await run_analyzer(SsrfAnalyzer, make_app(True), ctx)
        self.assertIn("ssrf", categories(vuln))
        secure = await run_analyzer(SsrfAnalyzer, make_app(False), ctx)
        self.assertNotIn("ssrf", categories(secure))


class NonDestructiveTests(unittest.IsolatedAsyncioTestCase):
    """Phase 5: اثبات غیرمخرب‌بودن تست‌های فعال با مشاهدهٔ رفتار واقعی روی سرور آزمایشگاهی."""

    async def test_upload_proof_is_marker_only_and_cleaned_up(self):
        app = make_app(True)
        ctx = make_ctx(forms=[{"url": "http://testserver/upload", "method": "POST", "params": ["file", "title"]}])
        findings = await run_analyzer(UploadRceProofAnalyzer, app, ctx)
        self.assertIn("file_upload", categories(findings))
        state = app.state.lab
        # پاک‌سازی: حداقل یک فایل با DELETE حذف شده است
        self.assertTrue(state["deleted"], "upload proof file was not cleaned up via DELETE")
        # محتوای آپلودشده فقط echo نشانگر است؛ هیچ ورودی/فرمانی نمی‌پذیرد
        self.assertTrue(state["upload_history"])
        for filename, content in state["upload_history"]:
            self.assertTrue(filename.startswith("shadowscan-rce-"), filename)
            self.assertIn(b"SHADOWSCAN-RCE-", content)
            self.assertNotIn(b"$_GET", content)
            self.assertNotIn(b"$_POST", content)
            self.assertNotIn(b"system(", content)
            self.assertNotIn(b"eval(", content)
        # نسخهٔ امن: پسوند اجرایی رد می‌شود و چیزی ذخیره نمی‌شود
        secure_app = make_app(False)
        secure = await run_analyzer(UploadRceProofAnalyzer, secure_app, ctx)
        self.assertNotIn("file_upload", categories(secure))
        self.assertEqual(secure_app.state.lab["upload_history"], [])

    async def test_cmd_blind_sends_only_callback_payloads(self):
        ctx = make_ctx(params={"http://testserver/ping?host=127.0.0.1": ["host"]})
        app = make_app(True)
        vuln = await run_analyzer(BlindCommandInjectionAnalyzer, app, ctx)
        self.assertIn("command_injection", categories(vuln))
        executed = app.state.lab["executed"]
        self.assertTrue(executed, "no payload reached the lab server")
        forbidden = ["bash -i", "/dev/tcp", "nc -e", "socat", "mkfifo", "/bin/sh"]
        for payload in executed:
            self.assertIn("127.0.0.1", payload)  # فقط callback به listener اسکنر
            for bad in forbidden:
                self.assertNotIn(bad, payload)
        secure_app = make_app(False)
        secure = await run_analyzer(BlindCommandInjectionAnalyzer, secure_app, ctx)
        self.assertNotIn("command_injection", categories(secure))
        self.assertEqual(secure_app.state.lab["executed"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
