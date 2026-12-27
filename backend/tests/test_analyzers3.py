"""
تست‌های آفلاین دور چهارم: UNION/stacked، سطح‌های تزریق و لاگین بایپس، NoSQL/OOB/WAF،
نشست و احراز هویت، کنترل دسترسی، SSTI/LFI/deserialization/prototype/GraphQL/postMessage، منطق کسب‌وکار.
"""

from __future__ import annotations

import asyncio
import os
import sys
import traceback
from types import SimpleNamespace
from urllib.parse import unquote

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from analyzers.access_control import AccessControlAnalyzer  # noqa: E402
from analyzers.base import ScanContext  # noqa: E402
from analyzers.business_logic import BusinessLogicAnalyzer  # noqa: E402
from analyzers.injection_misc import (  # noqa: E402
    DeserializationAnalyzer,
    GraphQLAnalyzer,
    PostMessageAnalyzer,
    PrototypePollutionAnalyzer,
    SstiLfiAnalyzer,
)
from analyzers.session_auth import SessionAuthAnalyzer  # noqa: E402
from analyzers.sqli_extra import NoSqlInjectionAnalyzer, SqlOobAnalyzer, WafBypassAnalyzer  # noqa: E402
from analyzers.sqli_surfaces import SqlSurfacesAnalyzer  # noqa: E402
from analyzers.sqli_union import SqlUnionAnalyzer, fingerprint  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []
TARGET = "http://target.test/"
SQLERR = "You have an error in your SQL syntax"


def check(name, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code, self.text, self.headers = status_code, text, headers or {}


class FakeSession:
    def __init__(self, handler, allow_active=True, cookies=None):
        self.handler, self.calls, self.cookies = handler, [], dict(cookies or {})
        self.profile = SimpleNamespace(name="lab-active" if allow_active else "safe", allow_active_checks=allow_active)
        self.scan_config = {}

    async def get(self, url, **kw):
        self.calls.append(("GET", url, kw))
        return await self._call("GET", url, kw)

    async def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return await self._call(method, url, kw)

    async def _call(self, method, url, kw):
        import inspect

        result = self.handler(method, url, kw)
        return await result if inspect.isawaitable(result) else result

    def get_cookies(self):
        return dict(self.cookies)


def ctx(**kw) -> ScanContext:
    return ScanContext(target_url=TARGET, base_url=TARGET, **kw)


def run(coro):
    return asyncio.run(coro)


# ──────────────────────────────────────────────
def test_union() -> None:
    check("fingerprint: MySQL/PostgreSQL", fingerprint(SQLERR) == "MySQL" and fingerprint("ERROR: syntax error at or near") == "PostgreSQL")

    def handler(method, url, kw):
        q = unquote(url)
        if "SHSUNION7f" in q and "UNION" in q:
            return FakeResponse(200, f"<p>Results for: {q}</p> SHSUNION7f")
        if "SHSSTACK9c" in q:
            return FakeResponse(200, "ok SHSSTACK9c")
        if "version()" in q:
            return FakeResponse(200, f"{SQLERR} near 'version()' MySQL")
        if q.rstrip("/").endswith("'") or q.endswith("'"):
            return FakeResponse(200, SQLERR)
        return FakeResponse(200, "<p>ok</p>")

    params = {"http://target.test/search?q=1": ["q"]}
    s = FakeSession(handler)
    findings = run(SqlUnionAnalyzer().analyze(TARGET, ctx(discovered_params=params), s))
    titles = [f.title for f in findings]
    check("union: کشف UNION", any("UNION-based" in t for t in titles), str(titles))
    check("union: CWE-89/بحرانی/قطعی", all(f.cwe_id == "CWE-89" for f in findings if "UNION" in f.title) and findings[0].severity.value == "critical")

    def stacked_only(method, url, kw):
        return FakeResponse(200, "SHSSTACK9c") if "SHSSTACK9c" in unquote(url) else FakeResponse(200, "ok")

    st = run(SqlUnionAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(stacked_only)))
    check("union: کشف stacked", any("Stacked" in f.title for f in st), str([f.title for f in st]))
    clean = run(SqlUnionAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(lambda m, u, k: FakeResponse(200, "ok"))))
    check("union: بدون اثر → بدون یافته", clean == [])


def test_surfaces() -> None:
    def handler(method, url, kw):
        headers = kw.get("headers") or {}
        content = str(kw.get("content") or "")
        data = kw.get("data") or {}

        if method == "GET":
            if "shadowscan'" in str(headers.get("User-Agent", "")) or "shadowscan'" in str(headers.get("Referer", "")):
                return FakeResponse(200, SQLERR)
            if "prefs=abc'" in headers.get("Cookie", ""):
                return FakeResponse(200, SQLERR)
            if unquote(url).rstrip("/").endswith("1'"):
                return FakeResponse(200, SQLERR)
            if "sort='" in unquote(url):
                return FakeResponse(200, SQLERR)
            return FakeResponse(200, "<html>ok</html>")
        if "shadowscan'" in content:
            return FakeResponse(200, SQLERR)
        if method == "POST" and "/login" in url:
            user = data.get("username", "")
            if user.endswith("--") or "' OR" in user:
                return FakeResponse(302, "", {"Set-Cookie": "session=ok", "Location": "/home"})
            if "*" in user:
                return FakeResponse(200, "javax.naming.InvalidNameException: Invalid DN syntax")
            return FakeResponse(200, "Invalid credentials")
        return FakeResponse(404)

    forms = [{"url": "http://target.test/login", "method": "POST", "params": ["username", "password"]}]
    params = {"http://target.test/list?sort=name": ["sort"]}
    context = ctx(discovered_forms=forms, discovered_params=params, discovered_urls=["http://target.test/users/1"])
    findings = run(SqlSurfacesAnalyzer().analyze(TARGET, context, FakeSession(handler, cookies={"prefs": "abc"})))
    titles = [f.title for f in findings]
    check("surfaces: هدر", any("User-Agent" in t or "Referer" in t for t in titles), str(titles))
    check("surfaces: کوکی", any("کوکی prefs" in t for t in titles))
    check("surfaces: مسیر URL", any("مسیر URL" in t for t in titles))
    check("surfaces: sort", any("sort" in t for t in titles))
    check("surfaces: دور زدن لاگین", any("فرم لاگین" in t for t in titles), str(titles))
    check("surfaces: LDAP", any("LDAP" in t and f.cwe_id == "CWE-90" for t, f in zip(titles, findings, strict=False)))
    safe = FakeSession(handler, allow_active=False)
    check("surfaces: پروفایل safe درخواست نمی‌فرستد", run(SqlSurfacesAnalyzer().analyze(TARGET, context, safe)) == [] and safe.calls == [])


def test_extra() -> None:
    async def handler(method, url, kw):
        data = kw.get("data") or {}

        content = str(kw.get("content") or "")
        if method == "POST" and "/login" in url:
            if '{"$ne' in str(data.get("username", "")) or '"$ne"' in content:
                return FakeResponse(200, '{"ok": true}')
            return FakeResponse(200, "Invalid credentials")
        q = unquote(url)
        if "/waf" in url:
            if q.endswith("q='") or q.endswith("q='"):
                return FakeResponse(403, "blocked by WAF")
            if "'" in q:
                return FakeResponse(200, SQLERR)
        import re as _re
        import urllib.request
        m = _re.search(r"(http://[\w.\-]+:\d+/ssrf-[0-9a-f]+)", q)
        if m:
            def fetch():
                with urllib.request.urlopen(m.group(1), timeout=5) as r:
                    return r.read().decode()
            return FakeResponse(200, await asyncio.to_thread(fetch))
        return FakeResponse(200, "ok")

    forms = [{"url": "http://target.test/login", "method": "POST", "params": ["username", "password"]}]
    nosql = run(NoSqlInjectionAnalyzer().analyze(TARGET, ctx(discovered_forms=forms), FakeSession(handler)))
    check("nosql: $ne در لاگین", len(nosql) == 1 and nosql[0].cwe_id == "CWE-943", str([f.title for f in nosql]))

    params = {"http://target.test/waf?q=1": ["q"]}
    waf = run(WafBypassAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(handler)))
    check("waf: مسدود ساده ولی عبور مبهم", len(waf) == 1 and waf[0].severity.value == "high", str([(f.title, f.severity) for f in waf]))
    oob = run(SqlOobAnalyzer().analyze(TARGET, ctx(discovered_params={"http://target.test/report?q=1": ["q"]}), FakeSession(handler)))
    check("oob: بازتاب listener", len(oob) == 1 and oob[0].cwe_id == "CWE-89", str([f.title for f in oob]))


def test_session() -> None:
    def handler(method, url, kw):
        data = kw.get("data") or {}

        if method == "POST" and "/login" in url:
            return FakeResponse(200, "wrong password") if data.get("username") == "admin" else FakeResponse(200, "no such user")
        if "/logout" in url:
            return FakeResponse(200, "bye")
        if "/me" in url:
            return FakeResponse(200, "<html>profile</html>")
        return FakeResponse(200, "ok")

    forms = [{"url": "http://target.test/login", "method": "POST", "params": ["username", "password"]}]
    context = ctx(discovered_forms=forms, discovered_urls=["http://target.test/logout", "http://target.test/me"], login_session={"cookie_rotation": {"kept": ["session"], "rotated": []}})
    findings = run(SessionAuthAnalyzer().analyze(TARGET, context, FakeSession(handler, cookies={"session": "abc"})))
    cats = {f.category for f in findings}
    check("session: fixation + logout + enumeration + rate_limit", {"session_fixation", "session_logout", "user_enumeration", "rate_limit"} <= cats, str(cats))
    rotated = run(SessionAuthAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, login_session={"cookie_rotation": {"kept": [], "rotated": ["session"]}}), FakeSession(handler)))
    check("session: چرخش کوکی → بدون fixation", not any(f.category == "session_fixation" for f in rotated))


def test_access() -> None:
    def handler(method, url, kw):
        data = kw.get("data") or {}

        if method == "POST" and "/profile" in url:
            return FakeResponse(200, '{"role": "admin"}' if "role" in data else '{"role": "user"}')
        if method == "OPTIONS":
            return FakeResponse(204, "", {"Allow": "GET, PATCH"})
        if method == "PATCH":
            return FakeResponse(200, "{}")
        if "/admin" in url:
            return FakeResponse(200, "<html>" + "admin console " * 30 + "</html>")
        if "shshpp2" in url:
            return FakeResponse(200, '{"id": "shshpp2"}')
        return FakeResponse(200, '{"id": "1"}')

    forms = [{"url": "http://target.test/profile", "method": "POST", "params": ["name", "email"]}]
    params = {"http://target.test/orders?id=1": ["id"]}
    findings = run(AccessControlAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_params=params), FakeSession(handler)))
    cats = {f.category for f in findings}
    check("access: mass assignment + method + hpp + forced browsing", {"mass_assignment", "http_methods", "hpp", "forced_browsing"} <= cats, str(cats))
    check("access: DELETE ارسال نمی‌شود", all(c[0] != "DELETE" for c in FakeSession(handler).calls))


def test_misc() -> None:
    def handler(method, url, kw):
        q = unquote(url)
        if "49" in q or "${7*7}" in q:
            return FakeResponse(200, "Hello 49")
        if "php://filter" in q:
            return FakeResponse(200, "PD9waHAKZWNobyAxOw==")
        if "__proto__" in q:
            return FakeResponse(200, '{"shadowscanPp": "ppx"}')
        if method == "POST" and "__proto__" in str(kw.get("content")):
            return FakeResponse(200, "{}")
        if method == "POST" and "graphql" in url:
            return FakeResponse(200, '{"data": {"__schema": {"types": [{"name": "Query"}]}}}' if "__schema" in str(kw.get("content")) else '{"data": {"__typename": "Query"}}')
        cookie = (kw.get("headers") or {}).get("Cookie", "")
        if "prefs=rO0AB" in cookie and not cookie.endswith("known"):
            return FakeResponse(500, "java.io.ObjectInputStream: invalid stream header")
        return FakeResponse(200, "ok")

    params = {"http://target.test/greet?name=x": ["name"]}
    ssti = run(SstiLfiAnalyzer().analyze(TARGET, ctx(discovered_params=params), FakeSession(handler)))
    check("ssti: ${7*7} → 49", any(f.category == "ssti" and f.severity.value == "critical" for f in ssti), str([(f.category, f.severity) for f in ssti]))
    check("lfi: php://filter", any(f.category == "lfi" and f.cwe_id == "CWE-98" for f in ssti))
    deser = run(DeserializationAnalyzer().analyze(TARGET, ctx(), FakeSession(handler, cookies={"prefs": "rO0ABXNyAB"})))
    check("deser: کوکی serial‌شده", len(deser) == 1 and deser[0].cwe_id == "CWE-502", str([f.title for f in deser]))
    pp = run(PrototypePollutionAnalyzer().analyze(TARGET, ctx(discovered_urls=["http://target.test/api/items"], discovered_params={"http://target.test/api/items?id=1": ["id"]}), FakeSession(handler)))
    check("prototype: query + json", len(pp) >= 1 and all(f.cwe_id == "CWE-1321" for f in pp), str([f.title for f in pp]))
    gql = run(GraphQLAnalyzer().analyze(TARGET, ctx(), FakeSession(handler)))
    check("graphql: introspection", len(gql) == 1 and "introspection" in gql[0].title, str([f.title for f in gql]))
    pm = run(PostMessageAnalyzer().analyze(TARGET, ctx(page_bodies={"http://target.test/spa": "<script>window.addEventListener('message', e => {location.href = e.data})</script>", "http://target.test/ok": "<script>window.addEventListener('message', e => { if (e.origin === 'https://x') {} })</script>"}), FakeSession(handler)))
    check("postmessage: بدون origin فقط", len(pm) == 1 and pm[0].location.endswith("/spa"), str([f.location for f in pm]))


def test_logic() -> None:
    def handler(method, url, kw):

        if method == "POST" and "/cart" in url:
            return FakeResponse(200, '{"total": -10}')
        if method == "POST" and "/redeem" in url:
            return FakeResponse(200, '{"redeemed": true}')
        if "/checkout/confirm" in url:
            return FakeResponse(200, "<html>done</html>")
        return FakeResponse(200, "<html>home</html>", {"Cache-Control": "public, max-age=60", "X-Cache": "HIT"} if "/home" not in url else {})

    def handler2(method, url, kw):
        r = handler(method, url, kw)
        if "shadowscan-cache-probe.example" in str((kw.get("headers") or {}).get("X-Forwarded-Host", "")):
            r.text += " shadowscan-cache-probe.example"
        return r

    forms = [{"url": "http://target.test/cart", "method": "POST", "params": ["qty"]}, {"url": "http://target.test/redeem", "method": "POST", "params": ["code"]}]
    findings = run(BusinessLogicAnalyzer().analyze(TARGET, ctx(discovered_forms=forms, discovered_urls=["http://target.test/checkout/confirm"]), FakeSession(handler2)))
    cats = {f.category for f in findings}
    check("logic: business + race + cache poisoning", {"business_logic", "race_condition", "cache_poisoning"} <= cats, str(cats))
    check("logic: cache poisoning بالا وقتی بازتاب هست", any(f.category == "cache_poisoning" and f.severity.value == "high" for f in findings))


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_union, test_surfaces, test_extra, test_session, test_access, test_misc, test_logic):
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


class Analyzers4OfflineTests(unittest.TestCase):
    def test_analyzers4(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های دور چهارم ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
