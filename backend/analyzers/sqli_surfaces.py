"""
آنالایزر سطح‌های دیگر تزریق (فعال) — CWE-89 / CWE-90.

جاهایی که SQL (یا LDAP/XPath/ORM) تزریق می‌شود ولی الان بررسی نمی‌شوند:
  • هدرها (User-Agent، Referer، X-Forwarded-For)   • کوکی‌های نشست   • مسیر URL (/users/1')
  • بدنه‌ی JSON پارامتردار                          • پارامترهای sort/order/limit
  • فرم لاگین: دور زدن با admin' -- و تزریق LDAP/XPath
خطاهای ORM (Hibernate/Doctrine/Sequelize) و NoSQL هم در امضاها هستند.
"""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import urlsplit

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)
from analyzers.sqli import ERROR_RE
from core.finding_factory import make_finding
from core.probe_utils import active_allowed, body_of, profile_name, status_of, with_param

logger = logging.getLogger("shadowscan.analyzers.sqli_surfaces")

EXTRA_ERRORS = (
    "org.hibernate", "querysyntaxexception", "hql", "doctrine", "sequelize", "sequelizedatabaseerror",
    "pg::syntaxerror", "invalid input syntax", "unclosed quotation", "xpath", "xmlsyntaxerror",
    "invalid dn syntax", "javax.naming", "ldap:", "bad search filter", "sqlite3.operationalerror",
)
INJECTION_RE = re.compile("|".join([p.pattern for p in (ERROR_RE,)] + [re.escape(e) for e in EXTRA_ERRORS]), re.IGNORECASE)
LDAP_RE = re.compile(r"(invalid dn|javax\.naming|ldap|bad search filter|xpath|xmlsyntaxerror)", re.IGNORECASE)
HEADER_SOURCES = ("User-Agent", "Referer", "X-Forwarded-For")
SORT_RE = re.compile(r"^(sort|order|order_by|orderby|limit|offset|column|field|dir|direction)$", re.I)
USER_RE = re.compile(r"(user|login|email|name|account|uname)", re.I)
PASS_RE = re.compile(r"(pass|pwd|secret|password)", re.I)
FAILURE_WORDS = ("invalid", "incorrect", "wrong", "failed", "failure", "error", "denied", "نادرست", "اشتباه", "نشد", "not found", "unknown user")
BYPASS_PAYLOADS = ("admin' --", "' OR '1'='1' --", "' OR 1=1--", "admin'#")
LDAP_PAYLOADS = ("*)(uid=*))(|(uid=*", "*)(uid=*)(", "' or '1'='1", "admin)(&)")
MAX_URLS = 4
MAX_PATH_URLS = 4


def _error_in(body: str, base: str) -> str:
    if INJECTION_RE.search(body) and not INJECTION_RE.search(base):
        match = INJECTION_RE.search(body)
        return body[max(0, match.start() - 60) : match.start() + 160]
    return ""


class SqlSurfacesAnalyzer(BaseAnalyzer):
    name = "sqli_surfaces"
    description = "تزریق SQL در هدر/کوکی/مسیر/JSON/sort، دور زدن لاگین، تزریق LDAP/XPath (CWE-89/90)"
    phase = ScanPhase.VULN_TESTING
    category = "sqli"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("sqli_surfaces: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []

        findings: list[FindingResult] = []
        try:
            baseline = await session.get(target_url)
            base_body = body_of(baseline)
        except Exception:
            return findings

        # ── ۱) هدرها ──
        for header in HEADER_SOURCES:
            try:
                response = await session.get(target_url, headers={header: "shadowscan'"})
            except Exception:
                continue
            snippet = _error_in(body_of(response), base_body)
            if snippet:
                findings.append(self._finding(target_url, target_url, f"هدر {header}", "GET", snippet, "sql", "CWE-89", Severity.HIGH))

        # ── ۲) کوکی‌ها ──
        get_cookies = getattr(session, "get_cookies", None)
        if callable(get_cookies):
            for name, value in list(get_cookies().items())[:4]:
                try:
                    response = await session.get(target_url, headers={"Cookie": f"{name}={value}'"})
                except Exception:
                    continue
                snippet = _error_in(body_of(response), base_body)
                if snippet:
                    findings.append(self._finding(target_url, target_url, f"کوکی {name}", "GET", snippet, "sql", "CWE-89", Severity.HIGH))

        # ── ۳) مسیر URL ──
        for url in [u for u in context.discovered_urls if re.search(r"/\d+(?:/|$)", urlsplit(u).path)][:MAX_PATH_URLS]:
            probe = re.sub(r"/(\d+)(/|$)", r"/\1' ", url, count=1).replace("' ", "'")
            try:
                response = await session.get(probe)
            except Exception:
                continue
            snippet = _error_in(body_of(response), "")
            if snippet:
                findings.append(self._finding(target_url, url, "مسیر URL", "GET", snippet, "sql", "CWE-89", Severity.HIGH))

        # ── ۴) بدنه‌ی JSON ──
        urls: list[str] = []
        for form in getattr(context, "discovered_forms", None) or []:
            if form["url"] not in urls:
                urls.append(form["url"])
        for url in list(context.discovered_params)[:2]:
            if url not in urls:
                urls.append(url)
        for url in urls[:MAX_URLS]:
            params = list(context.discovered_params.get(url) or []) or next((f["params"] for f in context.discovered_forms if f["url"] == url), [])
            body = {p: "shadowscan'" for p in params[:6]} or {"id": "shadowscan'"}
            try:
                response = await session.request("POST", url, content=json.dumps(body), headers={"Content-Type": "application/json"})
            except Exception:
                continue
            snippet = _error_in(body_of(response), "")
            if snippet:
                findings.append(self._finding(target_url, url, "بدنه‌ی JSON", "POST", snippet, "sql", "CWE-89", Severity.HIGH, parameter=",".join(list(body)[:3])))

        # ── ۵) پارامترهای sort/order ──
        for url, params in list(context.discovered_params.items())[:8]:
            for param in [p for p in params if SORT_RE.match(p)][:1]:
                try:
                    response = await session.get(with_param(url, param, "'"))
                except Exception:
                    continue
                snippet = _error_in(body_of(response), "")
                if snippet:
                    findings.append(self._finding(target_url, url, f"پارامتر {param}", "GET", snippet, "sql", "CWE-89", Severity.HIGH, parameter=param))

        # ── ۶) فرم لاگین: دور زدن و LDAP/XPath ──
        for form in self._login_forms(context)[:3]:
            await self._login_checks(target_url, form, session, findings)

        return findings

    def _login_forms(self, context) -> list[dict]:
        forms = []
        for form in getattr(context, "discovered_forms", None) or []:
            params = [str(p) for p in form.get("params") or []]
            if str(form.get("method", "")).upper() == "POST" and any(PASS_RE.search(p) for p in params):
                forms.append({**form, "params": params})
        return forms

    async def _login_checks(self, target_url, form, session, findings) -> None:
        params = form["params"]
        user_field = next((p for p in params if USER_RE.search(p)), params[0])
        pass_field = next((p for p in params if PASS_RE.search(p)), params[-1])

        def data(user, password):
            return {p: ("x" if p not in (user_field, pass_field) else "") for p in params} | {user_field: user, pass_field: password}

        try:
            baseline = await session.request("POST", form["url"], data=data("shsnonexistent9q", "wrongpass"), follow_redirects=False)
        except Exception:
            return
        base = body_of(baseline).lower()
        base_status = status_of(baseline)

        for payload in BYPASS_PAYLOADS:
            try:
                response = await session.request("POST", form["url"], data=data(payload, "x"), follow_redirects=False)
            except Exception:
                continue
            body = body_of(response).lower()
            set_cookie = "set-cookie" in {str(k).lower() for k in (getattr(response, "headers", {}) or {})}
            redirected_to_other = base_status in (401, 403) and status_of(response) in (301, 302, 303)
            success = (not any(w in body for w in FAILURE_WORDS) and body != base and status_of(response) in (200, 301, 302, 303)) or set_cookie or redirected_to_other
            if success and not any(w in body for w in FAILURE_WORDS):
                findings.append(self._finding(target_url, form["url"], f"فرم لاگین (فیلد {user_field})", "POST", f"با «{payload}» پاسخ متفاوت از پاسخ «رمز غلط» داده شد (وضعیت {status_of(response)}، کوکی جدید: {set_cookie}).", "sqli", "CWE-89", Severity.HIGH, confidence=Confidence.TENTATIVE, parameter=user_field))
                break

        for payload in LDAP_PAYLOADS:
            try:
                response = await session.request("POST", form["url"], data=data(payload, "x"), follow_redirects=False)
            except Exception:
                continue
            body = body_of(response)
            if LDAP_RE.search(body) and not LDAP_RE.search(base):
                findings.append(self._finding(target_url, form["url"], f"فرم لاگین (فیلد {user_field})", "POST", "سرور خطای LDAP/XPath برگرداند؛ ورودی بدون پاک‌سازی به پرس‌وجو می‌رسد.", "ldap_injection", "CWE-90", Severity.HIGH, parameter=user_field))
                break

    def _finding(self, target_url, location, surface, method, observation, category, cwe, severity, confidence=Confidence.FIRM, parameter="") -> FindingResult:
        return make_finding(
            title=f"تزریق در {surface}" + (" (LDAP/XPath)" if category == "ldap_injection" else ""),
            category=category,
            location=location,
            target=target_url,
            description=f"{surface}: {observation}",
            cwe_id=cwe,
            severity=severity,
            confidence=confidence,
            parameter=parameter or surface,
            http_method=method,
            evidence_summary=observation[:200],
            evidence=[
                EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"{method} {location} — سطح: {surface}"),
                EvidenceResult(ev_type="response", title="مشاهده", response_data=observation[:400]),
            ],
        )
