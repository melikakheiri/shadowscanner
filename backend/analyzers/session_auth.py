"""
آنالایزر نشست و احراز هویت (فعال کم‌آزار) — CWE-384 / CWE-613 / CWE-204 / CWE-307.

  • Session Fixation: اگر کوکی نشستِ قبل از لاگین بعد از لاگین (با AuthConfig) مقدارش عوض نشود → بالا
    (orchestrator مقدار قبل/بعد را در context.login_session["cookie_rotation"] می‌گذارد)
  • Logout: بعد از GET /logout، کوکی قبلی هنوز صفحه‌ی محافظت‌شده را باز می‌کند → متوسط
  • User Enumeration: پاسخ لاگین برای «admin» و یک نام تصادفی متفاوت است → کم
  • Rate Limit: ۶ تلاش رمز غلط پشت هم بلاک نمی‌شود → متوسط
"""

from __future__ import annotations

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
from analyzers.sqli_surfaces import FAILURE_WORDS, PASS_RE, USER_RE
from core.finding_factory import make_finding
from core.probe_utils import active_allowed, body_of, profile_name, status_of

logger = logging.getLogger("shadowscan.analyzers.session_auth")

LOGOUT_RE = re.compile(r"(logout|sign[-_]?out|logoff)", re.I)
PROTECTED_RE = re.compile(r"(me|profile|account|dashboard|admin|protected|settings|home|welcome)", re.I)
BLOCK_WORDS = ("captcha", "recaptcha", "too many", "locked", "try again later", "rate limit", "بلاک", "قفل")
ATTEMPTS = 6


def _login_form(context):
    for form in getattr(context, "discovered_forms", None) or []:
        params = [str(p) for p in form.get("params") or []]
        if str(form.get("method", "")).upper() == "POST" and any(PASS_RE.search(p) for p in params):
            return {**form, "params": params}
    return None


def _fields(params):
    user = next((p for p in params if USER_RE.search(p)), params[0])
    password = next((p for p in params if PASS_RE.search(p)), params[-1])
    return user, password


class SessionAuthAnalyzer(BaseAnalyzer):
    name = "session_auth"
    description = "Session Fixation، اعتبار نشست بعد از خروج، کشف نام کاربری، نبود محدودیت تلاش (CWE-384/613/204/307)"
    phase = ScanPhase.VULN_TESTING
    category = "session_fixation"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and (getattr(context, "login_session", None) or _login_form(context) or any(LOGOUT_RE.search(u) for u in context.discovered_urls)))

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("session_auth: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []

        # ── ۱) Session Fixation ──
        rotation = (getattr(context, "login_session", None) or {}).get("cookie_rotation") or {}
        kept = [n for n in rotation.get("kept", []) if "session" in n.lower() or "sid" in n.lower() or "auth" in n.lower() or "token" in n.lower()]
        if kept:
            findings.append(self._finding(target_url, target_url, "session_fixation", "CWE-384", Severity.HIGH, Confidence.FIRM,
                                          f"کوکی نشست «{', '.join(kept)}» قبل از لاگین صادر شده و بعد از لاگین موفق مقدارش عوض نشد؛ مهاجم می‌تواند کوکی خودش را به قربانی بچسباند و بعد از ورود قربانی از نشست او استفاده کند.",
                                          extra=rotation))

        # ── ۲) Logout ──
        logout_url = next((u for u in context.discovered_urls if LOGOUT_RE.search(u)), None)
        protected_url = next((u for u in context.discovered_urls if PROTECTED_RE.search(urlsplit(u).path) and not LOGOUT_RE.search(u) and not re.search(r"login|signin|auth", urlsplit(u).path, re.I)), None)
        get_cookies = getattr(session, "get_cookies", None)
        if logout_url and protected_url and callable(get_cookies):
            before = get_cookies()
            cookie_header = "; ".join(f"{k}={v}" for k, v in before.items())
            try:
                await session.get(logout_url, follow_redirects=False)
                response = await session.get(protected_url, headers={"Cookie": cookie_header}, follow_redirects=False)
            except Exception:
                response = None
            if response is not None and status_of(response) == 200 and not any(w in body_of(response).lower() for w in ("login", "sign in", "ورود")):
                findings.append(self._finding(target_url, logout_url, "session_logout", "CWE-613", Severity.MEDIUM, Confidence.FIRM,
                                              f"بعد از خروج، کوکی نشست قبلی همچنان صفحه‌ی «{protected_url}» را باز می‌کند؛ نشست در سرور باطل نمی‌شود."))

        # ── ۳ و ۴) User Enumeration و Rate Limit روی فرم لاگین ──
        form = _login_form(context)
        if form:
            user_field, pass_field = _fields(form["params"])
            data = {p: "x" for p in form["params"]}
            try:
                r_admin = await session.request("POST", form["url"], data={**data, user_field: "admin", pass_field: "wrongpw1"}, follow_redirects=False)
                r_random = await session.request("POST", form["url"], data={**data, user_field: "shsnonexistent9q", pass_field: "wrongpw1"}, follow_redirects=False)
            except Exception:
                r_admin = r_random = None
            if r_admin is not None and r_random is not None:
                a, b = body_of(r_admin).lower(), body_of(r_random).lower()
                longest = max(len(a), len(b)) or 1
                if a != b and (abs(len(a) - len(b)) / longest > 0.02 or status_of(r_admin) != status_of(r_random)):
                    findings.append(self._finding(target_url, form["url"], "user_enumeration", "CWE-204", Severity.LOW, Confidence.TENTATIVE,
                                                  "پاسخ لاگین برای نام «admin» و یک نام تصادفی متفاوت است؛ مهاجم می‌فهمد کدام نام کاربری وجود دارد."))
            blocked = False
            for _ in range(ATTEMPTS):
                try:
                    r = await session.request("POST", form["url"], data={**data, user_field: "admin", pass_field: "wrongpw1"}, follow_redirects=False)
                except Exception:
                    blocked = True
                    break
                if status_of(r) in (429, 403, 423) or any(w in body_of(r).lower() for w in BLOCK_WORDS):
                    blocked = True
                    break
            if not blocked:
                findings.append(self._finding(target_url, form["url"], "rate_limit", "CWE-307", Severity.MEDIUM, Confidence.FIRM,
                                              f"{ATTEMPTS} تلاش رمز غلط پشت‌هم‌سرهم هیچ محدودیتی (429/کپچا/قفل) ایجاد نکرد؛ رمز قابل حدس‌زدن است."))

        return findings

    def _finding(self, target_url, location, category, cwe, severity, confidence, observation, extra=None) -> FindingResult:
        return make_finding(
            title={
                "session_fixation": "Session Fixation — کوکی نشست بعد از ورود عوض نمی‌شود",
                "session_logout": "نشست بعد از خروج باطل نمی‌شود",
                "user_enumeration": "کشف نام کاربری از تفاوت پیام لاگین",
                "rate_limit": "نبود محدودیت تلاش ورود",
            }[category],
            category=category,
            location=location,
            target=target_url,
            description=observation,
            cwe_id=cwe,
            severity=severity,
            confidence=confidence,
            http_method="GET" if category in ("session_fixation", "session_logout") else "POST",
            evidence_summary=observation[:200],
            include_poc=False,
            evidence=[EvidenceResult(ev_type="raw", title="مشاهده", raw_data=observation, extra_data=extra or {})],
        )


def _unused(*_):  # pragma: no cover
    return FAILURE_WORDS
