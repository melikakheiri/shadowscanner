"""
آنالایزر رمزهای پیش‌فرض (فعال) — CWE-798 / CWE-307.

  • فرم لاگین: فهرست کامل رمزهای پیش‌فرض رایج (حدود ۲۰ ترکیب) آزموده می‌شود.
  • صفحاتی که HTTP Basic می‌خواهند (مانند /manager/html تامکت): admin/admin، tomcat/tomcat، admin/password.
  • اگر نشانه‌ی قفل حساب (403/423/کپچا) دیده شد، برای آن فرم متوقف می‌شود تا حسابی قفل نشود.
موفقیت = پاسخ متفاوت از «رمز غلط» + کوکی/redirect/نبود پیام خطا.
"""

from __future__ import annotations

import base64
import logging

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)
from core.finding_factory import make_finding
from core.probe_utils import active_allowed, body_of, profile_name, status_of

logger = logging.getLogger("shadowscan.analyzers.default_creds")

USER_PASS_PAIRS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"), ("admin", "123456"), ("admin", "12345678"),
    ("admin", "changeme"), ("admin", "letmein"), ("admin", "qwerty"), ("admin", ""), ("admin", "Password1"),
    ("root", "root"), ("root", "toor"), ("root", "password"), ("administrator", "administrator"), ("administrator", "admin"),
    ("guest", "guest"), ("user", "user"), ("test", "test"), ("demo", "demo"), ("tomcat", "tomcat"), ("manager", "manager"),
    ("operator", "operator"), ("support", "support"), ("admin@admin.com", "admin"),
)
BASIC_PAIRS = (("admin", "admin"), ("admin", "password"), ("tomcat", "tomcat"), ("manager", "manager"), ("admin", "changeme"))
BASIC_PATHS = ("/manager/html", "/manager/status", "/admin", "/phpmyadmin/", "/console", "/actuator", "/cobbler_api", "/jenkins/")
LOCK_WORDS = ("captcha", "recaptcha", "locked", "too many", "try again later", "attempts", "قفل", "بلاک")
FAILURE_WORDS = ("invalid", "incorrect", "wrong", "failed", "failure", "error", "denied", "نادرست", "اشتباه", "not found", "unknown user", "no such")
import re  # noqa: E402

from analyzers.sqli_surfaces import PASS_RE, USER_RE  # noqa: E402


def _login_forms(context):
    forms = []
    for form in getattr(context, "discovered_forms", None) or []:
        params = [str(p) for p in form.get("params") or []]
        if str(form.get("method", "")).upper() == "POST" and any(PASS_RE.search(p) for p in params):
            forms.append({**form, "params": params})
    return forms[:3]


class DefaultCredentialsAnalyzer(BaseAnalyzer):
    name = "default_credentials"
    description = "رمزهای پیش‌فرض روی فرم لاگین و صفحات Basic Auth (CWE-798)"
    phase = ScanPhase.VULN_TESTING
    category = "default_credentials"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("default_creds: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []

        # ── فرم‌های لاگین ──
        for form in _login_forms(context):
            params = form["params"]
            user_field = next((p for p in params if USER_RE.search(p)), params[0])
            pass_field = next((p for p in params if PASS_RE.search(p)), params[-1])
            data_base = {p: "x" for p in params}
            try:
                baseline = await session.request("POST", form["url"], data={**data_base, user_field: "shsnonexistent9q", pass_field: "wrongpw1"}, follow_redirects=False)
            except Exception:
                continue
            base_body = body_of(baseline).lower()

            for user, password in USER_PASS_PAIRS:
                try:
                    response = await session.request("POST", form["url"], data={**data_base, user_field: user, pass_field: password}, follow_redirects=False)
                except Exception:
                    continue
                body = body_of(response).lower()
                if status_of(response) in (403, 423) or any(w in body for w in LOCK_WORDS):
                    logger.info("default_creds: نشانه‌ی قفل حساب در %s؛ متوقف شد.", form["url"])
                    break
                headers = {str(k).lower() for k in (getattr(response, "headers", {}) or {})}
                set_cookie = "set-cookie" in headers
                success = status_of(response) in (200, 301, 302, 303) and not any(w in body for w in FAILURE_WORDS) and (set_cookie or body != base_body)
                if success:
                    findings.append(make_finding(
                        title=f"رمز پیش‌فرض معتبر روی فرم لاگین: {user} / {'(خالی)' if not password else password}",
                        category="default_credentials",
                        location=form["url"],
                        target=target_url,
                        description=f"با نام کاربری «{user}» و رمز پیش‌فرض، ورود پذیرفته شد (HTTP {status_of(response)}، کوکی جدید: {set_cookie}).",
                        cwe_id="CWE-798",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CERTAIN,
                        parameter=user_field,
                        http_method="POST",
                        evidence_summary=f"{user} / {'(خالی)' if not password else password} → HTTP {status_of(response)}",
                        include_poc=False,
                        evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"POST {form['url']}\n{user_field}={user}\n{pass_field}=***")],
                    ))
                    break

        # ── صفحات Basic Auth ──
        root = target_url.rstrip("/")
        for path in BASIC_PATHS:
            try:
                probe = await session.get(root + path, follow_redirects=False)
            except Exception:
                continue
            if status_of(probe) != 401:
                continue
            for user, password in BASIC_PAIRS:
                token = base64.b64encode(f"{user}:{password}".encode()).decode()
                try:
                    response = await session.get(root + path, headers={"Authorization": f"Basic {token}"}, follow_redirects=False)
                except Exception:
                    continue
                if status_of(response) not in (401, 403):
                    findings.append(make_finding(
                        title=f"رمز پیش‌فرض معتبر روی «{path}»: {user} / {password}",
                        category="default_credentials",
                        location=root + path,
                        target=target_url,
                        description=f"صفحه‌ای که احراز هویت Basic می‌خواهد با رمز پیش‌فرض باز شد (HTTP {status_of(response)}).",
                        cwe_id="CWE-798",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CERTAIN,
                        http_method="GET",
                        evidence_summary=f"Basic {user} / {password} → HTTP {status_of(response)}",
                        include_poc=False,
                        evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"GET {root + path}\nAuthorization: Basic ***")],
                    ))
                    break
        return findings


def _unused(*_):  # pragma: no cover
    return re.compile("")
