"""
آنالایزر CSRF (فاز analysis — پسیو) — CWE-352.

برای هر فرم POST کشف‌شده بررسی می‌کند که آیا فیلد پنهان شبیه به توکن CSRF دارد
(csrf / xsrf / token / authenticity_token / __RequestVerificationToken …) و آیا
کوکی‌های نشست با SameSite=Lax/Strict محافظت شده‌اند.

  • فرم بدون توکن و بدون SameSite → متوسط
  • فرم بدون توکن ولی با SameSite → کم (فقط دفاع لایه‌ای؛ 老 مرورگرها/روش‌های دور زدن)
  • فرم با توکن → بدون یافته

هیچ درخواست POST ارسال نمی‌شود (تغییر داده‌ی هدف ممنوع است).
"""

from __future__ import annotations

import logging
import re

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
from core.probe_utils import body_of, post_forms

logger = logging.getLogger("shadowscan.analyzers.csrf")

TOKEN_PARAM_RE = re.compile(
    r"(csrf|xsrf|token|authenticity|nonce|_token|__requestverificationtoken|csrftoken|_csrf|antiforgery)",
    re.IGNORECASE,
)
STRICT_SAMESITE = ("lax", "strict")
MAX_FORMS = 10


def has_csrf_token(params: list[str]) -> bool:
    return any(TOKEN_PARAM_RE.search(str(name)) for name in params)


def _cookies_from_context(context: ScanContext) -> list[dict]:
    return list(getattr(context, "cookies", None) or [])


async def _cookies_from_response(session, target_url: str) -> list[dict]:
    try:
        response = await session.get(target_url)
    except Exception as exc:
        logger.debug("csrf: دریافت %s ناموفق: %s", target_url, exc)
        return []

    cookies: list[dict] = []
    headers = getattr(response, "headers", None) or {}
    items = headers.items() if hasattr(headers, "items") else headers
    get_list = getattr(headers, "get_list", None)
    raw_list = []
    if callable(get_list):
        try:
            raw_list = list(get_list("set-cookie"))
        except Exception:
            raw_list = []
    if not raw_list:
        raw_list = [str(value) for key, value in items if str(key).lower() == "set-cookie"]

    from analyzers.cookie_analyzer import parse_set_cookie  # lazy

    for raw in raw_list:
        name, attributes = parse_set_cookie(raw)
        if name:
            cookies.append({"name": name, "samesite": attributes.get("samesite") or ""})
    return cookies


def samesite_protection(cookies: list[dict]) -> str:
    """'all' | 'partial' | 'none' | 'no-session-cookie'"""
    from analyzers.cookie_analyzer import is_session_cookie  # lazy: ماژول به httpx وابسته است

    session_cookies = [c for c in cookies if is_session_cookie(str(c.get("name", "")))]
    if not session_cookies:
        return "no-session-cookie"
    values = [str(c.get("samesite") or "").lower() for c in session_cookies]
    if all(v in STRICT_SAMESITE for v in values):
        return "all"
    if any(v in STRICT_SAMESITE for v in values):
        return "partial"
    return "none"


class CsrfAnalyzer(BaseAnalyzer):
    name = "csrf"
    description = "فرم‌های POST بدون توکن CSRF و بدون محافظت SameSite (پسیو)"
    phase = ScanPhase.ANALYSIS
    category = "csrf"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and post_forms(context))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        forms = post_forms(context, limit=MAX_FORMS)
        if not forms:
            return []

        cookies = _cookies_from_context(context) or await _cookies_from_response(session, target_url)
        protection = samesite_protection(cookies)
        findings: list[FindingResult] = []

        for form in forms:
            if has_csrf_token(form["params"]):
                continue

            severity = Severity.MEDIUM if protection != "all" else Severity.LOW
            description = (
                f"فرم POST به «{form['url']}» فیلد پنهان توکن CSRF ندارد. "
                + (
                    "کوکی نشست SameSite=Lax/Strict هم ندارد؛ سایت‌های دیگر می‌توانند این فرم را از طرف کاربر لاگین‌شده ارسال کنند."
                    if protection != "all"
                    else "کوکی‌های نشست SameSite دارند که در مرورگرهای جدید محافظت می‌کند، ولی لایه‌ی توکن هم توصیه می‌شود (دفاع لایه‌ای)."
                )
            )
            findings.append(
                make_finding(
                    title=f"فرم بدون توکن CSRF: {form['url']}",
                    category="csrf",
                    location=form["url"],
                    target=target_url,
                    description=description,
                    cwe_id="CWE-352",
                    severity=severity,
                    confidence=Confidence.FIRM,
                    parameter=",".join(form["params"])[:200],
                    http_method="POST",
                    evidence_summary=f"params={','.join(form['params'])[:120]} samesite={protection}",
                    include_poc=False,
                    evidence=[
                        EvidenceResult(
                            ev_type="raw",
                            title="فرم کشف‌شده",
                            raw_data=f"POST {form['url']}\nparams: {', '.join(form['params'])}",
                            extra_data={"params": form["params"], "samesite": protection},
                        ),
                        EvidenceResult(
                            ev_type="poc",
                            title="PoC — بازتولید دستی (اجرا نشده)",
                            payload=(
                                "<form method='POST' action='" + form["url"] + "'>\n"
                                + "".join(f"  <input name='{p}' value='x'>\n" for p in form["params"])
                                + "  <input type='submit'>\n</form>"
                            ),
                            extra_data={"executed": False},
                        ),
                    ],
                )
            )

        return findings


def _unused(*_args):  # pragma: no cover
    return body_of(None)
