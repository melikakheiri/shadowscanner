"""
آنالایزر کنترل دسترسی (فعال کم‌آزار):
  • Mass Assignment (CWE-915): اضافه‌کردن role=admin/is_admin=true به فرم پروفایل
  • Method Tampering (CWE-749): PATCH/PUT بدون احراز هویت پذیرفته می‌شود؟ (DELETE عمداً ارسال نمی‌شود)
  • HTTP Parameter Pollution (CWE-473): ?id=1&id=2
  • Forced Browsing (CWE-200): مسیرهای مدیریتی بدون لاگین (/admin، /phpmyadmin، /actuator …)
"""

from __future__ import annotations

import asyncio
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
from core.probe_utils import active_allowed, body_of, profile_name, status_of

logger = logging.getLogger("shadowscan.analyzers.access_control")

PROFILE_RE = re.compile(r"(profile|account|user|settings|password|update|me\b)", re.I)
EXTRA_FIELDS = {"role": "admin", "is_admin": "true", "isAdmin": "true", "admin": "1", "is_staff": "true", "account_type": "premium"}
REJECT_WORDS = ("unknown field", "not allowed", "invalid field", "extra fields", "read-only", "readonly", "mass assignment", "forbidden", "غیرمجاز", "نامعتبر")
ADMIN_PATHS = ("/admin", "/admin/", "/wp-admin", "/phpmyadmin", "/manager/html", "/console", "/actuator", "/actuator/env", "/swagger-ui", "/swagger-ui.html", "/v1/docs", "/.aws/credentials", "/backup", "/db-admin", "/pgadmin")
MAX_URLS = 3


class AccessControlAnalyzer(BaseAnalyzer):
    name = "access_control"
    description = "Mass Assignment، متدهای خطرناک، آلودگی پارامتر، مسیرهای مدیریتی بدون لاگین"
    phase = ScanPhase.VULN_TESTING
    category = "mass_assignment"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("access_control: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []

        # ── ۱) Mass Assignment ──
        candidates: list[tuple[str, list[str]]] = []
        for form in getattr(context, "discovered_forms", None) or []:
            if str(form.get("method", "")).upper() == "POST" and PROFILE_RE.search(form["url"]):
                candidates.append((form["url"], [str(p) for p in form.get("params") or []]))
        candidates = candidates[:MAX_URLS]
        for url, params in candidates:
            data = {p: "test" for p in params}
            try:
                baseline = await session.request("POST", url, data=data, follow_redirects=False)
                response = await session.request("POST", url, data={**data, **EXTRA_FIELDS}, follow_redirects=False)
            except Exception:
                continue
            body = body_of(response).lower()
            accepted = status_of(response) < 400 and not any(w in body for w in REJECT_WORDS)
            elevated = accepted and any(v in body for v in ("admin", "premium", "staff"))
            if elevated:
                findings.append(self._finding(target_url, url, "mass_assignment", "CWE-915", Severity.HIGH, Confidence.TENTATIVE, "فیلدهای role/is_admin به فرم اضافه شد و در پاسخ «admin» دیده شد؛ احتمال ارتقای دسترسی."))
            elif accepted and status_of(baseline) < 400 and body != body_of(baseline).lower():
                findings.append(self._finding(target_url, url, "mass_assignment", "CWE-915", Severity.LOW, Confidence.TENTATIVE, "فرم فیلدهای ناشناخته (role/is_admin) را رد نکرد؛ دستی بررسی کنید آیا ذخیره می‌شوند."))

        # ── ۲) Method tampering (بدون DELETE) ──
        for url in [target_url] + [u for u in context.discovered_urls if u != target_url][:2]:
            try:
                options = await session.request("OPTIONS", url, follow_redirects=False)
                allow = ""
                for key, value in (getattr(options, "headers", {}) or {}).items():
                    if str(key).lower() == "allow":
                        allow = str(value).upper()
                if "PATCH" in allow or "PUT" in allow:
                    response = await session.request("PATCH", url, content="{}", headers={"Content-Type": "application/json"}, follow_redirects=False)
                    if status_of(response) < 300:
                        findings.append(self._finding(target_url, url, "http_methods", "CWE-749", Severity.LOW, Confidence.TENTATIVE, f"PATCH روی این مسیر بدون احراز هویت پذیرفته شد (HTTP {status_of(response)})."))
            except Exception:
                continue

        # ── ۳) HPP ──
        for url, params in list(context.discovered_params.items())[:MAX_URLS]:
            if not params:
                continue
            param = params[0]
            try:
                single = await session.get(url)
                dup = await session.get(f"{url}&{param}=shshpp2")
            except Exception:
                continue
            if body_of(dup) != body_of(single) and status_of(dup) == 200:
                findings.append(self._finding(target_url, url, "hpp", "CWE-473", Severity.LOW, Confidence.TENTATIVE, f"با تکرار پارامتر «{param}» با مقدار متفاوت، پاسخ عوض شد؛ لایه‌های مختلف ممکن است مقدارهای متفاوتی ببینند."))

        # ── ۴) Forced browsing ──
        try:
            await session.get(target_url.rstrip("/") + "/shs-not-exist-9q", follow_redirects=False)
        except Exception:
            pass
        for path in ADMIN_PATHS:
            try:
                response = await session.get(target_url.rstrip("/") + path, follow_redirects=False)
            except Exception:
                continue
            if status_of(response) == 200 and len(body_of(response)) > 256 and not any(w in body_of(response).lower() for w in ("404", "not found", "login", "sign in")):
                findings.append(self._finding(target_url, target_url.rstrip("/") + path, "forced_browsing", "CWE-200", Severity.MEDIUM, Confidence.TENTATIVE, f"مسیر «{path}» بدون احراز هویت پاسخ محتوایی (HTTP 200) داد."))

        return findings

    def _finding(self, target_url, location, category, cwe, severity, confidence, observation) -> FindingResult:
        titles = {"mass_assignment": "Mass Assignment در فرم", "http_methods": "متد تغییردهنده بدون احراز هویت", "hpp": "آلودگی پارامتر HTTP (HPP)", "forced_browsing": "مسیر مدیریتی بدون لاگین"}
        return make_finding(
            title=titles[category],
            category=category,
            location=location,
            target=target_url,
            description=observation,
            cwe_id=cwe,
            severity=severity,
            confidence=confidence,
            evidence_summary=observation[:200],
            include_poc=False,
            evidence=[EvidenceResult(ev_type="raw", title="مشاهده", raw_data=observation)],
        )


async def _unused():  # pragma: no cover
    return asyncio.sleep(0)
