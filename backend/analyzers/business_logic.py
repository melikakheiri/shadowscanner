"""
آنالایزر منطق کسب‌وکار و کش:
  • مقدار منفی/صفر در فیلدهای تعداد/مبلغ (CWE-840)   • Race Condition روی فرم‌های کد/امتیاز (CWE-362)
  • پرش از مراحل چندمرحله‌ای (CWE-840)                 • Cache Poisoning heuristic (CWE-349)
Request Smuggling عمداً بررسی نمی‌شود (پرخطر؛ به پروکسی وابسته است).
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

logger = logging.getLogger("shadowscan.analyzers.business_logic")

QTY_RE = re.compile(r"(qty|quantity|amount|count|units|price|total)", re.I)
RACE_RE = re.compile(r"(coupon|code|redeem|points|balance|withdraw|transfer|vote|like|credit|gift)", re.I)
STEP_RE = re.compile(r"(step|confirm|payment|checkout|complete|finish|verify)", re.I)
CACHE_HEADERS = ("x-cache", "age", "cf-cache-status", "x-cache-lookup", "x-served-by", "via")
UNKEYED_HEADER = "X-Forwarded-Host"
PROBE = "shadowscan-cache-probe.example"
RACE_REQUESTS = 10


class BusinessLogicAnalyzer(BaseAnalyzer):
    name = "business_logic"
    description = "مقدار منفی، Race Condition، پرش از مرحله، Cache Poisoning (CWE-840/362/349)"
    phase = ScanPhase.VULN_TESTING
    category = "business_logic"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and (getattr(context, "discovered_forms", None) or context.discovered_urls))

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("business_logic: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []

        for form in getattr(context, "discovered_forms", None) or []:
            params = [str(p) for p in form.get("params") or []]
            if str(form.get("method", "")).upper() != "POST" or not params:
                continue
            data = {p: "1" for p in params}

            qty = next((p for p in params if QTY_RE.search(p)), None)
            if qty:
                try:
                    response = await session.request("POST", form["url"], data={**data, qty: "-1"}, follow_redirects=False)
                except Exception:
                    continue
                body = body_of(response).lower()
                if status_of(response) in (200, 201, 302) and ("-1" in body or "negative" in body or "-" in re.findall(r"-?\d+", body)[:1]):
                    findings.append(self._finding(target_url, form["url"], "business_logic", "CWE-840", Severity.LOW, Confidence.TENTATIVE, f"مقدار منفی در فیلد «{qty}» پذیرفته شد (HTTP {status_of(response)})."))

            race_field = next((p for p in params if RACE_RE.search(p)), None)
            if race_field:
                post_url = form["url"]
                race_payload = {**data, race_field: "SHSRACE1"}

                async def send(u: str = post_url, payload: dict = race_payload):
                    return await session.request("POST", u, data=payload, follow_redirects=False)
                try:
                    responses = await asyncio.gather(*[send() for _ in range(RACE_REQUESTS)], return_exceptions=True)
                except Exception:
                    responses = []
                ok = [r for r in responses if not isinstance(r, Exception) and status_of(r) < 400]
                if len(ok) >= 2:
                    findings.append(self._finding(target_url, form["url"], "race_condition", "CWE-362", Severity.HIGH, Confidence.FIRM, f"{len(ok)} از {RACE_REQUESTS} درخواست هم‌زمان با کد یکسان پذیرفته شد؛ منبع یک‌بارمصرف بدون قفل/idthempotency است."))

        for url in [u for u in context.discovered_urls if STEP_RE.search(u.split("://", 1)[-1])][:3]:
            try:
                response = await session.get(url, follow_redirects=False)
            except Exception:
                continue
            if status_of(response) == 200 and not any(w in body_of(response).lower() for w in ("login", "sign in", "ورود", "forbidden")):
                findings.append(self._finding(target_url, url, "business_logic", "CWE-840", Severity.LOW, Confidence.TENTATIVE, "مراحل پایانی (confirm/payment/checkout) مستقیم و بدون گذراندن مراحل قبل پاسخ می‌دهند."))

        # ── Cache poisoning heuristic ──
        try:
            base = await session.get(target_url)
        except Exception:
            base = None
        if base is not None:
            headers = {str(k).lower(): str(v) for k, v in (getattr(base, "headers", {}) or {}).items()}
            cacheable = any(h in headers for h in CACHE_HEADERS) or "public" in headers.get("cache-control", "")
            if cacheable:
                try:
                    probe = await session.get(target_url, headers={UNKEYED_HEADER: PROBE})
                except Exception:
                    probe = None
                if probe is not None and PROBE in body_of(probe):
                    findings.append(self._finding(target_url, target_url, "cache_poisoning", "CWE-349", Severity.HIGH, Confidence.TENTATIVE, "صفحه کش‌شونده است و مقدار هدر غیرکلیدی (X-Forwarded-Host) را بازتاب می‌دهد؛ پاسخ مسموم می‌تواند در کش برای همه ذخیره شود."))
                else:
                    findings.append(self._finding(target_url, target_url, "cache_poisoning", "CWE-349", Severity.INFO, Confidence.TENTATIVE, "صفحه کش‌شونده است (هدرهای cache دیده شد)؛ بازتاب ورودی غیرکلیدی در این بررسی دیده نشد."))

        return findings

    def _finding(self, target_url, location, category, cwe, severity, confidence, observation) -> FindingResult:
        titles = {"business_logic": "مشکل منطق کسب‌وکار", "race_condition": "احتمال Race Condition", "cache_poisoning": "Cache Poisoning (احتمال)"}
        return make_finding(
            title=titles[category],
            category=category,
            location=location,
            target=target_url,
            description=observation,
            cwe_id=cwe,
            severity=severity,
            confidence=confidence,
            http_method="POST" if category == "race_condition" else "GET",
            evidence_summary=observation[:200],
            include_poc=False,
            evidence=[EvidenceResult(ev_type="raw", title="مشاهده", raw_data=observation)],
        )
