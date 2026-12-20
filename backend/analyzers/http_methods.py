"""
آنالایزر متدهای HTTP (فاز analysis — درخواست‌های سبک و کم‌آزار).

معادل بخشی از «attack surface» در OpenHack: بررسی می‌کند آیا متدهای غیرضروری
مثل TRACE فعال‌اند یا متدهای تغییر‌دهنده (PUT/DELETE) روی ریشه هدف مجاز شده‌اند.

فقط بر اساس پاسخ سرور تصمیم می‌گیرد؛ هیچ فرضی از روی «هدر Allow» تنها نمی‌سازد.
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
)
from core.finding_factory import make_finding

logger = logging.getLogger("shadowscan.analyzers.http_methods")

UNSAFE_METHODS = ("CONNECT", "PUT", "DELETE", "PATCH", "TRACE")


class HttpMethodsAnalyzer(BaseAnalyzer):
    name = "http_methods"
    description = "بررسی متدهای HTTP مجاز و فعال بودن TRACE"
    phase = ScanPhase.ANALYSIS
    category = "http_methods"

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        findings: list[FindingResult] = []

        allow_header = ""
        options_status = 0

        try:
            options = await session.request("OPTIONS", target_url)
            options_status = getattr(options, "status_code", 0)
            headers = getattr(options, "headers", {}) or {}
            allow_header = str(headers.get("allow") or headers.get("Allow") or "")
        except Exception as exc:
            logger.info("http_methods: OPTIONS ناموفق بود: %s", exc)
            return []

        allowed = {m.strip().upper() for m in allow_header.split(",") if m.strip()}
        findings.extend(
            await self._trace_findings(session, target_url, allowed, allow_header)
        )

        risky = sorted(m for m in allowed if m in UNSAFE_METHODS)

        if risky and "TRACE" not in risky:
            findings.append(
                make_finding(
                    title="متدهای HTTP تغییر‌دهنده روی ریشه هدف مجاز است",
                    category="http_methods",
                    location=target_url,
                    target=target_url,
                    description=(
                        f"سرور برای مسیر ریشه متدهای {', '.join(risky)} را اعلام می‌کند "
                        "(OPTIONS). متدهای غیرضروری سطح حمله را بزرگ می‌کنند و در صورت "
                        "ضعف در کنترل دسترسی می‌توانند به تغییر منابع منجر شوند."
                    ),
                    confidence=Confidence.FIRM,
                    http_method="OPTIONS",
                    cwe_id="CWE-650",
                    evidence_summary=f"OPTIONS → {options_status}؛ Allow: {allow_header[:200]}",
                    evidence=[
                        EvidenceResult(
                            ev_type="response",
                            title="پاسخ OPTIONS",
                            response_data=f"HTTP {options_status}\nAllow: {allow_header}",
                        )
                    ],
                )
            )

        return findings

    # ──────────────────────────────────────────
    async def _trace_findings(
        self,
        session,
        target_url: str,
        allowed: set[str],
        allow_header: str,
    ) -> list[FindingResult]:
        """اگر TRACE فعال باشد، با ارسال یک درخواست تأیید می‌کنیم (نه فقط هدر)."""
        if "TRACE" not in allowed:
            return []

        confirmed = False
        response_status = 0
        sample = ""

        try:
            trace = await session.request("TRACE", target_url)
            response_status = getattr(trace, "status_code", 0)
            body = (getattr(trace, "text", "") or "")[:2000]
            sample = body[:400]
            confirmed = response_status == 200 and bool(
                re.search(r"TRACE\s+/|message/http", body, re.IGNORECASE)
            )
        except Exception as exc:
            logger.info("http_methods: درخواست TRACE ناموفق بود: %s", exc)

        return [
            make_finding(
                title="متد TRACE فعال است (امکان Cross-Site Tracing)",
                category="http_methods",
                location=target_url,
                target=target_url,
                description=(
                    "سرور متد TRACE را می‌پذیرد و درخواست را بازتاب می‌دهد. این رفتار "
                    "می‌تواند برای دسترسی به هدرهای محافظت‌شده مثل کوکی HttpOnly در "
                    "سناریوی XST استفاده شود."
                    + (
                        " پاسخ TRACE مستقیماً تأیید شد."
                        if confirmed
                        else " تأیید با ارسال درخواست کامل نشد؛ بر پایه هدر Allow گزارش شده است."
                    )
                ),
                confidence=Confidence.CERTAIN if confirmed else Confidence.TENTATIVE,
                http_method="TRACE",
                cwe_id="CWE-693",
                evidence_summary=(
                    f"Allow: {allow_header[:150]} | TRACE → {response_status}"
                ),
                evidence=[
                    EvidenceResult(
                        ev_type="response",
                        title="پاسخ OPTIONS / TRACE",
                        response_data=(
                            f"OPTIONS Allow: {allow_header}\n"
                            f"TRACE status: {response_status}\n"
                            f"{sample}"
                        ),
                    )
                ],
            )
        ]
