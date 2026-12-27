"""
آنالایزر Host Header Injection (فاز vuln_testing — تست فعال کم‌آزار) — CWE-644.

سه درخواست GET با هدرهای میزبان جعلی (X-Forwarded-Host، Host، X-Forwarded-Server)
ارسال می‌شود؛ اگر نام میزبان جعلی در بدنه‌ی پاسخ یا هدر Location بازتاب شد، مهاجم
می‌تواند لینک‌های بازنشانی رمز/فراموشی رمز را مسموم کند. هیچ داده‌ای تغییر نمی‌کند.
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
from core.probe_utils import active_allowed, body_of, header_of, profile_name

logger = logging.getLogger("shadowscan.analyzers.host_header")

PROBE_HOST = "shadowscan-probe.example"
VARIANTS: tuple[tuple[str, dict[str, str]], ...] = (
    ("X-Forwarded-Host", {"X-Forwarded-Host": PROBE_HOST}),
    ("Host", {"Host": PROBE_HOST}),
    ("X-Forwarded-Server", {"X-Forwarded-Server": PROBE_HOST, "X-Forwarded-Host": PROBE_HOST}),
)
MAX_BODY = 200_000
LINK_PATH_RE = re.compile(r"(reset|password|forgot|login|account|link|url|redirect|callback|return|invite|share)", re.I)
MAX_URLS = 4


class HostHeaderInjectionAnalyzer(BaseAnalyzer):
    name = "host_header_injection"
    description = "بازتاب میزبان جعلی از هدر Host / X-Forwarded-Host در پاسخ (CWE-644)"
    phase = ScanPhase.VULN_TESTING
    category = "host_header_injection"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info(
                "host_header_injection: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.",
                profile_name(session),
            )
            return []

        findings: list[FindingResult] = []

        discovered = [u for u in context.discovered_urls if u != target_url]
        candidates = [target_url] + [u for u in discovered if LINK_PATH_RE.search(u.split("://", 1)[-1])] + [u for u in discovered if not LINK_PATH_RE.search(u.split("://", 1)[-1])]
        candidates = candidates[:MAX_URLS]

        for url in candidates:
            finding = await self._probe(session, url)
            if finding is not None:
                findings.append(finding)
                break

        return findings

    async def _probe(self, session, target_url: str) -> FindingResult | None:
        for label, headers in VARIANTS:
            try:
                response = await session.get(target_url, headers=headers)
            except Exception as exc:
                logger.debug("host_header: %s ناموفق: %s", label, exc)
                continue

            body = body_of(response)[:MAX_BODY]
            location = header_of(response, "location")
            reflected_in = ""

            if PROBE_HOST in body:
                reflected_in = "بدنه‌ی پاسخ"
                index = body.find(PROBE_HOST)
                excerpt = body[max(0, index - 120) : index + len(PROBE_HOST) + 60]
            elif PROBE_HOST in location:
                reflected_in = "هدر Location"
                excerpt = f"Location: {location}"
            else:
                continue

            return make_finding(
                    title=f"Host Header Injection از طریق {label}",
                    category="host_header_injection",
                    location=target_url,
                    target=target_url,
                    description=(
                        f"میزبان جعلی «{PROBE_HOST}» که در هدر {label} ارسال شد در {reflected_in} بازتاب شد. "
                        "اگر همین منطق در لینک‌های بازنشانی رمز یا ایمیل‌ها استفاده شود، مهاجم لینک‌های مسموم می‌سازد."
                    ),
                    cwe_id="CWE-644",
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    http_method="GET",
                    evidence_summary=f"{label}: {PROBE_HOST} → {reflected_in}",
                    include_poc=False,
                    evidence=[
                        EvidenceResult(
                            ev_type="request",
                            title="درخواست تست",
                            request_data=f"GET {target_url}\n{label}: {PROBE_HOST}",
                            payload=f"{label}: {PROBE_HOST}",
                        ),
                        EvidenceResult(
                            ev_type="response",
                            title="بازتاب میزبان جعلی",
                            response_data=excerpt,
                            extra_data={"reflected_in": reflected_in, "header": label},
                        ),
                        EvidenceResult(
                            ev_type="poc",
                            title="PoC — بازتولید دستی (اجرا نشده)",
                            payload=f"curl -s -H '{label}: {PROBE_HOST}' '{target_url}' | grep '{PROBE_HOST}'",
                            extra_data={"executed": False},
                        ),
                    ],
            )
        return None
