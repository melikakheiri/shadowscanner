"""
آنالایزر CRLF Injection / Header Injection (فاز vuln_testing — تست فعال کم‌آزار) — CWE-93.

در پارامترهای GET، دنباله‌ی %0d%0a + یک هدر نشانگر تزریق می‌شود (بدون encode مجدد).
اگر هدر نشانگر در پاسخ سرور ظاهر شد → تزریق به هدر (قطعی، بالا: cache poisoning / open redirect /
session fixation). اگر فقط مقدار decode‌شده در بدنه بازتاب شد → کم (فقط بازتاب).
Request Smuggling عمداً بررسی نمی‌شود (پرخطر و وابسته به معماری پروکسی).
"""

from __future__ import annotations

import logging
from urllib.parse import parse_qsl, urlsplit, urlunsplit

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
from core.probe_utils import active_allowed, body_of, has_testable_input, header_of, profile_name

logger = logging.getLogger("shadowscan.analyzers.crlf")

PROBE_HEADER = "X-ShadowScan-Probe"
INJECT = f"%0d%0a{PROBE_HEADER}%3A1"
MAX_TARGETS = 10


def crlf_url(url: str, param: str) -> str:
    """مقدار پارامتر را با CRLF کدگذاری‌شده (یک بار) جایگزین می‌کند؛ بقیه‌ی پارامترها دست‌نخورده."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pieces: list[str] = []
    replaced = False
    for key, value in pairs:
        if key == param:
            pieces.append(f"{key}={value}{INJECT}")
            replaced = True
        else:
            pieces.append(f"{key}={value}")
    if not replaced:
        pieces.append(f"{param}={INJECT}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "&".join(pieces), ""))


class CrlfInjectionAnalyzer(BaseAnalyzer):
    name = "crlf_injection"
    description = "تزریق CRLF در پارامتر → هدر پاسخ جعلی (CWE-93)"
    phase = ScanPhase.VULN_TESTING
    category = "crlf_injection"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and has_testable_input(context))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("crlf: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []

        findings: list[FindingResult] = []

        for url, params in list(context.discovered_params.items())[:MAX_TARGETS]:
            for param in list(params)[:2]:
                probe_url = crlf_url(url, param)
                try:
                    response = await session.get(probe_url, follow_redirects=False)
                except Exception:
                    continue

                injected = header_of(response, PROBE_HEADER)
                body = body_of(response)

                if injected:
                    findings.append(self._finding(target_url, url, param, probe_url, Severity.HIGH, Confidence.CERTAIN,
                                                  f"هدر «{PROBE_HEADER}: {injected}» در پاسخ ظاهر شد؛ مهاجم می‌تواند هدرهای پاسخ (Set-Cookie، Location، Cache-Control) را جعل کند."))
                elif f"{PROBE_HEADER}: 1" in body:
                    findings.append(self._finding(target_url, url, param, probe_url, Severity.LOW, Confidence.TENTATIVE,
                                                  "دنباله‌ی CRLF در بدنه‌ی پاسخ بازتاب شد (بدون تزریق به هدر)."))
                if injected or f"{PROBE_HEADER}: 1" in body:
                    break

        return findings

    def _finding(self, target_url, url, param, probe_url, severity, confidence, observation) -> FindingResult:
        return make_finding(
            title=f"CRLF Injection در پارامتر «{param}»",
            category="crlf_injection",
            location=url,
            target=target_url,
            description=f"پارامتر «{param}» دنباله‌ی CRLF را فیلتر نمی‌کند. {observation}",
            cwe_id="CWE-93",
            severity=severity,
            confidence=confidence,
            parameter=param,
            http_method="GET",
            evidence_summary=observation[:200],
            poc_payload=INJECT,
            evidence=[
                EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"GET {probe_url}", payload=INJECT),
                EvidenceResult(ev_type="response", title="مشاهده", response_data=observation),
            ],
        )
