"""
آنالایزر Path Traversal (فاز vuln_testing — تست فعال، کم‌آزار) — CWE-22.

پارامترهای کشف‌شده با «../../../../etc/passwd» و variants کدگذاری‌شده تست می‌شوند.
اگر محتوای /etc/passwd یا win.ini در پاسخ برگشت → یافته‌ی بحرانی/قطعی.
هیچ فایلی خارج از فایل‌های عمومی سیستم خوانده نمی‌شود و چیزی تغییر نمی‌کند.
"""

from __future__ import annotations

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
from core.probe_utils import (
    MAX_REQUESTS,
    active_allowed,
    body_of,
    describe_request,
    fetch_target,
    has_testable_input,
    iter_targets,
    profile_name,
)

logger = logging.getLogger("shadowscan.analyzers.path_traversal")

PAYLOADS = (
    "../../../../etc/passwd",
    "....//....//....//etc/passwd",
    "..%2f..%2f..%2fetc%2fpasswd",
    "..\\..\\..\\windows\\win.ini",
)
MARKERS = ("root:x:0:0:", "root:*:0:0:", "daemon:x:1:1:", "[fonts]", "[extensions]")
MAX_TARGETS = 6


def file_snippet(body: str) -> str:
    lowered = body.lower()
    if not any(marker in lowered for marker in MARKERS):
        return ""
    index = lowered.find("root:")
    if index < 0:
        index = lowered.find("[fonts]")
    if index < 0:
        index = lowered.find("[extensions]")
    return body[max(0, index - 20) : index + 240] if index >= 0 else body[:240]


class PathTraversalAnalyzer(BaseAnalyzer):
    name = "path_traversal"
    description = "تشخیص Path Traversal با خواندن /etc/passwd یا win.ini از پارامترها"
    phase = ScanPhase.VULN_TESTING
    category = "path_traversal"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and has_testable_input(context))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info(
                "path_traversal: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.",
                profile_name(session),
            )
            return []

        findings: list[FindingResult] = []
        budget = MAX_REQUESTS

        for target in iter_targets(context, max_urls=8)[:MAX_TARGETS]:
            if budget <= 0:
                return findings

            for payload in PAYLOADS:
                if budget <= 0:
                    break
                try:
                    response = await fetch_target(session, target, payload)
                    budget -= 1
                except Exception:
                    continue
                snippet = file_snippet(body_of(response))
                if snippet:
                    findings.append(self._finding(target_url, target, payload, snippet))
                    break

        return findings

    def _finding(self, target_url: str, target: dict, payload: str, snippet: str) -> FindingResult:
        return make_finding(
            title=f"Path Traversal در پارامتر «{target['param']}» ({target['method']})",
            category="path_traversal",
            location=target["url"],
            target=target_url,
            description=(
                f"مقدار «{payload}» در پارامتر «{target['param']}» باعث خواندن فایل سیستمی شد. "
                "مهاجم می‌تواند فایل‌های حساس (کدها، کلیدها، تنظیمات) را بخواند."
            ),
            cwe_id="CWE-22",
            severity=Severity.CRITICAL,
            confidence=Confidence.CERTAIN,
            parameter=target["param"],
            http_method=target["method"],
            evidence_summary=f"فایل سیستمی در پاسخ بازتاب شد: {snippet[:120]!r}",
            poc_payload=payload,
            evidence=[
                EvidenceResult(
                    ev_type="request",
                    title="درخواست تست",
                    request_data=describe_request(target, payload),
                    payload=payload,
                ),
                EvidenceResult(
                    ev_type="response",
                    title="بخشی از فایل خوانده‌شده",
                    response_data=snippet,
                ),
            ],
        )
