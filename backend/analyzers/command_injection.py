"""
آنالایزر Command Injection (فاز vuln_testing — تست فعال، کم‌آزار) — CWE-78.

روش تشخیص:
  ۱) time-based: پاسخ پایه زمان‌گیری می‌شود؛ سپس «;sleep 5;» و «`sleep 5`» تزریق می‌شود.
     اگر پاسخ حداقل ۴ ثانیه طول کشید → یافته (با دو payload موافق: اطمینان FIRM، یکی: TENTATIVE).
  ۲) error-based: «;cat /etc/passwd» → اگر محتوای /etc/passwd در پاسخ بازتاب شد → بحرانی/قطعی.

فرمان‌ها بی‌آزارند (sleep / cat فایل عمومی) و هیچ داده‌ای تغییر نمی‌کنند.
"""

from __future__ import annotations

import logging
import time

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

logger = logging.getLogger("shadowscan.analyzers.command_injection")

SLEEP_SECONDS = 5
THRESHOLD_SECONDS = 4.0
TIME_PAYLOADS = (f";sleep {SLEEP_SECONDS};", f"`sleep {SLEEP_SECONDS}`")
PASSWD_PAYLOADS = (";cat /etc/passwd;", "../../../etc/passwd")
PASSWD_RE = ("root:x:0:0:", "root:*:0:0:", "daemon:x:1:1:", "/bin/bash")
MAX_TARGETS = 6


def _elapsed_since(start: float) -> float:
    return time.monotonic() - start


async def _timed(session, target: dict, value):
    start = time.monotonic()
    response = await fetch_target(session, target, value)
    return response, _elapsed_since(start)


class CommandInjectionAnalyzer(BaseAnalyzer):
    name = "command_injection"
    description = "تشخیص Command Injection با تزریق time-based و بازتاب /etc/passwd"
    phase = ScanPhase.VULN_TESTING
    category = "command_injection"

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
                "command_injection: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.",
                profile_name(session),
            )
            return []

        findings: list[FindingResult] = []
        budget = MAX_REQUESTS

        for target in iter_targets(context, max_urls=8)[:MAX_TARGETS]:
            if budget <= 1:
                return findings

            try:
                baseline, base_time = await _timed(session, target, None)
                budget -= 1
            except Exception:
                continue

            # ── ۱) بازتاب /etc/passwd ──
            for payload in PASSWD_PAYLOADS:
                if budget <= 0:
                    break
                try:
                    response = await fetch_target(session, target, payload)
                    budget -= 1
                except Exception:
                    continue
                snippet = _passwd_snippet(body_of(response))
                if snippet:
                    findings.append(self._finding(target_url, target, payload, Severity.CRITICAL, Confidence.CERTAIN, snippet))
                    break

            # ── ۲) time-based ──
            slow = 0
            longest = 0.0
            for payload in TIME_PAYLOADS:
                if budget <= 0:
                    break
                try:
                    response, elapsed = await _timed(session, target, payload)
                    budget -= 1
                except Exception:
                    continue
                longest = max(longest, elapsed)
                if elapsed - base_time >= THRESHOLD_SECONDS and int(getattr(response, "status_code", 0) or 0) < 500:
                    slow += 1

            if slow:
                confidence = Confidence.FIRM if slow >= 2 else Confidence.TENTATIVE
                findings.append(
                    self._finding(
                        target_url, target, TIME_PAYLOADS[0], Severity.CRITICAL, confidence,
                        f"پاسخ پایه {base_time:.2f}s، پاسخ با تزریق {longest:.2f}s ({slow} از {len(TIME_PAYLOADS)} payload تاخیر ایجاد کرد)",
                    )
                )
                break

        return findings

    def _finding(
        self,
        target_url: str,
        target: dict,
        payload: str,
        severity: Severity,
        confidence: Confidence,
        observation: str,
    ) -> FindingResult:
        return make_finding(
            title=f"Command Injection در پارامتر «{target['param']}» ({target['method']})",
            category="command_injection",
            location=target["url"],
            target=target_url,
            description=(
                f"ورودی پارامتر «{target['param']}» بدون پاک‌سازی به اجرای فرمان پوسته می‌رسد. {observation}"
            ),
            cwe_id="CWE-78",
            severity=severity,
            confidence=confidence,
            parameter=target["param"],
            http_method=target["method"],
            evidence_summary=observation[:200],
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
                    title="مشاهده",
                    response_data=observation,
                    extra_data={"observation": observation},
                ),
            ],
        )


def _passwd_snippet(body: str) -> str:
    lowered = body.lower()
    if any(marker in lowered for marker in PASSWD_RE):
        index = lowered.find("root:")
        return body[max(0, index - 40) : index + 200] if index >= 0 else body[:200]
    return ""
