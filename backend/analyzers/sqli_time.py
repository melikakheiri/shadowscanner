"""
آنالایزر SQL Injection time-based (فاز vuln_testing — تست فعال کم‌آزار) — CWE-89.

مکمل آنالایزر sqli (خطا/Boolean): اینجا تاخیر پایگاه داده با pg_sleep / WAITFOR DELAY / SLEEP
سنجیده می‌شود. پاسخ پایه زمان‌گیری می‌شود؛ تاخیر ≥ ۴ ثانیه → یافته (دو payload موافق → firm).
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
    describe_request,
    fetch_target,
    has_testable_input,
    iter_targets,
    profile_name,
)

logger = logging.getLogger("shadowscan.analyzers.sqli_time")

SLEEP_SECONDS = 5
THRESHOLD_SECONDS = 4.0
PAYLOADS = (f"'; SELECT pg_sleep({SLEEP_SECONDS})--", f"1; WAITFOR DELAY '0:0:{SLEEP_SECONDS}'--", f"' AND SLEEP({SLEEP_SECONDS})--")
MAX_TARGETS = 4


class SqlTimeBasedAnalyzer(BaseAnalyzer):
    name = "sqli_time"
    description = "SQL Injection time-based با pg_sleep / WAITFOR DELAY / SLEEP (CWE-89)"
    phase = ScanPhase.VULN_TESTING
    category = "sqli"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and has_testable_input(context))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("sqli_time: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []

        findings: list[FindingResult] = []
        budget = MAX_REQUESTS

        for target in iter_targets(context, max_urls=8)[:MAX_TARGETS]:
            if budget <= 1:
                return findings
            try:
                start = time.monotonic()
                await fetch_target(session, target, None)
                base_time = time.monotonic() - start
                budget -= 1
            except Exception:
                continue

            slow = 0
            longest = 0.0
            for payload in PAYLOADS:
                if budget <= 0:
                    break
                try:
                    start = time.monotonic()
                    await fetch_target(session, target, payload)
                    elapsed = time.monotonic() - start
                    budget -= 1
                except Exception:
                    continue
                longest = max(longest, elapsed)
                if elapsed - base_time >= THRESHOLD_SECONDS:
                    slow += 1

            if slow:
                findings.append(
                    make_finding(
                        title=f"SQL Injection (time-based) در پارامتر «{target['param']}» ({target['method']})",
                        category="sqli",
                        location=target["url"],
                        target=target_url,
                        description=(
                            f"پاسخ پایه {base_time:.2f} ثانیه ولی با تزریق تابع تاخیر پایگاه داده {longest:.2f} ثانیه شد "
                            f"({slow} از {len(PAYLOADS)} payload تاخیر ایجاد کرد)؛ ورودی در کوئری SQL ارزیابی می‌شود."
                        ),
                        cwe_id="CWE-89",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.FIRM if slow >= 2 else Confidence.TENTATIVE,
                        parameter=target["param"],
                        http_method=target["method"],
                        evidence_summary=f"پایه {base_time:.2f}s → تزریق {longest:.2f}s",
                        poc_payload=PAYLOADS[0],
                        evidence=[
                            EvidenceResult(ev_type="request", title="درخواست‌های تست", request_data="\n".join(describe_request(target, p) for p in PAYLOADS)),
                            EvidenceResult(ev_type="diff", title="زمان پاسخ", response_data=f"پایه: {base_time:.2f}s\nتزریق: {longest:.2f}s", extra_data={"base": base_time, "longest": longest}),
                        ],
                    )
                )
                break

        return findings
