"""
بررسی تحمل اتصال کند (نشانه‌ی Slowloris) — CWE-400. نسخه‌ی اثبات‌گر، بدون DoS واقعی.

دو اتصال باز می‌شود که فقط بخشی از هدرها را می‌فرستند و نگه داشته می‌شوند (۳ ثانیه).
هم‌زمان یک درخواست عادی از اتصال سوم ارسال می‌شود؛ اگر پاسخ عادی آمد → سرور در برابر
اتصال‌های ناقص محدودیت دارد یا حداقل با ۲ اتصال مختل نمی‌شود (اطلاعات).
سپس بررسی می‌شود آیا اتصال ناقص بعد از زمان کوتاهی بسته می‌شود (read timeout دارد) یا نه.
"""

from __future__ import annotations

import asyncio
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
from core.probe_utils import active_allowed, profile_name
from core.raw_http import RawConnection
from core.scan_policy import ScopeViolation

logger = logging.getLogger("shadowscan.analyzers.slowloris_probe")

HOLD_SECONDS = 3.0
PARTIAL_HEAD = "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: shadowscan-slow\r\n"


class SlowlorisIndicatorAnalyzer(BaseAnalyzer):
    name = "slowloris_indicator"
    description = "نشانه‌ی پذیرش اتصال‌های ناقص/کند (Slowloris) با ۲ اتصال — CWE-400"
    phase = ScanPhase.VULN_TESTING
    category = "dos_limits"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("slowloris_indicator: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        scope = getattr(session, "scope", None)
        if scope is None:
            return []
        host_header = f"{scope.host}:{scope.port}" if scope.port not in (80, 443) else scope.host
        tls = scope.scheme == "https"

        held = []
        try:
            for _ in range(2):
                conn = RawConnection(scope.host, scope.port, tls, timeout=HOLD_SECONDS + 2, scope=scope)
                conn.connect()
                conn.send(PARTIAL_HEAD.format(host=host_header).encode())
                held.append(conn)
            start = time.monotonic()
            normal = RawConnection(scope.host, scope.port, tls, timeout=6.0, scope=scope)
            normal.connect()
            normal.send(f"GET / HTTP/1.1\r\nHost: {host_header}\r\n\r\n".encode())
            response = normal.read_response(timeout=6.0)
            elapsed = time.monotonic() - start
            normal.close()
            await asyncio.sleep(HOLD_SECONDS)
            # آیا سرور اتصال ناقص را خودش بسته است؟
            closed_by_server = 0
            for conn in held:
                try:
                    conn.sock.settimeout(0.5)
                    data = conn.sock.recv(1)
                    if not data:
                        closed_by_server += 1
                except Exception:
                    pass
                conn.close()
        except ScopeViolation:
            raise
        except Exception as exc:
            logger.debug("slowloris_indicator: %s", exc)
            return []

        if response is None:
            return [make_finding(
                title="درخواست عادی هنگام ۲ اتصال ناقص بی‌پاسخ ماند",
                category="dos_limits", location=target_url, target=target_url,
                description="با فقط ۲ اتصال ناقص، درخواست عادی جدید در ۶ ثانیه پاسخ نگرفت؛ سرور read-timeout/محدودیت اتصال ندارد و در برابر Slowloris آسیب‌پذیر است.",
                cwe_id="CWE-400", severity=Severity.HIGH, confidence=Confidence.TENTATIVE, http_method="GET", evidence_summary="normal request timed out", include_poc=False,
                evidence=[EvidenceResult(ev_type="raw", title="مشاهده", raw_data=f"2 partial connections held {HOLD_SECONDS}s; normal GET timed out")],
            )]
        return [make_finding(
            title="سرور اتصال‌های ناقص را نگه می‌دارد" if closed_by_server == 0 else "سرور اتصال‌های ناقص را می‌بندد (read-timeout فعال)",
            category="dos_limits", location=target_url, target=target_url,
            description=(f"درخواست عادی در {elapsed:.2f} ثانیه پاسخ گرفت. " + ("اتصال‌های ناقص تا ۳ ثانیه باز ماندند؛ read-timeout کوتاه/محدودیت اتصال توصیه می‌شود." if closed_by_server == 0 else "اتصال‌های ناقص توسط سرور بسته شدند؛ نشانه‌ی خوب.")),
            cwe_id="CWE-400", severity=Severity.LOW if closed_by_server == 0 else Severity.INFO, confidence=Confidence.FIRM, http_method="GET",
            evidence_summary=f"normal={elapsed:.2f}s closed_by_server={closed_by_server}/2", include_poc=False,
            evidence=[EvidenceResult(ev_type="raw", title="مشاهده", raw_data=f"normal response in {elapsed:.2f}s; server closed {closed_by_server}/2 partial connections")],
        )]
