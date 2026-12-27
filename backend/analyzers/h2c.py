"""
آنالایزر h2c Smuggling (فعال کم‌آزار) — CWE-444.

درخواست HTTP/1.1 با «Connection: Upgrade, HTTP2-Settings» و «Upgrade: h2c» ارسال می‌شود.
اگر سرور/پروکسی با 101 Switching Protocols جواب داد، ارتقای h2c از بیرون پذیرفته می‌شود و
مهاجم می‌تواند درخواست‌های HTTP/2 را از طریق پروکسی قاچو کند (h2c smuggling). فقط ۱ درخواست.
"""

from __future__ import annotations

import base64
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
from core.probe_utils import active_allowed, profile_name
from core.raw_http import RawConnection
from core.scan_policy import ScopeViolation

logger = logging.getLogger("shadowscan.analyzers.h2c")

# HTTP2-Settings: SETTINGS frame خالی (payload = 0 با type=4, flags=0, stream=0)
H2C_SETTINGS = base64.urlsafe_b64encode(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00").decode().rstrip("=")


class H2cSmugglingAnalyzer(BaseAnalyzer):
    name = "h2c_smuggling"
    description = "پذیرش ارتقای h2c از بیرون (HTTP/2 smuggling) — CWE-444"
    phase = ScanPhase.VULN_TESTING
    category = "request_smuggling"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("h2c: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        scope = getattr(session, "scope", None)
        if scope is None:
            return []
        host_header = f"{scope.host}:{scope.port}" if scope.port not in (80, 443) else scope.host
        raw = (
            f"GET / HTTP/1.1\r\nHost: {host_header}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
            f"HTTP2-Settings: {H2C_SETTINGS}\r\nUser-Agent: shadowscan-h2c\r\n\r\n"
        ).encode("ascii")
        conn = RawConnection(scope.host, scope.port, scope.scheme == "https", timeout=5.0, scope=scope)
        try:
            conn.connect()
            conn.send(raw)
            response = conn.read_response(timeout=5.0)
        except ScopeViolation:
            raise
        except Exception as exc:
            logger.debug("h2c: %s", exc)
            return []
        finally:
            conn.close()

        if response is not None and response.status == 101:
            return [
                make_finding(
                    title="h2c Smuggling — ارتقای HTTP/2 از بیرون پذیرفته می‌شود",
                    category="request_smuggling",
                    location=target_url,
                    target=target_url,
                    description="سرور/پروکسی به درخواست ارتقای h2c از کلاینت بیرونی با «101 Switching Protocols» جواب داد؛ درخواست‌های HTTP/2 می‌توانند از پروکسی عبور کنند.",
                    cwe_id="CWE-444",
                    severity=Severity.HIGH,
                    confidence=Confidence.CERTAIN,
                    http_method="GET",
                    evidence_summary="HTTP/1.1 101 Switching Protocols (Upgrade: h2c)",
                    include_poc=False,
                    evidence=[EvidenceResult(ev_type="response", title="پاسخ سرور", response_data=response.raw[:600])],
                )
            ]
        return []
