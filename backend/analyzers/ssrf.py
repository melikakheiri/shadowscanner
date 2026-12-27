"""
آنالایزر SSRF (فاز vuln_testing — تست فعال) — CWE-918.

روش تشخیص (مثل Burp Collaborator ولی کاملاً محلی):
  • یک HTTP listener موقت روی اسکنر باز می‌شود (پورت تصادفی) با مسیر یکتا /ssrf-<token>.
  • در هر پارامتر، آدرس listener با دو میزبان (آدرس قابل‌دسترس اسکنر و 127.0.0.1) و نیز
    file:///etc/passwd تزریق می‌شود.
  • اگر بدنه‌ی پاسخ نشانگر listener را برگرداند (سرور URL را fetch و بازتاب کرده) یا
    محتوای /etc/passwd را → قطعی؛ اگر فقط listener درخواست گرفت → blind SSRF (tentative).

هیچ درخواستی به میزبان بیرونی از سمت اسکنر ارسال نمی‌شود (فقط به هدف).
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import secrets
import socket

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

logger = logging.getLogger("shadowscan.analyzers.ssrf")

MARKER = "SHADOWSCAN-SSRF"
PASSWD_MARKERS = ("root:x:0:0:", "root:*:0:0:")
MAX_TARGETS = 6
URL_PARAM_RE = re.compile(r"(url|uri|link|host|dest|target|path|feed|src|callback|redirect|next|page|site|domain|fetch|proxy|load)", re.I)


def callback_host() -> str:
    """میزبانی که هدف می‌تواند به آن برسد: تنظیم صریح یا آدرس شبکه‌ی همین ماشین."""
    explicit = os.environ.get("SHADOWSCAN_CALLBACK_HOST", "").strip()
    if explicit:
        return explicit
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "127.0.0.1"


class CallbackListener:
    """HTTP listener موقت برای ثبت درخواست‌هایی که هدف به ما می‌فرستد."""

    def __init__(self) -> None:
        self.token = secrets.token_hex(6)
        self.hits: list[str] = []
        self.server: asyncio.AbstractServer | None = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://{callback_host()}:{self.port}/ssrf-{self.token}"

    @property
    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/ssrf-{self.token}"

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "0.0.0.0", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(4096)
        self.hits.append(data.split(b"\r\n", 1)[0].decode("latin-1"))
        body = f"{MARKER} {self.token}".encode("ascii")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        await writer.drain()
        writer.close()

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


class SsrfAnalyzer(BaseAnalyzer):
    name = "ssrf"
    description = "تشخیص SSRF با listener محلی و خواندن file:// (CWE-918)"
    phase = ScanPhase.VULN_TESTING
    category = "ssrf"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and has_testable_input(context))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("ssrf: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []

        listener = CallbackListener()
        try:
            await listener.start()
        except Exception as exc:
            logger.warning("ssrf: listener باز نشد: %s", exc)
            return []

        findings: list[FindingResult] = []
        blind: list[tuple[dict, int]] = []
        budget = MAX_REQUESTS

        try:
            targets = iter_targets(context, max_urls=14)
            targets.sort(key=lambda t: 0 if URL_PARAM_RE.search(t["param"]) else 1)
            for target in targets[:MAX_TARGETS]:
                payloads = [listener.url, listener.local_url, "file:///etc/passwd"]
                hits_before = len(listener.hits)
                for payload in payloads:
                    if budget <= 0:
                        break
                    try:
                        response = await fetch_target(session, target, payload)
                        budget -= 1
                    except Exception:
                        continue
                    body = body_of(response)

                    if MARKER in body and listener.token in body:
                        findings.append(self._finding(target_url, target, payload, Confidence.CERTAIN, "پاسخ سرور محتوای URL تزریق‌شده (listener اسکنر) را بازتاب کرد."))
                        break

                    if any(marker in body for marker in PASSWD_MARKERS):
                        findings.append(self._finding(target_url, target, payload, Confidence.CERTAIN, "سرور فایل محلی file:///etc/passwd را از طریق پارامتر خواند و برگرداند."))
                        break

                if len(listener.hits) > hits_before:
                    blind.append((target, len(listener.hits) - hits_before))

            already = {(f.location, f.parameter) for f in findings}
            seen_blind: set[tuple[str, str]] = set()
            for target, count in blind:
                key = (target["url"], target["param"])
                if key in already or key in seen_blind:
                    continue
                seen_blind.add(key)
                findings.append(
                    self._finding(
                        target_url, target, listener.url, Confidence.TENTATIVE,
                        f"listener اسکنر بلافاصله بعد از این درخواست {count} اتصال از سمت هدف دریافت کرد؛ هدف URL داده‌شده را fetch می‌کند (blind SSRF).",
                        hits=list(listener.hits),
                    )
                )
        finally:
            await listener.stop()

        return findings

    def _finding(self, target_url, target, payload, confidence, observation, hits=None) -> FindingResult:
        evidence = [
            EvidenceResult(ev_type="request", title="درخواست تست", request_data=describe_request(target, payload), payload=payload),
            EvidenceResult(ev_type="response", title="مشاهده", response_data=observation, extra_data={"hits": hits or []}),
        ]
        return make_finding(
            title=f"SSRF در پارامتر «{target['param']}» ({target['method']})",
            category="ssrf",
            location=target["url"],
            target=target_url,
            description=f"مقدار پارامتر «{target['param']}» باعث می‌شود سرور به آدرس دلخواه درخواست بزند یا فایل محلی بخواند. {observation}",
            cwe_id="CWE-918",
            severity=Severity.CRITICAL,
            confidence=confidence,
            parameter=target["param"],
            http_method=target["method"],
            evidence_summary=observation[:200],
            poc_payload=payload,
            evidence=evidence,
        )
