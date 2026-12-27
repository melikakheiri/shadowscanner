"""
آنالایزر SSRF به سرویس‌های داخلی و متادیتای ابر (فعال) — CWE-918.

پس از اینکه یک پارامتر URLمانند پیدا شد، آدرس‌های حساس را از طریق سرور هدف می‌خواند:
  • متادیتای ابر: 169.254.169.254 (AWS/Azure)، metadata.google.internal (GCP)
  • سرویس‌های داخلی روی همان میزبان: Redis (6379)، MySQL (3306)، اکتیو دیرکتوری/دیتابیس
اگر پاسخ نشانه‌های این سرویس‌ها را داشت → بحرانی. **مقدار متادیتا هرگز در شواهد ذخیره نمی‌شود**
(فقط کلیدها) چون ممکن است کلید ابری واقعی باشد.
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
from core.probe_utils import (
    active_allowed,
    body_of,
    describe_request,
    fetch_target,
    has_testable_input,
    iter_targets,
    profile_name,
)

logger = logging.getLogger("shadowscan.analyzers.ssrf_internal")

URL_PARAM_RE = re.compile(r"(url|uri|link|host|dest|target|path|src|callback|fetch|proxy|load|feed|next|redirect|site|domain|server|addr)", re.I)
TARGETS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("AWS metadata", "http://169.254.169.254/latest/meta-data/", ("ami-id", "instance-id", "availability-zone", "iam/security-credentials", "reservation-id")),
    ("GCP metadata", "http://metadata.google.internal/computeMetadata/v1/instance/", ("disks/", "hostname", "machine-type", "project/")),
    ("Azure metadata", "http://169.254.169.254/metadata/instance?api-version=2021-02-01", ("vmId", "subscriptionId", "resourceGroup")),
    ("Redis (internal)", "http://127.0.0.1:6379/", ("-ERR wrong number of arguments", "WRONGPASS", "NOAUTH", "redis_version")),
    ("MySQL (internal)", "http://127.0.0.1:3306/", ("mysql_native_password", "Handshake", "ER_NOT_SUPPORTED_AUTH_MODE")),
    ("Docker API (internal)", "http://127.0.0.1:2375/version", ("ApiVersion", "Docker", "MinAPIVersion")),
)
MAX_TARGETS = 6
MAX_VALUE_LENGTH = 8


def redact_values(text: str) -> str:
    """مقدار بعد از «:» یا «=» را کوتاه می‌کند تا کلید/داده‌ی واقعی در گزارش نیاید."""
    pattern = r'(["\']?[\w./-]+["\']?\s*[:=]\s*)(["\']?)([^"\',}\s]{' + str(MAX_VALUE_LENGTH) + r',})\2'
    return re.sub(pattern, r"\1\2[REDACTED]\2", text)


class SsrfInternalAnalyzer(BaseAnalyzer):
    name = "ssrf_internal"
    description = "SSRF به متادیتای ابر و سرویس‌های داخلی (Redis/MySQL/Docker) — CWE-918"
    phase = ScanPhase.VULN_TESTING
    category = "ssrf"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and has_testable_input(context))

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("ssrf_internal: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []
        targets = iter_targets(context, max_urls=14)
        targets.sort(key=lambda t: 0 if URL_PARAM_RE.search(t["param"]) else 1)

        for target in targets[:MAX_TARGETS]:
            for label, url, markers in TARGETS:
                try:
                    response = await fetch_target(session, target, url)
                except Exception:
                    continue
                body = body_of(response)
                hits = [m for m in markers if m in body]
                if not hits:
                    continue
                severity = Severity.CRITICAL if "metadata" in label.lower() else Severity.HIGH
                findings.append(
                    make_finding(
                        title=f"SSRF به {label} از پارامتر «{target['param']}»",
                        category="ssrf",
                        location=target["url"],
                        target=target_url,
                        description=(
                            f"سرور هدف آدرس «{url}» را خواند و پاسخ حاوی {', '.join(hits)} بود. "
                            + ("از طریق متادیتای ابر می‌توان به کلیدها و اطلاعات سرور دسترسی پیدا کرد." if "metadata" in label.lower() else "سرویس داخلی از بیرون در دسترس است.")
                        ),
                        cwe_id="CWE-918",
                        severity=severity,
                        confidence=Confidence.CERTAIN,
                        parameter=target["param"],
                        http_method=target["method"],
                        evidence_summary=f"{label}: کلیدهای دیده‌شده {', '.join(hits)} (مقدارها redact شده)",
                        poc_payload=url,
                        evidence=[
                            EvidenceResult(ev_type="request", title="درخواست تست", request_data=describe_request(target, url), payload=url),
                            EvidenceResult(ev_type="response", title="کلیدهای دیده‌شده (مقدارها پاک شده)", response_data=redact_values(body[:800]), extra_data={"markers": hits, "redacted": True}),
                        ],
                    )
                )
                break
        return findings
