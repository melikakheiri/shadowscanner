"""
آنالایزر File Upload (فاز vuln_testing — تست فعال کم‌آزار) — CWE-434.

برای فرم‌های POST و URLهای کشف‌شده، یک فایل متنی بی‌آزار با دو نام ارسال می‌شود:
shadowscan-test.txt و shadowscan-test.php (محتوا متن ساده، نه کد اجرایی).
اگر سرور فایل را پذیرفت و مسیر آن را برگرداند، مسیر GET می‌شود؛ اگر قابل خواندن بود:
  • پسوند اجرایی (.php/.asp/.jsp/.sh) → بالا (احتمال آپلود بدون اعتبارسنجی نوع)
  • فقط .txt → کم (آپلود کار می‌کند ولی شواهد اجرا نیست)
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urljoin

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
from core.probe_utils import active_allowed, body_of, post_forms, profile_name, status_of

logger = logging.getLogger("shadowscan.analyzers.file_upload")

CONTENT = b"shadowscan upload probe\n"
FILES = (
    ("shadowscan-test.txt", "text/plain", Severity.LOW),
    ("shadowscan-test.php", "application/octet-stream", Severity.HIGH),
)
PATH_RE = re.compile(r"[\w./-]*shadowscan-test\.(?:txt|php)", re.IGNORECASE)
FIELD_NAMES = ("file", "upload", "attachment")
MAX_URLS = 3


class FileUploadAnalyzer(BaseAnalyzer):
    name = "file_upload"
    description = "آپلود فایل بدون اعتبارسنجی نوع/پسوند (CWE-434)"
    phase = ScanPhase.VULN_TESTING
    category = "file_upload"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and (post_forms(context) or context.discovered_params))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("file_upload: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []

        candidates: list[tuple[str, dict]] = []
        for form in post_forms(context):
            candidates.append((form["url"], {p: "test" for p in form["params"] if p not in FIELD_NAMES}))
        for url in list(context.discovered_params)[:2]:
            if url not in [c[0] for c in candidates]:
                candidates.append((url, {}))
        candidates = candidates[:MAX_URLS]

        findings: list[FindingResult] = []

        for url, data in candidates:
            url_findings: list[FindingResult] = []
            for filename, content_type, severity in FILES:
                response = None
                for field in FIELD_NAMES:
                    try:
                        response = await session.request("POST", url, data=data, files={field: (filename, CONTENT, content_type)})
                    except Exception:
                        continue
                    if response is not None and status_of(response) < 400:
                        break

                if response is None or status_of(response) >= 400:
                    continue

                body = body_of(response)
                match = PATH_RE.search(body)
                location = urljoin(url, match.group(0)) if match else ""

                retrieved = None
                if location:
                    try:
                        retrieved = await session.get(location)
                    except Exception:
                        retrieved = None

                if retrieved is not None and status_of(retrieved) == 200 and CONTENT.strip().decode("utf-8") in body_of(retrieved):
                    url_findings.append(self._finding(target_url, url, filename, severity, Confidence.FIRM, f"فایل پذیرفته و از «{location}» قابل خواندن است (متن ساده بازگشت).", location))
                elif match:
                    url_findings.append(self._finding(target_url, url, filename, Severity.LOW, Confidence.TENTATIVE, f"فایل پذیرفته شد و مسیر «{location}» برگشت داده شد ولی محتوا قابل خواندن نبود.", location))

            if url_findings:
                # شدیدترین نتیجه‌ی همین مسیر گزارش می‌شود (اجراپذیر > متن)
                url_findings.sort(key=lambda f: ("critical", "high", "medium", "low", "info").index(f.severity.value))
                findings.append(url_findings[0])

        return findings

    def _finding(self, target_url, url, filename, severity, confidence, observation, location) -> FindingResult:
        return make_finding(
            title=f"آپلود فایل بدون اعتبارسنجی پسوند ({filename})",
            category="file_upload",
            location=url,
            target=target_url,
            description=f"فرم/مسیر «{url}» فایل «{filename}» را پذیرفت. {observation}",
            cwe_id="CWE-434",
            severity=severity,
            confidence=confidence,
            http_method="POST",
            evidence_summary=observation[:200],
            evidence=[
                EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"POST {url} (multipart) file={filename} type=text/plain", payload=CONTENT.decode()),
                EvidenceResult(ev_type="response", title="مشاهده", response_data=observation, extra_data={"location": location}),
            ],
        )
