"""
آنالایزر Stored XSS (فعال کم‌آزار) — CWE-79.

در فرم‌هایی که متن ذخیره می‌کنند (comment/message/bio/name/…) یک نشانگر HTML بی‌آزار
(<u>shsstored<token></u>) ارسال می‌شود؛ سپس صفحات کشف‌شده دوباره خوانده می‌شود.
اگر نشانگر **خام** (بدون کدگذاری) در صفحه‌ای دیده شد → بالا (ورودی ذخیره‌شده بدون escape نمایش داده می‌شود).
اگر کدگذاری‌شده بود (&lt;u&gt;) → امن. هیچ اسکریپتی ارسال نمی‌شود.
"""

from __future__ import annotations

import logging
import re
import secrets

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

logger = logging.getLogger("shadowscan.analyzers.xss_stored")

TEXT_FIELD_RE = re.compile(r"^(comment|message|msg|bio|about|name|title|desc|description|note|text|content|body|review|feedback|reply|answer|subject|display_?name|full_?name)$", re.I)
PASSWORD_RE = re.compile(r"(pass|pwd|secret|password|token)", re.I)
MAX_FORMS = 3
MAX_PAGES = 60


class StoredXssAnalyzer(BaseAnalyzer):
    name = "xss_stored"
    description = "Stored XSS: نمایش خام ورودی ذخیره‌شده (نشانگر HTML بی‌آزار) — CWE-79"
    phase = ScanPhase.VULN_TESTING
    category = "xss_stored"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and post_forms(context))

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("xss_stored: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []
        pages_before = {u: body_of(r) for u, r in await self._fetch_all(session, context)}

        all_forms = [f for f in post_forms(context, limit=20) if not any(PASSWORD_RE.search(str(p)) for p in f["params"])]
        all_forms.sort(key=lambda f: 0 if any(TEXT_FIELD_RE.match(str(p)) for p in f["params"]) else 1)
        for form in all_forms[:MAX_FORMS]:
            fields = [str(p) for p in form["params"]]
            field = next((p for p in fields if TEXT_FIELD_RE.match(p)), None)
            if not field:
                continue
            token = secrets.token_hex(4)
            marker = f"shsstored{token}"
            payload = f"<u>{marker}</u>"
            data = {p: "test" for p in fields}
            data[field] = payload
            try:
                response = await session.request("POST", form["url"], data=data, follow_redirects=False)
            except Exception:
                continue
            if status_of(response) >= 400:
                continue

            for url, resp in await self._fetch_all(session, context):
                body = body_of(resp)
                if payload in body and payload not in pages_before.get(url, ""):
                    index = body.find(payload)
                    findings.append(make_finding(
                        title=f"Stored XSS: ورودی فرم «{form['url']}» در صفحه‌ی «{url}» بدون escape نمایش داده می‌شود",
                        category="xss_stored",
                        location=url,
                        target=target_url,
                        description="متن HTML ارسالی از فرم، در صفحه‌ی دیگری به‌صورت خام (بدون کدگذاری) نمایش داده شد؛ مهاجم می‌تواند اسکریپت ذخیره کند که در مرورگر دیگران اجرا شود.",
                        cwe_id="CWE-79",
                        severity=Severity.HIGH,
                        confidence=Confidence.FIRM,
                        parameter=field,
                        http_method="POST",
                        evidence_summary=f"{marker} در {url}",
                        include_poc=False,
                        evidence=[EvidenceResult(ev_type="response", title="بخشی از صفحه", response_data=body[max(0, index - 120) : index + 200])],
                    ))
                    break
        return findings

    async def _fetch_all(self, session, context):
        pages = []
        urls = [u for u in context.discovered_urls][:MAX_PAGES]
        for url in urls:
            try:
                pages.append((url, await session.get(url)))
            except Exception:
                continue
        return pages
