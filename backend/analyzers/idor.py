"""
آنالایزر IDOR / BOLA (فاز vuln_testing — تست فعال کم‌آزار) — CWE-639.

در URLهایی با پارامتر شناسه‌مانند (id، user_id، order، …) مقدار شناسه یکی جلو/عقب می‌رود.
اگر پاسخ جدید هم ۲۰۰ بود، ساختار مشابه داشت، محتوا متفاوت بود و شناسه‌ی جدید در آن
بازتاب شد → «احتمال IDOR» (متوسط/نامشخص). بدون احراز هویت، این یک نشانه است نه اثبات.
"""

from __future__ import annotations

import logging
import re
import uuid
from urllib.parse import parse_qsl, urlsplit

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
from core.probe_utils import active_allowed, body_of, profile_name, status_of, with_param

logger = logging.getLogger("shadowscan.analyzers.idor")

ID_PARAM_RE = re.compile(r"^(id|.*[_-]id|uid|uuid|guid|user(name)?|account|order|invoice|doc(ument)?|file|profile|member|record|ticket|post|page_id)$", re.IGNORECASE)
MAX_URLS = 4
MAX_DIFF = 0.2


def next_value(value: str) -> str:
    """مقدار بعدی برای یک شناسه: عدد +۱، UUID تصادفی، رشته + «1»."""
    if value.isdigit():
        return str(int(value) + 1)
    try:
        uuid.UUID(value)
        return str(uuid.uuid4())
    except ValueError:
        return value + "1"


def id_params(url: str) -> list[tuple[str, str]]:
    return [(k, v) for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True) if ID_PARAM_RE.match(k) and v]


class IdorAnalyzer(BaseAnalyzer):
    name = "idor"
    description = "احتمال IDOR/BOLA: دسترسی به شیء دیگر با تغییر شناسه (CWE-639)"
    phase = ScanPhase.VULN_TESTING
    category = "idor"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and any(id_params(u) for u in context.discovered_params))

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("idor: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []

        findings: list[FindingResult] = []

        for url in [u for u in context.discovered_params if id_params(u)][:MAX_URLS]:
            for param, value in id_params(url)[:1]:
                try:
                    base = await session.get(url)
                    alt = await session.get(with_param(url, param, next_value(value)))
                except Exception:
                    continue

                if status_of(base) != 200 or status_of(alt) != 200:
                    continue

                base_body, alt_body = body_of(base), body_of(alt)
                new_value = next_value(value)

                if base_body == alt_body or new_value not in alt_body:
                    continue
                longest = max(len(base_body), len(alt_body)) or 1
                if abs(len(base_body) - len(alt_body)) / longest > MAX_DIFF:
                    continue

                findings.append(
                    make_finding(
                        title=f"احتمال IDOR در پارامتر «{param}»",
                        category="idor",
                        location=url,
                        target=target_url,
                        description=(
                            f"با تغییر «{param}» از «{value}» به «{new_value}» سرور همان ساختار پاسخ را با محتوای متفاوت برگرداند "
                            "(بدون احراز هویت). اگر این شیء به کاربر دیگری تعلق دارد، کنترل دسترسی نقض شده است؛ دستی بررسی کنید."
                        ),
                        cwe_id="CWE-639",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.TENTATIVE,
                        parameter=param,
                        http_method="GET",
                        evidence_summary=f"{param}={value} → {len(base_body)} بایت؛ {param}={new_value} → {len(alt_body)} بایت",
                        evidence=[
                            EvidenceResult(ev_type="request", title="دو درخواست", request_data=f"GET {url}\nGET {with_param(url, param, new_value)}"),
                            EvidenceResult(ev_type="diff", title="تفاوت پاسخ‌ها", extra_data={"base_length": len(base_body), "alt_length": len(alt_body)},
                                           response_data=f"{param}={value} → {len(base_body)} بایت\n{param}={new_value} → {len(alt_body)} بایت"),
                        ],
                    )
                )
                break

        return findings
