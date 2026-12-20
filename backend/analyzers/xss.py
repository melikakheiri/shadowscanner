"""
آنالایزر XSS بازتابی (فاز vuln_testing — تست فعال کم‌آزار).

روش کار دقیقاً مثل یک تست دستی است:
  ۱) یک نشانگر بی‌آزار («shsxq9z») فرستاده می‌شود تا ببینیم بازتاب می‌شود یا نه.
  ۲) اگر بازتاب شد، همان نشانگر با یک تگ اسکریپت فرستاده می‌شود.
  ۳) فقط اگر تگ به‌صورت خام (نه کدگذاری‌شده) در پاسخ برگشت، یافته ثبت می‌شود.

هیچ اجرای واقعی اسکریپت و هیچ مرورگری در کار نیست؛ فقط تحلیل متن پاسخ است.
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
)
from core.finding_factory import make_finding
from core.probe_utils import (
    MAX_PARAMS,
    MAX_REQUESTS,
    MAX_URLS,
    active_allowed,
    body_of,
    profile_name,
    with_param,
)

logger = logging.getLogger("shadowscan.analyzers.xss")

TOKEN = "shsxq9z"
SCRIPT_PAYLOAD = f"{TOKEN}<script>alert(1)</script>"


class ReflectedXssAnalyzer(BaseAnalyzer):
    name = "xss"
    description = "تشخیص XSS بازتابی با نشانگر و بررسی بازتاب خام تگ"
    phase = ScanPhase.VULN_TESTING
    category = "xss"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and context.discovered_params)

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info(
                "xss: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.",
                profile_name(session),
            )
            return []

        findings: list[FindingResult] = []
        budget = MAX_REQUESTS

        for url, params in list(context.discovered_params.items())[:MAX_URLS]:
            for param in list(params)[:MAX_PARAMS]:
                if budget <= 0:
                    return findings

                # مرحله ۱: نشانگر بی‌آزار
                marker_url = with_param(url, param, TOKEN)

                try:
                    marker_response = await session.get(marker_url)
                    budget -= 1
                except Exception:
                    continue

                marker_body = body_of(marker_response)

                if TOKEN not in marker_body:
                    continue  # ورودی بازتاب نمی‌شود؛ XSS بازتابی منتفی است

                if budget <= 0:
                    return findings

                # مرحله ۲: تگ اسکریپت
                attack_url = with_param(url, param, SCRIPT_PAYLOAD)

                try:
                    attack_response = await session.get(attack_url)
                    budget -= 1
                except Exception:
                    continue

                attack_body = body_of(attack_response)

                if "<script>alert(1)</script>" not in attack_body:
                    # بازتاب وجود دارد ولی کدگذاری شده؛ یافته ثبت نمی‌کنیم
                    continue

                findings.append(
                    make_finding(
                        title=f"XSS بازتابی در پارامتر «{param}»",
                        category="xss",
                        location=url,
                        target=target_url,
                        description=(
                            f"مقدار پارامتر «{param}» بدون کدگذاری در بدنه پاسخ HTML بازتاب "
                            "می‌شود؛ تگ <script> به‌صورت خام برگشت. مهاجم می‌تواند با ارسال "
                            "یک پیوند، اسکریپت خود را در مرورگر قربانی اجرا کند."
                        ),
                        confidence=Confidence.FIRM,
                        parameter=param,
                        http_method="GET",
                        evidence_summary=(
                            f"نشانگر «{TOKEN}» بازتاب شد و تگ اسکریپت خام در پاسخ دیده شد."
                        ),
                        poc_payload=SCRIPT_PAYLOAD,
                        evidence=[
                            EvidenceResult(
                                ev_type="request",
                                title="درخواست تست",
                                request_data=f"GET {attack_url}",
                                payload=SCRIPT_PAYLOAD,
                            ),
                            EvidenceResult(
                                ev_type="response",
                                title="بخشی از پاسخ حاوی بازتاب",
                                response_data=_around(attack_body, SCRIPT_PAYLOAD),
                            ),
                        ],
                    )
                )

        return findings


def _around(body: str, needle: str, window: int = 200) -> str:
    """بخشی از پاسخ که بازتاب در آن دیده می‌شود."""
    index = body.find(needle)

    if index < 0:
        return body[:window * 2]

    start = max(0, index - window)
    return body[start : index + len(needle) + window]
