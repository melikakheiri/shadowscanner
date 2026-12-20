"""
آنالایزر Open Redirect (فاز vuln_testing — تست فعال کم‌آزار).

منطق:
  • فقط پارامترهایی بررسی می‌شوند که نامشان به مقصد/بازگشت اشاره دارد
    (redirect, next, return, url, continue …).
  • مقدار تستی یک دامنه بی‌خطر (example.invalid) است و هرگز دنبال نمی‌شود.
  • اگر پاسخ 3xx با Location بیرونی بود → یافته.
  • اگر ScopedHTTPClient هنگام بررسی مقصد Redirect خطای Scope بدهد،
    یعنی اپ به بیرون از دامنه هدف هدایت کرده → همان یافته، با اطمینان بالاتر.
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
)
from core.finding_factory import make_finding
from core.probe_utils import (
    MAX_REQUESTS,
    active_allowed,
    header_of,
    is_external_location,
    profile_name,
    status_of,
    with_param,
)

logger = logging.getLogger("shadowscan.analyzers.open_redirect")

REDIRECT_PARAM_RE = re.compile(
    r"^(redirect|redirect_uri|redirect_url|url|uri|next|return|returnurl|return_url|"
    r"continue|dest|destination|target|goto|back|callback|r|to)$",
    re.IGNORECASE,
)

PAYLOADS = ("https://example.invalid/poc", "//example.invalid/poc")


class OpenRedirectAnalyzer(BaseAnalyzer):
    name = "open_redirect"
    description = "تشخیص Open Redirect در پارامترهای مقصد/بازگشت"
    phase = ScanPhase.VULN_TESTING
    category = "open_redirect"

    async def should_run(self, context: ScanContext) -> bool:
        if not self.enabled or not context.discovered_params:
            return False

        for params in context.discovered_params.values():
            if any(REDIRECT_PARAM_RE.match(str(p)) for p in params):
                return True

        return False

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info(
                "open_redirect: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.",
                profile_name(session),
            )
            return []

        findings: list[FindingResult] = []
        budget = MAX_REQUESTS

        for url, params in context.discovered_params.items():
            for param in params:
                if not REDIRECT_PARAM_RE.match(str(param)):
                    continue

                for payload in PAYLOADS:
                    if budget <= 0:
                        return findings

                    probe_url = with_param(url, param, payload)
                    budget -= 1

                    try:
                        response = await session.get(probe_url)
                    except Exception as exc:
                        # ScopedHTTPClient قبل از دنبال‌کردن Redirect بیرونی،
                        # ScopeViolation می‌دهد ⇒ اپ ما را به بیرون هدایت کرده است.
                        if type(exc).__name__ == "ScopeViolation":
                            findings.append(
                                self._finding(
                                    url=url,
                                    target_url=target_url,
                                    param=str(param),
                                    payload=payload,
                                    probe_url=probe_url,
                                    confidence=Confidence.CERTAIN,
                                    evidence_text=(
                                        "سرور به مقصدی بیرون از دامنه هدف Redirect کرد و "
                                        f"کلاینت Scope آن را رد کرد: {exc}"
                                    ),
                                    location_header=payload,
                                )
                            )
                            break
                        continue

                    status = status_of(response)
                    location = header_of(response, "location")

                    if 300 <= status < 400 and is_external_location(location, target_url):
                        findings.append(
                            self._finding(
                                url=url,
                                target_url=target_url,
                                param=str(param),
                                payload=payload,
                                probe_url=probe_url,
                                confidence=Confidence.FIRM,
                                evidence_text=(
                                    f"پاسخ {status} با هدر Location به مقصد بیرونی: {location}"
                                ),
                                location_header=location,
                            )
                        )
                        break

        return findings

    # ──────────────────────────────────────────
    def _finding(
        self,
        *,
        url: str,
        target_url: str,
        param: str,
        payload: str,
        probe_url: str,
        confidence: Confidence,
        evidence_text: str,
        location_header: str,
    ) -> FindingResult:
        return make_finding(
            title=f"Open Redirect در پارامتر «{param}»",
            category="open_redirect",
            location=url,
            target=target_url,
            description=(
                f"مقدار پارامتر «{param}» می‌تواند مقصد Redirect را تعیین کند و سرور "
                "کاربر را به دامنه دلخواه هدایت می‌کند. مهاجم از این مسیر برای فیشینگ "
                "یا دزدیدن توکن پس از ورود استفاده می‌کند."
            ),
            confidence=confidence,
            parameter=param,
            http_method="GET",
            evidence_summary=evidence_text,
            poc_payload=payload,
            evidence=[
                EvidenceResult(
                    ev_type="request",
                    title="درخواست تست",
                    request_data=f"GET {probe_url}",
                    payload=payload,
                ),
                EvidenceResult(
                    ev_type="response",
                    title="پاسخ سرور / هدر Location",
                    response_data=evidence_text,
                    extra_data={"location": location_header},
                ),
            ],
        )
