"""
آنالایزر SQL Injection (فاز vuln_testing — تست فعال، ولی کم‌آزار).

جایگزین بدون هزینه برای «AI hunting» در OpenHack: تشخیص بر پایه امضای خطای
پایگاه داده و مقایسه پاسخ‌ها (Boolean-based) انجام می‌شود.

دو شرط اجرا:
  ۱) پروفایل اسکن اجازه تست فعال بدهد (allow_active_checks) — وگرنه هیچ درخواستی ارسال نمی‌شود.
  ۲) آنالایزر کشف محتوا پارامترهایی پیدا کرده باشد (context.discovered_params).

هیچ‌گاه داده‌ای تغییر نمی‌دهد و فقط یک کوتیشن یا شرط بولی بی‌خطر تزریق می‌شود.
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
    MAX_PARAMS,
    MAX_REQUESTS,
    MAX_URLS,
    active_allowed,
    body_of,
    profile_name,
    status_of,
    with_param,
)

logger = logging.getLogger("shadowscan.analyzers.sqli")

# امضاهای خطای شناخته‌شده پایگاه داده‌ها
ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "syntax error at or near",
    "sqlstate",
    "pg::syntaxerror",
    "psycopg2.errors",
    "sqlite3.operationalerror",
    "sqlite error",
    "mysql_fetch_array",
    "mysqli_sql_exception",
    "ora-01756",
    "ora-00933",
    "microsoft ole db provider",
    "odbc sql server driver",
    "invalid input syntax for type",
)

ERROR_RE = re.compile("|".join(re.escape(item) for item in ERROR_SIGNATURES), re.IGNORECASE)


def _boolean_differs(truthy: str, falsy: str) -> bool:
    """تفاوت معنادار بین پاسخ شرط درست و غلط."""
    if not truthy or not falsy:
        return False

    if truthy == falsy:
        return False

    longest = max(len(truthy), len(falsy))

    return abs(len(truthy) - len(falsy)) / longest >= 0.15


class SqlInjectionAnalyzer(BaseAnalyzer):
    name = "sqli"
    description = "تشخیص SQL Injection با تست خطا و شرط بولی روی پارامترهای کشف‌شده"
    phase = ScanPhase.VULN_TESTING
    category = "sqli"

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
                "sqli: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.",
                profile_name(session),
            )
            return []

        findings: list[FindingResult] = []
        budget = MAX_REQUESTS

        for url, params in list(context.discovered_params.items())[:MAX_URLS]:
            for param in list(params)[:MAX_PARAMS]:
                if budget <= 0:
                    return findings

                # ── ۱) پاسخ پایه ──
                try:
                    baseline = await session.get(url)
                    budget -= 1
                except Exception as exc:
                    logger.debug("sqli: درخواست پایه ناموفق %s: %s", url, exc)
                    continue

                baseline_body = body_of(baseline)

                if ERROR_RE.search(baseline_body):
                    continue  # خود صفحه خطای SQL است؛ مقایسه بی‌اعتبار

                # ── ۲) تزریق کوتیشن ──
                injected_url = with_param(url, param, "'")

                try:
                    probe = await session.get(injected_url)
                    budget -= 1
                except Exception:
                    continue

                probe_body = body_of(probe)

                if ERROR_RE.search(probe_body):
                    snippet = _error_snippet(probe_body)
                    findings.append(
                        make_finding(
                            title=f"SQL Injection (خطای پایگاه داده) در پارامتر «{param}»",
                            category="sqli",
                            location=url,
                            target=target_url,
                            description=(
                                "با قرار دادن یک کوتیشن در پارامتر «"
                                f"{param}» سرور خطای SQL برگرداند. این یعنی ورودی کاربر "
                                "بدون پارامتری‌شدن وارد کوئری می‌شود و امکان دستکاری کوئری وجود دارد."
                            ),
                            confidence=Confidence.FIRM,
                            parameter=param,
                            http_method="GET",
                            evidence_summary=(
                                f"GET {injected_url} → خطای SQL: {snippet[:120]}"
                            ),
                            poc_payload="'",
                            evidence=[
                                EvidenceResult(
                                    ev_type="request",
                                    title="درخواست تست",
                                    request_data=f"GET {injected_url}",
                                    payload="'",
                                ),
                                EvidenceResult(
                                    ev_type="response",
                                    title="پاسخ سرور (بخشی از خطا)",
                                    response_data=snippet,
                                ),
                            ],
                        )
                    )
                    continue

                # ── ۳) تست Boolean-based ──
                if budget < 2:
                    return findings

                try:
                    truthy = await session.get(
                        with_param(url, param, "1 AND 1=1")
                    )
                    falsy = await session.get(
                        with_param(url, param, "1 AND 1=2")
                    )
                    budget -= 2
                except Exception:
                    continue

                if (
                    status_of(truthy) == 200
                    and status_of(falsy) == 200
                    and _boolean_differs(body_of(truthy), body_of(falsy))
                ):
                    findings.append(
                        make_finding(
                            title=f"احتمال SQL Injection (Boolean-based) در پارامتر «{param}»",
                            category="sqli",
                            location=url,
                            target=target_url,
                            description=(
                                "پاسخ سرور به دو شرط «1 AND 1=1» و «1 AND 1=2» متفاوت بود. "
                                "این رفتار می‌تواند نشانه ارزیابی شدن شرط در کوئری باشد؛ "
                                "برای قطعیت، پاسخ‌ها را دستی بررسی کنید."
                            ),
                            confidence=Confidence.TENTATIVE,
                            parameter=param,
                            http_method="GET",
                            evidence_summary=(
                                "تفاوت طول پاسخ بین شرط درست و غلط بیش از ۱۵٪ بود."
                            ),
                            poc_payload="1 AND 1=2",
                            evidence=[
                                EvidenceResult(
                                    ev_type="request",
                                    title="درخواست‌های تست",
                                    request_data=(
                                        f"GET {with_param(url, param, '1 AND 1=1')}\n"
                                        f"GET {with_param(url, param, '1 AND 1=2')}"
                                    ),
                                ),
                                EvidenceResult(
                                    ev_type="diff",
                                    title="تفاوت پاسخ‌ها",
                                    extra_data={
                                        "truthy_length": len(body_of(truthy)),
                                        "falsy_length": len(body_of(falsy)),
                                    },
                                    response_data=(
                                        f"1 AND 1=1 → {len(body_of(truthy))} بایت\n"
                                        f"1 AND 1=2 → {len(body_of(falsy))} بایت"
                                    ),
                                ),
                            ],
                        )
                    )

        return findings


def _error_snippet(body: str, size: int = 600) -> str:
    """بخشی از پاسخ که امضای خطا را دارد."""
    match = ERROR_RE.search(body)

    if not match:
        return body[:size]

    start = max(0, match.start() - 120)
    return body[start : start + size]
