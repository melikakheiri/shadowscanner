"""
آنالایزر DOM XSS (فاز analysis — پسیو) — CWE-79.

صفحات کشف‌شده از نظر اسکریپت‌های درون‌خطی بررسی می‌شوند: اگر در یک اسکریپت هم «منبع»
(location.hash / location.search / window.name / document.referrer …) و هم «مقصد خطرناک»
(innerHTML / document.write / eval / outerHTML / location.href= …) باشند → احتمال DOM XSS
(متوسط/نامشخص) با شواهد قطعه‌ی کد. هیچ پیلودی ارسال نمی‌شود.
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

logger = logging.getLogger("shadowscan.analyzers.dom_xss")

SOURCES = ("location.search", "location.hash", "location.href", "document.url", "document.location", "window.name", "document.referrer", "document.baseuri")
SINKS = ("innerhtml", "outerhtml", "document.write", "document.writeln", "eval(", "settimeout(", "setinterval(", "location.replace", "location.assign", "insertadjacenthtml", ".html(", "srcdoc")
SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
MAX_URLS = 40
MAX_SNIPPET = 500


def dom_risks(html: str) -> list[dict]:
    risks: list[dict] = []
    for body in SCRIPT_RE.findall(html or ""):
        lowered = body.lower()
        sources = [s for s in SOURCES if s in lowered]
        sinks = [s for s in SINKS if s in lowered]
        if sources and sinks:
            index = lowered.find(sinks[0])
            snippet = body[max(0, index - 160) : index + 200].strip()
            risks.append({"sources": sources, "sinks": sinks, "snippet": snippet[:MAX_SNIPPET]})
    return risks


class DomXssAnalyzer(BaseAnalyzer):
    name = "xss_dom"
    description = "احتمال DOM XSS از اسکریپت‌های درون‌خطی (source → sink) — پسیو"
    phase = ScanPhase.ANALYSIS
    category = "dom_xss"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        findings: list[FindingResult] = []
        pages: dict[str, str] = dict(getattr(context, "page_bodies", None) or {})
        if target_url not in pages:
            try:
                pages[target_url] = getattr(await session.get(target_url), "text", "") or ""
            except Exception:
                pass
        for url, html in list(pages.items())[:MAX_URLS]:
            for risk in dom_risks(html):
                findings.append(
                    make_finding(
                        title=f"احتمال DOM XSS (منبع {risk['sources'][0]} → مقصد {risk['sinks'][0]})",
                        category="dom_xss",
                        location=url,
                        target=target_url,
                        description=(
                            "در اسکریپت درون‌خطی این صفحه، داده‌ی قابل کنترل مهاجم (بخشی از URL یا window.name) بدون کدگذاری "
                            "به یک مقصد اجرایی HTML/JS داده می‌شود. دستی با یک مقدار تست در آن بخش از URL بررسی کنید."
                        ),
                        cwe_id="CWE-79",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.TENTATIVE,
                        http_method="GET",
                        evidence_summary=f"sources={','.join(risk['sources'])} sinks={','.join(risk['sinks'])}",
                        include_poc=False,
                        evidence=[
                            EvidenceResult(ev_type="code", title="قطعه‌ی اسکریپت", raw_data=risk["snippet"],
                                           extra_data={"sources": risk["sources"], "sinks": risk["sinks"]}),
                            EvidenceResult(ev_type="poc", title="PoC — بازتولید دستی (اجرا نشده)",
                                           payload=f"#<img src=x onerror=alert(1)>  ← به انتهای {url} اضافه کنید و در مرورگر باز کنید",
                                           extra_data={"executed": False}),
                        ],
                    )
                )
        return findings
