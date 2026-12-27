"""
آنالایزر نشانه‌های DoS و نبود محدودیت (فعال کم‌آزار) — CWE-400 / CWE-770.

بدون اعمال فشار واقعی، بررسی می‌کند آیا سرور محدودیت‌های پایه را دارد:
  • بدنه‌ی ۱ مگابایتی پذیرفته می‌شود؟ (بدون 413)
  • JSON با ۳۰۰ سطح تو در تو پذیرفته می‌شود؟
  • XML با تعریف موجودیت (Billion Laughs کوچک، ~۱۰۰۰ گسترش) پذیرفته می‌شود؟
  • پارامتر خیلی طولانی (۱۰۰ هزار کاراکتر) پذیرفته می‌شود؟
"""

from __future__ import annotations

import json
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
from core.probe_utils import active_allowed, body_of, profile_name, status_of

logger = logging.getLogger("shadowscan.analyzers.limits_check")

BIG_BODY = "A" * (1024 * 1024)
LONG_PARAM = "B" * 100_000
JSON_DEPTH = 300
LAUGHS = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\"><!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol;\"><!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol;\">]><lolz>&lol4;</lolz>"


class LimitsCheckAnalyzer(BaseAnalyzer):
    name = "limits_check"
    description = "نبود محدودیت اندازه/عمق/موجودیت XML — نشانه‌های DoS (CWE-400/770)"
    phase = ScanPhase.VULN_TESTING
    category = "dos_limits"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("limits_check: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []
        post_url = next((f["url"] for f in getattr(context, "discovered_forms", None) or [] if str(f.get("method", "")).upper() == "POST"), target_url)

        try:
            response = await session.request("POST", post_url, content=BIG_BODY, headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)
            if status_of(response) < 400:
                findings.append(self._finding(target_url, post_url, "بدنه‌ی ۱ مگابایتی", Severity.MEDIUM, "سرور بدنه‌ی ۱ مگابایتی را بدون خطای 413 پذیرفت؛ محدودیت اندازه‌ی درخواست تنظیم نشده است."))
        except Exception:
            pass

        nested: object = "x"
        for _ in range(JSON_DEPTH):
            nested = {"a": nested}
        try:
            response = await session.request("POST", post_url, content=json.dumps(nested), headers={"Content-Type": "application/json"}, follow_redirects=False)
            if status_of(response) < 400:
                findings.append(self._finding(target_url, post_url, f"JSON با {JSON_DEPTH} سطح تو در تو", Severity.LOW, "سرور JSON خیلی تودرتو را پذیرفت؛ بدون محدودیت عمق، parser در برابر CPU/حافظه آسیب‌پذیر است."))
        except Exception:
            pass

        try:
            response = await session.request("POST", post_url, content=LAUGHS, headers={"Content-Type": "application/xml"}, follow_redirects=False)
            body = body_of(response).lower()
            if status_of(response) < 400 and "entity" not in body and "doctype" not in body:
                findings.append(self._finding(target_url, post_url, "XML با تعریف موجودیت (Billion Laughs کوچک)", Severity.HIGH, "سرور XML دارای DTD و موجودیت‌های تودرتو را رد نکرد؛ با گسترش بزرگ‌تر، حافظه/CPU تمام می‌شود."))
        except Exception:
            pass

        param_url = next(iter(context.discovered_params), None)
        if param_url:
            try:
                base = await session.get(param_url)
                probe_url = param_url + ("&" if "?" in param_url else "?") + "shslong=" + LONG_PARAM
                response = await session.get(probe_url)
                if status_of(response) == 200 and len(body_of(response)) >= len(body_of(base)):
                    findings.append(self._finding(target_url, param_url, "پارامتر ۱۰۰ هزار کاراکتری", Severity.LOW, "پارامتر ۱۰۰ هزار کاراکتری پذیرفته شد؛ بدون محدودیت طول، حافظه/پردازش قابل سوءاستفاده است."))
            except Exception:
                pass

        return findings

    def _finding(self, target_url, location, what, severity, observation) -> FindingResult:
        return make_finding(
            title=f"نبود محدودیت: {what}",
            category="dos_limits",
            location=location,
            target=target_url,
            description=observation,
            cwe_id="CWE-400",
            severity=severity,
            confidence=Confidence.FIRM,
            http_method="POST" if "پارامتر" not in what else "GET",
            evidence_summary=observation[:200],
            include_poc=False,
            evidence=[EvidenceResult(ev_type="raw", title="مشاهده", raw_data=observation)],
        )
