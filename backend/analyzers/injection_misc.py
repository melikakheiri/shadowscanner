"""
آنالایزرهای تزریق‌های متفرقه:
  • SSTI (CWE-1336، فعال): ${7*7} / {{7*7}} / <%= 7*7 %> … → «49» در پاسخ
  • LFI با wrapperهای PHP (CWE-98، فعال): php://filter/convert.base64-encode و data://
  • Insecure Deserialization (CWE-502، فعال): خراب‌کردن کوکی serial‌شده → خطای unserialize/ObjectInputStream
  • Prototype Pollution (CWE-1321، فعال): __proto__ در JSON و query
  • GraphQL (CWE-770، فعال): introspection باز است؟
  • postMessage (CWE-346، پسیو): شنونده‌ی message بدون بررسی origin
"""

from __future__ import annotations

import json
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
    status_of,
)

logger = logging.getLogger("shadowscan.analyzers.injection_misc")

SSTI_PAYLOADS = (
    ("${7*7}", "49"), ("{{7*7}}", "49"), ("<%= 7*7 %>", "49"), ("#{7*7}", "49"), ("${{7*7}}", "49"), ("{{7*'7'}}", "7777777"), ("{{constructor.constructor('return 7*7')()}}", "49"),
)
LFI_PAYLOADS = (
    ("php://filter/convert.base64-encode/resource=index", ("PD9waH", "PD8g", "PD9waHAK", "PGh0bWw")),
    ("php://filter/convert.base64-encode/resource=config", ("PD9waH", "PD8")),
    ("data://text/plain;base64,U0hTTEZJ", ("SHSLFI",)),
    ("phar://x/../index.php", ()),
)
SERIALIZED_COOKIE_RE = re.compile(r"^(rO0AB|O:\d+:|a:\d+:\{|/w|C:|Y:|b:|<\?xml)", re.S)
DESER_ERRORS = ("unserialize", "objectinputstream", "serialization", "pickle", "binaryformatter", "invalid stream", "invalidclassexception", "__reduce__")
PP_QUERY_MARKER = "shadowscanPp"
MAX_TARGETS = 6
SSTI_HOT_RE = re.compile(r"(name|q|query|search|view|template|page|lang|msg|message|comment|title|greet|email|subject|body|text|render|format)", re.I)
LFI_HOT_RE = re.compile(r"(file|path|include|page|dir|doc|document|load|module|tpl|view|name|url|src|resource)", re.I)
MAX_REQUESTS = 90


class SstiLfiAnalyzer(BaseAnalyzer):
    """SSTI + LFI wrappers روی پارامترهای GET/POST."""
    name = "ssti"
    description = "SSTI (${7*7}→49) و LFI با wrapperهای PHP (CWE-1336/98)"
    phase = ScanPhase.VULN_TESTING
    category = "ssti"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and has_testable_input(context))

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            logger.info("ssti: پروفایل «%s» اجازه تست فعال ندارد؛ بررسی انجام نشد.", profile_name(session))
            return []
        findings: list[FindingResult] = []
        budget = [MAX_REQUESTS]

        async def run_pass(hot_re, payloads, category, cwe, severity, description):
            targets = iter_targets(context, max_urls=16)
            targets.sort(key=lambda t: 0 if hot_re.search(t["param"]) else 1)
            for target in targets[:MAX_TARGETS]:
                if budget[0] <= 0:
                    return
                try:
                    baseline = body_of(await fetch_target(session, target, None))
                    budget[0] -= 1
                except Exception:
                    continue
                for payload, expected in payloads:
                    if budget[0] <= 0:
                        return
                    try:
                        body = body_of(await fetch_target(session, target, payload))
                        budget[0] -= 1
                    except Exception:
                        continue
                    hit = expected in body and expected not in baseline if category == "ssti" else any(m in body for m in expected) and not any(m in baseline for m in expected)
                    if hit:
                        findings.append(self._finding(category, cwe, severity, Confidence.CERTAIN, target_url, target, payload, description))
                        break

        await run_pass(SSTI_HOT_RE, SSTI_PAYLOADS, "ssti", "CWE-1336", Severity.CRITICAL,
                       "عبارت تزریق‌شده توسط موتور قالب ارزیابی شد و نتیجه (49) در پاسخ برگشت؛ سرور قالب را اجرا می‌کند (RCE ممکن است).")
        await run_pass(LFI_HOT_RE, LFI_PAYLOADS, "lfi", "CWE-98", Severity.HIGH,
                       "با wrapper PHP «php://filter» یا data:// محتوای فایل سرور (base64) در پاسخ برگشت.")
        return findings

    def _finding(self, category, cwe, severity, confidence, target_url, target, payload, observation) -> FindingResult:
        return make_finding(
            title=("Server-Side Template Injection" if category == "ssti" else "Local File Inclusion با wrapper PHP") + f" در پارامتر «{target['param']}»",
            category=category,
            location=target["url"],
            target=target_url,
            description=observation,
            cwe_id=cwe,
            severity=severity,
            confidence=confidence,
            parameter=target["param"],
            http_method=target["method"],
            evidence_summary=observation[:200],
            poc_payload=payload,
            evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=describe_request(target, payload), payload=payload)],
        )


class DeserializationAnalyzer(BaseAnalyzer):
    name = "deserialization"
    description = "Insecure Deserialization در کوکی‌های serial‌شده (CWE-502)"
    phase = ScanPhase.VULN_TESTING
    category = "insecure_deserialization"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            return []
        get_cookies = getattr(session, "get_cookies", None)
        if not callable(get_cookies):
            return []
        findings: list[FindingResult] = []
        for name, value in list(get_cookies().items())[:6]:
            if not SERIALIZED_COOKIE_RE.match(value or ""):
                continue
            corrupted = value[:-2] + ("AA" if not value.endswith("AA") else "BB")
            try:
                response = await session.get(target_url, headers={"Cookie": f"{name}={corrupted}"})
            except Exception:
                continue
            body = body_of(response).lower()
            if any(e in body for e in DESER_ERRORS):
                findings.append(make_finding(
                    title=f"Insecure Deserialization در کوکی «{name}»",
                    category="insecure_deserialization",
                    location=target_url,
                    target=target_url,
                    description="مقدار خراب‌شده‌ی کوکی serial‌شده باعث خطای deserialize شد؛ سرور داده‌ی امضانشده‌ی کاربر را بدون اعتبارسنجی به شیء تبدیل می‌کند (اجرای کد ممکن است).",
                    cwe_id="CWE-502",
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    parameter=name,
                    http_method="GET",
                    evidence_summary="خطای deserialization در پاسخ",
                    include_poc=False,
                    evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"GET {target_url}\nCookie: {name}=<corrupted>")],
                ))
        return findings


class PrototypePollutionAnalyzer(BaseAnalyzer):
    name = "prototype_pollution"
    description = "Prototype Pollution با __proto__ در JSON و query (CWE-1321)"
    phase = ScanPhase.VULN_TESTING
    category = "prototype_pollution"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            return []
        findings: list[FindingResult] = []
        urls = [target_url] + list(context.discovered_urls)[:2]
        for url in urls:
            try:
                response = await session.request("POST", url, content=json.dumps({"__proto__": {PP_QUERY_MARKER: "ppx"}}), headers={"Content-Type": "application/json"}, follow_redirects=False)
            except Exception:
                continue
            body = body_of(response).lower()
            if status_of(response) < 400 and not any(w in body for w in ("not allowed", "invalid", "unknown", "forbidden", "error")) and PP_QUERY_MARKER not in body:
                findings.append(make_finding(
                    title="پذیرش __proto__ در بدنه‌ی JSON (احتمال Prototype Pollution)",
                    category="prototype_pollution", location=url, target=target_url,
                    description="سرور کلید __proto__ را در JSON رد نکرد؛ اگر ادغام عمیق (deep merge) انجام شود، ویژگی‌ها به Object.prototype نشت می‌کنند. دستی با کلید JSON بررسی کنید.",
                    cwe_id="CWE-1321", severity=Severity.LOW, confidence=Confidence.TENTATIVE, http_method="POST", evidence_summary="کلید __proto__ پذیرفته شد", include_poc=False,
                    evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"POST {url}\n{{\"__proto__\": {{\"{PP_QUERY_MARKER}\": \"ppx\"}}}}")],
                ))
                break
        for url in list(context.discovered_params)[:2]:
            try:
                response = await session.get(f"{url}&__proto__[{PP_QUERY_MARKER}]=ppx")
            except Exception:
                continue
            if PP_QUERY_MARKER in body_of(response):
                findings.append(make_finding(
                    title="Prototype Pollution از طریق query string",
                    category="prototype_pollution", location=url, target=target_url,
                    description="کلید __proto__[…] در query به پاسخ سرور نشت کرد؛ ورودی به Object.prototype می‌رسد.",
                    cwe_id="CWE-1321", severity=Severity.HIGH, confidence=Confidence.TENTATIVE, http_method="GET", evidence_summary="کلید __proto__ در پاسخ بازتاب شد", include_poc=False,
                    evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"GET {url}&__proto__[{PP_QUERY_MARKER}]=ppx")],
                ))
                break
        return findings


class GraphQLAnalyzer(BaseAnalyzer):
    name = "graphql"
    description = "GraphQL: introspection و دسترسی بدون احراز هویت (CWE-770)"
    phase = ScanPhase.VULN_TESTING
    category = "graphql"

    GRAPHQL_PATHS = ("/graphql", "/graphql/", "/api/graphql", "/v1/graphql", "/gql")

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        if not active_allowed(session):
            return []
        findings: list[FindingResult] = []
        root = target_url.rstrip("/")
        candidates = [u for u in context.discovered_urls if u.rstrip("/").endswith("graphql")] + [root + p for p in self.GRAPHQL_PATHS]
        for url in candidates[:4]:
            try:
                response = await session.request("POST", url, content=json.dumps({"query": "{__typename}"}), headers={"Content-Type": "application/json"}, follow_redirects=False)
            except Exception:
                continue
            if status_of(response) != 200 or "Query" not in body_of(response):
                continue
            try:
                intro = await session.request("POST", url, content=json.dumps({"query": "{__schema{types{name}}}"}), headers={"Content-Type": "application/json"}, follow_redirects=False)
            except Exception:
                break
            if '"types"' in body_of(intro):
                findings.append(make_finding(
                    title="GraphQL introspection باز است",
                    category="graphql", location=url, target=target_url,
                    description="نقطه‌ی GraphQL بدون احراز هویت به introspection پاسخ می‌دهد؛ کل schema (نوع‌ها، کوئری‌ها، mutationها) برای مهاجم قابل کشف است.",
                    cwe_id="CWE-770", severity=Severity.MEDIUM, confidence=Confidence.FIRM, http_method="POST", evidence_summary="__schema → types", include_poc=False,
                    evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"POST {url}\n{{\"query\": \"{{__schema{{types{{name}}}}}}\"}}")],
                ))
            else:
                findings.append(make_finding(
                    title="نقطه‌ی GraphQL بدون احراز هویت",
                    category="graphql", location=url, target=target_url,
                    description="نقطه‌ی GraphQL در دسترس است (introspection بسته است). محدودسازی دسترسی و depth-limit توصیه می‌شود.",
                    cwe_id="CWE-770", severity=Severity.INFO, confidence=Confidence.FIRM, http_method="POST", evidence_summary="__typename → Query", include_poc=False,
                    evidence=[EvidenceResult(ev_type="request", title="درخواست تست", request_data=f"POST {url}\n{{\"query\": \"{{__typename}}\"}}")],
                ))
            break
        return findings


class PostMessageAnalyzer(BaseAnalyzer):
    name = "postmessage"
    description = "شنونده‌ی postMessage بدون بررسی origin (CWE-346) — پسیو"
    phase = ScanPhase.ANALYSIS
    category = "postmessage"

    LISTENER_RE = re.compile(r"addEventListener\(\s*['\"]message['\"]", re.I)

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled and getattr(context, "page_bodies", None))

    async def analyze(self, target_url, context, session) -> list[FindingResult]:
        findings: list[FindingResult] = []
        for url, html in list((getattr(context, "page_bodies", None) or {}).items())[:40]:
            for match in self.LISTENER_RE.finditer(html or ""):
                window = html[match.end() : match.end() + 400]
                if "origin" not in window.lower():
                    findings.append(make_finding(
                        title="شنونده‌ی postMessage بدون بررسی origin",
                        category="postmessage", location=url, target=target_url,
                        description="صفحه پیام‌های دیگر پنجره‌ها را بدون بررسی event.origin پردازش می‌کند؛ هر سایتی می‌تواند به آن پیام جعلی بفرستد.",
                        cwe_id="CWE-346", severity=Severity.LOW, confidence=Confidence.TENTATIVE, http_method="GET", evidence_summary=window.strip()[:200], include_poc=False,
                        evidence=[EvidenceResult(ev_type="code", title="قطعه‌ی کد", raw_data=window.strip()[:400])],
                    ))
                    break
        return findings
