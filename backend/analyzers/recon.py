"""
آنالایزر Recon (فاز discovery) — پرکردن فیلدهایی که تا امروز در ScanContext خالی
می‌ماندند: dns_records، ip_addresses، technologies، server_info، waf_detected.

هیچ درخواستی خارج از هدف ارسال نمی‌کند: فقط یک GET روی target_url برای هدرها و
پرس‌وجوی DNS (که HTTP نیست). dnspython در صورت نبود، با socket جایگزین می‌شود.
"""

from __future__ import annotations

import logging
import socket
from urllib.parse import urlsplit

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)

logger = logging.getLogger("shadowscan.analyzers.recon")

try:  # pragma: no cover - در محیط بدون dnspython
    import dns.resolver as _resolver  # type: ignore
except Exception:  # pragma: no cover
    _resolver = None  # type: ignore

MAX_BODY = 100_000

# (نام فناوری، هدر، زیررشته) — تطبیق بدون حساسیت به بزرگی/کوچکی
HEADER_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("Nginx", "server", "nginx"),
    ("Apache", "server", "apache"),
    ("Microsoft IIS", "server", "microsoft-iis"),
    ("LiteSpeed", "server", "litespeed"),
    ("Caddy", "server", "caddy"),
    ("PHP", "x-powered-by", "php"),
    ("ASP.NET", "x-powered-by", "asp.net"),
    ("ASP.NET", "x-aspnet-version", ""),
    ("Express", "x-powered-by", "express"),
    ("Next.js", "x-nextjs-cache", ""),
    ("Vercel", "x-vercel-id", ""),
    ("GitHub Pages", "x-github-request-id", ""),
    ("Cloudflare", "cf-ray", ""),
    ("Drupal", "x-generator", "drupal"),
    ("Drupal", "x-drupal-cache", ""),
    ("Shopify", "x-shopify-stage", ""),
    ("WordPress", "x-pingback", ""),
)

BODY_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("WordPress", "wp-content"),
    ("WordPress", "wp-json"),
    ("Drupal", "sites/default/files"),
    ("Joomla", "/media/joomla/"),
    ("React", "data-reactroot"),
    ("Next.js", "__next"),
    ("Laravel", "laravel_session"),
    ("Django", "csrfmiddlewaretoken"),
    ("Bootstrap", "bootstrap"),
)

WAF_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("Cloudflare", "cf-ray"),
    ("Akamai", "x-akamai-transformed"),
    ("Imperva / SecureSphere", "x-iinfo"),
    ("AWS WAF", "x-amzn-waf-action"),
    ("Sucuri", "x-sucuri-id"),
    ("F5 BIG-IP", "x-cnection"),
    ("Fastly", "x-served-by"),
    ("ModSecurity / nginx", "server"),
)


def _lower_headers(headers) -> dict[str, str]:
    items = headers.items() if hasattr(headers, "items") else (headers or {})
    return {str(k).lower(): str(v) for k, v in items}


def fingerprint(headers, body: str = "") -> dict:
    """تشخیص فناوری، WAF و اطلاعات سرور از هدرها و بخشی از بدنه."""
    lower = _lower_headers(headers)
    text = (body or "")[:MAX_BODY].lower()
    technologies: list[str] = []
    evidence: dict[str, str] = {}

    for name, header, needle in HEADER_SIGNATURES:
        value = lower.get(header)
        if value is not None and (needle == "" or needle in value.lower()):
            if name not in technologies:
                technologies.append(name)
            evidence[header] = value

    for name, needle in BODY_SIGNATURES:
        if needle in text and name not in technologies:
            technologies.append(name)
            evidence["body"] = needle

    waf = ""

    for name, header in WAF_SIGNATURES:
        value = lower.get(header)
        if value is None:
            continue
        if header == "server" and "mod_security" not in value.lower() and "modsecurity" not in value.lower():
            continue
        waf = name
        break

    server_info = {
        "server": lower.get("server", ""),
        "powered_by": lower.get("x-powered-by", ""),
        "content_type": lower.get("content-type", ""),
        "via": lower.get("via", ""),
    }

    return {
        "technologies": [{"name": name, "evidence": evidence} for name in technologies],
        "waf_detected": waf,
        "server_info": server_info,
        "evidence": evidence,
    }


def resolve_dns(hostname: str, resolver=None, timeout: float = 2.0) -> dict:
    """
    رکوردهای A/AAAA (همیشه در دسترس) و MX/NS/TXT (فقط با dnspython).
    هرگز خطا نمی‌دهد؛ در نبود شبکه، دیکشنری خالی برمی‌گرداند.
    """
    host = (hostname or "").strip().rstrip(".")
    records: dict[str, list[str]] = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}

    if not host:
        return records

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        infos = []

    for info in infos:
        address = info[4][0]
        family = info[0]
        key = "AAAA" if family == socket.AF_INET6 else "A"
        if address not in records[key]:
            records[key].append(address)

    resolver = resolver or _resolver

    if resolver is not None:
        for kind in ("MX", "NS", "TXT"):
            try:
                answers = resolver.resolve(host, kind, lifetime=timeout)
            except Exception:
                continue
            for answer in answers:
                try:
                    value = str(getattr(answer, "exchange", answer)).replace('"', "").strip()
                except Exception:
                    continue
                if value and value not in records[kind]:
                    records[kind].append(value)

    return records


class ReconAnalyzer(BaseAnalyzer):
    name = "recon"
    description = "تشخیص فناوری، WAF و رکوردهای DNS هدف (پسیو)"
    phase = ScanPhase.DISCOVERY
    category = "recon"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        findings: list[FindingResult] = []
        headers = {}
        body = ""

        try:
            response = await session.get(target_url)
            headers = getattr(response, "headers", {}) or {}
            body = (getattr(response, "text", "") or "")[:MAX_BODY]
        except Exception as exc:
            logger.info("recon: دریافت صفحه اصلی ناموفق بود: %s", exc)

        profile = fingerprint(headers, body)
        context.technologies = profile["technologies"]
        context.server_info = profile["server_info"]
        context.waf_detected = profile["waf_detected"]

        hostname = (urlsplit(context.base_url or target_url).hostname or "").lower()
        context.dns_records = resolve_dns(hostname)
        context.ip_addresses = list(context.dns_records.get("A", [])) + list(context.dns_records.get("AAAA", []))

        if profile["technologies"]:
            names = "، ".join(item["name"] for item in profile["technologies"])
            findings.append(
                FindingResult(
                    title="فناوری‌های شناسایی‌شده در پاسخ سرور",
                    description=(
                        f"سرور یا صفحه‌ی اصلی نشانه‌های این فناوری‌ها را افشا می‌کند: {names}. "
                        "این اطلاعات به مهاجم کمک می‌کند نسخه و آسیب‌پذیری‌های شناخته‌شده را هدف بگیرد."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.FIRM,
                    category="recon",
                    impact="کاهش هزینه‌ی شناسایی محیط برای مهاجم (information leakage).",
                    remediation=(
                        "هدرهای Server و X-Powered-By را حذف یا عمومی کنید "
                        "(nginx: server_tokens off؛ Apache: ServerTokens Prod) و نشانگرهای فریم‌ورک را در صورت امکان پنهان کنید."
                    ),
                    location=target_url,
                    evidence_summary="امضای هدر/بدنه: " + ", ".join(profile["evidence"].keys()),
                    evidence=[
                        EvidenceResult(
                            ev_type="response",
                            title="هدرهای مرتبط",
                            response_data="\n".join(f"{k}: {v}" for k, v in profile["evidence"].items())[:2000],
                            extra_data={"technologies": [item["name"] for item in profile["technologies"]]},
                        )
                    ],
                )
            )

        if profile["waf_detected"]:
            findings.append(
                FindingResult(
                    title=f"WAF شناسایی‌شده: {profile['waf_detected']}",
                    description=(
                        "پاسخ سرور نشان می‌دهد که پشت یک فایروال برنامه‌ی وب (WAF) قرار دارد. "
                        "تست‌های فعال ممکن است بلاک شوند یا نتایج کاذب بدهند؛ سقف درخواست‌ها را در نظر بگیرید."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.FIRM,
                    category="recon",
                    impact="اطلاعاتی؛ بر نحوه‌ی تفسیر نتایج تست فعال اثر دارد.",
                    remediation="نیازی به اصلاح نیست؛ برای جلوگیری از بلاک، پروفایل assessment و rate-limit پایین‌تر استفاده کنید.",
                    location=target_url,
                    evidence_summary=f"WAF: {profile['waf_detected']}",
                    evidence=[
                        EvidenceResult(
                            ev_type="response",
                            title="هدر نشانگر WAF",
                            response_data="\n".join(f"{k}: {v}" for k, v in profile["evidence"].items())[:2000],
                        )
                    ],
                )
            )

        return findings
