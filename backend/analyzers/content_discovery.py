"""
آنالایزر کشف سطح حمله (فاز discovery) — معادل بخش «inventory/coverage» در OpenHack.

کارش این است که صفحه اصلی هدف را می‌خواند و لینک‌ها، فرم‌ها، فایل‌های اسکریپت و
پارامترها را در ScanContext می‌گذارد. بقیه آنالایزرهای فعال (sqli/xss/open_redirect)
از همین context.discovered_params استفاده می‌کنند، پس بدون این تحلیلگر آن‌ها اجرا نمی‌شوند.

هیچ یافته‌ای تولید نمی‌کند؛ فقط نقشه سطح حمله را می‌سازد (کاملاً پسیو).
"""

from __future__ import annotations

import logging
import re
from urllib.parse import parse_qsl, urljoin, urlsplit

from analyzers.base import (
    BaseAnalyzer,
    FindingResult,
    ScanContext,
    ScanPhase,
)

logger = logging.getLogger("shadowscan.analyzers.content_discovery")

MAX_LINKS = 60
MAX_INPUTS = 30

LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
INPUT_RE = re.compile(r"""<input\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
SELECT_RE = re.compile(r"""<select\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

SKIP_PREFIXES = ("mailto:", "javascript:", "data:", "tel:", "#")


def _params_of(url: str) -> list[str]:
    """نام پارامترهای query در یک URL."""
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return [key for key, _ in pairs]


class ContentDiscoveryAnalyzer(BaseAnalyzer):
    name = "content_discovery"
    description = "کشف لینک‌ها، فرم‌ها و پارامترها برای فاز تست آسیب‌پذیری"
    phase = ScanPhase.DISCOVERY
    category = "discovery"

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        try:
            response = await session.get(target_url)
        except Exception as exc:  # خارج از Scope یا خطای شبکه
            logger.info("content_discovery: دریافت صفحه اصلی ناموفق بود: %s", exc)
            return []

        body = (getattr(response, "text", "") or "")[:200000]

        if not body:
            return []

        context.page_bodies[target_url] = body

        base = context.base_url or target_url
        target_host = (urlsplit(base).hostname or "").lower()

        urls: list[str] = list(context.discovered_urls)
        params_map: dict[str, list[str]] = dict(context.discovered_params)

        def remember(candidate: str) -> str | None:
            absolute = urljoin(base, candidate)

            if (urlsplit(absolute).hostname or "").lower() != target_host:
                return None

            if absolute not in urls and len(urls) < MAX_LINKS:
                urls.append(absolute)

            return absolute

        for raw in LINK_RE.findall(body):
            candidate = raw.strip()

            if not candidate or candidate.lower().startswith(SKIP_PREFIXES):
                continue

            absolute = remember(candidate)

            if absolute:
                found = _params_of(absolute)
                if found:
                    params_map.setdefault(absolute, [])
                    for name in found:
                        if name not in params_map[absolute]:
                            params_map[absolute].append(name)

        # فرم‌ها و پارامترهای آن‌ها
        base_params: list[str] = []
        for attr_blob, inner in FORM_RE.findall(body):
            method_match = METHOD_RE.search(attr_blob)
            method = (method_match.group(1) if method_match else "get").upper()
            action_match = ACTION_RE.search(attr_blob)
            form_url = urljoin(base, action_match.group(1).strip()) if action_match else target_url

            names: list[str] = []
            for regex in (INPUT_RE, TEXTAREA_RE, SELECT_RE):
                names.extend(regex.findall(inner))

            if method == "GET" and names:
                base_params.extend(names)

            context.discovered_forms.append(
                {
                    "url": form_url,
                    "method": method,
                    "params": names[:MAX_INPUTS],
                }
            )

        if base_params:
            params_map.setdefault(base, [])
            for name in base_params:
                if name not in params_map[base]:
                    params_map[base].append(name)

        # ذخیره در context برای آنالایزرهای بعدی
        context.discovered_urls = urls
        context.discovered_params = {
            url: params for url, params in params_map.items() if params
        }
        context.discovered_endpoints = [
            {"url": url, "method": "GET"} for url in urls[:MAX_LINKS]
        ]
        context.discovered_files = [
            url
            for url in urls
            if re.search(r"\.(js|css|json|xml|txt|map|zip|bak|sql|env)$", url, re.I)
        ][:MAX_LINKS]

        logger.info(
            "content_discovery: %d URL و %d URL دارای پارامتر کشف شد",
            len(context.discovered_urls),
            len(context.discovered_params),
        )

        return []
