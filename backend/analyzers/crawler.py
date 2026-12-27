"""
کرال‌کننده‌ی محتوا (فاز discovery) — قبل از این patch فقط صفحه‌ی اصلی خوانده می‌شد و
MAX_CRAWL_DEPTH هیچ‌جا استفاده نمی‌شد.

کرال BFS با عمق محدود و سقف URL؛ همه‌ی درخواست‌ها از ScopedHTTPClient می‌گذرند
(پس ScopeGuard روی هر هاپ اعمال می‌شود). robots.txt و sitemap.xml هم به‌عنوان منبع
لینک خوانده می‌شوند. فرم‌های صفحات کرال‌شده هم به context.discovered_forms اضافه
می‌شوند تا آنالایزرهای فعال بتوانند POST را هم تست کنند.

هیچ یافته‌ای تولید نمی‌کند؛ فقط نقشه‌ی سطح حمله را کامل می‌کند.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from analyzers.base import BaseAnalyzer, FindingResult, ScanContext, ScanPhase

logger = logging.getLogger("shadowscan.analyzers.crawler")

MAX_LINKS = 60
MAX_FORMS = 20
MAX_BODY = 200_000
MAX_PAGES_REMEMBERED = 30

LINK_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
INPUT_RE = re.compile(r"""<input\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
SITEMAP_RE = re.compile(r"(?im)^\s*sitemap:\s*(\S+)", re.IGNORECASE)

SKIP_PREFIXES = ("mailto:", "javascript:", "data:", "tel:", "#")
STATIC_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|map|woff2?|ttf|eot|mp4|webm|mp3|pdf|zip|gz|tgz)$", re.I)


def crawl_settings(session) -> dict:
    """سقفهای کرال از scan_config (توسط orchestrator روی کلاینت گذاشته می‌شود)."""
    config = getattr(session, "scan_config", None) or {}
    crawl = dict(config.get("crawl") or {})

    try:
        max_depth = max(1, int(crawl.get("max_depth", 2)))
    except (TypeError, ValueError):
        max_depth = 2

    try:
        max_urls = max(1, int(crawl.get("max_urls", 20)))
    except (TypeError, ValueError):
        max_urls = 20

    return {"enabled": bool(crawl.get("enabled", True)), "max_depth": max_depth, "max_urls": max_urls}


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def extract_links(page_url: str, body: str) -> list[str]:
    """لینک‌های همان میزبان، مطلق و بدون fragment."""
    host = _host_of(page_url)
    found: list[str] = []

    for raw in LINK_RE.findall(body or ""):
        candidate = raw.strip()

        if not candidate or candidate.lower().startswith(SKIP_PREFIXES):
            continue

        absolute = urljoin(page_url, candidate)
        parts = urlsplit(absolute)

        if parts.scheme not in ("http", "https") or _host_of(absolute) != host:
            continue

        clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))

        if clean not in found:
            found.append(clean)

    return found


def params_of(url: str) -> list[str]:
    return [key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def parse_sitemap(body: str) -> list[str]:
    return LOC_RE.findall(body or "")[:MAX_LINKS]


def parse_robots_sitemaps(body: str) -> list[str]:
    return SITEMAP_RE.findall(body or "")[:5]


def extract_forms(page_url: str, body: str) -> list[dict]:
    forms: list[dict] = []

    for attr_blob, inner in FORM_RE.findall(body or "")[:MAX_FORMS]:
        method_match = METHOD_RE.search(attr_blob)
        method = (method_match.group(1) if method_match else "get").upper()
        action_match = ACTION_RE.search(attr_blob)
        form_url = urljoin(page_url, action_match.group(1).strip()) if action_match else page_url
        names: list[str] = []

        for regex in (INPUT_RE, TEXTAREA_RE):
            names.extend(regex.findall(inner))

        if names:
            forms.append({"url": form_url, "method": method, "params": names[:30]})

    return forms


def is_static(url: str) -> bool:
    return bool(STATIC_EXT.search(urlsplit(url).path))


class CrawlerAnalyzer(BaseAnalyzer):
    name = "crawler"
    description = "کرال BFS با عمق محدود و خواندن robots/sitemap برای کشف مسیر و پارامتر"
    phase = ScanPhase.DISCOVERY
    category = "discovery"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def _seed_from_robots(self, session, target_url: str) -> list[str]:
        parts = urlsplit(target_url)
        seeds: list[str] = []

        for candidate in (f"{parts.scheme}://{parts.netloc}/robots.txt", f"{parts.scheme}://{parts.netloc}/sitemap.xml"):
            try:
                response = await session.get(candidate)
            except Exception:
                continue

            if int(getattr(response, "status_code", 0) or 0) != 200:
                continue

            body = (getattr(response, "text", "") or "")[:MAX_BODY]
            seeds.extend(parse_robots_sitemaps(body))
            seeds.extend(parse_sitemap(body))

        return seeds

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        crawl = crawl_settings(session)

        if not crawl["enabled"]:
            return []

        max_depth = crawl["max_depth"]
        budget = crawl["max_urls"]

        urls: list[str] = list(context.discovered_urls)
        params_map: dict[str, list[str]] = dict(context.discovered_params)
        forms: list[dict] = list(context.discovered_forms)
        seen = set(urls) | {target_url}
        fetched: set[str] = set()
        queue: list[tuple[str, int]] = [(target_url, 0)]

        def remember(link: str) -> None:
            if link in seen:
                return
            seen.add(link)

            if len(urls) < MAX_LINKS:
                urls.append(link)

            found = params_of(link)
            if found:
                params_map.setdefault(link, [])
                for name in found:
                    if name not in params_map[link]:
                        params_map[link].append(name)

        for seed in await self._seed_from_robots(session, target_url):
            if _host_of(seed) == _host_of(target_url):
                remember(seed)
                if not is_static(seed) and max_depth >= 1:
                    queue.append((seed, 1))

        while queue and budget > 0:
            url, depth = queue.pop(0)

            if url in fetched:
                continue

            try:
                response = await session.get(url)
            except Exception as exc:  # خارج از Scope یا خطای شبکه
                logger.debug("crawler: دریافت %s ناموفق: %s", url, exc)
                continue

            fetched.add(url)
            budget -= 1

            body = (getattr(response, "text", "") or "")[:MAX_BODY]
            if not body or is_static(url):
                continue

            if len(context.page_bodies) < MAX_PAGES_REMEMBERED:
                context.page_bodies[url] = body

            for form in extract_forms(url, body):
                if form not in forms and len(forms) < MAX_FORMS:
                    forms.append(form)

            if depth >= max_depth:
                continue

            for link in extract_links(url, body):
                remember(link)

                if not is_static(link) and len(seen) <= MAX_LINKS:
                    queue.append((link, depth + 1))

        context.discovered_urls = urls
        context.discovered_params = {u: p for u, p in params_map.items() if p}
        context.discovered_forms = forms
        context.discovered_endpoints = [{"url": u, "method": "GET"} for u in urls[:MAX_LINKS]]
        context.discovered_files = [u for u in urls if is_static(u)][:MAX_LINKS]

        logger.info(
            "crawler: %d صفحه خوانده شد، %d URL و %d فرم در context",
            len(fetched), len(context.discovered_urls), len(forms),
        )
        return []
