import asyncio
import logging
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from core.cancellation import ScanCancelled, evaluate_cancel_check
from core.engagement import merge_marker_headers
from core.scan_policy import (
    ScanProfile,
    ScopeGuard,
    ScopeViolation,
    parse_ip_literal,
    resolve_host_ips,
)

logger = logging.getLogger("shadowscan.scoped_http")


REDIRECT_STATUSES = {301, 302, 303, 307, 308}

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
}


class RedirectLimitExceeded(ValueError):
    """تعداد Redirectها از حد مجاز پروفایل بیشتر شده است."""


class _PinnedDnsTransport(httpx.AsyncBaseTransport):
    """
    ترنسپورت واقعی شبکه با DNS پین‌شده (ضد DNS-rebinding):
    نام میزبان برای هر درخواست یک بار حل می‌شود، همهٔ IPهای نتیجه اعتبارسنجی می‌شوند و
    اتصال عیناً به اولین IP اعتبارسنجی‌شده برقرار می‌شود؛ حل نام دوم توسط کتابخانه انجام نمی‌شود.
    هدر Host و SNI روی نام اصلی باقی می‌مانند تا بررسی گواهی/TLS درست انجام شود.
    """

    def __init__(self, scope: ScopeGuard, inner=None, verify: bool = False, resolver=None) -> None:
        self._scope = scope
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport(verify=verify, trust_env=False)
        self._resolver = resolver

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        host = url.host or ""
        port = url.port or (443 if url.scheme == "https" else 80)

        if self._resolver is not None:
            raw_ips = await self._resolver(host, port)
            ips = []
            for item in raw_ips or []:
                parsed_ip = parse_ip_literal(str(item))
                if parsed_ip is None:
                    raise ScopeViolation(f"Resolver returned unparseable address for {host}: {item!r}")
                ips.append(parsed_ip)
        else:
            ips = await resolve_host_ips(host, port)

        if not ips:
            raise httpx.ConnectError(f"DNS resolution returned no addresses for {host}", request=request)

        validated = [self._scope.validate_resolved_ip(ip) for ip in ips]
        chosen = validated[0]

        display_host = host
        if host and not host.isascii():
            try:
                display_host = host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                display_host = host
        host_header = f"[{display_host}]" if ":" in display_host and not display_host.startswith("[") else display_host
        if url.port is not None:
            host_header = f"{host_header}:{url.port}"

        request.url = url.copy_with(host=str(chosen))
        request.headers["host"] = host_header
        if url.scheme == "https":
            request.extensions = {**request.extensions, "sni_hostname": display_host}
        return await self._inner.handle_async_request(request)


class ScopedHTTPClient:
    """
    HTTP Client با اعتبارسنجی Scope قبل از هر درخواست.

    Redirectها به‌صورت دستی دنبال می‌شوند؛ بنابراین httpx نمی‌تواند
    بدون بررسی ScopeGuard به مقصد دیگری درخواست ارسال کند.

    nouveautés این patch:
      • rate_limit (درخواست/ثانیه) و max_concurrency — سقف‌های واقعی روی ترافیک
      • cancel_check — قبل از هر درخواست بررسی می‌شود که اسکن لغو نشده باشد
      • requests_sent — شمارنده واقعی برای progress / items_checked
      • set_auth(state) — تزریق کوکی/هدر نشست لاگین در هر درخواست
    """

    def __init__(
        self,
        scope: ScopeGuard,
        profile: ScanProfile,
        timeout: float = 30.0,
        verify: bool = False,
        engagement_id: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        rate_limit: float | None = None,
        max_concurrency: int | None = None,
        dns_resolver=None,
    ) -> None:
        self.scope = scope
        self.profile = profile
        self.engagement_id = engagement_id
        self.rate_limit = float(rate_limit) if rate_limit else None
        self.max_concurrency = int(max_concurrency) if max_concurrency else None

        self.requests_sent = 0
        self.cancel_check = None
        self.scan_config: dict = {}
        self._auth_headers: dict[str, str] = {}
        self._semaphore = (
            asyncio.Semaphore(self.max_concurrency) if self.max_concurrency else None
        )
        self._lock = asyncio.Lock()
        self._next_slot = 0.0

        client_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "follow_redirects": False,
            "verify": verify,
            "trust_env": False,
        }

        if transport is not None:
            # درگاه تست: ترنسپورت تزریق‌شده (MockTransport) دست‌نخورده می‌ماند؛ مسیر واقعی شبکه همیشه پین‌شده است.
            client_kwargs["transport"] = transport
        else:
            client_kwargs["transport"] = _PinnedDnsTransport(
                scope, verify=verify, resolver=dns_resolver
            )

        self._client = httpx.AsyncClient(**client_kwargs)

    async def __aenter__(self) -> "ScopedHTTPClient":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    # ── احراز هویت هدف ─────────────────────────
    def set_auth(self, state: dict | None) -> None:
        """کوکی/هدر نشست را برای همه درخواست‌های بعدی تنظیم می‌کند."""
        from core.auth_flow import apply_auth

        headers, cookies = apply_auth(state)
        self._auth_headers = headers

        if cookies:
            self.set_cookies(cookies)

    def set_cookies(self, cookies: dict) -> None:
        """کوکی‌ها را با دامنه‌ی هدف تنظیم می‌کند و نمونه‌های هم‌نام قبلی را حذف می‌کند
        (تا httpx.Cookies با CookieConflict مواجه نشود)."""
        names = {str(name).lower() for name in cookies}
        jar = self._client.cookies.jar
        for existing in list(jar):
            if existing.name.lower() in names:
                jar.clear(existing.domain, existing.path, existing.name)
        for name, value in cookies.items():
            self._client.cookies.set(str(name), str(value), domain=self.scope.host)

    def get_cookies(self) -> dict:
        """نام→مقدار کوکی‌های نشست (بدون خطا برای کوکی‌های هم‌نام در دامنه‌های مختلف)."""
        try:
            return {cookie.name: cookie.value for cookie in self._client.cookies.jar}
        except Exception:
            return {}

    # ── سقف ترافیک ──────────────────────────────
    async def _throttle(self) -> None:
        """token-bucket ساده: فاصله حداقل 1/rate_limit بین درخواست‌ها."""
        if not self.rate_limit:
            return

        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            wait = max(0.0, self._next_slot - now)
            self._next_slot = max(now, self._next_slot) + 1.0 / self.rate_limit

        if wait > 0:
            await asyncio.sleep(wait)

    def _guard(self) -> asyncio.Semaphore | None:
        return self._semaphore

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        if await evaluate_cancel_check(self.cancel_check):
            raise ScanCancelled("scan cancelled before request")

        current_url = self.scope.validate_url(str(url))
        current_method = method.upper()

        request_kwargs = dict(kwargs)

        # کاربر نمی‌تواند با این پارامتر بررسی Scope را دور بزند؛ فقط «دنبال‌نکردن» ریدایرکت
        # را می‌تواند بخواهد (برای آنالایزرهایی که هدرهای پاسخ 3xx را می‌بینند).
        no_follow = request_kwargs.pop("follow_redirects", None) is False

        headers = dict(request_kwargs.pop("headers", {}) or {})
        # هدرهای نشست لاگین؛ هدر صریح تحلیل‌گر اولویت دارد
        headers = {**self._auth_headers, **headers}
        redirects_followed = 0

        while True:
            async with (self._semaphore if self._semaphore else _NoLock()):
                await self._throttle()

                response = await self._client.request(
                    current_method,
                    current_url,
                    headers=merge_marker_headers(headers, self.engagement_id),
                    follow_redirects=False,
                    **request_kwargs,
                )
                self.requests_sent += 1

            if response.status_code not in REDIRECT_STATUSES:
                return response

            location = response.headers.get("location")

            if no_follow or not location or not self.profile.follow_redirects:
                return response

            if redirects_followed >= self.profile.max_redirects:
                await response.aclose()
                raise RedirectLimitExceeded(
                    f"Maximum redirects exceeded: "
                    f"{self.profile.max_redirects}"
                )

            # URL نهایی درخواست، شامل query parameters، مبنای Redirect است.
            request_url = str(response.request.url)
            await response.aclose()

            # مقصد Redirect قبل از ارسال درخواست بعدی بررسی می‌شود.
            next_url = self.scope.validate_url(
                urljoin(request_url, location)
            )

            # پارامترهای درخواست اولیه نباید دوباره به مقصد Redirect اضافه شوند.
            request_kwargs.pop("params", None)

            if self._origin(request_url) != self._origin(next_url):
                headers = {
                    key: value
                    for key, value in headers.items()
                    if key.lower() not in SENSITIVE_HEADERS
                }

            switch_to_get = (
                response.status_code == 303
                and current_method != "HEAD"
            ) or (
                response.status_code in {301, 302}
                and current_method == "POST"
            )

            if switch_to_get:
                current_method = "GET"

                for key in ("content", "data", "json", "files"):
                    request_kwargs.pop(key, None)

                headers = {
                    key: value
                    for key, value in headers.items()
                    if key.lower() not in {
                        "content-length",
                        "content-type",
                    }
                }

            current_url = next_url
            redirects_followed += 1

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        port = parsed.port or (443 if scheme == "https" else 80)

        return (
            scheme,
            (parsed.hostname or "").lower(),
            port,
        )


class _NoLock:
    """context manager خنثی برای وقتی که max_concurrency تنظیم نشده است."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None
