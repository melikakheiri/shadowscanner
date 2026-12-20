from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from core.engagement import merge_marker_headers
from core.scan_policy import ScanProfile, ScopeGuard


REDIRECT_STATUSES = {301, 302, 303, 307, 308}

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
}


class RedirectLimitExceeded(ValueError):
    """تعداد Redirectها از حد مجاز پروفایل بیشتر شده است."""


class ScopedHTTPClient:
    """
    HTTP Client با اعتبارسنجی Scope قبل از هر درخواست.

    Redirectها به‌صورت دستی دنبال می‌شوند؛ بنابراین httpx نمی‌تواند
    بدون بررسی ScopeGuard به مقصد دیگری درخواست ارسال کند.
    """

    def __init__(
        self,
        scope: ScopeGuard,
        profile: ScanProfile,
        timeout: float = 30.0,
        verify: bool = False,
        engagement_id: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.scope = scope
        self.profile = profile
        self.engagement_id = engagement_id

        client_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "follow_redirects": False,
            "verify": verify,
            "trust_env": False,
        }

        if transport is not None:
            client_kwargs["transport"] = transport

        self._client = httpx.AsyncClient(**client_kwargs)

    async def __aenter__(self) -> "ScopedHTTPClient":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get(
        self,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        current_url = self.scope.validate_url(str(url))
        current_method = method.upper()

        request_kwargs = dict(kwargs)

        # کاربر نباید بتواند با این پارامتر، بررسی دستی Redirect را دور بزند.
        request_kwargs.pop("follow_redirects", None)

        headers = dict(request_kwargs.pop("headers", {}) or {})
        redirects_followed = 0

        while True:
            response = await self._client.request(
                current_method,
                current_url,
                headers=merge_marker_headers(headers, self.engagement_id),
                follow_redirects=False,
                **request_kwargs,
            )

            if response.status_code not in REDIRECT_STATUSES:
                return response

            location = response.headers.get("location")

            if not location or not self.profile.follow_redirects:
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