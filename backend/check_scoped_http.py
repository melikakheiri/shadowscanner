import asyncio

import httpx

from core.scan_policy import (
    ScopeGuard,
    ScopeViolation,
    get_scan_profile,
)
from core.scoped_http import ScopedHTTPClient


TARGET = "https://example.com:8443/app"


def make_scope() -> ScopeGuard:
    return ScopeGuard.from_target(
        TARGET,
        {
            "allowed_path_prefixes": ["/app"],
            "allow_subdomains": False,
        },
    )


async def check_out_of_scope_redirect() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(
            302,
            headers={
                "location": "https://evil.invalid:8443/app/stolen"
            },
        )

    async with ScopedHTTPClient(
        scope=make_scope(),
        profile=get_scan_profile({}),
        transport=httpx.MockTransport(handler),
    ) as client:
        try:
            await client.get(f"{TARGET}/start")
        except ScopeViolation:
            pass
        else:
            raise AssertionError(
                "Out-of-scope redirect was not blocked"
            )

    assert calls == [f"{TARGET}/start"], calls
    print("Out-of-scope redirect blocked: OK")


async def check_in_scope_redirect() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))

        if request.url.path == "/app/start":
            return httpx.Response(
                302,
                headers={"location": "/app/final"},
            )

        if request.url.path == "/app/final":
            return httpx.Response(200, text="OK")

        return httpx.Response(404)

    async with ScopedHTTPClient(
        scope=make_scope(),
        profile=get_scan_profile({}),
        transport=httpx.MockTransport(handler),
    ) as client:
        response = await client.get(f"{TARGET}/start")

        assert response.status_code == 200
        assert response.text == "OK"

    assert calls == [
        f"{TARGET}/start",
        f"{TARGET}/final",
    ], calls

    print("In-scope redirect allowed: OK")


async def check_direct_out_of_scope_url() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200)

    async with ScopedHTTPClient(
        scope=make_scope(),
        profile=get_scan_profile({}),
        transport=httpx.MockTransport(handler),
    ) as client:
        try:
            await client.get("https://evil.invalid:8443/app/")
        except ScopeViolation:
            pass
        else:
            raise AssertionError(
                "Direct out-of-scope URL was not blocked"
            )

    assert calls == [], calls
    print("Direct out-of-scope URL blocked: OK")


async def main() -> None:
    await check_out_of_scope_redirect()
    await check_in_scope_redirect()
    await check_direct_out_of_scope_url()
    print("ScopedHTTPClient checks: OK")


asyncio.run(main())