"""
احراز هویت API — قبلاً هیچ API key / لاگینی وجود نداشت و هر کسی به پورت 8000
دسترسی داشت می‌توانست اسکن فعال شروع کند یا تریاژ را تغییر دهد.

راهکار: یک API key (از Settings / .env: API_KEY) که با هدر X-API-Key یا
Authorization: Bearer بررسی میشود. اگر API_KEY خالی باشد (حالت توسعه محلی)
هیچ درخواستی رد نمیشود. مسیرهای عمومی (health، docs، داشبورد) همیشه آزادند.
"""

from __future__ import annotations

import hmac
import json
import secrets

import posixpath

# مسیرهایی که کلید نمی‌خواهند (فقط رابط کاربری و health؛ هیچ داده‌ای برنمی‌گردانند)
PUBLIC_PREFIXES = ("/api/health", "/dashboard", "/backend/static/dashboard")
PUBLIC_PATHS = ("/",)
# وقتی کلید تنظیم شده باشد، این‌ها هم کلید می‌خواهند
DOCS_PREFIXES = ("/docs", "/redoc", "/openapi.json")


def normalize_path(path: str) -> str:
    """مسیر را نرمال می‌کند (/dashboard/../api/x → /api/x) و اسلش انتهایی را برمی‌دارد."""
    if not path:
        return "/"
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    normalized = posixpath.normpath(path)
    return normalized.rstrip("/") or "/"


def is_public_path(path: str) -> bool:
    path = normalize_path(path)
    if path in PUBLIC_PATHS:
        return True
    return any(path == prefix or path.startswith(prefix + "/") for prefix in PUBLIC_PREFIXES)


def is_docs_path(path: str) -> bool:
    path = normalize_path(path)
    return any(path == prefix or path.startswith(prefix + "/") for prefix in DOCS_PREFIXES)


def extract_key(headers) -> str | None:
    """خواندن کلید از هدرها (list of (name, value) یا dict)."""
    items = headers.items() if hasattr(headers, "items") else headers
    bearer = ""
    x_api_key = ""

    for key, value in items:
        if isinstance(key, bytes):
            key = key.decode("latin-1")
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        name = str(key).lower()
        text = str(value)

        if name == "x-api-key":
            x_api_key = text.strip()
        elif name == "authorization" and text.lower().startswith("bearer "):
            bearer = text[7:].strip()

    return x_api_key or bearer or None


def check_api_key(configured: str | None, provided: str | None) -> bool:
    """خالی بودن configured یعنی حالت توسعه: همه مجاز. مقایسه زمان‌ثابت."""
    if not configured:
        return True

    if not provided:
        return False

    return hmac.compare_digest(str(configured), str(provided))


def generate_api_key() -> str:
    """کلید تصادفی امن برای API_KEY (تولید با: python -m core.api_auth)."""
    return secrets.token_urlsafe(32)


if __name__ == "__main__":
    print(generate_api_key())


class ApiKeyMiddleware:
    """middleware خالص ASGI (بدون وابستگی به FastAPI) برای اجرای check_api_key."""

    def __init__(self, app, api_key: str | None = None) -> None:
        self.app = app
        self.api_key = (api_key or "").strip() or None

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or not self.api_key:
            await self.app(scope, receive, send)
            return

        path = normalize_path(scope.get("path", ""))

        if is_public_path(path):
            await self.app(scope, receive, send)
            return

        provided = extract_key(scope.get("headers") or [])
        client = scope.get("client")
        ip = client[0] if client else ""

        if check_api_key(self.api_key, provided):
            scope.setdefault("state", {})
            scope["state"]["shadowscan_client"] = {"ip": ip}
            await self.app(scope, receive, send)
            return

        body = json.dumps({"detail": "Invalid or missing API key"}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b"ApiKey"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
