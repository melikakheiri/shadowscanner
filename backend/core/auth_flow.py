"""
جریان احراز هویت هدف (AuthConfig) — قبلاً مدل AuthConfig و FK آن وجود داشت ولی
هیچ لاگینی انجام نمی‌شد و context.login_session همیشه خالی می‌ماند.

چهار نوع پشتیبانی می‌شود:
  • cookie : کوکی‌های ثابت (مثلاً session=…)
  • header : هدرهای ثابت (مثلاً Authorization: Bearer …)
  • basic  : HTTP Basic
  • form   : POST به login_url با فیلدهای فرم و گرفتن Set-Cookie

هیچ رمزی لاگ یا برگردانده نمی‌شود.
"""

from __future__ import annotations

import base64
from typing import Any

SUPPORTED_AUTH_TYPES = ("cookie", "header", "basic", "form")


class AuthFlowError(Exception):
    """پیکربندی احراز هویت نامعتبر است یا لاگین ناموفق بود."""


def validate_auth_config(auth_type: str | None, payload: dict | None) -> dict:
    """پیکربندی را بررسی و نرمال می‌کند؛ خروجی دیکشنری امن برای ذخیره در AuthConfig."""
    kind = (auth_type or "").strip().lower()
    payload = dict(payload or {})

    if kind not in SUPPORTED_AUTH_TYPES:
        raise AuthFlowError(
            f"auth_type must be one of {', '.join(SUPPORTED_AUTH_TYPES)}"
        )

    cookies = payload.get("cookies") or {}
    headers = payload.get("headers") or {}
    form_fields = payload.get("form_fields") or {}

    for name, value in (("cookies", cookies), ("headers", headers), ("form_fields", form_fields)):
        if not isinstance(value, dict):
            raise AuthFlowError(f"{name} must be an object")

    if kind == "basic":
        if not payload.get("username") or not payload.get("password"):
            raise AuthFlowError("basic auth needs username and password")

    if kind == "form":
        if not payload.get("login_url"):
            raise AuthFlowError("form auth needs login_url")
        if not payload.get("username") or not payload.get("password"):
            raise AuthFlowError("form auth needs username and password")
        form_fields.setdefault("username_field", "username")
        form_fields.setdefault("password_field", "password")

    return {
        "auth_type": kind,
        "login_url": payload.get("login_url") or None,
        "username": payload.get("username") or None,
        "password": payload.get("password") or None,
        "cookies": cookies,
        "headers": headers,
        "form_fields": form_fields,
    }


def config_to_flow(cfg: dict) -> dict:
    """تبدیل ردیف AuthConfig (به‌صورت dict) به ورودی login()."""
    return validate_auth_config(
        cfg.get("auth_type"),
        {
            "login_url": cfg.get("login_url"),
            "username": cfg.get("username"),
            "password": cfg.get("password"),
            "cookies": cfg.get("cookies"),
            "headers": cfg.get("headers"),
            "form_fields": cfg.get("form_fields"),
        },
    )


def _basic_header(username: str, password: str) -> str:
    raw = f"{username}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def client_cookies(client) -> dict:
    """خواندن کوکی‌های فعلی کلاینت (ScopedHTTPClient یا هر client با .cookies)."""
    jar = getattr(client, "cookies", None)

    if jar is None and hasattr(client, "_client"):
        jar = getattr(client._client, "cookies", None)

    if jar is None:
        return {}

    try:
        inner = getattr(jar, "jar", None)
        if inner is not None:  # httpx.Cookies: پیمایش jar از items() امن‌تر است (CookieConflict ندارد)
            return {cookie.name: cookie.value for cookie in inner}
        return {name: value for name, value in jar.items()}
    except Exception:
        return {}


async def login(client, cfg: dict) -> dict:
    """
    اجرای جریان لاگین. خروجی یک «state» است:
      {"cookies": {...}, "headers": {...}, "auth_type": "..."}
    client باید request(method, url, data=..., headers=...) داشته باشد
    (همان ScopedHTTPClient؛ بنابراین ScopeGuard هم روی login_url اعمال می‌شود).
    """
    kind = cfg.get("auth_type")
    state: dict[str, Any] = {"cookies": {}, "headers": {}, "auth_type": kind}

    if kind == "cookie":
        state["cookies"] = dict(cfg.get("cookies") or {})
        return state

    if kind == "header":
        state["headers"] = dict(cfg.get("headers") or {})
        return state

    if kind == "basic":
        state["headers"] = {
            "Authorization": _basic_header(cfg["username"], cfg["password"])
        }
        return state

    if kind == "form":
        fields = dict(cfg.get("form_fields") or {})
        user_field = fields.pop("username_field", "username")
        pass_field = fields.pop("password_field", "password")
        fields[user_field] = cfg["username"]
        fields[pass_field] = cfg["password"]

        # صفحه‌ی لاگین را اول می‌خوانیم تا کوکی‌های قبل از لاگین (برای بررسی Session Fixation) دیده شوند
        try:
            await client.get(cfg["login_url"])
        except Exception:
            pass

        try:
            response = await client.request(
                "POST",
                cfg["login_url"],
                data=fields,
            )
        except Exception as exc:  # خارج از Scope یا خطای شبکه
            raise AuthFlowError(f"login request failed: {exc}") from exc

        status = int(getattr(response, "status_code", 0) or 0)
        jar = client_cookies(client)

        if status >= 400:
            raise AuthFlowError(f"login failed with status {status}")

        if not jar:
            raise AuthFlowError("login succeeded but no session cookie was set")

        state["cookies"] = jar
        return state

    raise AuthFlowError(f"unsupported auth_type: {kind}")


def apply_auth(state: dict | None) -> tuple[dict, dict]:
    """state را به (headers, cookies) قابل تزریق در هر درخواست تبدیل می‌کند."""
    if not state:
        return {}, {}

    headers = dict(state.get("headers") or {})
    cookies = dict(state.get("cookies") or {})

    for name, value in list(headers.items()):
        if not isinstance(value, str) or not value.strip():
            del headers[name]

    return headers, cookies
