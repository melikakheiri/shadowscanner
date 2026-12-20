"""
Safeguardهای پنتست — معادل بخش «Pentest safeguards» در OpenHack.

دو چیز که در OpenHack اجباری‌اند و اینجا هم اجباری می‌مانند:
  ۱) تأیید مجوز: بدون نام تأییدکننده و confirmed=True هیچ اسکن فعالی شروع نمی‌شود.
  ۲) نشانگر ترافیک: هر درخواست هدر X-ShadowScan-Engagement دارد تا مالک هدف
     بتواند ترافیک تست را بشناسد و در صورت نیاز بلاکش کند.

هیچ پرچم/تنظیماتی برای خاموش‌کردن این دو وجود ندارد (عمداً).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

MARKER_HEADER = "X-ShadowScan-Engagement"


class AuthorizationError(ValueError):
    """مجوز تست ثبت نشده است؛ اسکن فعال نباید اجرا شود."""


@dataclass(frozen=True)
class Engagement:
    id: str
    target: str
    scope: str
    authorized_by: str
    confirmed: bool
    created_at: str


def new_engagement_id() -> str:
    """شناسه کوتاه و یکتا برای هر engagement."""
    return "shs-" + uuid.uuid4().hex[:12]


def require_authorization(
    *,
    authorized_by: str | None,
    confirmed: bool | None,
    target: str,
    scope: str = "",
) -> Engagement:
    """
    اگر مجوز ثبت نشده باشد خطا می‌دهد. این تابع در مسیر شروع اسکن صدا زده می‌شود.
    """
    name = (authorized_by or "").strip()

    if confirmed is not True:
        raise AuthorizationError(
            "تأیید مجوز لازم است: confirmed باید True باشد."
        )

    if not name:
        raise AuthorizationError(
            "نام تأییدکننده مجوز (authorized_by) لازم است."
        )

    if not (target or "").strip():
        raise AuthorizationError("هدف اسکن مشخص نیست.")

    return Engagement(
        id=new_engagement_id(),
        target=target,
        scope=scope or target,
        authorized_by=name,
        confirmed=True,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def marker_headers(engagement_id: str) -> dict[str, str]:
    """هدر نشانگر ترافیک برای یک engagement."""
    if not engagement_id:
        return {}
    return {MARKER_HEADER: engagement_id}


def merge_marker_headers(
    headers: dict[str, str] | None,
    engagement_id: str | None,
) -> dict[str, str]:
    """
    هدر نشانگر را اضافه می‌کند و اگر تحلیلگر/تست‌کننده مقدار دلخواهی گذاشته بود،
    آن را بازنویسی می‌کند (در OpenHack هم proxy مقدار تست‌کننده را جایگزین می‌کند).
    """
    merged = {
        key: value
        for key, value in (headers or {}).items()
        if str(key).lower() != MARKER_HEADER.lower()
    }

    if engagement_id:
        merged[MARKER_HEADER] = engagement_id

    return merged
