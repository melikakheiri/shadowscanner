"""
لغو واقعی اسکن — پرچمی که هم orchestrator و هم ScopedHTTPClient قبل از هر
درخواست آن را بررسی میکنند.

قبل از این patch، DELETE /api/scans/{id} فقط وضعیت را «cancelled» میکرد و
موتور به کار ادامه میداد و در پایان «completed» مینوشت.
"""

from __future__ import annotations

import inspect


class ScanCancelled(Exception):
    """اسکن توسط کاربر لغو شده است؛ هر چه زودتر باید از ادامه کار صرف‌نظر شود."""


class CancellationFlag:
    """پرچم لغو در حافظه‌ی فرآیند (برای لغو فوری در همان پروسه)."""

    def __init__(self) -> None:
        self._cancelled = False

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True

    async def check(self) -> None:
        if self._cancelled:
            raise ScanCancelled("scan cancelled")


async def evaluate_cancel_check(check) -> bool:
    """
    نتیجه‌ی یک cancel_check (تابع sync یا async) را ارزیابی میکند.
    اگر خود تابع ScanCancelled پرتاب کند، همان خطا منتقل میشود.
    """
    if check is None:
        return False

    result = check()

    if inspect.isawaitable(result):
        result = await result

    return bool(result)


# رجیستری پرچمهای اسکنهای در حال اجرا در این پروسه
_ACTIVE_FLAGS: dict[str, CancellationFlag] = {}


def register_flag(scan_id: str, flag: CancellationFlag) -> None:
    _ACTIVE_FLAGS[str(scan_id)] = flag


def unregister_flag(scan_id: str) -> None:
    _ACTIVE_FLAGS.pop(str(scan_id), None)


def get_flag(scan_id: str) -> CancellationFlag | None:
    return _ACTIVE_FLAGS.get(str(scan_id))


def request_cancel(scan_id: str) -> bool:
    """پرچم اسکن را (اگر در همین پروسه در حال اجراست) لغو میکند."""
    flag = _ACTIVE_FLAGS.get(str(scan_id))

    if flag is None:
        return False

    flag.cancel()
    return True
