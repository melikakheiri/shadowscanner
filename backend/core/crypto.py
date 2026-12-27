"""
رمزگذاری سکرت‌ها در حالت سکون (AuthConfig.password) با Fernet (cryptography).

کلید از SECRET_KEY (env) ساخته می‌شود؛ اگر تنظیم نشده باشد یک فایل .secret_key کنار
backend ساخته می‌شود (gitignore شده، دسترسی 600). مقادیر قدیمی plain (بدون پیشوند)
برای سازگاری بدون تغییر خوانده می‌شوند.
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

PREFIX = "enc:v1:"
KEY_FILE = Path(__file__).resolve().parents[1] / ".secret_key"


class CryptoError(Exception):
    """رمزگشایی ناموفق بود (کلید عوض شده یا مقدار خراب)."""


def _load_key() -> bytes:
    env = os.environ.get("SECRET_KEY", "").strip()

    if env:
        return base64.urlsafe_b64encode(hashlib.sha256(env.encode("utf-8")).digest())

    if KEY_FILE.is_file():
        return KEY_FILE.read_bytes().strip()

    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)

    try:
        KEY_FILE.chmod(0o600)
    except OSError:
        pass

    return key


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(PREFIX)


def encrypt_secret(value: str | None) -> str | None:
    if not value:
        return value
    if is_encrypted(value):
        return value
    return PREFIX + Fernet(_load_key()).encrypt(str(value).encode("utf-8")).decode("ascii")


def decrypt_secret(value: str | None) -> str | None:
    if not value:
        return value
    text = str(value)
    if not text.startswith(PREFIX):
        return text  # مقدار قدیمی plain-text
    try:
        return Fernet(_load_key()).decrypt(text[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise CryptoError("cannot decrypt stored credential (SECRET_KEY changed?)") from exc


def mask(value: str | None, keep: int = 2) -> str:
    """نمایش امن یک سکرت در لاگ/پاسخ: فقط دو کاراکتر اول."""
    text = str(value or "")
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + "*" * 8
