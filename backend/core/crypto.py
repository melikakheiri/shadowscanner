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


def _is_production() -> bool:
    return os.environ.get("APP_ENV", "").strip().lower() in {"production", "prod"}


def _load_key() -> bytes:
    env = os.environ.get("SECRET_KEY", "").strip()

    if env:
        return base64.urlsafe_b64encode(hashlib.sha256(env.encode("utf-8")).digest())

    if _is_production():
        raise CryptoError(
            "SECRET_KEY is required in production: set an explicit SECRET_KEY environment "
            "variable (generate one with: python -m core.crypto). "
            "Refusing to auto-generate a file key in production."
        )

    if KEY_FILE.is_file():
        key = KEY_FILE.read_bytes().strip()
        try:
            Fernet(key)
        except Exception as exc:
            raise CryptoError(
                ".secret_key file is corrupted or not a valid Fernet key; "
                "restore the original file or set SECRET_KEY explicitly. "
                "Existing encrypted credentials cannot be decrypted with a different key."
            ) from exc
        return key

    key = Fernet.generate_key()
    try:
        with KEY_FILE.open("xb") as handle:
            handle.write(key)
    except FileExistsError:
        # رقاب�� بین دو پروسه: کلید ساخته‌شده توسط پروسه دیگر را بخوان
        return KEY_FILE.read_bytes().strip()

    try:
        KEY_FILE.chmod(0o600)
    except OSError:
        pass

    return key


def _fernet() -> Fernet:
    try:
        return Fernet(_load_key())
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("SECRET_KEY is not a valid encryption key; check SECRET_KEY configuration") from exc


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(PREFIX)


def encrypt_secret(value: str | None) -> str | None:
    if not value:
        return value
    if is_encrypted(value):
        return value
    try:
        token = _fernet().encrypt(str(value).encode("utf-8"))
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("encryption failed; check SECRET_KEY configuration") from exc
    return PREFIX + token.decode("ascii")


def decrypt_secret(value: str | None) -> str | None:
    if not value:
        return value
    text = str(value)
    if not text.startswith(PREFIX):
        return text  # مقدار قدیمی plain-text
    try:
        fernet = _fernet()
    except CryptoError:
        raise
    try:
        return fernet.decrypt(text[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise CryptoError("cannot decrypt stored credential (SECRET_KEY changed?)") from exc


def mask(value: str | None, keep: int = 2) -> str:
    """نمایش امن یک سکرت در لاگ/پاسخ: فقط دو کاراکتر اول."""
    text = str(value or "")
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + "*" * 8

def generate_secret_key() -> str:
    """کلید تصادفی امن برای SECRET_KEY؛ تولید با: python -m core.crypto"""
    return Fernet.generate_key().decode("ascii")


if __name__ == "__main__":
    print(generate_secret_key())
