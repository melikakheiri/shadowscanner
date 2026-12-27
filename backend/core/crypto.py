"""
رمزگذاری سکرت‌ها در حالت سکون (AuthConfig.password) با Fernet (cryptography).

کلید از تنظیمات اعتبارسنجی‌شده خوانده می‌شود (SECRET_KEY/FERNET_KEY از محیط یا فایل .env)؛
در production نبود کلید صریح باعث توقف startup می‌شود و در توسعه، در صورت نبود کلید،
یک فایل .secret_key کنار backend ساخته می‌شود (gitignore شده، دسترسی 600). مقادیر قدیمی plain (بدون پیشوند)
برای سازگاری بدون تغییر خوانده می‌شوند.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

PREFIX = "enc:v1:"
KEY_FILE = Path(__file__).resolve().parents[1] / ".secret_key"


class CryptoError(Exception):
    """رمزگشایی ناموفق بود (کلید عوض شده یا مقدار خراب)."""


def _effective_settings(settings=None):
    """تنظیمات مؤثر را از config می‌خواند (شامل فایل .env) — نه مستقیم از محیط پردازه."""
    if settings is not None:
        return settings
    from config import Settings

    return Settings()


def _is_production(settings) -> bool:
    return bool(getattr(settings, "is_production", False))


def resolve_key(settings=None) -> bytes:
    """
    کلید مؤثر Fernet را از تنظیمات اعتبارسنجی‌شده تعیین می‌کند.

    اولویت: FERNET_KEY صریح (باید Fernet معتبر باشد) ← SECRET_KEY (با همان مشتق‌سازی قدیمی
    SHA-256 تا داده‌های رمز‌شدهٔ قبلی قابل رمزگشایی بمانند) ← فایل .secret_key (فقط توسعه).
    در production نبودن کلید صریح خطای قطعی است و هیچ کلیدی خودکار ساخته نمی‌شود.
    """
    cfg = _effective_settings(settings)

    fernet_key = (getattr(cfg, "fernet_key", "") or "").strip()
    if fernet_key:
        try:
            Fernet(fernet_key.encode("utf-8"))
        except Exception as exc:
            raise CryptoError(
                "FERNET_KEY is set but is not a valid Fernet key; "
                "generate one with: python -m core.crypto"
            ) from exc
        return fernet_key.encode("utf-8")

    secret = (getattr(cfg, "secret_key", "") or "").strip()
    if secret:
        return base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())

    if _is_production(cfg):
        raise CryptoError(
            "SECRET_KEY (or FERNET_KEY) is required in production: set an explicit key "
            "environment variable (generate with: python -m core.crypto). "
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
        # رقابت بین دو پروسه: کلید ساخته‌شده توسط پروسه دیگر را بخوان
        return KEY_FILE.read_bytes().strip()

    try:
        KEY_FILE.chmod(0o600)
    except OSError:
        pass

    return key


def check_key_configuration(settings=None) -> None:
    """اعتبارسنجی زودهنگام در startup؛ در production نبود/نامعتبر بودن کلید صریح = توقف،
    در توسعه چیزی ساخته نمی‌شود (ساخت تنبل فایل مثل قبل می‌ماند)."""
    cfg = _effective_settings(settings)
    fernet_key = (getattr(cfg, "fernet_key", "") or "").strip()
    if fernet_key:
        try:
            Fernet(fernet_key.encode("utf-8"))
        except Exception as exc:
            raise CryptoError(
                "FERNET_KEY is set but is not a valid Fernet key; "
                "generate one with: python -m core.crypto"
            ) from exc
        return
    if _is_production(cfg) and not (getattr(cfg, "secret_key", "") or "").strip():
        raise CryptoError(
            "SECRET_KEY (or FERNET_KEY) is required in production; refusing to start "
            "without an explicit encryption key."
        )


def _fernet(settings=None) -> Fernet:
    try:
        return Fernet(resolve_key(settings))
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("SECRET_KEY is not a valid encryption key; check SECRET_KEY configuration") from exc


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(PREFIX)


def encrypt_secret(value: str | None, settings=None) -> str | None:
    if not value:
        return value
    if is_encrypted(value):
        return value
    try:
        token = _fernet(settings).encrypt(str(value).encode("utf-8"))
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("encryption failed; check SECRET_KEY configuration") from exc
    return PREFIX + token.decode("ascii")


def decrypt_secret(value: str | None, settings=None) -> str | None:
    if not value:
        return value
    text = str(value)
    if not text.startswith(PREFIX):
        return text  # مقدار قدیمی plain-text
    try:
        fernet = _fernet(settings)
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
