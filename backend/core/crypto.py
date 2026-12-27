"""رمزنگاری سکرت‌ها با Fernet — متصل به پیکربندی اعتبارسنجی‌شده Settings (v1.1.1).

این ماژول مستقیماً os.environ را نمی‌خواند. مشتق‌سازی کلید از SECRET_KEY (sha256 -> urlsafe_b64)
برای حفظ داده‌های رمزشده موجود بدون تغییر مانده است. در production هیچ کلید خودکار یا فایل .secret_key استفاده نمی‌شود.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from config import Settings

PREFIX = "enc:v1:"
KEY_FILE = Path(__file__).resolve().parents[1] / ".secret_key"

_configured_settings: Settings | None = None


class CryptoError(Exception):
    """کلید نامعتبر/غایب یا رمزگشایی ناموفق."""


def configure_crypto(settings: Settings | None) -> None:
    """تزریق پیکربندی اعتبارسنجی‌شده به ماژول رمزنگاری (یا None برای بازنشانی)."""
    global _configured_settings
    _configured_settings = settings


def _effective_settings() -> Settings:
    if _configured_settings is not None:
        return _configured_settings
    return Settings()


def _derive_from_secret(secret: str) -> bytes:
    return base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())


def _derive_from_fernet_key(fernet_key: str) -> bytes:
    try:
        raw = fernet_key.encode("ascii")
        Fernet(raw)
        return raw
    except Exception as exc:
        raise CryptoError("FERNET_KEY is not a valid Fernet key") from exc


def _load_key() -> bytes:
    settings = _effective_settings()
    secret = (settings.secret_key or "").strip()
    fernet_key = (settings.fernet_key or "").strip()

    if settings.is_production:
        if not secret:
            raise CryptoError("SECRET_KEY is required in production (environment or .env).")
        if settings.is_placeholder_secret(secret):
            raise CryptoError("SECRET_KEY in production cannot be a placeholder value")
        if len(secret) < 32:
            raise CryptoError("SECRET_KEY in production must be at least 32 characters")

    if fernet_key:
        return _derive_from_fernet_key(fernet_key)
    if secret:
        return _derive_from_secret(secret)

    if KEY_FILE.is_file():
        key = KEY_FILE.read_bytes().strip()
        try:
            Fernet(key)
        except Exception as exc:
            raise CryptoError(
                ".secret_key file is corrupted or not a valid Fernet key; "
                "restore the original file or set SECRET_KEY explicitly."
            ) from exc
        return key

    key = Fernet.generate_key()
    try:
        with KEY_FILE.open("xb") as handle:
            handle.write(key)
    except FileExistsError:
        return KEY_FILE.read_bytes().strip()

    try:
        KEY_FILE.chmod(0o600)
    except OSError:
        pass
    return key


def verify_startup_crypto(settings: Settings | None = None) -> None:
    """در startup اعتبار کلید را می‌سنجد؛ در production هرگز کلید خودکار یا فایل کلید نمی‌سازد."""
    s = settings or _effective_settings()
    configure_crypto(s)
    try:
        if s.is_production:
            _load_key()
        else:
            fk = (s.fernet_key or "").strip()
            if fk:
                _derive_from_fernet_key(fk)
    except CryptoError as exc:
        raise RuntimeError(f"Encryption key startup validation failed: {exc}") from exc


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
        return text
    fernet = _fernet()
    try:
        return fernet.decrypt(text[len(PREFIX):].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise CryptoError("cannot decrypt stored credential (SECRET_KEY changed?)") from exc


def mask(value: str | None, keep: int = 2) -> str:
    text = str(value or "")
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + "*" * 8


def generate_secret_key() -> str:
    """کلید تصادفی امن Fernet؛ تولید با: python -m core.crypto"""
    return Fernet.generate_key().decode("ascii")


if __name__ == "__main__":
    print(generate_secret_key())
