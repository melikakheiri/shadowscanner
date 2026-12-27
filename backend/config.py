from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    app_name: str = "SHADOWSCAN"
    app_version: str = "1.1.1"
    debug: bool = False

    # محیط اجرا: development | testing | production
    # در production الزامات امنیتی (API_KEY، SECRET_KEY، رمز DB، CORS) در startup اجبار می‌شوند.
    app_env: str = "development"

    # Database
    database_url: str = (
        "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5432/shadowscan"
    )

    # Scanner — این مقادیر واقعاً استفاده می‌شوند (core/limits.py)
    max_workers: int = 5
    rate_limit: int = 10
    request_timeout: int = 30
    max_crawl_depth: int = 2
    max_crawl_urls: int = 20

    # سقف منابع اسکن سورس (v1.1) — با سقف سخت در core.source_orchestrator.resource_limits محدود می‌شوند
    max_file_size: int = Field(default=512 * 1024, ge=1024, le=64 * 1024 * 1024)
    per_file_timeout: float = Field(default=10.0, ge=0.1, le=600.0)
    max_scan_duration: int = Field(default=1800, ge=1, le=86400)
    max_concurrent_files: int = Field(default=1, ge=1, le=32)

    # API security — خالی بودن یعنی حالت توسعه محلی (بدون کلید)
    api_key: str = ""
    cors_origins: str = "http://localhost:8000,http://127.0.0.1:8000,http://localhost:3000,http://127.0.0.1:3000"
    # کلید رمزگذاری سکرت‌ها در دیتابیس (AuthConfig.password)؛ خالی = فایل .secret_key
    secret_key: str = ""
    fernet_key: str = ""
    # اجرای migration ها در startup (Alembic)؛ False = فقط create_all (پشتیبان)
    run_migrations: bool = True
    pgserver_autostart: bool = True

    # Reports
    reports_dir: str = "reports"

    # دستیار — LLM محلی اختیاری (Ollama)؛ خالی بودن یعنی فقط دستیار قاعده‌ای
    ollama_url: str = ""
    ollama_model: str = "llama3"
    ollama_timeout: int = 60

    @field_validator("app_env", mode="before")
    @classmethod
    def _normalize_app_env(cls, value) -> str:
        text = str(value or "development").strip().lower()
        aliases = {
            "dev": "development",
            "development": "development",
            "test": "testing",
            "testing": "testing",
            "prod": "production",
            "production": "production",
        }
        if text not in aliases:
            raise ValueError("APP_ENV must be one of: development, testing, production")
        return aliases[text]

    @staticmethod
    def is_placeholder_secret(value: str) -> bool:
        normalized = value.strip().lower()
        return normalized in {
            "changeme", "change_me", "change-me",
            "replace_me", "replace-me", "replace",
            "your-secret-key", "placeholder", "secret",
        }

    def fernet_key_format_error(self) -> str | None:
        fk = (self.fernet_key or "").strip()
        if not fk:
            return None
        try:
            Fernet(fk.encode("ascii"))
        except Exception:
            return "FERNET_KEY is set but is not a valid 32-byte urlsafe base64 Fernet key"
        return None

    def secret_key_config_errors(self) -> list[str]:
        errors: list[str] = []
        fk_err = self.fernet_key_format_error()
        if fk_err:
            errors.append(fk_err)
        sk = (self.secret_key or "").strip()
        if sk:
            if self.is_production and len(sk) < 32:
                errors.append("SECRET_KEY is too short for production (minimum 32 non-space characters)")
            if self.is_placeholder_secret(sk):
                errors.append("SECRET_KEY uses a known placeholder value; set a strong unique secret")
        return errors

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    def production_config_errors(self) -> list[str]:
        """خطاهای پیکربندی ناامن در production (بدون افشای مقدار سکرت‌ها)."""
        if not self.is_production:
            return []

        errors: list[str] = []
        if not self.api_key.strip():
            errors.append(
                "API_KEY is empty; production requires an API key "
                "(generate: python -m core.api_auth)"
            )
        db_url = (self.database_url or "").strip()
        if "database_url" not in self.model_fields_set or not db_url:
            errors.append(
                "DATABASE_URL is not explicitly configured; production requires DATABASE_URL "
                "in environment or .env (local default database settings are not used)"
            )
        elif not db_url.lower().startswith("postgresql"):
            errors.append("DATABASE_URL in production must be a PostgreSQL connection URL")
        if db_url and not self._db_password_is_set_and_not_default():
            errors.append(
                "DATABASE_URL has a missing, placeholder, or default password; "
                "set a strong unique database password in production"
            )
        if not (self.secret_key or "").strip():
            errors.append(
                "SECRET_KEY is not set; production requires an explicit SECRET_KEY "
                "(generate: python -m core.crypto) — auto-generated file keys are not used in production"
            )
        errors.extend(self.secret_key_config_errors())
        if "*" in [origin.strip() for origin in self.cors_origins.split(",")]:
            errors.append("CORS_ORIGINS contains '*'; wildcard CORS is not allowed in production")
        return errors

    def enforce_production_config(self) -> None:
        """در production با پیکربندی ناامن استارت را متوقف می‌کند (fail-fast با پیام قابل اقدام)."""
        errors = self.production_config_errors()
        if errors:
            raise RuntimeError(
                "Refusing to start with insecure production configuration:\n- "
                + "\n- ".join(errors)
            )

    def _db_password_is_set_and_not_default(self) -> bool:
        try:
            raw_pw = urlsplit(self.database_url or "").password
        except ValueError:
            return False
        pw = raw_pw or ""
        return bool(pw) and pw != "shadowscan123" and pw.lower() not in {"changeme", "change_me"}

    @property
    def uses_default_db_password(self) -> bool:
        return "shadowscan123" in self.database_url

    def security_warnings(self) -> list[str]:
        """هشدارهای پیکربندی ناامن (بدون افشای مقدار سکرت‌ها)."""
        warnings: list[str] = []
        if self.uses_default_db_password:
            warnings.append("DATABASE_URL still uses the default password; change it in production.")
        if not self.api_key:
            warnings.append("API_KEY is empty: anyone who can reach the API can start scans (development mode).")
        if not self.secret_key and not (Path(__file__).resolve().parent / ".secret_key").is_file():
            warnings.append("SECRET_KEY is empty; a key file .secret_key will be auto-generated for encrypting stored credentials.")
        if "*" in self.cors_origins:
            warnings.append("CORS origins contain '*'; restrict them to your dashboard origin.")
        return warnings

    @property
    def cors_origin_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]

    def scanner_settings(self) -> dict:
        """فقط کلیدهایی که انجین اسکن لازم دارد."""
        return {
            "rate_limit": self.rate_limit,
            "max_workers": self.max_workers,
            "max_crawl_depth": self.max_crawl_depth,
            "max_crawl_urls": self.max_crawl_urls,
            "max_file_size": self.max_file_size,
            "per_file_timeout": self.per_file_timeout,
            "max_scan_duration": self.max_scan_duration,
            "max_concurrent_files": self.max_concurrent_files,
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
