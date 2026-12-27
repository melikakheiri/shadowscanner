from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_DATABASE_URL = (
    "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5432/shadowscan"
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    app_name: str = "SHADOWSCAN"
    app_version: str = "1.1.1"
    debug: bool = False

    # محیط اجرا: development | testing | production
    # در production الزامات امنیتی (API_KEY، SECRET_KEY، رمز DB، CORS) در startup اجبار می‌شوند.
    app_env: str = "development"

    # Database
    database_url: str = DEFAULT_DATABASE_URL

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
    # کلید Fernet صریح (اختیاری؛ اگر ست شود بر SECRET_KEY مشتق‌شده اولویت دارد و باید Fernet معتبر باشد)
    fernet_key: str = ""
    # اجرای migration ها در startup (Alembic)؛ False = فقط create_all (پشتیبان)
    run_migrations: bool = True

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
        if not self.database_url.strip():
            errors.append(
                "DATABASE_URL is not set; production requires an explicit DATABASE_URL"
            )
        elif self.database_url.strip() == DEFAULT_DATABASE_URL:
            errors.append(
                "DATABASE_URL is not explicitly configured (built-in development default detected); "
                "set a production DATABASE_URL in the environment"
            )
        elif self.uses_default_db_password:
            errors.append(
                "DATABASE_URL uses the known default password; "
                "set a strong unique database password in production"
            )
        fernet_key = self.fernet_key.strip()
        if fernet_key:
            try:
                from cryptography.fernet import Fernet

                Fernet(fernet_key.encode("utf-8"))
            except Exception:
                errors.append(
                    "FERNET_KEY is set but is not a valid Fernet key "
                    "(generate: python -m core.crypto)"
                )
        elif not self.secret_key.strip():
            errors.append(
                "SECRET_KEY/FERNET_KEY is not set; production requires an explicit encryption key "
                "(generate: python -m core.crypto) — auto-generated file keys are not used in production"
            )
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
