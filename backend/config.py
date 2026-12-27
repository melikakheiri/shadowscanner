from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    app_name: str = "SHADOWSCAN"
    debug: bool = False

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

    # API security — خالی بودن یعنی حالت توسعه محلی (بدون کلید)
    api_key: str = ""
    cors_origins: str = "http://localhost:8000,http://127.0.0.1:8000"
    # کلید رمزگذاری سکرت‌ها در دیتابیس (AuthConfig.password)؛ خالی = فایل .secret_key
    secret_key: str = ""
    # اجرای migration ها در startup (Alembic)؛ False = فقط create_all (پشتیبان)
    run_migrations: bool = True

    # Reports
    reports_dir: str = "reports"

    # دستیار — LLM محلی اختیاری (Ollama)؛ خالی بودن یعنی فقط دستیار قاعده‌ای
    ollama_url: str = ""
    ollama_model: str = "llama3"
    ollama_timeout: int = 60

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
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
