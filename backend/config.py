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

    # Scanner
    max_workers: int = 15
    rate_limit: int = 10
    request_timeout: int = 30
    max_crawl_depth: int = 5


@lru_cache
def get_settings() -> Settings:
    return Settings()