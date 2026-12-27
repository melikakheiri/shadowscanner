import asyncio
import logging
import os
from collections.abc import AsyncGenerator
from pathlib import Path

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

BACKEND_DIR = Path(__file__).resolve().parents[1]


class Base(DeclarativeBase):
    pass


engine = None
_session_factory = None


def _alembic_config(database_url: str):
    from alembic.config import Config

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return cfg


def _alembic(command_name: str, database_url: str) -> None:
    """اجرای یک فرمان alembic در thread جدا (env.py از asyncio استفاده می‌کند)."""
    from alembic import command

    getattr(command, command_name)(_alembic_config(database_url), "head")


async def _init_engine_and_schema(database_url: str) -> None:
    global engine, _session_factory
    connect_args = {}
    if database_url.startswith("postgresql+asyncpg"):
        connect_args = {"timeout": float(os.environ.get("DB_CONNECT_TIMEOUT", "5"))}
    engine = create_async_engine(
        database_url,
        echo=False,
        pool_size=20,
        max_overflow=10,
        connect_args=connect_args,
    )
    _session_factory = async_sessionmaker(
        engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    migrated = False
    try:
        from config import get_settings
        run_migrations = bool(get_settings().run_migrations)
    except Exception:
        run_migrations = True

    if run_migrations:
        try:
            from sqlalchemy import inspect

            async with engine.connect() as connection:
                tables = await connection.run_sync(
                    lambda sync_conn: inspect(sync_conn).get_table_names()
                )

            if "alembic_version" not in tables and "scans" in tables:
                await asyncio.to_thread(_alembic, "stamp", database_url)
            else:
                await asyncio.to_thread(_alembic, "upgrade", database_url)
            migrated = True
        except Exception as exc:
            logging.getLogger("shadowscan.database").warning(
                "alembic migration skipped (%s: %s); falling back to create_all",
                type(exc).__name__, exc,
            )

    if not migrated:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)


async def init_db(database_url: str) -> None:
    global engine, _session_factory

    # در production هیچ fallback خودکاری وجود ندارد: نه دیتابیس جاسازی‌شده، نه تعویض بی‌صدای دیتابیس.
    try:
        from config import get_settings as _get_settings

        _is_production = bool(_get_settings().is_production)
    except Exception:
        _is_production = False
    if _is_production:
        try:
            await _init_engine_and_schema(database_url)
            return
        except Exception as exc:
            await close_db()
            raise RuntimeError(
                "Production database connection failed for the configured DATABASE_URL; "
                "embedded/local fallback is disabled in production. "
                f"Underlying error: {type(exc).__name__}: {exc}"
            ) from exc

    try:
        await _init_engine_and_schema(database_url)
        return
    except Exception as exc:
        # اتصال به دیتابیس اصلی برقرار نشد (یا دیتابیس نامعتبر بود)؛ قبل از بستن startup پشتیبان را امتحان می‌کنیم
        logging.getLogger("shadowscan.database").warning(
            "Primary database unavailable (%s: %s); trying local PostgreSQL fallback...",
            type(exc).__name__, exc,
        )
        await close_db()

    from core.local_fallback_db import (
        autostart_enabled,
        find_local_tcp_database_url,
        get_embedded_pg_url,
    )

    if autostart_enabled():
        candidates = []
        tcp_url = find_local_tcp_database_url()
        if tcp_url and tcp_url != database_url:
            candidates.append(tcp_url)
        for cand in candidates:
            try:
                await _init_engine_and_schema(cand)
                os.environ["DATABASE_URL"] = cand
                logging.getLogger("shadowscan.database").info("Connected to local TCP PostgreSQL fallback (%s)", cand)
                return
            except Exception:
                await close_db()

        try:
            embedded_url = get_embedded_pg_url(allow_auto_install=True)
            await _init_engine_and_schema(embedded_url)
            os.environ["DATABASE_URL"] = embedded_url
            logging.getLogger("shadowscan.database").info(
                "Fallback embedded PostgreSQL is up and ready (stored in ~/.shadowscanner-pgdata)."
            )
            return
        except Exception as fallback_exc:
            await close_db()
            raise RuntimeError(
                f"اتصال به دیتابیس برقرار نشد و دیتابیس جاسازی‌شده هم بالا نیامد: {fallback_exc}"
            ) from fallback_exc

    # اگر پشتیبان خاموش باشد، حداقل بدون ایجاد خطای مبهم متوقف شود
    await _init_engine_and_schema(database_url)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    async with _session_factory() as session:
        yield session


async def close_db() -> None:
    global engine
    if engine:
        await engine.dispose()
