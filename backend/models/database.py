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
_active_database_url = ""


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
                type(exc).__name__,
                exc,
            )

    if not migrated:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)


def _production_db_url_errors(database_url: str) -> list[str]:
    from urllib.parse import urlsplit

    errors: list[str] = []
    db_url = (database_url or "").strip()
    if not db_url or not db_url.lower().startswith("postgresql"):
        errors.append("DATABASE_URL must be an explicit PostgreSQL URL in production")
        return errors
    try:
        parsed = urlsplit(db_url)
        pw = parsed.password or ""
    except ValueError:
        return ["DATABASE_URL is malformed"]
    if not pw or pw == "shadowscan123" or pw.lower() in {"changeme", "change_me"}:
        errors.append("DATABASE_URL has a missing, placeholder, or default password")
    if not parsed.hostname:
        errors.append("DATABASE_URL has no database hostname")
    return errors


def _describe_db_url_safely(database_url: str) -> str:
    """توصیف غیرمحرمانه URL دیتابیس برای پیام خطا (بدون رمز)."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(database_url or "")
        db_name = (parts.path or "").lstrip("/")
        return f"host={parts.hostname or '?'} db={db_name or '?'}"
    except Exception:
        return "configured DATABASE_URL"


async def init_db(
    database_url: str,
    *,
    settings=None,
    allow_fallback: bool | None = None,
) -> None:
    global engine, _session_factory, _active_database_url
    from config import Settings

    eff_settings = settings if settings is not None else Settings()
    is_prod = bool(eff_settings.is_production)

    if is_prod:
        url_errors = _production_db_url_errors(database_url)
        if url_errors:
            raise RuntimeError("Refusing production database initialization: " + "; ".join(url_errors))
        try:
            await _init_engine_and_schema(database_url)
            _active_database_url = database_url
            return
        except Exception as exc:
            await close_db()
            raise RuntimeError(
                "Production database initialization failed for the configured DATABASE_URL "
                f"({_describe_db_url_safely(database_url)}): database is unreachable, "
                f"credentials are invalid, or schema initialization failed "
                f"(original error: {type(exc).__name__}). Refusing to switch to another database."
            ) from exc

    try:
        await _init_engine_and_schema(database_url)
        _active_database_url = database_url
        return
    except Exception as exc:
        logging.getLogger("shadowscan.database").warning(
            "Primary local database unavailable (%s: %s); trying development PostgreSQL fallback...",
            type(exc).__name__,
            exc,
        )
        await close_db()

    from core.local_fallback_db import find_local_tcp_database_url, get_embedded_pg_url

    use_fallback = bool(eff_settings.pgserver_autostart) if allow_fallback is None else bool(allow_fallback)
    if use_fallback:
        tcp_url = find_local_tcp_database_url()
        candidates = [tcp_url] if tcp_url and tcp_url != database_url else []
        for cand in candidates:
            try:
                await _init_engine_and_schema(cand)
                _active_database_url = cand
                logging.getLogger("shadowscan.database").info("Connected to local TCP PostgreSQL fallback (%s)", cand)
                return
            except Exception:
                await close_db()

        try:
            embedded_url = get_embedded_pg_url(allow_auto_install=True)
            await _init_engine_and_schema(embedded_url)
            _active_database_url = embedded_url
            logging.getLogger("shadowscan.database").info(
                "Development embedded PostgreSQL is up and ready (stored in ~/.shadowscanner-pgdata)."
            )
            return
        except Exception as fallback_exc:
            await close_db()
            raise RuntimeError(
                f"Local development database fallback also failed: {type(fallback_exc).__name__}: {fallback_exc}"
            ) from fallback_exc

    try:
        await _init_engine_and_schema(database_url)
        _active_database_url = database_url
    except Exception as exc:
        await close_db()
        raise RuntimeError(
            f"Database initialization failed for configured DATABASE_URL ({_describe_db_url_safely(database_url)})"
        ) from exc


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    async with _session_factory() as session:
        yield session


async def close_db() -> None:
    global engine
    if engine:
        await engine.dispose()
