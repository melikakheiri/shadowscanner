import asyncio
from pathlib import Path
from typing import AsyncGenerator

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


async def init_db(database_url: str) -> None:
    global engine, _session_factory
    engine = create_async_engine(
        database_url,
        echo=False,
        pool_size=20,
        max_overflow=10,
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
                # دیتابیس قدیمی که با create_all ساخته شده: فقط stamp می‌کنیم
                await asyncio.to_thread(_alembic, "stamp", database_url)
            else:
                await asyncio.to_thread(_alembic, "upgrade", database_url)

            migrated = True
        except Exception as exc:  # alembic نصب نیست یا خطا → create_all به‌عنوان پشتیبان
            import logging

            logging.getLogger("shadowscan.database").warning(
                "alembic migration skipped (%s: %s); falling back to create_all",
                type(exc).__name__, exc,
            )

    if not migrated:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    async with _session_factory() as session:
        yield session


async def close_db() -> None:
    global engine
    if engine:
        await engine.dispose()
