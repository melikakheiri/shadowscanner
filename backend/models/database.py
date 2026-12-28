import asyncio
import logging
import os
from collections.abc import AsyncGenerator
from pathlib import Path

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from core.secure_logging import redact_secrets, safe_db_url_description, safe_error_text

BACKEND_DIR = Path(__file__).resolve().parents[1]


class Base(DeclarativeBase):
    pass


class DatabaseStartupError(RuntimeError):
    """Fail-fast startup error; never triggers create_all or database fallback."""

    is_migration_failure = False


class DatabaseConnectionError(DatabaseStartupError):
    pass


class DatabaseAuthError(DatabaseStartupError):
    pass


class DatabaseConfigurationError(DatabaseStartupError):
    pass


class MigrationError(DatabaseStartupError):
    is_migration_failure = True


engine = None
_session_factory = None
_active_database_url = ""


def _alembic_config(database_url: str):
    from alembic.config import Config

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    return cfg


def _alembic(command_name: str, database_url: str, revision: str = "head") -> None:
    """اجرای یک فرمان alembic در thread جدا (env.py از asyncio استفاده می‌کند)."""
    from alembic import command

    getattr(command, command_name)(_alembic_config(database_url), revision)


def _exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def _classify_startup_error(
    exc: BaseException,
    *,
    phase: str,
    database_url: str = "",
) -> DatabaseStartupError:
    """Classify startup failures without leaking credentials or connection strings."""
    chain = _exception_chain(exc)
    combined = " ".join(
        [type(e).__name__.lower() for e in chain] + [str(e).lower() for e in chain]
    )
    is_auth = any(
        token in combined
        for token in (
            "invalidpassworderror", "authenticationerror", "autherror",
            "password authentication failed", "authentication failed",
            "invalid password", "28p01", "28000",
        )
    )
    is_config = isinstance(exc, DatabaseConfigurationError) or any(
        token in combined
        for token in (
            "argumenterror", "nosuchmoduleerror", "could not parse",
            "invalid url", "sqlalchemy.url", "configurationerror",
        )
    )
    is_connection = any(
        token in combined
        for token in (
            "oserror", "connectionerror", "timeouterror", "gaierror",
            "cannotconnectnowerror", "connection refused", "could not connect",
            "connection timed out", "network is unreachable",
            "connection was closed", "server closed the connection",
        )
    )
    if phase == "migration":
        if is_auth:
            err: DatabaseStartupError = DatabaseAuthError(
                f"Migration failed (database authentication): {safe_error_text(exc)}"
            )
        elif is_config:
            err = DatabaseConfigurationError(
                f"Migration failed (configuration): {safe_error_text(exc)}"
            )
        elif is_connection:
            err = DatabaseConnectionError(
                f"Migration failed (database connection): {safe_error_text(exc)}"
            )
        else:
            err = MigrationError(
                f"Migration failed ({type(exc).__name__}): {safe_error_text(exc)}"
            )
        # Any failure during migration forbids fallback and create_all, even if the
        # underlying cause was a connection/auth error.
        err.is_migration_failure = True
        return err
    if is_auth:
        return DatabaseAuthError(f"Database authentication failed: {safe_error_text(exc)}")
    if is_config:
        return DatabaseConfigurationError(f"Database configuration error: {safe_error_text(exc)}")
    return DatabaseConnectionError(f"Database connection failed: {safe_error_text(exc)}")


def _describe_db_url_safely(database_url: str) -> str:
    """توصیف غیرمحرمانه URL دیتابیس برای پیام خطا (بدون رمز)."""
    return safe_db_url_description(database_url)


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


async def _stamp_legacy_if_compatible(database_url: str) -> None:
    """Validate a legacy DB under a PostgreSQL advisory lock before stamping."""
    from core.schema_validation import (
        DEFAULT_REFERENCE_REVISION,
        STAMP_LOCK_KEY,
        SchemaValidationError,
        format_mismatch_report,
        validate_schema_for_revision,
    )

    alembic_dir = str(BACKEND_DIR / "alembic")
    async with engine.connect() as lock_conn:
        await lock_conn.execute(text("SELECT pg_advisory_lock(:key)"), {"key": STAMP_LOCK_KEY})
        try:
            # Re-check under lock: another worker may have stamped meanwhile.
            tables = await lock_conn.run_sync(
                lambda sync_conn: inspect(sync_conn).get_table_names()
            )
            if "alembic_version" in tables:
                await asyncio.to_thread(_alembic, "upgrade", database_url)
                return
            result = await validate_schema_for_revision(
                alembic_dir,
                DEFAULT_REFERENCE_REVISION,
                engine,
            )
            if not result.is_compatible:
                raise SchemaValidationError(
                    "Legacy database schema is not compatible with revision "
                    f"{DEFAULT_REFERENCE_REVISION}; refusing stamp, create_all, fallback "
                    "and startup. " + format_mismatch_report(result),
                    result=result,
                )
            verified_revision = result.expected_revision  # never "head"
            logging.getLogger("shadowscan.database").info(
                "Legacy schema validated for revision %s; stamping verified revision only",
                verified_revision,
            )
            await asyncio.to_thread(_alembic, "stamp", database_url, verified_revision)
            await asyncio.to_thread(_alembic, "upgrade", database_url)
        finally:
            await lock_conn.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": STAMP_LOCK_KEY})


async def _run_migrations(database_url: str) -> None:
    """Empty DB and valid revision: normal upgrade; legacy: validated stamp only."""
    try:
        async with engine.connect() as connection:
            tables = await connection.run_sync(
                lambda sync_conn: inspect(sync_conn).get_table_names()
            )
        if "alembic_version" in tables or not tables:
            # Empty DB (Stage 04 policy) or existing alembic_version: normal upgrade head.
            await asyncio.to_thread(_alembic, "upgrade", database_url)
            return
        await _stamp_legacy_if_compatible(database_url)
    except DatabaseStartupError:
        raise
    except Exception as exc:
        raise _classify_startup_error(exc, phase="migration", database_url=database_url) from None


async def _verify_external_revision(database_url: str) -> None:
    """Read-only revision compatibility check when migrations are managed externally."""
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
        heads = set(ScriptDirectory.from_config(cfg).get_heads())
    except Exception as exc:
        raise MigrationError(
            "Production startup cannot determine Alembic head revisions: "
            + safe_error_text(exc)
        ) from None
    if not heads:
        raise MigrationError("Production startup: no Alembic revision heads found")

    try:
        async with engine.connect() as connection:
            current = set(
                (await connection.execute(text("SELECT version_num FROM alembic_version")))
                .scalars()
                .all()
            )
    except Exception as exc:
        raise MigrationError(
            "Production startup requires an Alembic-managed database "
            f"({_describe_db_url_safely(database_url)}); alembic_version check failed: "
            + safe_error_text(exc)
        ) from None
    if current != heads:
        raise MigrationError(
            "Production database revision does not match Alembic head "
            f"({_describe_db_url_safely(database_url)}); run migrations externally before startup"
        )


async def _create_all_only() -> None:
    """Explicit dev/testing-only opt-in when migrations are intentionally disabled."""
    logging.getLogger("shadowscan.database").warning(
        "ALLOW_CREATE_ALL=true: creating schema via Base.metadata.create_all "
        "(explicit development/testing opt-in; Alembic migrations disabled)"
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def _init_engine_and_schema(database_url: str) -> None:
    global engine, _session_factory
    from config import get_settings

    settings = get_settings()
    is_prod = bool(settings.is_production)
    run_migrations = bool(settings.run_migrations)
    allow_create_all = bool(getattr(settings, "allow_create_all", False)) and not is_prod

    connect_args = {}
    if database_url.startswith("postgresql+asyncpg"):
        connect_args = {"timeout": float(os.environ.get("DB_CONNECT_TIMEOUT", "5"))}
    try:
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
    except Exception as exc:
        await close_db()
        raise _classify_startup_error(exc, phase="configuration", database_url=database_url) from None

    try:
        if run_migrations:
            await _run_migrations(database_url)
            return
        if is_prod:
            # Production must never call create_all, even if migrations are disabled.
            await _verify_external_revision(database_url)
            return
        if allow_create_all:
            await _create_all_only()
            return
        raise DatabaseConfigurationError(
            "Migrations are disabled (RUN_MIGRATIONS=false) without explicit "
            "ALLOW_CREATE_ALL=true; enable Alembic migrations or set ALLOW_CREATE_ALL=true "
            "for development/testing only."
        )
    except DatabaseStartupError:
        await close_db()
        raise
    except Exception as exc:
        await close_db()
        raise _classify_startup_error(exc, phase="connection", database_url=database_url) from None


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
            raise DatabaseConfigurationError(
                "Refusing production database initialization: " + "; ".join(url_errors)
            )
        try:
            await _init_engine_and_schema(database_url)
            _active_database_url = database_url
            return
        except DatabaseStartupError as err:
            await close_db()
            raise type(err)(
                "Production database initialization failed for the configured DATABASE_URL "
                f"({_describe_db_url_safely(database_url)}): {err}"
            ) from None
        except Exception as exc:
            await close_db()
            classified = _classify_startup_error(exc, phase="connection", database_url=database_url)
            raise type(classified)(
                "Production database initialization failed for the configured DATABASE_URL "
                f"({_describe_db_url_safely(database_url)}): {classified}"
            ) from None

    try:
        await _init_engine_and_schema(database_url)
        _active_database_url = database_url
        return
    except DatabaseStartupError as err:
        classified = err
    except Exception as exc:
        classified = _classify_startup_error(exc, phase="connection", database_url=database_url)

    if (
        getattr(classified, "is_migration_failure", False)
        or isinstance(classified, (DatabaseAuthError, DatabaseConfigurationError))
    ):
        logging.getLogger("shadowscan.database").error(
            "Database startup failed (%s); refusing create_all and database fallback: %s",
            type(classified).__name__,
            redact_secrets(str(classified)),
        )
        await close_db()
        raise classified

    logging.getLogger("shadowscan.database").warning(
        "Primary local database unavailable (%s: %s); trying development PostgreSQL fallback...",
        type(classified).__name__,
        redact_secrets(str(classified)),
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
                logging.getLogger("shadowscan.database").info(
                    "Connected to local TCP PostgreSQL fallback (%s)",
                    _describe_db_url_safely(cand),
                )
                return
            except DatabaseStartupError as cand_err:
                await close_db()
                if getattr(cand_err, "is_migration_failure", False):
                    logging.getLogger("shadowscan.database").error(
                        "Fallback database migration failed (%s); refusing create_all and further fallback: %s",
                        type(cand_err).__name__,
                        redact_secrets(str(cand_err)),
                    )
                    raise
            except Exception as cand_exc:
                logging.getLogger("shadowscan.database").warning(
                    "Fallback TCP candidate failed (%s: %s)",
                    type(cand_exc).__name__,
                    redact_secrets(str(cand_exc)),
                )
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
                f"Local development database fallback also failed: {safe_error_text(fallback_exc)}"
            ) from None

    try:
        await _init_engine_and_schema(database_url)
        _active_database_url = database_url
    except DatabaseStartupError as final_err:
        await close_db()
        raise final_err
    except Exception as final_exc:
        await close_db()
        classified = _classify_startup_error(final_exc, phase="connection", database_url=database_url)
        raise type(classified)(
            f"Database initialization failed for configured DATABASE_URL "
            f"({_describe_db_url_safely(database_url)}): {classified}"
        ) from None


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    async with _session_factory() as session:
        yield session


async def close_db() -> None:
    global engine, _session_factory, _active_database_url
    if engine is not None:
        try:
            await engine.dispose()
        finally:
            engine = None
    _session_factory = None
    _active_database_url = ""
