"""Tests for v1.1.1 Priority 2: production database configuration & fallback policy."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
for p in (str(BACKEND_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from config import Settings  # noqa: E402
from models import database as db  # noqa: E402


def _prod_db_kwargs(**overrides):
    base = {
        "_env_file": None,
        "app_env": "production",
        "api_key": "prod-api-key-0123456789abcdef0123456789",
        "secret_key": "ProdSecretKeyFromTest-0123456789abcdef-Strong",
        "database_url": "postgresql+asyncpg://shadowscan:StrongDBPass777!@prod-db.internal:5432/proddb",
        "cors_origins": "https://dash.example.com",
    }
    base.update(overrides)
    return base


class ProductionDatabaseFallbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_production_cannot_use_default_credentials(self) -> None:
        for bad_url in (
            "postgresql+asyncpg://shadowscan:shadowscan123@db:5432/shadowscan",
            "postgresql+asyncpg://shadowscan:@db:5432/shadowscan",
            "postgresql+asyncpg://shadowscan@db:5432/shadowscan",
            "postgresql+asyncpg://shadowscan:CHANGE_ME@db:5432/shadowscan",
        ):
            s = Settings(**_prod_db_kwargs(database_url=bad_url))
            self.assertTrue(s.production_config_errors(), bad_url)
            with self.assertRaises(RuntimeError):
                s.enforce_production_config()
            with mock.patch.object(db, "_init_engine_and_schema", new=mock.AsyncMock()) as m_init:
                with self.assertRaises(RuntimeError):
                    await db.init_db(bad_url, settings=s)
                m_init.assert_not_awaited()

    async def test_production_cannot_silently_start_embedded_postgres(self) -> None:
        s = Settings(**_prod_db_kwargs())
        s.enforce_production_config()
        calls = []

        async def fail_engine(url):
            calls.append(url)
            raise OSError("simulated primary database connection failure")

        with (
            mock.patch.dict(os.environ, {"APP_ENV": "production", "PGSERVER_AUTOSTART": "1"}, clear=False),
            mock.patch.object(db, "_init_engine_and_schema", side_effect=fail_engine),
            mock.patch("core.local_fallback_db.get_embedded_pg_url") as m_embedded,
            mock.patch("core.local_fallback_db.find_local_tcp_database_url") as m_tcp,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                await db.init_db(s.database_url, settings=s, allow_fallback=True)
            self.assertIn("Refusing to switch to another database", str(ctx.exception))
            m_embedded.assert_not_called()
            m_tcp.assert_not_called()
            self.assertEqual(calls, [s.database_url])

        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "APP_ENV=production\n"
                "API_KEY=prod-api-key-0123456789abcdef0123456789\n"
                "SECRET_KEY=DotEnvProdSecretKey-0123456789abcdef-Good\n"
                "DATABASE_URL=postgresql+asyncpg://shadowscan:DotEnvDBPass888!@db.prod.example:5432/proddb\n"
                "PGSERVER_AUTOSTART=1\n",
                encoding="utf-8",
            )
            s_env = Settings(_env_file=str(env_file))
            s_env.enforce_production_config()
            self.assertTrue(s_env.is_production)

            async def fail_env(url):
                raise ConnectionError("connection refused")

            with (
                mock.patch.dict(os.environ, {}, clear=False),
                mock.patch.object(db, "_init_engine_and_schema", side_effect=fail_env),
                mock.patch("core.local_fallback_db.get_embedded_pg_url") as m_emb2,
            ):
                os.environ.pop("APP_ENV", None)
                os.environ.pop("PGSERVER_AUTOSTART", None)
                with self.assertRaises(RuntimeError):
                    await db.init_db(s_env.database_url, settings=s_env)
                m_emb2.assert_not_called()

    async def test_missing_database_configuration_causes_failure(self) -> None:
        s = Settings(
            _env_file=None,
            app_env="production",
            api_key="prod-api-key-0123456789abcdef0123456789",
            secret_key="ProdSecretKeyFromTest-0123456789abcdef-Strong",
            cors_origins="https://dash.example.com",
        )
        self.assertNotIn("database_url", s.model_fields_set)
        self.assertTrue(any("DATABASE_URL is not explicitly configured" in e for e in s.production_config_errors()))
        with self.assertRaises(RuntimeError):
            s.enforce_production_config()

        s_empty = Settings(**_prod_db_kwargs(database_url=""))
        with self.assertRaises(RuntimeError):
            s_empty.enforce_production_config()

    async def test_database_connection_failures_handled_cleanly(self) -> None:
        s = Settings(**_prod_db_kwargs(database_url="postgresql+asyncpg://shadowscan:VerySecretPass999!@db:5432/proddb"))
        with mock.patch.object(db, "_init_engine_and_schema", side_effect=RuntimeError("simulated invalid credentials")):
            with self.assertRaises(RuntimeError) as ctx:
                await db.init_db(s.database_url, settings=s)
        msg = str(ctx.exception)
        self.assertIn("Production database initialization failed", msg)
        self.assertNotIn("VerySecretPass999!", msg)

        s_real = Settings(**_prod_db_kwargs(database_url="postgresql+asyncpg://shadowscan:VerySecretPass999!@127.0.0.1:1/proddb"))
        with self.assertRaises(RuntimeError) as ctx2:
            await db.init_db(s_real.database_url, settings=s_real)
        self.assertIn("Production database initialization failed", str(ctx2.exception))
        self.assertIn("127.0.0.1", str(ctx2.exception))

    async def test_development_fallback_still_works(self) -> None:
        s_dev = Settings(_env_file=None, app_env="development", secret_key="")
        calls = []

        async def dev_engine(url):
            calls.append(url)
            if len(calls) == 1:
                raise OSError("primary local pg down")

        with (
            mock.patch.object(db, "_init_engine_and_schema", side_effect=dev_engine),
            mock.patch("core.local_fallback_db.find_local_tcp_database_url", return_value=None),
            mock.patch("core.local_fallback_db.get_embedded_pg_url", return_value="postgresql+asyncpg://postgres@127.0.0.1:55555/postgres") as m_emb,
        ):
            await db.init_db("postgresql+asyncpg://shadowscan:shadowscan123@localhost:5432/shadowscan", settings=s_dev)
            m_emb.assert_called_once()
            self.assertEqual(len(calls), 2)

        with mock.patch.object(db, "_init_engine_and_schema", side_effect=OSError("unreachable")):
            with self.assertRaises(RuntimeError):
                await db.init_db("postgresql+asyncpg://shadowscan:shadowscan123@localhost:5432/shadowscan", settings=s_dev, allow_fallback=False)

    async def test_run_local_refuses_embedded_db_in_production(self) -> None:
        import run_local

        with mock.patch.dict(os.environ, {"APP_ENV": "production"}, clear=False):
            os.environ.pop("DATABASE_URL", None)
            with self.assertRaises(RuntimeError):
                run_local.choose_database_url({})


if __name__ == "__main__":
    unittest.main(verbosity=2)
