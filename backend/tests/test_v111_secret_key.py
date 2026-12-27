"""Tests for v1.1.1 Priority 1: unified SECRET_KEY / FERNET_KEY config & prod key rules."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import Settings  # noqa: E402
from core import crypto  # noqa: E402


def _prod_kwargs(**overrides):
    base = {
        "_env_file": None,
        "app_env": "production",
        "api_key": "prod-api-key-0123456789abcdef0123456789",
        "secret_key": "ProdSecretKeyFromTest-0123456789abcdef-Strong",
        "database_url": "postgresql+asyncpg://shadowscan:StrongProdDBPass99@db.internal:5432/proddb",
        "cors_origins": "https://dash.example.com",
    }
    base.update(overrides)
    return base


class SecretKeyV111Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.key_file = self.tmp_path / ".secret_key"
        crypto.configure_crypto(None)
        patcher = mock.patch.object(crypto, "KEY_FILE", self.key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(crypto.configure_crypto, None)

    def test_secret_key_from_dotenv_file_used_by_crypto(self) -> None:
        env_file = self.tmp_path / ".env"
        env_file.write_text(
            "APP_ENV=production\n"
            "API_KEY=prod-api-key-0123456789abcdef0123456789\n"
            "SECRET_KEY=DotEnvOnlySecretKey-0123456789abcdef-Value\n"
            "DATABASE_URL=postgresql+asyncpg://shadowscan:StrongProdDBPass99@db.internal:5432/proddb\n"
            "CORS_ORIGINS=https://dash.example.com\n",
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SECRET_KEY", None)
            os.environ.pop("APP_ENV", None)
            s = Settings(_env_file=str(env_file))
            s.enforce_production_config()
            crypto.configure_crypto(s)
            self.assertFalse(self.key_file.exists())
            token = crypto.encrypt_secret("password-via-dotenv")
            self.assertTrue(token.startswith(crypto.PREFIX))
            self.assertEqual(crypto.decrypt_secret(token), "password-via-dotenv")
            self.assertFalse(self.key_file.exists())

    def test_secret_key_from_process_env_used_by_crypto(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True) as env:
            for k, v in _prod_kwargs().items():
                if not k.startswith("_"):
                    env[k.upper()] = v
            env["APP_ENV"] = "production"
            s = Settings(_env_file=None)
            s.enforce_production_config()
            crypto.configure_crypto(s)
            token = crypto.encrypt_secret("secret-from-process-env")
            self.assertEqual(crypto.decrypt_secret(token), "secret-from-process-env")
            self.assertFalse(self.key_file.exists())

    def test_missing_production_secret_key_fails_config_crypto_and_lifespan(self) -> None:
        import asyncio

        s = Settings(**_prod_kwargs(secret_key=""))
        self.assertNotEqual(s.production_config_errors(), [])
        with self.assertRaises(RuntimeError):
            s.enforce_production_config()

        crypto.configure_crypto(s)
        with self.assertRaises(crypto.CryptoError):
            crypto.encrypt_secret("x")
        self.assertFalse(self.key_file.exists())

        import main as main_module

        with (
            mock.patch.object(main_module, "settings", s),
            mock.patch.object(main_module, "init_db", new=mock.AsyncMock()) as mock_init_db,
        ):
            async def _enter_lifespan():
                async with main_module.app.router.lifespan_context(main_module.app):
                    self.fail("lifespan should not yield with missing production SECRET_KEY")

            with self.assertRaises(RuntimeError):
                asyncio.run(_enter_lifespan())
            mock_init_db.assert_not_awaited()

    def test_invalid_production_secret_key_rejected(self) -> None:
        for bad in ("short", "changeme", "CHANGE_ME", "   "):
            s = Settings(**_prod_kwargs(secret_key=bad))
            with self.assertRaises(RuntimeError):
                s.enforce_production_config()
            crypto.configure_crypto(s)
            with self.assertRaises(crypto.CryptoError):
                crypto.encrypt_secret("x")
        s_bad_fk = Settings(**_prod_kwargs(fernet_key="not-a-valid-fernet-key"))
        with self.assertRaises(RuntimeError):
            s_bad_fk.enforce_production_config()
        self.assertFalse(self.key_file.exists())

    def test_missing_fernet_key_with_secret_key_works(self) -> None:
        s = Settings(**_prod_kwargs(fernet_key=""))
        self.assertIsNone(s.fernet_key_format_error())
        s.enforce_production_config()
        crypto.configure_crypto(s)
        token = crypto.encrypt_secret("works-without-fernet-key")
        self.assertEqual(crypto.decrypt_secret(token), "works-without-fernet-key")

        s_dev = Settings(_env_file=None, app_env="development", secret_key="dev-only-secret", fernet_key="")
        crypto.configure_crypto(s_dev)
        t2 = crypto.encrypt_secret("dev-secret")
        self.assertEqual(crypto.decrypt_secret(t2), "dev-secret")
        self.assertFalse(self.key_file.exists())

    def test_fernet_key_explicit_raw_key_when_set_is_validated_and_used(self) -> None:
        raw_fernet = crypto.generate_secret_key()
        s = Settings(**_prod_kwargs(fernet_key=raw_fernet))
        s.enforce_production_config()
        crypto.configure_crypto(s)
        token = crypto.encrypt_secret("via-raw-fernet")
        from cryptography.fernet import Fernet

        self.assertEqual(
            Fernet(raw_fernet.encode("ascii")).decrypt(token[len(crypto.PREFIX):].encode()).decode(),
            "via-raw-fernet",
        )

    def test_existing_encrypted_data_decryptable_after_restart_and_no_migration(self) -> None:
        s1 = Settings(_env_file=None, app_env="development", secret_key="my-stable-secret-key-123456")
        crypto.configure_crypto(s1)
        stored = crypto.encrypt_secret("stored-credential-password")
        crypto.configure_crypto(None)
        s2 = Settings(_env_file=None, app_env="development", secret_key="my-stable-secret-key-123456")
        crypto.configure_crypto(s2)
        self.assertEqual(crypto.decrypt_secret(stored), "stored-credential-password")

    def test_production_never_reads_or_overwrites_existing_key_file(self) -> None:
        original_bytes = crypto.generate_secret_key().encode("ascii")
        self.key_file.write_bytes(original_bytes)
        before_mtime = self.key_file.stat().st_mtime_ns

        s = Settings(**_prod_kwargs(secret_key="DifferentConfiguredSecretKey-1234567890abcdef"))
        crypto.configure_crypto(s)
        token = crypto.encrypt_secret("prod-value")
        self.assertEqual(crypto.decrypt_secret(token), "prod-value")
        self.assertEqual(self.key_file.read_bytes(), original_bytes)
        self.assertEqual(self.key_file.stat().st_mtime_ns, before_mtime)

    def test_dev_key_file_fallback_documented_and_stable(self) -> None:
        s_dev = Settings(_env_file=None, app_env="development", secret_key="", fernet_key="")
        crypto.configure_crypto(s_dev)
        t1 = crypto.encrypt_secret("dev-file-value")
        self.assertTrue(self.key_file.exists())
        saved_bytes = self.key_file.read_bytes()
        crypto.configure_crypto(None)
        with mock.patch.dict(os.environ, {"APP_ENV": "development"}, clear=False):
            os.environ.pop("SECRET_KEY", None)
            os.environ.pop("FERNET_KEY", None)
            t2 = crypto.encrypt_secret("dev-file-value-2")
        self.assertEqual(self.key_file.read_bytes(), saved_bytes)
        self.assertEqual(crypto.decrypt_secret(t1), "dev-file-value")
        self.assertEqual(crypto.decrypt_secret(t2), "dev-file-value-2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
