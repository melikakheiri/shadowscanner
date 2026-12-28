"""Tests for Local/Docker PostgreSQL isolation and special-character passwords."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote, unquote, urlsplit

BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent
for p in (str(BACKEND_DIR), str(REPO_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from config import Settings  # noqa: E402


def _docker_env(password: str = "shadowscan123", **extra) -> dict[str, str]:
    """Environment rendered by docker-compose.yml for the backend service."""
    env = {
        "DATABASE_URL": "",  # overrides host-local DATABASE_URL from .env
        "POSTGRES_USER": "shadowscan",
        "POSTGRES_PASSWORD": password,
        "POSTGRES_DB": "shadowscan",
        "DOCKER_POSTGRES_HOST": "postgres",
        "DOCKER_POSTGRES_PORT": "5432",
        "DOCKER_DATABASE_URL": "",
    }
    env.update(extra)
    return env


class DockerDatabaseConfigTests(unittest.TestCase):
    def test_make_setup_dotenv_local_url_is_not_used_inside_docker(self) -> None:
        dotenv = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        local_url = "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5434/shadowscan"
        self.assertIn(local_url, dotenv)
        with mock.patch.dict(os.environ, _docker_env(), clear=True):
            s = Settings(_env_file=None)
        parsed = urlsplit(s.database_url)
        self.assertEqual(parsed.hostname, "postgres")
        self.assertEqual(parsed.port, 5432)
        self.assertNotIn("localhost:5434", s.database_url)

    def test_local_host_settings_still_uses_localhost_5434(self) -> None:
        local_url = "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5434/shadowscan"
        with mock.patch.dict(os.environ, {"DATABASE_URL": local_url}, clear=True):
            s = Settings(_env_file=None)
        self.assertEqual(s.database_url, local_url)
        self.assertEqual(urlsplit(s.database_url).port, 5434)

    def test_special_characters_in_password_are_percent_encoded(self) -> None:
        password = "p@ss:w/rd#1?%&+$='!()*"
        with mock.patch.dict(os.environ, _docker_env(password=password), clear=True):
            s = Settings(_env_file=None)
        parsed = urlsplit(s.database_url)
        self.assertEqual(parsed.scheme, "postgresql+asyncpg")
        self.assertEqual(parsed.hostname, "postgres")
        self.assertEqual(parsed.port, 5432)
        self.assertEqual(parsed.path, "/shadowscan")
        self.assertEqual(parsed.password, quote(password, safe=""))
        self.assertEqual(s.database_url.count("@"), 1)
        self.assertEqual(unquote(parsed.password or ""), password)

    def test_explicit_docker_database_url_override_preserved(self) -> None:
        custom = "postgresql+asyncpg://shadowscan:p%40ss%3Aword@postgres:5432/shadowscan"
        with mock.patch.dict(os.environ, _docker_env(DOCKER_DATABASE_URL=custom), clear=True):
            s = Settings(_env_file=None)
        self.assertEqual(s.database_url, custom)

    def test_docker_rejects_host_local_endpoints(self) -> None:
        for bad_host in ("localhost", "127.0.0.1", "::1"):
            with mock.patch.dict(os.environ, _docker_env(DOCKER_POSTGRES_HOST=bad_host), clear=True):
                with self.assertRaises(ValueError):
                    Settings(_env_file=None)
        bad_url = "postgresql+asyncpg://shadowscan:pw@localhost:5434/shadowscan"
        with mock.patch.dict(os.environ, _docker_env(DOCKER_DATABASE_URL=bad_url), clear=True):
            with self.assertRaises(ValueError):
                Settings(_env_file=None)

    def test_build_docker_database_url_validates_host_and_port(self) -> None:
        with self.assertRaises(ValueError):
            Settings.build_docker_database_url(host="localhost", port=5432, user="u", password="p", db="d")
        with self.assertRaises(ValueError):
            Settings.build_docker_database_url(host="postgres", port="bad", user="u", password="p", db="d")
        url = Settings.build_docker_database_url(host="postgres", port=5432, user="u", password="p@/:", db="d")
        self.assertEqual(url, "postgresql+asyncpg://u:p%40%2F%3A@postgres:5432/d")

    def test_production_security_controls_remain_intact(self) -> None:
        prod = {
            "APP_ENV": "production",
            "API_KEY": "prod-api-key-0123456789abcdef0123456789",
            "SECRET_KEY": "ProdSecretKeyFromTest-0123456789abcdef-Strong",
            "CORS_ORIGINS": "https://dash.example.com",
        }
        with mock.patch.dict(os.environ, {**_docker_env(), **prod}, clear=True):
            s_default = Settings(_env_file=None)
            with self.assertRaises(RuntimeError):
                s_default.enforce_production_config()
        with mock.patch.dict(os.environ, {**_docker_env(password="Str0ng!P@ss:w/rd#99"), **prod}, clear=True):
            s_strong = Settings(_env_file=None)
            s_strong.enforce_production_config()
            self.assertEqual(urlsplit(s_strong.database_url).hostname, "postgres")
        with mock.patch.dict(os.environ, {**prod, "DATABASE_URL": ""}, clear=True):
            s_missing = Settings(_env_file=None)
            with self.assertRaises(RuntimeError):
                s_missing.enforce_production_config()

    def test_compose_file_does_not_interpolate_host_local_database_url(self) -> None:
        compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertNotIn("${DATABASE_URL", compose)
        self.assertIn('DATABASE_URL: ""', compose)
        self.assertIn("DOCKER_POSTGRES_HOST: postgres", compose)
        self.assertIn('DOCKER_POSTGRES_PORT: "5432"', compose)
        self.assertIn("POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-shadowscan123}", compose)
        backend_block = compose.split("  backend:", 1)[1].split("  test-target:", 1)[0]
        self.assertIn("env_file:", backend_block)
        self.assertNotIn("localhost:5434", backend_block)


if __name__ == "__main__":
    unittest.main(verbosity=2)
