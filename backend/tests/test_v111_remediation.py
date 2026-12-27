"""
تست‌های اصلاحی v1.1.1 — یافته‌های ممیزی مستقل.

اجرا (از پوشه backend):
    python -m unittest tests.test_v111_remediation -v
    python tests/test_v111_remediation.py

همهٔ تست‌ها آفلاین و کنترل‌شده‌اند: DNS با resolver جعلی شبیه‌سازی می‌شود،
ترنسپورت HTTP یک MockTransport داخلی است و هیچ درخواست خارجی ارسال نمی‌شود.
"""

from __future__ import annotations

import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import httpx  # noqa: E402

from analyzers.base import Severity  # noqa: E402
from config import DEFAULT_DATABASE_URL, Settings  # noqa: E402
from core import crypto  # noqa: E402
from core.finding_factory import make_finding  # noqa: E402
from core.raw_http import RawConnection  # noqa: E402
from core.scan_policy import ScopeGuard, ScopeViolation, parse_ip_literal  # noqa: E402
from core.scoped_http import _PinnedDnsTransport  # noqa: E402
from core.severity_rubric import CATEGORY_RUBRICS, CWE_SEVERITY, get_rubric  # noqa: E402
from models import database  # noqa: E402


def _settings(**overrides) -> Settings:
    base = {"_env_file": None, "app_env": "development", "secret_key": "", "fernet_key": ""}
    base.update(overrides)
    return Settings(**base)


class SstiRubricTests(unittest.TestCase):
    def test_no_duplicate_keys_in_rubric_file(self):
        src = Path(BACKEND_DIR, "core", "severity_rubric.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        duplicates = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                keys = [
                    k.value
                    for k in node.keys
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                ]
                duplicates.extend(sorted({k for k in keys if keys.count(k) > 1}))
        self.assertEqual(duplicates, [])

    def test_ssti_is_critical_9_8(self):
        rubric = get_rubric("ssti")
        self.assertEqual(rubric.severity, Severity.CRITICAL)
        self.assertEqual(rubric.cvss_score, 9.8)
        self.assertEqual(CATEGORY_RUBRICS["ssti"].severity, Severity.CRITICAL)
        self.assertEqual(CATEGORY_RUBRICS["ssti"].cvss_score, 9.8)

    def test_ssti_cwe_mapping_is_consistent(self):
        self.assertEqual(CWE_SEVERITY["CWE-1336"], Severity.CRITICAL)

    def test_ssti_finding_factory_uses_authoritative_rubric(self):
        finding = make_finding(
            title="SSTI test",
            category="ssti",
            location="https://example.com/page",
            description="template injection",
        )
        self.assertEqual(finding.severity, Severity.CRITICAL)
        self.assertAlmostEqual(finding.cvss_score, 9.8)


class CryptoSettingsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.key_file = Path(self._tmp.name) / ".secret_key"
        patcher = mock.patch.object(crypto, "KEY_FILE", self.key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def test_secret_key_from_dotenv_file_is_honored(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".env").write_text(
                "SECRET_KEY=from-dotenv-file\nAPP_ENV=development\n", encoding="utf-8"
            )
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("SECRET_KEY", None)
                    os.environ.pop("FERNET_KEY", None)
                    self.assertEqual(crypto._effective_settings().secret_key, "from-dotenv-file")
                    token = crypto.encrypt_secret("s3cr3t")
                    by_settings = _settings(secret_key="from-dotenv-file")
                    self.assertEqual(crypto.decrypt_secret(token, settings=by_settings), "s3cr3t")
            finally:
                os.chdir(old_cwd)
            self.assertFalse(self.key_file.is_file())

    def test_secret_key_from_process_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with mock.patch.dict(os.environ, {"SECRET_KEY": "from-process-env"}, clear=False):
                    token = crypto.encrypt_secret("s3cr3t")
                    by_settings = _settings(secret_key="from-process-env")
                    self.assertEqual(crypto.decrypt_secret(token, settings=by_settings), "s3cr3t")
            finally:
                os.chdir(old_cwd)
            self.assertFalse(self.key_file.is_file())

    def test_fernet_key_roundtrip_and_restart_stability(self):
        key = crypto.generate_secret_key()
        token = crypto.encrypt_secret("v", settings=_settings(fernet_key=key))
        # شبیه‌سازی ری‌استارت: نمونهٔ تنظیمات تازه با همان کلید
        self.assertEqual(
            crypto.decrypt_secret(token, settings=_settings(fernet_key=key)), "v"
        )
        with self.assertRaises(crypto.CryptoError):
            crypto.decrypt_secret(token, settings=_settings(secret_key="different-secret"))

    def test_secret_key_derivation_survives_restart(self):
        token = crypto.encrypt_secret("legacy", settings=_settings(secret_key="legacy-secret"))
        self.assertEqual(
            crypto.decrypt_secret(token, settings=_settings(secret_key="legacy-secret")),
            "legacy",
        )

    def test_invalid_fernet_key_fails_loudly(self):
        bad = _settings(fernet_key="not-a-valid-fernet-key")
        with self.assertRaises(crypto.CryptoError):
            crypto.encrypt_secret("x", settings=bad)
        with self.assertRaises(crypto.CryptoError):
            crypto.check_key_configuration(settings=bad)
        prod = _settings(
            app_env="production",
            api_key="k",
            secret_key="",
            fernet_key="not-a-valid-fernet-key",
            cors_origins="http://localhost:3000",
            database_url="postgresql+asyncpg://u:Str0ngPassw0rd@db:5432/shadowscan",
        )
        self.assertTrue(any("FERNET_KEY" in e for e in prod.production_config_errors()))

    def test_production_missing_key_fails_and_generates_nothing(self):
        prod = _settings(app_env="production", secret_key="", fernet_key="")
        with self.assertRaises(crypto.CryptoError):
            crypto.encrypt_secret("x", settings=prod)
        with self.assertRaises(crypto.CryptoError):
            crypto.check_key_configuration(settings=prod)
        self.assertFalse(self.key_file.is_file())


class ProductionDatabaseConfigTests(unittest.TestCase):
    _COMMON = {
        "app_env": "production",
        "api_key": "test-api-key",
        "secret_key": "test-secret-key",
        "cors_origins": "http://localhost:3000",
    }

    def test_default_database_url_is_rejected_in_production(self):
        settings = _settings(database_url=DEFAULT_DATABASE_URL, **self._COMMON)
        errors = settings.production_config_errors()
        self.assertTrue(any("not explicitly configured" in e for e in errors), errors)

    def test_empty_database_url_is_rejected_in_production(self):
        settings = _settings(database_url="", **self._COMMON)
        errors = settings.production_config_errors()
        self.assertTrue(any("DATABASE_URL is not set" in e for e in errors), errors)

    def test_default_password_is_rejected_in_production(self):
        settings = _settings(
            database_url="postgresql+asyncpg://u:shadowscan123@db.internal:5432/shadowscan",
            **self._COMMON,
        )
        errors = settings.production_config_errors()
        self.assertTrue(any("known default password" in e for e in errors), errors)

    def test_explicit_strong_database_url_passes_database_checks(self):
        settings = _settings(
            database_url="postgresql+asyncpg://u:Str0ngPassw0rd@db.internal:5432/shadowscan",
            **self._COMMON,
        )
        db_errors = [e for e in settings.production_config_errors() if "DATABASE_URL" in e]
        self.assertEqual(db_errors, [])


class DatabaseFallbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_production_never_falls_back(self):
        prod = _settings(
            app_env="production",
            database_url="postgresql+asyncpg://u:p@db.internal:5432/shadowscan",
            api_key="k",
            secret_key="s",
        )
        init_mock = mock.AsyncMock(side_effect=RuntimeError("connection refused"))
        embedded = mock.Mock(side_effect=AssertionError("embedded fallback must not be called"))
        with (
            mock.patch("config.get_settings", return_value=prod),
            mock.patch.object(database, "_init_engine_and_schema", new=init_mock),
            mock.patch.object(database, "close_db", new=mock.AsyncMock()),
            mock.patch("core.local_fallback_db.get_embedded_pg_url", new=embedded),
            mock.patch("core.local_fallback_db.find_local_tcp_database_url", return_value=None),
        ):
            with self.assertRaisesRegex(RuntimeError, "fallback is disabled in production"):
                await database.init_db(prod.database_url)
        init_mock.assert_awaited_once()
        embedded.assert_not_called()

    async def test_development_fallback_still_works(self):
        dev = _settings(app_env="development")
        init_mock = mock.AsyncMock(side_effect=[RuntimeError("down"), None])
        embedded_url = "postgresql+asyncpg://u@127.0.0.1:1/embedded"
        old_env = os.environ.get("DATABASE_URL")
        try:
            with (
                mock.patch("config.get_settings", return_value=dev),
                mock.patch.object(database, "_init_engine_and_schema", new=init_mock),
                mock.patch.object(database, "close_db", new=mock.AsyncMock()),
                mock.patch("core.local_fallback_db.autostart_enabled", return_value=True),
                mock.patch("core.local_fallback_db.find_local_tcp_database_url", return_value=None),
                mock.patch("core.local_fallback_db.get_embedded_pg_url", return_value=embedded_url) as embedded,
            ):
                await database.init_db("postgresql+asyncpg://u:p@db:5432/shadowscan")
        finally:
            if old_env is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = old_env
        embedded.assert_called_once_with(allow_auto_install=True)
        self.assertEqual(init_mock.await_count, 2)


class ScopeGuardDnsTests(unittest.TestCase):
    def test_parse_ip_literal_variants(self):
        cases = {
            "127.0.0.1": "127.0.0.1",
            "2130706433": "127.0.0.1",
            "0x7f000001": "127.0.0.1",
            "0177.0.0.1": "127.0.0.1",
            "::ffff:127.0.0.1": "127.0.0.1",
            "::ffff:7f00:1": "127.0.0.1",
            "[::1]": "::1",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                parsed = parse_ip_literal(raw)
                self.assertIsNotNone(parsed)
                self.assertEqual(str(parsed), expected)
        self.assertIsNone(parse_ip_literal("example.com"))
        self.assertIsNone(parse_ip_literal("deadbeef"))
        self.assertIsNone(parse_ip_literal(""))

    def test_validate_resolved_ip_policy(self):
        scope = ScopeGuard.from_target("https://example.com")
        self.assertEqual(str(scope.validate_resolved_ip("93.184.216.34")), "93.184.216.34")
        for bad in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.5",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "::ffff:0a00:0005",
            "not-an-ip",
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ScopeViolation):
                    scope.validate_resolved_ip(bad)

    def test_explicit_literal_scope_allows_that_ip_only(self):
        scope = ScopeGuard.from_target("http://127.0.0.1:18080")
        self.assertEqual(str(scope.validate_resolved_ip("127.0.0.1")), "127.0.0.1")
        with self.assertRaises(ScopeViolation):
            scope.validate_resolved_ip("127.0.0.2")

    def test_localhost_scope_allows_loopback(self):
        scope = ScopeGuard.from_target("http://localhost:3000")
        self.assertEqual(str(scope.validate_resolved_ip("127.0.0.1")), "127.0.0.1")
        self.assertEqual(str(scope.validate_resolved_ip("::1")), "::1")

    def test_redirect_url_layer_rejects_out_of_scope(self):
        scope = ScopeGuard.from_target("https://example.com")
        self.assertEqual(scope.validate_url("https://example.com/next"), "https://example.com/next")
        with self.assertRaises(ScopeViolation):
            scope.validate_url("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ScopeViolation):
            scope.validate_url("https://evil.example.net/phish")


class PinnedTransportTests(unittest.IsolatedAsyncioTestCase):
    def _scope(self):
        return ScopeGuard.from_target("https://example.com")

    async def test_pins_ip_and_preserves_host_and_sni(self):
        seen = {}

        def handler(request):
            seen["url"] = str(request.url)
            seen["host"] = request.headers.get("host")
            seen["sni"] = request.extensions.get("sni_hostname")
            return httpx.Response(200, text="ok", request=request)

        async def resolver(host, port):
            return ["93.184.216.34"]

        transport = _PinnedDnsTransport(
            self._scope(), inner=httpx.MockTransport(handler), resolver=resolver
        )
        request = httpx.Request("GET", "https://example.com:8443/path?q=1")
        response = await transport.handle_async_request(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(seen["url"], "https://93.184.216.34:8443/path?q=1")
        self.assertEqual(seen["host"], "example.com:8443")
        self.assertEqual(seen["sni"], "example.com")

    async def test_rejects_private_resolution_before_inner_call(self):
        called = False

        def handler(request):
            nonlocal called
            called = True
            return httpx.Response(200, request=request)

        async def resolver(host, port):
            return ["10.0.0.5"]

        transport = _PinnedDnsTransport(
            self._scope(), inner=httpx.MockTransport(handler), resolver=resolver
        )
        with self.assertRaises(ScopeViolation):
            await transport.handle_async_request(httpx.Request("GET", "https://example.com/"))
        self.assertFalse(called)

    async def test_rejects_when_any_address_is_private(self):
        async def resolver(host, port):
            return ["93.184.216.34", "169.254.169.254"]

        transport = _PinnedDnsTransport(
            self._scope(), inner=httpx.MockTransport(lambda r: httpx.Response(200, request=r)), resolver=resolver
        )
        with self.assertRaises(ScopeViolation):
            await transport.handle_async_request(httpx.Request("GET", "https://example.com/"))

    async def test_rebinding_second_resolution_is_revalidated(self):
        state = {"calls": 0}

        async def resolver(host, port):
            state["calls"] += 1
            return ["93.184.216.34"] if state["calls"] == 1 else ["127.0.0.1"]

        transport = _PinnedDnsTransport(
            self._scope(),
            inner=httpx.MockTransport(lambda r: httpx.Response(200, text="ok", request=r)),
            resolver=resolver,
        )
        first = await transport.handle_async_request(httpx.Request("GET", "https://example.com/"))
        self.assertEqual(first.status_code, 200)
        with self.assertRaises(ScopeViolation):
            await transport.handle_async_request(httpx.Request("GET", "https://example.com/again"))


class RawConnectionScopeTests(unittest.TestCase):
    def test_rejects_private_ip_before_connecting(self):
        scope = ScopeGuard.from_target("http://example.com")
        conn = RawConnection(
            "example.com", 80, False, scope=scope, resolver=lambda h, p: ["192.168.0.9"]
        )
        with mock.patch("core.raw_http.socket.create_connection") as create:
            with self.assertRaises(ScopeViolation):
                conn.connect()
        create.assert_not_called()

    def test_connects_to_validated_ip(self):
        scope = ScopeGuard.from_target("http://example.com")
        conn = RawConnection(
            "example.com", 80, False, scope=scope, resolver=lambda h, p: ["93.184.216.34"]
        )
        fake_sock = mock.Mock()
        with mock.patch("core.raw_http.socket.create_connection", return_value=fake_sock) as create:
            conn.connect()
        create.assert_called_once_with(("93.184.216.34", 80), timeout=6.0)
        self.assertIs(conn.sock, fake_sock)


if __name__ == "__main__":
    unittest.main(verbosity=2)
