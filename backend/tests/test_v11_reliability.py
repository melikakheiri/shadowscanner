"""
تست‌های v1.1 — قابلیت اطمینان اسکن و سخت‌سازی امنیتی (Phase 2/3/7).

اجرا (از پوشه backend):
    python tests/test_v11_reliability.py
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from datetime import UTC  # noqa: E402

from pydantic import ValidationError  # noqa: E402

from config import Settings  # noqa: E402
from core import crypto  # noqa: E402
from core.api_auth import check_api_key, generate_api_key  # noqa: E402
from core.source_scanner import scan_path  # noqa: E402


def _loc_cwe(outcome) -> set:
    return {(f.location or "", f.cwe_id) for f in outcome.findings}


class RegexBoundsTests(unittest.TestCase):
    def test_long_line_secret_found_via_chunking(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            long_line = ("a" * 120000) + '; const api_key = "sk-live-9f8e7d6c5b4a3210";' + ("b" * 5000)
            (root / "app.js").write_text(long_line + "\n", encoding="utf-8")
            started = time.perf_counter()
            outcome = scan_path(root)
            elapsed = time.perf_counter() - started
            self.assertLess(elapsed, 15)
            self.assertGreaterEqual(outcome.long_lines_chunked, 1)
            self.assertTrue(
                any(f.cwe_id == "CWE-798" for f in outcome.findings),
                [f.cwe_id for f in outcome.findings],
            )

    def test_adversarial_insecure_random_line_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evil = ("token " * 30000) + "x = 1;"
            (root / "app.js").write_text(evil + "\n", encoding="utf-8")
            started = time.perf_counter()
            outcome = scan_path(root)
            elapsed = time.perf_counter() - started
            self.assertLess(elapsed, 10)
            self.assertFalse(any(f.cwe_id == "CWE-338" for f in outcome.findings))

    def test_insecure_random_positive_still_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text("const token = Math.random().toString();\n", encoding="utf-8")
            outcome = scan_path(root)
            self.assertTrue(any(f.cwe_id == "CWE-338" for f in outcome.findings))

    def test_yaml_load_bounded_lookahead(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("import yaml\ndata = yaml.load(user_input)\n", encoding="utf-8")
            (root / "b.py").write_text("import yaml\ndata = yaml.load(user_input, Loader=yaml.SafeLoader)\n", encoding="utf-8")
            outcome = scan_path(root)
            locs = {(f.location or "") for f in outcome.findings if f.cwe_id == "CWE-502"}
            self.assertTrue(any("a.py" in loc for loc in locs), locs)
            self.assertFalse(any("b.py" in loc for loc in locs), locs)


class PartialScanTests(unittest.TestCase):
    def _make_tree(self, root: Path) -> None:
        (root / "good.js").write_text('const api_key = "sk-live-1111222233334444";\n', encoding="utf-8")
        (root / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
        (root / "lossy.js").write_bytes(b'const x = "caf\xe9"; const api_key = "sk-live-5555666677778888";\n')

    def test_partial_status_and_failure_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_tree(root)
            outcome = scan_path(root)
            summary = outcome.summary()
            self.assertEqual(outcome.status, "partial")
            self.assertGreaterEqual(summary["parse_errors"], 1)
            self.assertGreaterEqual(summary["decode_errors"], 1)
            self.assertTrue(any(f.cwe_id == "CWE-798" for f in outcome.findings))
            self.assertEqual(summary["files_discovered"], 3)
            self.assertGreaterEqual(summary["files_failed"], 2)

    def test_clean_tree_is_completed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_text("x = 1\nprint(x)\n", encoding="utf-8")
            outcome = scan_path(root)
            self.assertEqual(outcome.status, "completed")
            self.assertEqual(outcome.failures, [])
            self.assertEqual(outcome.summary()["files_scanned"], 1)

    def test_oversized_file_is_partial_not_completed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "big.js").write_text("var x = 1;\n" * 100, encoding="utf-8")
            (root / "small.js").write_text("var y = 2;\n", encoding="utf-8")
            outcome = scan_path(root, max_file_bytes=200)
            self.assertEqual(outcome.status, "partial")
            self.assertTrue(any(s.get("reason") == "too large" for s in outcome.skipped))

    def test_per_file_timeout_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_tree(root)
            outcome = scan_path(root, per_file_timeout_s=1e-9)
            kinds = {f.get("kind") for f in outcome.failures}
            self.assertIn("timeout", kinds)
            self.assertNotEqual(outcome.status, "completed")

    def test_max_scan_duration_stops_with_scan_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(30):
                (root / f"f{i}.js").write_text("var x = 1;\n" * 50, encoding="utf-8")
            outcome = scan_path(root, max_scan_duration_s=0.001)
            kinds = {f.get("kind") for f in outcome.failures}
            self.assertIn("scan_timeout", kinds)
            self.assertNotEqual(outcome.status, "completed")

    def test_concurrent_matches_sequential(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(6):
                (root / f"s{i}.js").write_text(f'const api_key = "sk-live-{i:04d}abcd1234efgh";\n', encoding="utf-8")
            seq = scan_path(root, max_concurrent_files=1)
            par = scan_path(root, max_concurrent_files=3)
            self.assertEqual(_loc_cwe(seq), _loc_cwe(par))
            self.assertEqual(seq.rule_hits, par.rule_hits)
            self.assertEqual(seq.files_scanned, par.files_scanned)


class ConfigLimitsTests(unittest.TestCase):
    def test_defaults(self):
        s = Settings(_env_file=None)
        self.assertEqual(s.max_file_size, 512 * 1024)
        self.assertEqual(s.max_concurrent_files, 1)

    def test_invalid_limits_rejected(self):
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, max_file_size=10)
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, per_file_timeout=0)
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, max_concurrent_files=999)
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, app_env="staging")


class ProductionConfigTests(unittest.TestCase):
    def test_development_defaults_have_no_production_errors(self):
        s = Settings(_env_file=None)
        self.assertEqual(s.production_config_errors(), [])

    def test_production_rejects_insecure_defaults(self):
        s = Settings(
            _env_file=None,
            app_env="production",
            api_key="",
            secret_key="",
            database_url="postgresql+asyncpg://u:shadowscan123@h/db",
            cors_origins="*",
        )
        self.assertGreaterEqual(len(s.production_config_errors()), 4)
        with self.assertRaises(RuntimeError):
            s.enforce_production_config()

    def test_production_accepts_hardened_config(self):
        s = Settings(
            _env_file=None,
            app_env="prod",
            api_key="k" * 40,
            secret_key="s" * 40,
            database_url="postgresql+asyncpg://u:Str0ng!Passw0rd@db/prod",
            cors_origins="https://dash.example.com",
        )
        self.assertTrue(s.is_production)
        self.assertEqual(s.production_config_errors(), [])


class CryptoV11Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.key_file = Path(self._tmp.name) / ".secret_key"
        patcher = mock.patch.object(crypto, "KEY_FILE", self.key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def test_production_requires_secret_key(self):
        with mock.patch.dict(os.environ, {"APP_ENV": "production"}, clear=False):
            os.environ.pop("SECRET_KEY", None)
            with self.assertRaises(crypto.CryptoError):
                crypto.encrypt_secret("hello")

    def test_development_file_key_roundtrip(self):
        with mock.patch.dict(os.environ, {"APP_ENV": "development"}, clear=False):
            os.environ.pop("SECRET_KEY", None)
            token = crypto.encrypt_secret("s3cr3t-value")
            self.assertTrue(self.key_file.is_file())
            self.assertEqual(crypto.decrypt_secret(token), "s3cr3t-value")

    def test_env_key_roundtrip_and_wrong_key_fails(self):
        with mock.patch.dict(os.environ, {"SECRET_KEY": "correct horse battery staple"}, clear=False):
            token = crypto.encrypt_secret("s3cr3t-value")
            self.assertEqual(crypto.decrypt_secret(token), "s3cr3t-value")
        with mock.patch.dict(os.environ, {"SECRET_KEY": "wrong key entirely"}, clear=False):
            with self.assertRaises(crypto.CryptoError):
                crypto.decrypt_secret(token)

    def test_corrupted_key_file_is_actionable_error(self):
        self.key_file.write_bytes(b"not-a-valid-fernet-key")
        with mock.patch.dict(os.environ, {"APP_ENV": "development"}, clear=False):
            os.environ.pop("SECRET_KEY", None)
            with self.assertRaises(crypto.CryptoError):
                crypto.encrypt_secret("x")

    def test_generated_secret_key_usable_as_env(self):
        generated = crypto.generate_secret_key()
        self.assertGreaterEqual(len(generated), 40)
        with mock.patch.dict(os.environ, {"SECRET_KEY": generated}, clear=False):
            token = crypto.encrypt_secret("v")
            self.assertEqual(crypto.decrypt_secret(token), "v")


class ApiKeyGenerationTests(unittest.TestCase):
    def test_generated_keys_unique_and_long(self):
        a, b = generate_api_key(), generate_api_key()
        self.assertNotEqual(a, b)
        self.assertGreaterEqual(len(a), 40)
        self.assertTrue(check_api_key(a, a))
        self.assertFalse(check_api_key(a, b))


class ReportCompletionTests(unittest.TestCase):
    def test_report_summary_and_html_include_completion(self):
        from datetime import datetime, timedelta

        from core.reports import render_html, report_summary

        started = datetime.now(UTC)
        scan = {
            "id": "scan-1",
            "target_id": None,
            "scan_type": "source",
            "status": "partial",
            "started_at": started,
            "completed_at": started + timedelta(seconds=42),
            "config": {
                "source": {
                    "status": "partial",
                    "files_discovered": 10,
                    "files_scanned": 7,
                    "files_failed": 2,
                    "skipped_files": 1,
                    "timeouts": 1,
                    "parse_errors": 1,
                    "decode_errors": 0,
                    "long_lines_chunked": 3,
                    "findings": 5,
                    "duration_ms": 42000,
                }
            },
        }
        summary = report_summary(scan, [])
        self.assertEqual(summary["completion"]["status"], "partial")
        self.assertEqual(summary["duration_seconds"], 42.0)
        html_text = render_html(scan, [])
        self.assertIn("وضعیت تکمیل", html_text)
        self.assertIn("partial", html_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
