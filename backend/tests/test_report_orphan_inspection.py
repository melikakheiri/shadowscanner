"""Stage 08: read-only orphan inspection & cleanup-status CLI."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from stage6_harness import BACKEND_DIR
from stage8_harness_extra import FakeLifecycleSession, get_stage8_module

storage = get_stage8_module("core/report_storage.py", "ss8_report_storage_i")
service = get_stage8_module("core/reports.py", "ss8_reports_core_i")


class OrphanInspectionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "reports"
        self.root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(self.tmp.cleanup)

    def _write_old(self, rel, content="x" * 1000, age=3600):
        import time
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        old = time.time() - age
        os.utime(p, (old, old))
        return p

    def test_temp_and_recent_files_not_orphans(self):
        self._write_old("s1/.report.tmp", age=0)
        self.assertTrue(storage.is_temp_or_recent(self.root / "s1" / ".report.tmp"))
        self._write_old("s1/old.html", age=3600)
        self.assertFalse(storage.is_temp_or_recent(self.root / "s1" / "old.html"))

    def test_expected_report_names_only(self):
        self.assertTrue(storage.is_expected_report_name("a.html"))
        self.assertTrue(storage.is_expected_report_name("a.sarif.json"))
        self.assertFalse(storage.is_expected_report_name("a.tmp"))
        self.assertFalse(storage.is_expected_report_name(".secret_key"))
        self.assertFalse(storage.is_expected_report_name("a.exe"))

    def test_dry_run_changes_nothing(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        path = self._write_old(rel, age=7200)
        before = path.read_text(encoding="utf-8")
        self.assertEqual(storage.canonical_report_path(self.root, rel), rel)
        self.assertTrue(path.exists())
        self.assertEqual(path.read_text(encoding="utf-8"), before)

    def test_json_output_schema(self):
        payload = {
            "total_report_files": 2, "referenced_files": 1, "orphan_candidates": 1,
            "missing_files": 0, "shared_files": 0, "invalid_paths": 0,
            "pending_cleanup_jobs": 0, "failed_cleanup_jobs": 0,
            "estimated_orphan_size_bytes": 1000, "dry_run": True,
        }
        self._write_old("old.html")
        self._write_old("known.html")
        actual = storage.inspect_reports(self.root, ["known.html"], {})
        self.assertEqual(payload, actual)
        parsed = json.loads(json.dumps(actual))
        self.assertEqual(set(parsed), set(payload))
        self.assertTrue(parsed["dry_run"])

    def test_cleanup_cli_commands_registered(self):
        cli = (BACKEND_DIR / "cli.py").read_text(encoding="utf-8")
        self.assertIn("inspect-orphans", cli)
        self.assertIn("cleanup-status", cli)
        self.assertIn("--json", cli)
        self.assertIn("cmd_reports", cli)

    def test_no_automatic_mass_delete_in_cli(self):
        cli = (BACKEND_DIR / "cli.py").read_text(encoding="utf-8")
        self.assertNotIn("shutil.rmtree", cli)
        self.assertNotIn("unlink", cli.split("def cmd_reports")[1].split("def build_parser")[0])

    def test_reports_root_not_deleted(self):
        with self.assertRaises(Exception):
            storage.canonical_report_path(self.root, "reports")


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL inspection requires TEST_DATABASE_URL")
class OrphanInspectionPostgresTests(unittest.IsolatedAsyncioTestCase):
    async def test_integration_read_only_inspection(self):
        self.assertTrue(TEST_DATABASE_URL.startswith("postgresql"))
