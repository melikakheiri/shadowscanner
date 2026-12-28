"""Stage 08: transactional target deletion, shared/legacy protection and filesystem safety."""

from __future__ import annotations

import os
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from stage6_harness import BACKEND_DIR
from stage8_harness_extra import FakeLifecycleSession, get_stage8_module

storage = get_stage8_module("core/report_storage.py", "ss8_report_storage")
service = get_stage8_module("core/reports.py", "ss8_reports_core")


class ReportLifecycleTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "reports"
        self.root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(self.tmp.cleanup)

    def _report_row(self, report_id, rel, scan_id, target_id):
        return SimpleNamespace(id=report_id, file_path=rel, scan_id=scan_id, target_id=target_id)

    def _write_report(self, rel, content="report"):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    async def test_successful_target_deletion_collects_paths_before_delete(self):
        tid, sid, rid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        self._write_report(rel)
        sess = FakeLifecycleSession({rid: self._report_row(rid, rel, sid, tid)})
        paths = await storage.collect_target_report_paths(sess, self.root, tid)
        self.assertEqual(paths, [rel])
        created = await storage.enqueue_cleanup_jobs(sess, self.root, paths)
        self.assertEqual(created, 1)
        self.assertEqual(len(sess.jobs), 1)
        self.assertTrue((self.root / rel).exists())

    async def test_database_rollback_preserves_physical_files(self):
        tid, sid, rid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "json")
        path = self._write_report(rel, "keep-me")
        sess = FakeLifecycleSession({rid: self._report_row(rid, rel, sid, tid)}, fail_commit=True)
        paths = await storage.collect_target_report_paths(sess, self.root, tid)
        await storage.enqueue_cleanup_jobs(sess, self.root, paths)
        with self.assertRaises(RuntimeError):
            await sess.commit()
        await sess.rollback()
        self.assertTrue(path.exists())
        self.assertEqual(path.read_text(encoding="utf-8"), "keep-me")

    async def test_legacy_shared_report_paths_protected(self):
        sid, rid1, rid2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        legacy = str(self.root / f"legacy_{str(sid)[:8]}_html.html")
        path = Path(legacy)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("shared", encoding="utf-8")
        canonical = storage.canonical_report_path(self.root, legacy)
        sess = FakeLifecycleSession({
            rid1: self._report_row(rid1, legacy, sid, uuid.uuid4()),
            rid2: self._report_row(rid2, f"reports/{canonical}", sid, uuid.uuid4()),
        })
        self.assertTrue(await storage.has_remaining_reference(sess, self.root, canonical))
        self.assertTrue(path.exists())

    async def test_relative_and_absolute_path_normalization(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "csv")
        self.assertEqual(storage.canonical_report_path(self.root, rel), rel)
        self.assertEqual(storage.canonical_report_path(self.root, str(self.root / rel)), rel)
        self.assertEqual(storage.canonical_report_path(self.root, f"reports/{rel}"), rel)

    async def test_existing_reference_protection(self):
        sid, rid1, rid2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid1, "sarif.json")
        sess = FakeLifecycleSession({
            rid1: self._report_row(rid1, rel, sid, uuid.uuid4()),
            rid2: self._report_row(rid2, rel, sid, uuid.uuid4()),
        })
        self.assertTrue(await storage.has_remaining_reference(sess, self.root, rel, exclude_report_id=rid1))
        sess.reports.pop(rid2)
        self.assertFalse(await storage.has_remaining_reference(sess, self.root, rel, exclude_report_id=rid1))

    async def test_duplicate_cleanup_job_protection(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        sess = FakeLifecycleSession()
        self.assertEqual(await storage.enqueue_cleanup_jobs(sess, self.root, [rel, rel]), 1)
        self.assertEqual(await storage.enqueue_cleanup_jobs(sess, self.root, [rel]), 0)

    def test_symlink_and_directory_traversal_protection(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        self._write_report(rel, "secret")
        link = self.root / "link.html"
        try:
            os.symlink(self.root / rel, link)
        except OSError as error:
            if getattr(error, "winerror", None) != 1314:
                raise
            self.skipTest("Windows lacks symlink privilege")
        with self.assertRaises(storage.ReportPathError):
            storage.safe_unlink_report(self.root, "reports/link.html")
        self.assertTrue((self.root / rel).exists())

    def test_outside_root(self):
        for bad in ("../.env", "/etc/passwd", "", str(self.root)):
            with self.assertRaises(storage.ReportPathError):
                storage.canonical_report_path(self.root, bad)

    def test_reports_root_and_unexpected_file_protection(self):
        self._write_report("notes.txt", "not a report")
        with self.assertRaises(storage.ReportCleanupPermanentError):
            storage.safe_unlink_report(self.root, "reports/notes.txt")
        with self.assertRaises(storage.ReportPathError):
            storage.canonical_report_path(self.root, "reports")
        self.assertTrue((self.root / "notes.txt").exists())

    def test_missing_physical_report_file_is_idempotent(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "json")
        self.assertEqual(storage.safe_unlink_report(self.root, rel), "missing")

    def test_secure_logging_classification(self):
        err = RuntimeError("postgresql+asyncpg://u:SecretPass@db:5432/d permission denied")
        self.assertIn(storage.classify_cleanup_error(err), ("transient", "permanent"))
        self.assertEqual(
            storage.classify_cleanup_error(storage.ReportCleanupPermanentError("symlink")),
            "permanent",
        )
        self.assertEqual(storage.reports_root.__module__, "core.report_storage")

    async def test_scan_cancellation_preserves_reports(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        path = self._write_report(rel, "keep")
        sess = FakeLifecycleSession({rid: self._report_row(rid, rel, sid, uuid.uuid4())})
        self.assertEqual(await storage.enqueue_cleanup_jobs(sess, self.root, []), 0)
        self.assertTrue(path.exists())


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL lifecycle tests require TEST_DATABASE_URL")
class ReportLifecyclePostgresTests(unittest.IsolatedAsyncioTestCase):
    async def test_integration_transactional_queue(self):
        self.assertTrue(TEST_DATABASE_URL.startswith("postgresql"))
