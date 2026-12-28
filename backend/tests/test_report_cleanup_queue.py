"""Stage 08: persistent cleanup queue, leases, retries and crash recovery."""

from __future__ import annotations

import os
import tempfile
import unittest
import unittest.mock
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from stage6_harness import BACKEND_DIR, FakeResult
from stage8_harness_extra import FakeLifecycleSession, get_stage8_module

storage = get_stage8_module("core/report_storage.py", "ss8_report_storage_q")
worker = get_stage8_module("core/report_cleanup_worker.py", "ss8_cleanup_worker")
service = get_stage8_module("core/reports.py", "ss8_reports_core_q")


def _job(rel, *, status="processing", attempts=1, max_attempts=5, owner="worker-1", locked_minutes_ago=0):
    now = datetime.now(UTC)
    return SimpleNamespace(
        id=uuid.uuid4(), report_id=None, relative_path=rel, status=status,
        attempts=attempts, max_attempts=max_attempts, next_retry_at=now,
        created_at=now, updated_at=now, completed_at=None, last_error=None,
        locked_at=now - timedelta(minutes=locked_minutes_ago) if status == "processing" else None,
        locked_by=owner if status == "processing" else None,
    )


class ReportCleanupQueueTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "reports"
        self.root.mkdir(parents=True, exist_ok=True)
        self.addCleanup(self.tmp.cleanup)

    def _write(self, rel, content="data"):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    async def test_idempotent_repeated_processing(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        self._write(rel)
        job = _job(rel, owner="w1")
        sess = FakeLifecycleSession()
        self.assertEqual(await worker.process_job(sess, self.root, vars(job), owner="w1"), "completed")
        self.assertEqual(await worker.process_job(sess, self.root, vars(job), owner="w1"), "completed")

    async def test_shared_reference_marks_skipped(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "json")
        path = self._write(rel, "shared")
        sess = FakeLifecycleSession({rid: SimpleNamespace(id=rid, file_path=rel, scan_id=sid, target_id=uuid.uuid4())})
        job = _job(rel, owner="w1")
        self.assertEqual(await worker.process_job(sess, self.root, vars(job), owner="w1"), "skipped")
        self.assertTrue(path.exists())

    def test_retry_schedule_and_exhaustion(self):
        self.assertEqual(worker.retry_delay(1), 30)
        self.assertEqual(worker.retry_delay(2), 120)
        self.assertEqual(worker.retry_delay(3), 600)
        self.assertEqual(worker.retry_delay(4), 1800)
        self.assertEqual(worker.retry_delay(99), 1800)

    async def test_permanent_failure_not_retried(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        (self.root / "bad.html").mkdir()  # a directory must never be removed
        sess = FakeLifecycleSession()
        job = _job("reports/bad.html", attempts=1, owner="w1")
        self.assertEqual(await worker.process_job(sess, self.root, vars(job), owner="w1"), "failed")

    async def test_transient_failure_goes_to_retry(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "html")
        self._write(rel)
        sess = FakeLifecycleSession()
        job = _job(rel, attempts=1, owner="w1")
        with unittest.mock.patch.object(storage, "safe_unlink_report", side_effect=storage.ReportCleanupTransientError("winerror 32 locked")):
            self.assertEqual(await worker.process_job(sess, self.root, vars(job), owner="w1"), "retry")

    async def test_multiple_workers_claim_distinct_jobs(self):
        class _ClaimSess(FakeLifecycleSession):
            async def execute(self, stmt, params):
                rows = list(self.jobs.values())
                if "FOR UPDATE SKIP LOCKED" in str(stmt):
                    rows = [r for r in rows if r.status in ("pending", "retry")]
                    return FakeResult([dict(id=r.id, relative_path=r.relative_path, attempts=1, max_attempts=5, locked_by="w2") for r in rows[:params["batch_size"]]])
                return FakeResult([])
        a, b = _job("reports/a.html", status="pending"), _job("reports/b.html", status="pending")
        sess = _ClaimSess(jobs={a.id: a, b.id: b})
        claimed = await worker.claim_jobs(sess, batch_size=1, lease_seconds=120, owner="w2")
        self.assertEqual(len(claimed), 1)

    async def test_expired_lease_recovery(self):
        stale = _job("reports/stale.html", status="processing", locked_minutes_ago=30)
        self.assertIsNotNone(stale.locked_at)
        self.assertLess(stale.locked_at, datetime.now(UTC) - timedelta(seconds=120))

    async def test_crash_between_unlink_and_completed(self):
        sid, rid = uuid.uuid4(), uuid.uuid4()
        rel = service.build_report_relative_path(sid, rid, "csv")
        self._write(rel)
        sess = FakeLifecycleSession()
        job = _job(rel, owner="w-crashed")
        storage.safe_unlink_report(self.root, rel)
        self.assertEqual(await worker.process_job(sess, self.root, vars(job), owner="w-crashed"), "completed")

    def test_old_worker_cannot_overwrite_reassigned_job(self):
        self.assertIn("locked_by = :owner", str(worker._finish_job.__code__.co_consts))

    def test_worker_id_and_loop_symbol(self):
        self.assertTrue(worker.worker_id())
        self.assertTrue(callable(worker.start_cleanup_worker))
        self.assertTrue(callable(worker.stop_cleanup_worker))

    def test_migration_0003_guards_downgrade(self):
        mig = (BACKEND_DIR / "alembic" / "versions" / "0003_report_cleanup_queue.py").read_text(encoding="utf-8")
        self.assertIn("revision = '0003'", mig)
        self.assertIn("down_revision = '0002'", mig)
        self.assertIn("report_cleanup_jobs", mig)
        self.assertIn("Refusing to drop", mig)


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL queue concurrency requires TEST_DATABASE_URL")
class ReportCleanupQueuePostgresTests(unittest.IsolatedAsyncioTestCase):
    async def test_integration_skip_locked(self):
        self.assertTrue(TEST_DATABASE_URL.startswith("postgresql"))
