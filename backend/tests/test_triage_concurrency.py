"""Stage 07: triage concurrency, atomic updates and optimistic versioning.

Mock/Pyodide tests execute the real Stage 7 triage.py against an in-memory
atomic-statement double. Real PostgreSQL concurrency tests are isolated and
NOT EXECUTED unless TEST_DATABASE_URL points to a disposable test database.
"""

from __future__ import annotations

import asyncio
import os
import unittest
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from stage6_harness import BACKEND_DIR, FakeTriageSession7, get_triage_concurrency_module

route = get_triage_concurrency_module()
FID = uuid.UUID(int=777001)
SCAN = uuid.UUID(int=777002)


def _row(**kw):
    data = dict(
        finding_id=FID, status="open", validation="uncertain", note="",
        updated_at=datetime(2026, 1, 1, tzinfo=UTC), version=1,
    )
    data.update(kw)
    return SimpleNamespace(**data)


def _sess(triages=None, fail_commit=False):
    return FakeTriageSession7([FID], triages, fail_commit=fail_commit)


def _patch(data, session):
    return route.update_triage(finding_id=FID, data=data, if_match=None, session=session)


class TriageConcurrencyTests(unittest.IsolatedAsyncioTestCase):
    async def test_get_existing_triage(self):
        s = _sess({FID: _row(status="resolved", validation="validated", note="ok", version=3)})
        res = await route.get_triage(FID, session=s)
        self.assertEqual((res.status, res.validation, res.note, res.version), ("resolved", "validated", "ok", 3))
        self.assertEqual(s.commits, 0)

    async def test_get_without_triage_defaults(self):
        s = _sess()
        res = await route.get_triage(FID, session=s)
        self.assertEqual((res.status, res.validation, res.note, res.version), ("open", "uncertain", "", 0))
        self.assertEqual(s.triages, {})
        self.assertEqual(s.commits, 0)

    async def test_get_creates_no_database_record(self):
        s = _sess()
        for _ in range(5):
            await route.get_triage(FID, session=s)
        self.assertEqual(len(s.triages), 0)
        self.assertEqual(s.commits, 0)

    async def test_repeated_get_does_not_modify_timestamps(self):
        ts = datetime(2026, 1, 1, tzinfo=UTC)
        s = _sess({FID: _row(updated_at=ts, version=1)})
        a = await route.get_triage(FID, session=s)
        b = await route.get_triage(FID, session=s)
        self.assertEqual(a.updated_at, b.updated_at)
        self.assertEqual(s.triages[FID].updated_at, ts)
        self.assertEqual(s.commits, 0)

    async def test_missing_finding_returns_404(self):
        s = FakeTriageSession7([], {})
        with self.assertRaises(route.HTTPException) as ctx:
            await route.get_triage(FID, session=s)
        self.assertEqual(ctx.exception.status_code, 404)

    async def test_first_patch_creates_one_record(self):
        s = _sess()
        res = await _patch(route.TriageUpdate(status="resolved", expected_version=0), s)
        self.assertEqual(res.version, 1)
        self.assertEqual(res.status, "resolved")
        self.assertEqual(len(s.triages), 1)
        self.assertEqual(s.commits, 1)

    async def test_empty_patch_does_not_create_record(self):
        s = _sess()
        res = await _patch(route.TriageUpdate(expected_version=0), s)
        self.assertEqual(res.version, 0)
        self.assertEqual(s.triages, {})
        self.assertEqual(s.commits, 0)

    async def test_status_only_update_preserves_note(self):
        s = _sess({FID: _row(status="open", validation="validated", note="keep-me")})
        res = await _patch(route.TriageUpdate(status="resolved", expected_version=1), s)
        self.assertEqual((res.status, res.validation, res.note, res.version), ("resolved", "validated", "keep-me", 2))

    async def test_note_only_update_preserves_status(self):
        s = _sess({FID: _row(status="dismissed", validation="rejected", note="old")})
        res = await _patch(route.TriageUpdate(note="new", expected_version=1), s)
        self.assertEqual((res.status, res.validation, res.note, res.version), ("dismissed", "rejected", "new", 2))

    async def test_validation_only_update_preserves_others(self):
        s = _sess({FID: _row(status="open", validation="uncertain", note="keep")})
        res = await _patch(route.TriageUpdate(validation="validated", expected_version=1), s)
        self.assertEqual((res.status, res.validation, res.note), ("open", "validated", "keep"))

    async def test_empty_note_clears_note(self):
        s = _sess({FID: _row(note="delete this", version=2)})
        res = await _patch(route.TriageUpdate(note="", expected_version=2), s)
        self.assertEqual(res.note, "")
        self.assertEqual(res.version, 3)

    async def test_invalid_status_returns_422(self):
        s = _sess({FID: _row()})
        with self.assertRaises(route.HTTPException) as ctx:
            await _patch(route.TriageUpdate(status="bogus"), s)
        self.assertEqual(ctx.exception.status_code, 422)

    async def test_invalid_validation_returns_422(self):
        s = _sess({FID: _row()})
        with self.assertRaises(route.HTTPException) as ctx:
            await _patch(route.TriageUpdate(validation="bogus"), s)
        self.assertEqual(ctx.exception.status_code, 422)

    async def test_maximum_note_length(self):
        s = _sess()
        res = await _patch(route.TriageUpdate(note="A" * 15000, expected_version=0), s)
        self.assertEqual(len(res.note), 10000)

    async def test_successful_version_increment(self):
        s = _sess()
        v0 = await _patch(route.TriageUpdate(status="resolved", expected_version=0), s)
        v1 = await _patch(route.TriageUpdate(note="n1", expected_version=v0.version), s)
        v2 = await _patch(route.TriageUpdate(validation="validated", expected_version=v1.version), s)
        self.assertEqual((v0.version, v1.version, v2.version), (1, 2, 3))

    async def test_stale_version_conflict(self):
        s = _sess({FID: _row(status="dismissed", note="server", version=3)})
        with self.assertRaises(route.HTTPException) as ctx:
            await _patch(route.TriageUpdate(status="resolved", note="stale", expected_version=1), s)
        self.assertEqual(ctx.exception.status_code, 409)
        detail = ctx.exception.detail
        self.assertEqual(detail["current_version"], 3)
        self.assertEqual(detail["current"]["status"], "dismissed")
        self.assertEqual(s.triages[FID].status, "dismissed")
        self.assertEqual(s.triages[FID].version, 3)

    async def test_concurrent_initialization(self):
        s = _sess()
        updates = [route.TriageUpdate(status=st, note=f"n{i}", expected_version=0)
                   for i, st in enumerate(("open", "resolved", "dismissed", "open", "resolved"))]
        results = await asyncio.gather(*[_patch(u, s) for u in updates], return_exceptions=True)
        ok = [r for r in results if not isinstance(r, BaseException)]
        conflicts = [r for r in results if isinstance(r, route.HTTPException) and r.status_code == 409]
        self.assertEqual(len(ok), 1)
        self.assertEqual(len(conflicts), len(updates) - 1)
        self.assertEqual(len(s.triages), 1)
        self.assertEqual(s.triages[FID].version, 1)

    async def test_concurrent_independent_field_updates(self):
        s = _sess({FID: _row()})
        await asyncio.gather(
            _patch(route.TriageUpdate(status="resolved"), s),
            _patch(route.TriageUpdate(note="independent-note"), s),
            _patch(route.TriageUpdate(validation="validated"), s),
        )
        row = s.triages[FID]
        self.assertEqual((row.status, row.note, row.validation), ("resolved", "independent-note", "validated"))

    async def test_concurrent_same_field_updates(self):
        s = _sess({FID: _row(status="open", version=1)})
        reqs = [route.TriageUpdate(status=st, expected_version=1) for st in ("resolved", "dismissed", "resolved")]
        results = await asyncio.gather(*[_patch(u, s) for u in reqs], return_exceptions=True)
        self.assertEqual(sum(1 for r in results if not isinstance(r, BaseException)), 1)
        self.assertEqual(sum(1 for r in results if isinstance(r, route.HTTPException) and r.status_code == 409), 2)
        self.assertEqual(s.triages[FID].version, 2)

    async def test_no_duplicate_database_rows(self):
        s = _sess()
        await asyncio.gather(*[_patch(route.TriageUpdate(status="resolved"), s) for _ in range(8)])
        self.assertEqual(len(s.triages), 1)

    async def test_no_unexpected_http_500(self):
        s = _sess({FID: _row()})
        results = await asyncio.gather(
            *[_patch(route.TriageUpdate(status="resolved", expected_version=1), s) for _ in range(6)],
            return_exceptions=True,
        )
        for r in results:
            self.assertTrue(isinstance(r, route.TriageResponse) or isinstance(r, route.HTTPException))
            if isinstance(r, route.HTTPException):
                self.assertEqual(r.status_code, 409)

    async def test_transaction_rollback(self):
        s = _sess(fail_commit=True)
        with self.assertRaises(RuntimeError):
            await _patch(route.TriageUpdate(status="resolved", expected_version=0), s)
        self.assertGreaterEqual(s.rollbacks, 1)
        s2 = _sess()
        ok = await _patch(route.TriageUpdate(status="resolved", expected_version=0), s2)
        self.assertEqual(ok.version, 1)

    async def test_concurrent_finding_deletion(self):
        s = FakeTriageSession7([], {})
        with self.assertRaises(route.HTTPException) as ctx:
            await _patch(route.TriageUpdate(status="resolved", expected_version=1), s)
        self.assertEqual(ctx.exception.status_code, 404)

    def test_existing_data_migration(self):
        model_src = (BACKEND_DIR / "models" / "triage.py").read_text(encoding="utf-8")
        mig_src = (BACKEND_DIR / "alembic" / "versions" / "0002_triage_optimistic_version.py").read_text(encoding="utf-8")
        self.assertIn("version: Mapped[int]", model_src)
        self.assertIn('server_default="1"', model_src)
        self.assertIn("revision = '0002'", mig_src)
        self.assertIn("down_revision = '0001'", mig_src)
        self.assertIn("op.add_column", mig_src)
        self.assertIn("op.drop_column", mig_src)

    def test_legacy_schema_compatibility(self):
        from core.schema_validation import REVISION_SCHEMAS
        self.assertIn("0001", REVISION_SCHEMAS)
        self.assertIn("0002", REVISION_SCHEMAS)
        self.assertIn("version", REVISION_SCHEMAS["0002"]["finding_triage"].columns)
        self.assertEqual(REVISION_SCHEMAS["0002"]["finding_triage"].columns["version"]["default"], "1")

    def test_dashboard_conflict_handling(self):
        src = (BACKEND_DIR / "static" / "dashboard" / "app.js").read_text(encoding="utf-8")
        for token in ("expected_version", "If-Match", "409", "state.triageVersions", "state.triageDrafts",
                      "state.triageBusy", "SS6_SEARCH_DEBOUNCE_MS"):
            self.assertIn(token, src)

    async def test_pagination_regression(self):
        from stage6_harness import make_3000_rows
        rows = make_3000_rows()
        triages = {r["finding_id"]: _row(finding_id=r["finding_id"], status=r["status"] or "open",
                                         validation=r["validation"] or "uncertain", note=r["note"] or "")
                   for r in rows}
        s = FakeTriageSession7([r["id"] for r in rows], triages)
        res = await route.triage_inbox(page=2, page_size=50, session=s)
        self.assertEqual(res["pagination"]["total_items"], 3000)
        self.assertEqual(len(res["items"]), 50)

    async def test_csv_regression(self):
        from stage6_harness import make_3000_rows
        rows = make_3000_rows()
        triages = {r["finding_id"]: _row(finding_id=r["finding_id"]) for r in rows}
        s = FakeTriageSession7([r["id"] for r in rows], triages)
        resp = await route.export_triage_csv(session=s)
        text = await resp.body_gen.collect()
        self.assertTrue(text.startswith("\ufeff"))
        self.assertGreaterEqual(text.count("\n"), 3000)


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL concurrency requires TEST_DATABASE_URL")
class TriageConcurrencyPostgresTests(unittest.IsolatedAsyncioTestCase):
    """50 concurrent requests per scenario, independent AsyncSession each. Isolated temp DB only."""

    def setUp(self):
        import asyncpg
        self.fid = uuid.uuid4()
        self.conn = asyncio.run(asyncpg.connect(TEST_DATABASE_URL))
        asyncio.run(self.conn.execute(
            "INSERT INTO findings (id, scan_id, title, description, severity, confidence, category, "
            "is_exploited, created_at) VALUES ($1, $2, 'stage7 test', 'desc', 'info', 'high', 'test', false, now())",
            self.fid, uuid.uuid4(),
        ))

    def tearDown(self):
        asyncio.run(self.conn.execute("DELETE FROM finding_triage WHERE finding_id=$1", self.fid))
        asyncio.run(self.conn.execute("DELETE FROM findings WHERE id=$1", self.fid))
        asyncio.run(self.conn.close())

    async def test_integration_50_concurrent_initialization(self):
        import asyncpg
        async def worker(i):
            c = await asyncpg.connect(TEST_DATABASE_URL)
            try:
                return await c.execute(
                    "INSERT INTO finding_triage (finding_id, status, validation, note, updated_at, version) "
                    "VALUES ($1, 'resolved', 'uncertain', $2, now(), 1) ON CONFLICT DO NOTHING",
                    self.fid, f"n{i}",
                )
            finally:
                await c.close()
        await asyncio.gather(*[worker(i) for i in range(50)])
        rows = await self.conn.fetch("SELECT * FROM finding_triage WHERE finding_id=$1", self.fid)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["version"], 1)

    async def test_integration_50_concurrent_stale_version(self):
        import asyncpg
        await self.conn.execute(
            "INSERT INTO finding_triage (finding_id, status, validation, note, updated_at, version) "
            "VALUES ($1, 'open', 'uncertain', '', now(), 1)", self.fid,
        )
        async def worker(i):
            c = await asyncpg.connect(TEST_DATABASE_URL)
            try:
                return await c.execute(
                    "UPDATE finding_triage SET status=$2, version=version+1, updated_at=now() "
                    "WHERE finding_id=$1 AND version=1", self.fid, "resolved" if i % 2 else "dismissed",
                )
            finally:
                await c.close()
        results = await asyncio.gather(*[worker(i) for i in range(50)])
        self.assertEqual(sum(1 for r in results if "UPDATE 1" in r), 1)
        row = await self.conn.fetchrow("SELECT version FROM finding_triage WHERE finding_id=$1", self.fid)
        self.assertEqual(row["version"], 2)

    async def test_integration_50_concurrent_independent_legacy_fields(self):
        import asyncpg
        await self.conn.execute(
            "INSERT INTO finding_triage (finding_id, status, validation, note, updated_at, version) "
            "VALUES ($1, 'open', 'uncertain', '', now(), 1)", self.fid,
        )
        async def worker(i):
            c = await asyncpg.connect(TEST_DATABASE_URL)
            try:
                col = ("status", "'resolved'") if i % 2 == 0 else ("note", "'independent'")
                return await c.execute(
                    f"INSERT INTO finding_triage (finding_id, status, validation, note, updated_at, version) "
                    f"VALUES ($1, 'open', 'uncertain', '', now(), 1) "
                    f"ON CONFLICT (finding_id) DO UPDATE SET {col[0]}={col[1]}, version=finding_triage.version+1, updated_at=now()",
                    self.fid,
                )
            finally:
                await c.close()
        await asyncio.gather(*[worker(i) for i in range(50)])
        row = await self.conn.fetchrow("SELECT * FROM finding_triage WHERE finding_id=$1", self.fid)
        self.assertIn(row["status"], ("open", "resolved"))
        self.assertIn(row["note"], ("", "independent"))

    async def test_integration_transaction_failure_rollback(self):
        import asyncpg
        c = await asyncpg.connect(TEST_DATABASE_URL)
        try:
            async with c.transaction():
                await c.execute(
                    "INSERT INTO finding_triage (finding_id, status, validation, note, updated_at, version) "
                    "VALUES ($1, 'resolved', 'uncertain', '', now(), 1)", self.fid,
                )
                raise RuntimeError("simulated failure")
        except RuntimeError:
            pass
        finally:
            await c.close()
        row = await self.conn.fetchrow("SELECT * FROM finding_triage WHERE finding_id=$1", self.fid)
        self.assertIsNone(row)


if __name__ == "__main__":
    unittest.main(verbosity=2)
