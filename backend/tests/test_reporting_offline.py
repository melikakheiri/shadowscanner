"""Run from backend with aiosqlite installed. Uses only an in-memory database."""
import csv
import io
import json
import unittest
import uuid
from importlib.util import find_spec

import httpx
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from api.routes import triage, reports as report_api
from core import reports
from models.schemas import Evidence, Finding, Scan
from models.triage import FindingTriage


class OutputTests(unittest.TestCase):
    def test_assistant_engine(self):
        from api.routes.assistant import AssistantReply
        reply = AssistantReply(intent="unknown", text="test")
        self.assertEqual(reply.engine, "rule-based")
        payload = dict(intent="unknown", text="test", engine="ollama (local) + rule-based")
        self.assertEqual(AssistantReply.model_validate(payload).model_dump()["engine"], payload["engine"])

    def test_redaction(self):
        marker = "sensitive_value_3827"
        raw = "Set-Cookie: id=" + marker
        evidence = Evidence(raw_data=raw, extra_data={"token": marker})
        self.assertNotIn(marker, str(evidence.extra_data) + evidence.raw_data)
        self.assertNotIn(marker, Finding(description=raw).description)
        scan = {"id": "test", "config": {"password": marker}}
        findings = [dict(title="fixture", description=raw, severity="low", category="test",
                         location="example.py:1", cwe_id="CWE-0", evidence_summary=raw)]
        for output in (reports.render_json(scan, findings), reports.render_csv(findings),
                       reports.render_html(scan, findings), json.dumps(reports.render_sarif(scan, findings))):
            self.assertNotIn(marker, output)
        self.assertEqual(scan["config"]["password"], marker)


@unittest.skipUnless(find_spec("aiosqlite"), "Requires aiosqlite")
class ReportingAPI(unittest.IsolatedAsyncioTestCase):
    async def test_report_evidence_join(self):
        from sqlalchemy import JSON
        from sqlalchemy.dialects.postgresql import JSONB
        from sqlalchemy.ext.compiler import compiles, deregister

        @compiles(JSONB, "sqlite")
        def json_type(element, compiler, **kwargs):
            return compiler.process(JSON(), **kwargs)

        self.addCleanup(deregister, JSONB)

        db = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(db.dispose)
        sid, fid = uuid.uuid4(), uuid.uuid4()
        async with db.begin() as conn:
            for model in (Scan, Finding, FindingTriage, Evidence):
                await conn.run_sync(model.__table__.create)
            await conn.execute(Scan.__table__.insert(), dict(id=sid, target_id=uuid.uuid4(), status="partial"))
            await conn.execute(Finding.__table__.insert(), dict(id=fid, scan_id=sid, title="fixture",
                               description="fixture", severity="low", category="demo", confidence="high"))
            await conn.execute(FindingTriage.__table__.insert(), dict(finding_id=fid, validation="rejected"))
            for title in ("first", "second"):
                await conn.execute(Evidence.__table__.insert(), dict(finding_id=fid, type="demo", title=title))
        async with AsyncSession(db) as session:
            scan, findings = await report_api._collect(session, sid)
            self.assertEqual(len(findings), 1)
            self.assertEqual(len(findings[0]["evidences"]), 2)
            self.assertEqual(findings[0]["validation"], "rejected")
            self.assertEqual(scan["status"], "partial")

    async def test_stats_pages_and_export(self):
        db = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(db.dispose)
        async with db.begin() as conn:
            for model in (Finding, FindingTriage):
                await conn.run_sync(model.__table__.create)
            sid = uuid.uuid4()
            ids = [uuid.uuid4() for _ in range(3000)]
            await conn.execute(Finding.__table__.insert(), [
                dict(id=fid, scan_id=sid, title="=fixture" if i == 0 else f"Item {i}",
                     severity="critical" if i < 10 else "low", confidence="high",
                     category="demo", description="demo")
                for i, fid in enumerate(ids)])
            await conn.execute(FindingTriage.__table__.insert(), [
                dict(finding_id=fid, status="resolved", validation="validated")
                for fid in ids[:75]])
        app = FastAPI()
        app.include_router(triage.router)
        async with AsyncSession(db) as session:
            app.dependency_overrides[triage.get_session] = lambda: session
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="http://offline.invalid") as client:
                stats = (await client.get("/stats")).raise_for_status().json()
                self.assertEqual(stats["counts"]["open_findings"], 2925)
                self.assertEqual(stats["counts"]["validated_findings"], 75)
                self.assertEqual([x["severity"] for x in stats["top_findings"]], ["critical"] * 5)
                page = (await client.get("/?page=2")).raise_for_status().json()
                self.assertEqual(len(page["items"]), 50)
                self.assertEqual(page["counts"], stats["counts"])
                # Emulate request teardown before the CSV iterator is consumed.
                await session.close()
                for query, n in [("", 3000), ("?validation=validated", 75), ("?severity=critical", 10)]:
                    response = (await client.get("/export.csv" + query)).raise_for_status()
                    self.assertFalse(session.in_transaction(), "CSV reused the closed request session")
                    rows = list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))
                    self.assertEqual(len(rows), n)
                    self.assertEqual(len({r["finding_id"] for r in rows}), n)
                    self.assertTrue(all(r["created_at"] for r in rows))
                    self.assertIn("'=fixture", {r["title"] for r in rows})
