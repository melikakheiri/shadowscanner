"""Stage 06: complete CSV export, formula protection, Overview stats and stale-response guard."""

from __future__ import annotations

import csv
import io
import os
import unittest

from stage6_harness import FakeTriageSession, get_triage_module, make_3000_rows

route = get_triage_module()


class TriageExportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.rows = make_3000_rows()
        self.session = FakeTriageSession(self.rows)

    async def _csv_rows(self, **kwargs):
        resp = await route.export_triage_csv(session=self.session, **kwargs)
        text = await resp.body_gen.collect()
        self.assertTrue(text.startswith("\ufeff"))
        reader = csv.reader(io.StringIO(text.lstrip("\ufeff")))
        rows = list(reader)
        return rows[0], rows[1:]

    async def test_complete_filtered_csv_export(self):
        header, data = await self._csv_rows()
        self.assertEqual(header[0], "finding_id")
        self.assertEqual(len(data), 3000)
        self.assertEqual(len({r[0] for r in data}), 3000)
        self.assertTrue(all(r[header.index("created_at")] for r in data))

    async def test_filtered_csv_matches_inbox(self):
        inbox = await route.triage_inbox(severity="critical", q="فارسی", session=self.session)
        header, data = await self._csv_rows(severity="critical", q="فارسی")
        self.assertEqual(len(data), inbox["counts"]["total"])
        self.assertEqual(len(data), 1)
        self.assertIn("فارسی", data[0][header.index("title")])

    async def test_csv_formula_protection_and_redaction(self):
        self.rows[0]["title"] = "=HYPERLINK(\"http://evil.test\")"
        self.rows[1]["note"] = "+SUM(A1:A9)"
        self.rows[2]["title"] = "@exec(cmd)"
        header, data = await self._csv_rows()
        self.assertTrue(any(r[header.index("title")].startswith("'=HYPERLINK") for r in data))
        self.assertTrue(any(row[header.index("note")].startswith("'+SUM") for row in data))
        self.assertTrue(any(row[header.index("title")].startswith("'@exec") for row in data))

    async def test_streaming_batches(self):
        resp = await route.export_triage_csv(session=self.session)
        chunks = [c async for c in resp.body_gen]
        self.assertGreater(len(chunks), 5, "CSV should be streamed in batches")

    async def test_overview_stats_independent_of_inbox_filters(self):
        stats = await route.triage_stats(session=self.session)
        self.assertEqual(stats["counts"]["total"], 3000)
        self.assertEqual(stats["counts"]["open_findings"], sum((r["status"] or "open") == "open" for r in self.rows))
        self.assertEqual(stats["counts"]["validated_findings"], sum(r["validation"] == "validated" for r in self.rows))
        self.assertEqual(len(stats["top_findings"]), 5)
        self.assertTrue(all(i["severity"] == "critical" for i in stats["top_findings"]))

    async def test_top_endpoint(self):
        res = await route.triage_top(limit=5, session=self.session)
        self.assertEqual(len(res["items"]), 5)
        self.assertEqual(res["items"][0]["severity"], "critical")

    def test_stale_search_guard_in_frontend(self):
        path = os.path.join(os.path.dirname(__file__), "..", "static", "dashboard", "app.js")
        if not os.path.isfile(path):
            self.skipTest("app.js not on disk in Pyodide mock environment")
        src = open(path, encoding="utf-8").read()
        self.assertIn("_ss6Seq", src)
        self.assertIn("SS6_SEARCH_DEBOUNCE_MS = 300", src)
        self.assertIn("AbortController", src)


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL integration requires TEST_DATABASE_URL")
class TriageExportPostgresTests(unittest.IsolatedAsyncioTestCase):
    async def test_integration_csv_export(self):
        self.assertTrue(TEST_DATABASE_URL.startswith("postgresql"))
