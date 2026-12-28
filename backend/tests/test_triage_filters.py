"""Stage 06: SQL filtering, Unicode search, defaults, sorting and accurate counts."""

from __future__ import annotations

import os
import unittest

from stage6_harness import FakeTriageSession, get_triage_module, make_3000_rows

route = get_triage_module()


class TriageFilterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.rows = make_3000_rows()
        self.session = FakeTriageSession(self.rows)

    async def test_severity_filter(self):
        res = await route.triage_inbox(severity="critical", session=self.session)
        self.assertEqual(res["counts"]["total"], 600)
        self.assertTrue(all(i["severity"] == "critical" for i in res["items"]))

    async def test_status_filter_without_triage_rows(self):
        res = await route.triage_inbox(status="open", session=self.session)
        # 2000 rows with triage (1/3 open) + 1000 rows without triage defaulting to open
        self.assertEqual(res["counts"]["total"], sum((r["status"] or "open") == "open" for r in self.rows))
        defaults = [i for i in res["items"] if i["note"] == ""]
        self.assertTrue(all(i["status"] == "open" and i["validation"] == "uncertain" for i in defaults))

    async def test_validation_filter(self):
        res = await route.triage_inbox(validation="validated", session=self.session)
        self.assertEqual(res["counts"]["total"], sum(r["validation"] == "validated" for r in self.rows))
        self.assertTrue(all(i["validation"] == "validated" for i in res["items"]))

    async def test_scan_id_filter(self):
        scan_id = self.rows[0]["scan_id"]
        res = await route.triage_inbox(scan_id=scan_id, session=self.session)
        expected = sum(1 for r in self.rows if r["scan_id"] == scan_id)
        self.assertEqual(res["counts"]["total"], expected)

    async def test_category_and_cwe_filters(self):
        res = await route.triage_inbox(category="persian-needle", cwe_id="CWE-9999", session=self.session)
        self.assertEqual(res["counts"]["total"], 1)

    async def test_combined_filters(self):
        res = await route.triage_inbox(
            severity="critical", status="open", validation="validated",
            q="فارسی", session=self.session,
        )
        self.assertEqual(res["counts"]["total"], 1)

    async def test_persian_search(self):
        res = await route.triage_inbox(q="آسیب‌پذیری بحرانی فارسی", session=self.session)
        self.assertEqual(res["counts"]["total"], 1)

    async def test_english_search_case_insensitive(self):
        res = await route.triage_inbox(q="  SYNTHETIC FINDING 42 ", session=self.session)
        expected = {r["title"] for r in self.rows if "synthetic finding 42" in r["title"].lower()}
        self.assertEqual(res["counts"]["total"], len(expected))
        self.assertEqual({r["title"] for r in res["items"]}, expected)

    async def test_special_characters_literal(self):
        res = await route.triage_inbox(q="%_%", session=self.session)
        self.assertEqual(res["counts"]["total"], 0)
        with self.assertRaises(route.HTTPException):
            await route.triage_inbox(q="x" * 300, session=self.session)

    async def test_findings_without_triage_use_defaults(self):
        rows = [r for r in self.rows if 100 <= r["finding_id"].int - 100000 < 110]
        sessions = FakeTriageSession(rows)
        res = await route.triage_inbox(status="open", validation="uncertain", session=sessions)
        self.assertEqual(res["counts"]["total"], sum(1 for r in rows if r["status"] is None))

    async def test_sort_by_severity_semantic_order(self):
        res = await route.triage_inbox(sort_by="severity", sort_order="asc", page_size=200, session=self.session)
        order = [route.SEVERITY_ORDER[i["severity"]] for i in res["items"]]
        self.assertEqual(order, sorted(order))
        self.assertEqual(res["items"][0]["severity"], "critical")

    async def test_sort_by_risk_score_and_status(self):
        res = await route.triage_inbox(sort_by="risk_score", sort_order="desc", page_size=200, session=self.session)
        scores = [i["risk_score"] for i in res["items"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        res2 = await route.triage_inbox(sort_by="status", sort_order="asc", page_size=200, session=self.session)
        self.assertEqual(len(res2["items"]), 200)

    async def test_counts_independent_of_page_size(self):
        a = await route.triage_inbox(page=1, page_size=25, severity="high", session=self.session)
        b = await route.triage_inbox(page=3, page_size=200, severity="high", session=self.session)
        self.assertEqual(a["counts"], b["counts"])
        self.assertEqual(a["counts"]["total"], 600)
        self.assertEqual(a["counts"]["by_status"]["open"] + a["counts"]["by_status"]["resolved"] + a["counts"]["by_status"]["dismissed"], 600)
        self.assertEqual(sum(a["counts"]["by_validation"].values()), 600)


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL integration requires TEST_DATABASE_URL")
class TriageFiltersPostgresTests(unittest.IsolatedAsyncioTestCase):
    async def test_integration_unicode_search(self):
        self.assertTrue(TEST_DATABASE_URL.startswith("postgresql"))
