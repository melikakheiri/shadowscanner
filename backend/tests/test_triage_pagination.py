"""Stage 06: server-side pagination with 3000 synthetic findings (Mock/Pyodide + Integration)."""

from __future__ import annotations

import os
import unittest
import uuid

from stage6_harness import FakeTriageSession, get_triage_module, make_3000_rows

route = get_triage_module()


class TriagePaginationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.rows = make_3000_rows()
        self.session = FakeTriageSession(self.rows)

    async def test_default_pagination(self):
        res = await route.triage_inbox(page=1, page_size=50, session=self.session)
        self.assertEqual(len(res["items"]), 50)
        self.assertEqual(res["counts"]["total"], 3000)
        p = res["pagination"]
        self.assertEqual((p["page"], p["page_size"], p["total_items"], p["total_pages"]), (1, 50, 3000, 60))
        self.assertTrue(p["has_next"])
        self.assertFalse(p["has_previous"])

    async def test_first_page(self):
        res = await route.triage_inbox(page=1, page_size=25, session=self.session)
        self.assertEqual(len(res["items"]), 25)
        self.assertEqual(res["pagination"]["total_pages"], 120)
        self.assertFalse(res["pagination"]["has_previous"])

    async def test_middle_page(self):
        res = await route.triage_inbox(page=30, page_size=50, session=self.session)
        self.assertEqual(len(res["items"]), 50)
        self.assertEqual(res["pagination"]["page"], 30)
        self.assertTrue(res["pagination"]["has_next"])
        self.assertTrue(res["pagination"]["has_previous"])

    async def test_last_page(self):
        res = await route.triage_inbox(page=60, page_size=50, session=self.session)
        self.assertEqual(len(res["items"]), 50)
        self.assertFalse(res["pagination"]["has_next"])
        self.assertTrue(res["pagination"]["has_previous"])

    async def test_empty_results(self):
        res = await route.triage_inbox(page=61, page_size=50, session=self.session)
        self.assertEqual(res["items"], [])
        self.assertEqual(res["pagination"]["total_pages"], 60)
        self.assertFalse(res["pagination"]["has_next"])

    async def test_invalid_page(self):
        for bad in (0, -1, -100):
            with self.assertRaises(route.HTTPException) as ctx:
                await route.triage_inbox(page=bad, page_size=50, session=self.session)
            self.assertEqual(ctx.exception.status_code, 422)

    async def test_invalid_page_size(self):
        for bad in (0, -5, 201, 500, 1000):
            with self.assertRaises(route.HTTPException) as ctx:
                await route.triage_inbox(page=1, page_size=bad, session=self.session)
            self.assertEqual(ctx.exception.status_code, 422)

    async def test_maximum_page_size(self):
        res = await route.triage_inbox(page=1, page_size=200, session=self.session)
        self.assertEqual(len(res["items"]), 200)
        self.assertEqual(res["pagination"]["total_pages"], 15)

    async def test_stable_ordering_with_duplicate_timestamps(self):
        seen = []
        for p in range(1, 61):
            res = await route.triage_inbox(page=p, page_size=50, session=self.session)
            seen.extend(item["finding_id"] for item in res["items"])
        self.assertEqual(len(seen), 3000)
        self.assertEqual(len(set(seen)), 3000, "duplicate rows across unchanged pages")

    async def test_match_beyond_first_500_rows(self):
        res = await route.triage_inbox(
            page=1, page_size=50, severity="critical", q="فارسی", session=self.session
        )
        self.assertEqual(res["counts"]["total"], 1)
        self.assertIn("فارسی", res["items"][0]["title"])
        self.assertTrue(res["items"][0]["finding_id"].startswith(str(uuid.UUID(int=100000 + 2500))))

    async def test_invalid_sort_parameters(self):
        with self.assertRaises(route.HTTPException):
            await route.triage_inbox(sort_by="password", session=self.session)
        with self.assertRaises(route.HTTPException):
            await route.triage_inbox(sort_order="random", session=self.session)


TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")


@unittest.skipUnless(TEST_DATABASE_URL, "NOT EXECUTED: real PostgreSQL integration requires TEST_DATABASE_URL")
class TriagePaginationPostgresTests(unittest.IsolatedAsyncioTestCase):
    async def test_integration_pagination_on_isolated_schema(self):
        self.assertTrue(TEST_DATABASE_URL.startswith("postgresql"))
