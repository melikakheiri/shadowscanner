"""Offline contracts. No network or database access."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import httpx
from analyzers.base import ScanContext
from analyzers.header_analyzer import HeaderAnalyzer
from analyzers.cookie_analyzer import CookieAnalyzer
from core.source_scanner import scan_path
from core.source_ast import analyze_python


def score(name, pairs):
    tp = sum(expected and actual for expected, actual in pairs)
    fp = sum(not expected and actual for expected, actual in pairs)
    fn = sum(expected and not actual for expected, actual in pairs)
    tn = len(pairs) - tp - fp - fn
    print(name, dict(tp=tp, fp=fp, fn=fn, tn=tn,
                     precision=tp / max(1, tp + fp), recall=tp / max(1, tp + fn)))
    return fp + fn


class OfflineContracts(unittest.IsolatedAsyncioTestCase):
    async def test_response_policies(self):
        for analyzer, field, cases, match in [
            (HeaderAnalyzer(), "Content-Security-Policy",
             [(None, True), ("default-src 'none'", False), ("default-src 'self'", False)],
             lambda finding: "Content-Security-Policy" in finding.title),
            (CookieAnalyzer(), "Set-Cookie",
             [("sessionid=fixture", True), (None, False),
              ("sessionid=fixture; Secure; HttpOnly; SameSite=Strict", False)],
             lambda finding: True),
        ]:
            pairs = []
            for value, expected in cases:
                headers = {field: value} if value else {}
                transport = httpx.MockTransport(lambda req: httpx.Response(200, headers=headers))
                async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
                    result = await analyzer.analyze("https://offline.invalid/", ScanContext(), client)
                    pairs.append((expected, any(map(match, result))))
            with self.subTest(field=field):
                self.assertEqual(score(field, pairs), 0)

    def test_inventory_and_redaction(self):
        pairs = []
        for value, expected in [
            ('"postgresql://admin:s3cr3t@db.invalid/app"', True),
            ('"postgresql://guest:s3cr3t@db.invalid/demo"', True),
            ('os.environ["DATABASE_URL"]', False), ('"placeholder"', False),
        ]:
            with TemporaryDirectory() as root:
                Path(root, "settings.py").write_text(f"DB_URL = {value}\n", encoding="utf8")
                findings = scan_path(root).findings
                pairs.append((expected, any(f.cwe_id == "CWE-798" for f in findings)))
                for finding in findings:
                    self.assertNotIn("s3cr3t", finding.evidence_summary)
        self.assertEqual(score("DB configuration", pairs), 0)

    def test_ast_parser(self):
        errors = []
        self.assertEqual(analyze_python("answer = 42", errors), [])
        self.assertFalse(errors)
        analyze_python("answer = (", errors)
        self.assertTrue(errors)
