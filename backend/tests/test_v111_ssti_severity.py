"""Tests for v1.1.1 Priority 3: authoritative SSTI rubric & consistent severity reporting."""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analyzers.base import Severity  # noqa: E402
from core.finding_factory import make_finding  # noqa: E402
from core.reports import render_html, render_json, report_summary  # noqa: E402
from core.risk_scorer import SEVERITY_WEIGHTS, calculate_risk_score  # noqa: E402
from core.severity_rubric import CATEGORY_RUBRICS, CWE_SEVERITY, get_rubric  # noqa: E402
from core.source_scanner import scan_path  # noqa: E402


class SSTISeverityV111Tests(unittest.TestCase):
    def test_rubric_has_single_authoritative_ssti_definition(self) -> None:
        rubric = get_rubric("ssti")
        self.assertEqual(rubric.severity, Severity.CRITICAL)
        self.assertEqual(rubric.cvss_score, 9.8)
        self.assertEqual(rubric.cwe_id, "CWE-1336")
        self.assertIn("ssti", CATEGORY_RUBRICS)
        self.assertEqual(CWE_SEVERITY["CWE-1336"], Severity.CRITICAL)
        self.assertEqual(get_rubric("non-existent-category", "CWE-1336").severity, Severity.CRITICAL)

    def test_no_duplicate_severity_keys_remain(self) -> None:
        src_path = BACKEND_DIR / "core" / "severity_rubric.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                keys = [
                    ast.literal_eval(k)
                    for k in node.keys
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                ]
                dups = [k for k, c in Counter(keys).items() if c > 1]
                self.assertEqual(dups, [], f"Duplicate keys in dict at line {node.lineno}: {dups}")

    def test_other_severity_values_unchanged(self) -> None:
        self.assertEqual(get_rubric("sqli").severity, Severity.CRITICAL)
        self.assertEqual(get_rubric("sqli").cvss_score, 9.8)
        self.assertEqual(get_rubric("xss").severity, Severity.HIGH)
        self.assertEqual(get_rubric("open_redirect").severity, Severity.MEDIUM)
        self.assertEqual(get_rubric("debug_mode").cwe_id, "CWE-489")
        self.assertEqual(get_rubric("debug_mode").cvss_score, 5.3)

    def test_finding_normalization_and_risk_scoring_consistent(self) -> None:
        f = make_finding(
            title="SSTI test",
            category="ssti",
            cwe_id="CWE-1336",
            location="https://example.test/render?t=x",
            description="SSTI finding",
            target="https://example.test",
        )
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertEqual(f.cvss_score, 9.8)
        expected_risk = round(SEVERITY_WEIGHTS[Severity.CRITICAL] * 0.8 * 8 + 9.8 * 0.3, 2)
        self.assertEqual(calculate_risk_score(f), expected_risk)

    def test_source_scan_output_matches_rubric(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text(
                "from flask import render_template_string, request\ndef r():\n    return render_template_string(request.args.get('t', ''))\n",
                encoding="utf-8",
            )
            outcome = scan_path(Path(tmp))
            ssti_findings = [x for x in outcome.findings if x.category == "ssti"]
            self.assertTrue(ssti_findings)
            for x in ssti_findings:
                self.assertEqual(x.severity, Severity.CRITICAL)
                self.assertEqual(x.cvss_score, 9.8)

    def test_json_html_and_dashboard_display_consistent(self) -> None:
        f = make_finding(
            title="SSTI in template",
            category="ssti",
            cwe_id="CWE-1336",
            location="https://example.test/?t=x",
            description="desc",
            target="https://example.test",
        )
        f_dict = {
            "severity": f.severity.value,
            "cvss_score": f.cvss_score,
            "confidence": f.confidence.value,
            "category": f.category,
            "cwe_id": f.cwe_id,
            "title": f.title,
            "location": f.location,
            "risk_score": calculate_risk_score(f),
        }
        scan_meta = {"id": "s1", "status": "completed", "scan_type": "full", "config": {}}
        summary = report_summary(scan_meta, [f_dict])
        self.assertEqual(summary["by_severity"].get("critical"), 1)
        self.assertNotIn("high", summary["by_severity"])

        jr = json.loads(render_json(scan_meta, [f_dict]))
        self.assertEqual(jr["findings"][0]["severity"], "critical")
        self.assertEqual(jr["summary"]["by_severity"]["critical"], 1)

        hr = render_html(scan_meta, [f_dict])
        self.assertIn("<td><span class='sev sev-critical'>critical</span></td>", hr)
        self.assertIn("sev-border-critical", hr)

        app_js = (BACKEND_DIR / "static" / "dashboard" / "app.js").read_text(encoding="utf-8")
        self.assertIn("SEVERITIES = ['critical'", app_js)
        self.assertIn("sevBadge(", app_js)


if __name__ == "__main__":
    unittest.main(verbosity=2)
