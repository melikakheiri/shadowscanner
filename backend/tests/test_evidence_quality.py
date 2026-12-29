"""
تست‌های آفلاین موتور ارزیابی کیفیت شواهد، مدیریت تکراری‌ها،
صدور CSV و چارچوب دقت انجین‌ها.

این تست‌ها هیچ درخواست شبکه‌ای ارسال نمی‌کنند و به دیتابیس واقعی نیاز ندارند.
اجرا:  PYTHONPATH=backend python3 -m unittest discover -s backend/tests -p "test_evidence_quality*.py" -v
"""

from __future__ import annotations

import os
import sys
import unittest
from datetime import UTC, datetime

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from core import csv_export, engine_accuracy  # noqa: E402
from core.dedup import analyze_duplicates, collapse_identical_rows, group_fingerprint  # noqa: E402
from core.evidence_quality import (  # noqa: E402
    ASSESSMENT_VERSION,
    CRITERION_WEIGHTS,
    EVIDENCE_QUALITY_STATUSES,
    assessment_up_to_date,
    assess_finding,
    assess_many,
    evidence_fingerprint,
    summarize,
)

NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)


def make_evidence(**kw):
    base = {
        "id": "ev-" + str(abs(hash(str(kw))) % 10**8),
        "ev_type": "request",
        "title": "درخواست ثبت‌شده",
        "request_data": "GET /search?q=test HTTP/1.1\r\nHost: lab.local\r\n\r\n",
        "response_data": "HTTP/1.1 500 Internal Server Error\r\n\r\nSQL syntax",
        "payload": "' OR 1=1--",
        "raw_data": "",
        "extra_data": {"analyzer": "sqli", "analyzer_version": "1.1.1", "source": "runtime_capture"},
        "created_at": NOW,
    }
    base.update(kw)
    return base


def make_finding(**kw):
    base = {
        "id": "11111111-1111-1111-1111-111111111111",
        "scan_id": "22222222-2222-2222-2222-222222222222",
        "title": "SQL Injection در پارامتر q",
        "description": "شرح",
        "severity": "high",
        "confidence": "firm",
        "category": "sqli",
        "cwe_id": "CWE-89",
        "location": "/search",
        "parameter": "q",
        "http_method": "GET",
        "evidence_summary": "خطای پایگاه‌داده در پاسخ",
        "is_exploited": False,
        "risk_score": 60.0,
        "created_at": NOW,
        "updated_at": NOW,
        "analyzer_version": "1.1.1",
        "evidences": [make_evidence()],
        "status": "open",
        "validation": "uncertain",
    }
    base.update(kw)
    return base


class TestWeightsAndStatuses(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertAlmostEqual(sum(CRITERION_WEIGHTS.values()), 100.0, places=9)

    def test_all_statuses_present(self):
        for status in ("COMPLETE", "INCOMPLETE", "MISSING", "DUPLICATE",
                       "CONTRADICTORY", "TEMPLATE_ONLY", "REQUIRES_REVIEW"):
            self.assertIn(status, EVIDENCE_QUALITY_STATUSES)


class TestAssessment(unittest.TestCase):
    def test_complete_evidence(self):
        result = assess_finding(make_finding(), now=NOW)
        self.assertEqual(result.evidence_quality, "COMPLETE")
        self.assertFalse(result.requires_review)
        self.assertEqual(result.consistency_status, "CONSISTENT")
        self.assertGreaterEqual(result.evidence_quality_score, 85.0)
        self.assertTrue(result.assessment_reason)
        self.assertEqual(result.assessment_version, ASSESSMENT_VERSION)

    def test_missing_evidence(self):
        result = assess_finding(make_finding(evidences=[]), now=NOW)
        self.assertEqual(result.evidence_quality, "MISSING")
        self.assertTrue(result.requires_review)
        self.assertTrue(any(f.startswith("evidence_type:request") for f in result.missing_fields))
        self.assertEqual(result.evidence_source, "unknown")

    def test_template_only(self):
        poc = make_evidence(
            ev_type="poc",
            title="PoC (اجرا نشده — فقط برای بازتولید دستی)",
            request_data="", response_data="", payload="",
            raw_data="curl -i 'http://lab.local/search?q=x'",
            extra_data={"executed": False, "cwe_id": "CWE-89"},
        )
        result = assess_finding(make_finding(evidences=[poc]), now=NOW)
        self.assertEqual(result.evidence_quality, "TEMPLATE_ONLY")
        self.assertEqual(result.evidence_source, "template")
        self.assertTrue(result.requires_review)

    def test_duplicate_evidence(self):
        ev = make_evidence(id="ev-a")
        dupe1 = make_evidence(id="ev-b")
        dupe2 = make_evidence(id="ev-c")
        # محتوای یکسان → اثرانگشت یکسان
        self.assertEqual(evidence_fingerprint(ev), evidence_fingerprint(dupe1))
        result = assess_finding(make_finding(evidences=[ev, dupe1, dupe2]), now=NOW)
        self.assertEqual(result.evidence_quality, "DUPLICATE")
        self.assertEqual(result.duplicate_count, 2)

    def test_contradictory_is_exploited_without_proof(self):
        poc = make_evidence(
            ev_type="poc", title="PoC اجرا نشده", request_data="", response_data="",
            extra_data={"executed": False},
        )
        result = assess_finding(make_finding(is_exploited=True, evidences=[poc]), now=NOW)
        self.assertEqual(result.evidence_quality, "CONTRADICTORY")
        self.assertEqual(result.consistency_status, "INCONSISTENT")
        self.assertTrue(result.contradictions)

    def test_contradictory_http_method_mismatch(self):
        result = assess_finding(make_finding(http_method="POST"), now=NOW)
        self.assertEqual(result.evidence_quality, "CONTRADICTORY")

    def test_contradictory_expected_status_mismatch(self):
        ev = make_evidence(extra_data={"analyzer_version": "1.1.1", "expected_status": 200})
        result = assess_finding(make_finding(evidences=[ev]), now=NOW)
        self.assertEqual(result.evidence_quality, "CONTRADICTORY")

    def test_incomplete_when_response_missing(self):
        ev = make_evidence(response_data="", extra_data={"analyzer_version": "1.1.1"})
        result = assess_finding(make_finding(evidences=[ev]), now=NOW)
        self.assertIn(result.evidence_quality, ("INCOMPLETE", "REQUIRES_REVIEW", "CONTRADICTORY"))
        self.assertTrue(result.missing_fields)

    def test_independent_from_severity_confidence_and_count(self):
        """تعداد/شدت/اطمینان نباید به‌تنهایی وضعیت را تغییر دهند."""
        base = make_finding()
        statuses = set()
        for severity in ("critical", "high", "low", "info"):
            for confidence in ("certain", "firm", "tentative"):
                for count in (1, 2, 5):
                    evidences = [make_evidence(id=f"ev-{severity}-{confidence}-{i}",
                                               payload=f"p{i}") for i in range(count)]
                    statuses.add(assess_finding(make_finding(severity=severity,
                                                             confidence=confidence,
                                                             evidences=evidences), now=NOW).evidence_quality)
        self.assertEqual(statuses, {"COMPLETE"})
        self.assertEqual(assess_finding(base, now=NOW).evidence_quality, "COMPLETE")

    def test_score_is_deterministic_and_bounded(self):
        first = assess_finding(make_finding(), now=NOW)
        second = assess_finding(make_finding(), now=NOW)
        self.assertEqual(first.evidence_quality_score, second.evidence_quality_score)
        self.assertGreaterEqual(first.evidence_quality_score, 0.0)
        self.assertLessEqual(first.evidence_quality_score, 100.0)

    def test_reason_is_persian_and_non_empty(self):
        result = assess_finding(make_finding(), now=NOW)
        self.assertGreater(len(result.assessment_reason), 40)
        self.assertIn("امتیاز کیفیت مستندات", result.assessment_reason)
        self.assertIn("احتمال واقعی بودن آسیب‌پذیری نیست", result.assessment_reason)

    def test_criteria_cover_all_weights(self):
        result = assess_finding(make_finding(), now=NOW)
        self.assertEqual({c.key for c in result.criteria}, set(CRITERION_WEIGHTS))
        self.assertAlmostEqual(sum(c.weight for c in result.criteria), 100.0, places=6)
        self.assertAlmostEqual(sum(c.earned for c in result.criteria), result.evidence_quality_score, places=2)

    def test_idempotency_guard(self):
        result = assess_finding(make_finding(), now=NOW)
        row = {
            "assessment_version": result.assessment_version,
            "assessment_timestamp": result.assessment_timestamp,
        }
        self.assertTrue(assessment_up_to_date(row, finding_updated_at=NOW))
        self.assertFalse(assessment_up_to_date({"assessment_version": "0.0.1",
                                                "assessment_timestamp": NOW}))
        self.assertFalse(assessment_up_to_date(row, finding_updated_at=datetime(2027, 1, 1, tzinfo=UTC)))

    def test_assess_many_and_summary(self):
        findings = [make_finding(id=f"f-{i}") for i in range(5)] + [make_finding(id="f-none", evidences=[])]
        results = assess_many(findings, now=NOW)
        self.assertEqual(len(results), 6)
        stats = summarize(results)
        self.assertEqual(stats["total_findings"], 6)
        self.assertEqual(stats["by_status"]["COMPLETE"], 5)
        self.assertEqual(stats["by_status"]["MISSING"], 1)
        self.assertIsNotNone(stats["average_quality_score"])


class TestDeduplication(unittest.TestCase):
    def test_exact_duplicates_detected_and_nothing_deleted(self):
        a = make_finding(id="f-a")
        b = make_finding(id="f-b")
        report = analyze_duplicates([a, b])
        self.assertEqual(report.total_findings, 2)
        self.assertEqual(len(report.exact_groups), 1)
        self.assertEqual(report.exact_groups[0].duplicate_count, 1)
        self.assertEqual(sorted(report.preserved_ids), ["f-a", "f-b"])
        self.assertGreater(report.duplicate_rate, 0)

    def test_independent_findings_not_grouped(self):
        a = make_finding(id="f-a", location="/search", parameter="q")
        b = make_finding(id="f-b", location="/login", parameter="user")
        report = analyze_duplicates([a, b])
        self.assertEqual(report.exact_groups, [])
        self.assertEqual(report.duplicate_counts, {"f-a": 0, "f-b": 0})

    def test_group_fingerprint_stable_across_ids_in_location(self):
        a = make_finding(id="f-a", location="/item/12")
        b = make_finding(id="f-b", location="/item/99")
        self.assertEqual(group_fingerprint(a), group_fingerprint(b))

    def test_unique_evidence_count_prevents_double_counting(self):
        a = make_finding(id="f-a", evidences=[make_evidence(id="e1")])
        b = make_finding(id="f-b", evidences=[make_evidence(id="e2")])
        report = analyze_duplicates([a, b])
        self.assertEqual(report.total_evidence_total, 2)
        self.assertEqual(report.unique_evidence_total, 1)

    def test_collapse_identical_rows_keeps_distinct_findings(self):
        rows = [
            {"finding_id": "a", "title": "t", "location": "/x"},
            {"finding_id": "b", "title": "t", "location": "/x"},
            {"finding_id": "c", "title": "other", "location": "/y"},
        ]
        out = collapse_identical_rows(rows, key_fields=("title", "location"))
        self.assertEqual(len(out), 2)
        self.assertEqual({r["finding_id"] for r in out}, {"a", "c"})


class TestCsvExport(unittest.TestCase):
    def setUp(self):
        self.finding = make_finding()
        self.assessment = assess_finding(self.finding, now=NOW).to_dict()

    def test_columns_exact_order(self):
        content = csv_export.render_csv_v2([self.finding], assessments={str(self.finding["id"]): self.assessment})
        header = content.split("\r\n")[0].lstrip("\ufeff").strip('"').split('","')
        self.assertEqual([h.strip('"') for h in header], list(csv_export.COLUMNS))
        # ۲۹ ستون مطابق فهرست مرحله ۷
        self.assertEqual(len(csv_export.COLUMNS), 29)
        for required in ("finding_id", "evidence_quality", "evidence_quality_score",
                         "assessment_reason", "duplicate_count", "requires_review",
                         "consistency_status", "assessment_version", "updated_at"):
            self.assertIn(required, csv_export.COLUMNS)

    def test_utf8_bom(self):
        content = csv_export.render_csv_v2([self.finding])
        self.assertTrue(content.startswith("\ufeff"))

    def test_formula_injection_blocked(self):
        evil = make_finding(id="f-evil", title="=CMD('calc')", description="+1+1")
        content = csv_export.render_csv_v2([evil])
        self.assertNotIn('"=CMD', content)
        self.assertIn("'=CMD", content)

    def test_secrets_redacted(self):
        leaky = make_finding(id="f-leak", evidence_summary="api_key= ABCD1234SECRET token: xyz123456")
        row = csv_export.build_row(leaky, None)
        self.assertNotIn("ABCD1234SECRET", str(row["evidence_summary"]))
        self.assertIn("[REDACTED]", str(row["evidence_summary"]))

    def test_duplicate_rows_collapsed_but_independent_kept(self):
        a = make_finding(id="f-a")
        b = make_finding(id="f-b")
        c = make_finding(id="f-c", location="/other")
        content = csv_export.render_csv_v2([a, b, c])
        body_rows = [r for r in content.split("\r\n")[1:] if r.strip()]
        self.assertEqual(len(body_rows), 2)

    def test_six_datasets(self):
        datasets = csv_export.render_all_datasets(
            [
                make_finding(id="f-1"),
                make_finding(id="f-2", evidences=[], validation="rejected"),
                make_finding(id="f-3", validation="validated"),
            ],
            assessments={
                "f-1": assess_finding(make_finding(id="f-1"), now=NOW).to_dict(),
                "f-2": assess_finding(make_finding(id="f-2", evidences=[]), now=NOW).to_dict(),
                "f-3": assess_finding(make_finding(id="f-3"), now=NOW).to_dict(),
            },
        )
        self.assertEqual(len(datasets), 6)
        self.assertGreaterEqual(datasets["all"]["row_count"], 1)
        self.assertEqual(datasets["reviewer_rejected"]["row_count"], 1)
        self.assertEqual(datasets["reviewer_validated"]["row_count"], 1)
        for name, payload in datasets.items():
            self.assertTrue(payload["content"].startswith("\ufeff"), name)
            self.assertTrue(payload["filename"].endswith(".csv"), name)

    def test_assessment_reason_present_in_row(self):
        row = csv_export.build_row(self.finding, self.assessment)
        self.assertTrue(row["assessment_reason"])
        self.assertEqual(row["evidence_quality"], "COMPLETE")
        self.assertEqual(row["validation_source"], "none")


class TestEngineAccuracy(unittest.TestCase):
    def test_metrics_computed_only_with_ground_truth(self):
        cases = [
            engine_accuracy.SyntheticCase("c1", "e", {}, True, "synthetic-labeled"),
            engine_accuracy.SyntheticCase("c2", "e", {}, False, "synthetic-labeled"),
            engine_accuracy.SyntheticCase("c3", "e", {}, True, "synthetic-labeled"),
            engine_accuracy.SyntheticCase("c4", "e", {}, False, "synthetic-labeled"),
        ]
        preds = [
            {"predicted_positive": True, "evidence_complete": True, "duplicate": False},
            {"predicted_positive": False, "evidence_complete": True, "duplicate": False},
            {"predicted_positive": False, "evidence_complete": True, "duplicate": True},
            {"predicted_positive": True, "evidence_complete": True, "duplicate": False},
        ]
        m = engine_accuracy.compute_metrics("e", cases, preds)
        self.assertEqual(m.status, "VERIFIED")
        self.assertEqual((m.true_positive, m.true_negative, m.false_positive, m.false_negative), (1, 1, 1, 1))
        self.assertEqual(m.precision, 0.5)
        self.assertEqual(m.recall, 0.5)
        self.assertEqual(m.f1_score, 0.5)
        self.assertEqual(m.evidence_completeness, 1.0)
        self.assertEqual(m.duplicate_rate, 0.25)

    def test_unverified_without_labels(self):
        cases = [engine_accuracy.SyntheticCase("c1", "e", {}, True, "")]
        m = engine_accuracy.compute_metrics("e", cases, [{"predicted_positive": True}])
        self.assertEqual(m.status, "UNVERIFIED")
        self.assertIsNone(m.precision)
        self.assertIsNone(m.f1_score)
        self.assertTrue(m.unverified_reason_fa)

    def test_unverified_on_length_mismatch(self):
        cases = [engine_accuracy.SyntheticCase("c1", "e", {}, True, "x")]
        m = engine_accuracy.compute_metrics("e", cases, [])
        self.assertEqual(m.status, "UNVERIFIED")

    def test_offline_run_has_no_fabricated_scores(self):
        def predictor(case):
            return {"predicted_positive": case.expected_positive, "evidence_complete": True, "duplicate": False}

        report = engine_accuracy.run_offline_evaluation({"severity_rubric": predictor}, per_engine=10)
        self.assertEqual(report["engine_count"], 21)
        verified = [r for r in report["results"] if r["status"] != "UNVERIFIED"]
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["precision"], 1.0)
        for item in report["results"]:
            if item["status"] == "UNVERIFIED":
                self.assertIsNone(item["precision"])
                self.assertIsNone(item["f1_score"])
                self.assertTrue(item["unverified_reason_fa"])

    def test_predictor_error_does_not_abort_run(self):
        def broken(_case):
            raise RuntimeError("boom")

        report = engine_accuracy.run_offline_evaluation({"dedup": broken}, per_engine=5)
        dedup_result = next(r for r in report["results"] if r["engine"] == "dedup")
        self.assertEqual(dedup_result["sample_size"], 5)
        self.assertTrue(any("خطا" in n for n in dedup_result["notes_fa"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
