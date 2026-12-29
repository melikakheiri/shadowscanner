"""
تست آفلاین دستیار توضیح کیفیت شواهد (مرحله ۹).

هیچ درخواست شبکه‌ای ارسال نمی‌شود: Ollama با یک کلاینت ساختگی جایگزین شده و
حالت «قطع اتصال» هم بررسی می‌شود.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from datetime import UTC, datetime

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from core import assistant_evidence as ae  # noqa: E402
from core.evidence_quality import assess_finding  # noqa: E402

NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)

FINDING = {
    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "title": "SQL Injection در /search",
    "category": "sqli",
    "cwe_id": "CWE-89",
    "location": "/search",
    "parameter": "q",
    "severity": "high",
    "validation": "uncertain",
    "status": "open",
    "is_exploited": False,
    "created_at": NOW,
    "analyzer_version": "1.1.1",
    "evidences": [
        {
            "id": "ev-1", "ev_type": "request", "title": "درخواست",
            "request_data": "GET /search?q=' OR 1=1-- HTTP/1.1",
            "response_data": "HTTP/1.1 500 Internal Server Error",
            "payload": "' OR 1=1--", "raw_data": "",
            "extra_data": {"analyzer_version": "1.1.1", "source": "runtime_capture"},
            "created_at": NOW,
        }
    ],
}


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class FakeClient:
    def __init__(self, response=None, exc=None):
        self._response = response
        self._exc = exc
        self.calls = 0

    async def post(self, url, json=None):  # noqa: A002
        self.calls += 1
        self.url = url
        self.payload = json
        if self._exc:
            raise self._exc
        return self._response


def run(coro):
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)


class TestRuleBasedFallback(unittest.TestCase):
    def test_no_ollama_url_uses_rule_based(self):
        os.environ.pop("SHADOWSCAN_OLLAMA_URL", None)
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        answer = run(ae.explain_assessment("چرا این یافته نیاز به بازبینی دارد؟", assessment, FINDING))
        self.assertEqual(answer.engine, ae.RULE_BASED_ENGINE)
        self.assertTrue(answer.text)
        self.assertTrue(answer.limitations_fa)

    def test_ollama_failure_falls_back_without_crash(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        client = FakeClient(response=FakeResponse(status_code=503, payload={}))
        answer = run(ae.explain_assessment("توضیح بده", assessment, FINDING,
                                           base_url="http://127.0.0.1:11434", model="llama3.2",
                                           client=client))
        self.assertEqual(answer.engine, ae.RULE_BASED_ENGINE)
        self.assertEqual(client.calls, 1)

    def test_connection_exception_falls_back(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        client = FakeClient(exc=ConnectionError("refused"))
        answer = run(ae.explain_assessment("توضیح", assessment, FINDING,
                                           base_url="http://127.0.0.1:11434", client=client))
        self.assertEqual(answer.engine, ae.RULE_BASED_ENGINE)
        self.assertTrue(answer.grounded)


class TestOllamaPath(unittest.TestCase):
    def test_model_name_reported(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        client = FakeClient(response=FakeResponse(200, {
            "model": "llama3.2:3b",
            "message": {"content": "این یافته شاهد کامل دارد و باید بررسی انسانی شود."},
        }))
        answer = run(ae.explain_assessment("توضیح بده", assessment, FINDING,
                                           base_url="http://127.0.0.1:11434", model="llama3.2",
                                           client=client))
        self.assertEqual(answer.engine, ae.OLLAMA_ENGINE)
        self.assertEqual(answer.model, "llama3.2:3b")

    def test_unsupported_verdict_is_removed(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        client = FakeClient(response=FakeResponse(200, {
            "model": "llama3.2",
            "message": {"content": "This finding is confirmed and is definitely a false positive in some cases."},
        }))
        answer = run(ae.explain_assessment("آیا واقعی است؟", assessment, FINDING,
                                           base_url="http://127.0.0.1:11434", client=client))
        self.assertTrue(answer.warnings)
        self.assertIn("[ادعای بدون مدرک حذف شد]", answer.text)
        self.assertNotIn("is confirmed", answer.text)

    def test_secrets_are_redacted_from_model_output(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        client = FakeClient(response=FakeResponse(200, {
            "model": "llama3.2",
            "message": {"content": "مقدار api_key= SUPERSECRET123 در پاسخ دیده شد."},
        }))
        answer = run(ae.explain_assessment("توضیح", assessment, FINDING,
                                           base_url="http://127.0.0.1:11434", client=client))
        self.assertNotIn("SUPERSECRET123", answer.text)

    def test_empty_reply_falls_back(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        client = FakeClient(response=FakeResponse(200, {"model": "x", "message": {"content": "   "}}))
        answer = run(ae.explain_assessment("توضیح", assessment, FINDING,
                                           base_url="http://127.0.0.1:11434", client=client))
        self.assertEqual(answer.engine, ae.RULE_BASED_ENGINE)


class TestPromptAndSummary(unittest.TestCase):
    def test_prompt_contains_only_existing_data(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        prompt = ae.build_evidence_prompt("چرا؟", assessment, FINDING)
        self.assertIn("/search", prompt)
        self.assertIn("COMPLETE", prompt)
        self.assertIn("هیچ نتیجه اعتبارسنجی", prompt)
        self.assertNotIn("SUPERSECRET", prompt)

    def test_prompt_is_valid_json_block(self):
        assessment = assess_finding(FINDING, now=NOW).to_dict()
        prompt = ae.build_evidence_prompt("چرا؟", assessment, FINDING)
        block = prompt.split("## داده‌های ثبت‌شده\n", 1)[1].split("\n\nپرسش کاربر", 1)[0]
        parsed = json.loads(block)
        self.assertEqual(parsed["finding"]["category"], "sqli")

    def test_explain_many_uses_only_real_numbers(self):
        assessments = [
            assess_finding(FINDING, now=NOW).to_dict(),
            assess_finding(dict(FINDING, id="b", evidences=[]), now=NOW).to_dict(),
        ]
        text = ae.explain_many(assessments)
        self.assertIn("2 یافته", text)
        self.assertIn("بدون شاهد", text)
        self.assertIn("درصد آسیب‌پذیری واقعی نیست", text)

    def test_duplicate_explanation_mentions_no_deletion(self):
        dup = dict(FINDING, id="c", evidences=[FINDING["evidences"][0], dict(FINDING["evidences"][0], id="ev-2")])
        assessment = assess_finding(dup, now=NOW).to_dict()
        answer = ae.rule_based_answer(assessment, dup)
        self.assertEqual(assessment["evidence_quality"], "DUPLICATE")
        self.assertIn("حذف نشده", answer.text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
