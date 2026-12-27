"""تست‌های آفلاین پشتیبانی پورت ۳۰۰۰ و نرمال‌سازی آدرس هدف — بدون نیاز به شبکه یا دیتابیس."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from core.api_auth import is_public_path  # noqa: E402
from core.local_fallback_db import add_scheme_if_missing  # noqa: E402
from core.scan_policy import ScopeGuard, ScopeViolation  # noqa: E402


class LocalBootstrapTests(unittest.TestCase):
    def test_add_scheme_if_missing(self) -> None:
        self.assertEqual(add_scheme_if_missing("pgem.ir"), "https://pgem.ir")
        self.assertEqual(add_scheme_if_missing("127.0.0.1:18080"), "http://127.0.0.1:18080")
        self.assertEqual(add_scheme_if_missing("localhost:8080"), "http://localhost:8080")
        self.assertEqual(add_scheme_if_missing("test-target:8080"), "http://test-target:8080")
        self.assertEqual(add_scheme_if_missing("https://pgem.ir"), "https://pgem.ir")
        self.assertEqual(add_scheme_if_missing("ftp://example.com"), "ftp://example.com")

    def test_scope_guard_accepts_missing_scheme(self) -> None:
        s1 = ScopeGuard.from_target("pgem.ir", {"allowed_path_prefixes": ["/"], "allow_subdomains": True})
        self.assertEqual(s1.scheme, "https")
        self.assertEqual(s1.host, "pgem.ir")
        s2 = ScopeGuard.from_target("127.0.0.1:18080")
        self.assertEqual(s2.scheme, "http")
        self.assertEqual(s2.port, 18080)
        self.assertEqual(s2.validate_url("http://127.0.0.1:18080/search?q=1"), "http://127.0.0.1:18080/search?q=1")
        with self.assertRaises(ScopeViolation):
            s2.validate_url("http://127.0.0.1:9999/")

    def test_security_paths_and_wiring(self) -> None:
        self.assertTrue(is_public_path("/dashboard/app.js"))
        self.assertTrue(is_public_path("/backend/static/dashboard/app.js"))
        self.assertFalse(is_public_path("/api/targets/"))
        self.assertFalse(is_public_path("/api/scans/"))
        main_py = (BACKEND_DIR / "main.py").read_text(encoding="utf-8")
        self.assertIn('"/backend/static/dashboard"', main_py)
        self.assertIn("allow_origin_regex", main_py)


if __name__ == "__main__":
    unittest.main(verbosity=2)
