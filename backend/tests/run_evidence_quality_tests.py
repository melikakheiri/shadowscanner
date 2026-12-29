"""اجرای یکپارچه تست‌های آفلاین کیفیت شواهد + گزارش شمارش (مرحله ۱۰)."""
from __future__ import annotations

import os
import sys
import unittest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

MODULES = ("test_evidence_quality", "test_assistant_evidence")


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for name in MODULES:
        try:
            suite.addTests(loader.loadTestsFromName(name))
        except Exception as exc:  # noqa: BLE001 — یک ماژول خراب کل اجرا را متوقف نمی‌کند
            print(f"[WARN] بارگذاری {name} ناموفق بود: {type(exc).__name__}: {exc}")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print("\n=== خلاصه ===")
    print(f"کل تست‌ها: {result.testsRun}")
    print(f"موفق: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"شکست: {len(result.failures)}")
    print(f"خطا: {len(result.errors)}")
    print(f"اجرا نشده (skip): {len(result.skipped)}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
