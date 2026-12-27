"""تست‌های Request Smuggling: سرور ناامن (desync)، سرور سخت‌گیرانه (بدون یافته)، خاموش بودن پیش‌فرض."""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import traceback

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
    sys.path.insert(0, os.path.join(BACKEND_DIR, "tests"))

from naive_server import start  # noqa: E402

from analyzers.base import ScanContext  # noqa: E402
from analyzers.request_smuggling import RequestSmugglingAnalyzer  # noqa: E402
from core.scan_policy import ScopeGuard, get_scan_profile  # noqa: E402
from core.scoped_http import ScopedHTTPClient  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def run_analyzer(port: int, config: dict, active: bool = True):
    scope = ScopeGuard.from_target(f"http://127.0.0.1:{port}/")
    async with ScopedHTTPClient(scope, get_scan_profile({"profile": "lab-active" if active else "safe"}), rate_limit=None) as client:
        client.scan_config = config
        return await RequestSmugglingAnalyzer().analyze(f"http://127.0.0.1:{port}/", ScanContext(target_url=f"http://127.0.0.1:{port}/", base_url=f"http://127.0.0.1:{port}/"), client)


def test_naive_and_strict() -> None:
    port = free_port()
    thread, stop = start(port)
    try:
        findings = asyncio.run(run_analyzer(port, {"request_smuggling": True}))
        cats = [f.category for f in findings]
        check("smuggling: سرور ناامن → یافته قطعی", any(c == "request_smuggling" and f.confidence.value == "certain" for c, f in zip(cats, findings, strict=False)), str([(f.title, f.confidence) for f in findings]))
        check("smuggling: CWE-444/بحرانی", all(f.cwe_id == "CWE-444" and f.severity.value == "critical" for f in findings if f.confidence.value == "certain"))
        off = asyncio.run(run_analyzer(port, {"request_smuggling": False}))
        check("smuggling: با false خاموش می‌شود", off == [])
        safe = asyncio.run(run_analyzer(port, {"request_smuggling": True}, active=False))
        check("smuggling: پروفایل safe → اجرا نمی‌شود", safe == [])
    finally:
        stop.set()
        thread.join(timeout=2)

    port2 = free_port()
    thread2, stop2 = start(port2, strict=True)
    try:
        strict = asyncio.run(run_analyzer(port2, {"request_smuggling": True}))
        check("smuggling: سرور سخت‌گیرانه → بدون یافته", strict == [], str([f.title for f in strict]))
    finally:
        stop2.set()
        thread2.join(timeout=2)

    closed = asyncio.run(run_analyzer(free_port(), {"request_smuggling": True}))
    check("smuggling: هدف در دسترس نیست → بدون یافته و بدون خطا", closed == [])


def run_all() -> int:
    RESULTS.clear()
    try:
        test_naive_and_strict()
    except Exception:
        RESULTS.append(("test_naive_and_strict", False, traceback.format_exc(limit=2)))
        print(traceback.format_exc(limit=2))
    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    return 1 if failed else 0


import unittest  # noqa: E402


class SmugglingTests(unittest.TestCase):
    def test_smuggling(self) -> None:
        self.assertEqual(run_all(), 0)


if __name__ == "__main__":
    sys.exit(run_all())
