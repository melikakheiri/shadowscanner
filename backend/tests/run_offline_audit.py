"""Run selected offline checks in independent interpreters. Never start a scan service."""
from pathlib import Path
import os
import subprocess
import sys

BASE = Path(__file__).resolve().parents[1]
env = dict(os.environ, TEST_DATABASE_URL="", PYTHONIOENCODING="utf8")
env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(BASE / "tests"), env.get("PYTHONPATH")]))
failed = []


def run(label, *args):
    print(f"\n--- {label} ---", flush=True)
    if subprocess.run([sys.executable, *args], env=env, cwd=BASE).returncode:
        failed.append(label)


for suite in ("source_scan", "assistant", "dashboard"):
    run(suite, f"tests/test_{suite}.py")
for suite in ("offline_contracts", "reporting_offline"):
    run(suite, "-m", "unittest", "discover", "-v", "-s", "tests", "-p", f"test_{suite}.py")
run("reliability", "-m", "unittest", "test_v11_reliability.RegexBoundsTests",
    "test_v11_reliability.PartialScanTests", "test_v11_reliability.ReportCompletionTests")
run("AST, UI, reports, stubbed LLM", "-c",
    "import test_completion as a, test_completion2 as b; "
    "a.test_reports(); a.test_llm(); b.test_source_ast(); b.test_dashboard_i18n(); "
    "raise SystemExit(int(not all(row[1] for row in a.RESULTS + b.RESULTS)))")
# The legacy doubles emulate SQLAlchemy and FastAPI, and require no site-packages.
for suite in ("triage_filters", "triage_pagination", "triage_export", "triage_concurrency",
              "report_cleanup_queue", "report_lifecycle", "report_orphan_inspection"):
    run(suite, "-S", "-m", "unittest", "discover", "-v", "-s", "tests", "-p", f"test_{suite}.py")
print("Failed suites:", failed)
raise SystemExit(bool(failed))
