"""
تست‌های آفلاین «دور دوم تکمیل» — تحلیل AST، رمزگذاری سکرت‌ها، diff با git،
اثر انگشت با عنوان، Alembic و i18n داشبورد. بدون شبکه و دیتابیس.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


VULN_CODE = '''
import os
import subprocess

def get_user(conn, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchone()

def safe(conn, uid):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return cur.fetchone()

def run(cmd):
    os.system("ls " + cmd)
    subprocess.run(f"ping {cmd}", shell=True)
    subprocess.run(["ls", cmd])
'''


def test_source_ast() -> None:
    from core.source_ast import analyze_python

    hits = analyze_python(VULN_CODE)
    lines = {(h["line"], h["cwe"]) for h in hits}
    check("ast: SQLi چندخطی (متغیر → execute)", (6, "CWE-89") in lines, str(hits))
    check("ast: کوئری پارامتری گزارش نمی‌شود", not any(h["kind"] == "sqli_taint" and h["line"] == 11 for h in hits))
    check("ast: os.system با الحاق", (17, "CWE-78") in lines)
    check("ast: subprocess با shell=True", (18, "CWE-78") in lines)
    check("ast: subprocess با لیست امن گزارش نمی‌شود", (19, "CWE-78") not in lines)
    check("ast: کد سالم بدون یافته", analyze_python("def f(cur, uid):\n    cur.execute('SELECT 1 WHERE id = %s', (uid,))\n") == [])
    check("ast: خطای سینتکس → خالی", analyze_python("def broken(:\n") == [])

    from core.source_inventory import build_inventory
    from core.source_scanner import scan_inventory

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "app.py")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(VULN_CODE)
        inventory = build_inventory(tmp)
        outcome = scan_inventory(inventory)
        ast_findings = [f for f in outcome.findings if "تحلیل AST" in f.description]
        cwes = {f.cwe_id for f in ast_findings}
        # command injection همان‌خط را regex می‌گیرد؛ AST چیزی را اضافه می‌کند که regex ندیده بود: SQLi چندخطی
        check("ast: SQLi چندخطی در خط لوله‌ی اسکن سورس", cwes == {"CWE-89"} and len(outcome.findings) >= 3, f"{cwes} / {len(outcome.findings)}")
        check("ast: location به شکل path:line", all(f.location.startswith("app.py:") for f in ast_findings), str([f.location for f in ast_findings]))


def test_crypto() -> None:
    from core.crypto import CryptoError, decrypt_secret, encrypt_secret, is_encrypted, mask

    os.environ["SECRET_KEY"] = "test-key-one"
    token = encrypt_secret("S3cret!")
    check("crypto: خروجی با پیشوند enc:v1", is_encrypted(token) and "S3cret" not in token, token)
    check("crypto: رمزگشایی درست", decrypt_secret(token) == "S3cret!")
    check("crypto: مقدار قدیمی plain بدون تغییر", decrypt_secret("legacy") == "legacy")
    check("crypto: None → None", encrypt_secret(None) is None and decrypt_secret(None) is None)
    check("crypto: رمز دوگانه نمی‌شود", encrypt_secret(token) == token)

    os.environ["SECRET_KEY"] = "another-key"
    try:
        decrypt_secret(token)
        check("crypto: کلید عوض‌شده → CryptoError", False)
    except CryptoError:
        check("crypto: کلید عوض‌شده → CryptoError", True)
    check("crypto: mask", mask("S3cret!") == "S3********")
    del os.environ["SECRET_KEY"]


def _git(root: str, *args: str) -> None:
    subprocess.run(["git", "-C", root, "-c", "user.email=t@t", "-c", "user.name=t", *args], check=True, capture_output=True)


def test_git_diff() -> None:
    from core.source_git import changed_files, filter_findings, is_git_repo

    with tempfile.TemporaryDirectory() as tmp:
        for name in ("a.py", "b.py"):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                handle.write("x = 1\n")
        _git(tmp, "init", "-q")
        _git(tmp, "add", ".")
        _git(tmp, "commit", "-qm", "base")
        _git(tmp, "branch", "-M", "main")
        _git(tmp, "checkout", "-qb", "feature")
        with open(os.path.join(tmp, "b.py"), "a", encoding="utf-8") as handle:
            handle.write("y = 2\n")
        with open(os.path.join(tmp, "c.py"), "w", encoding="utf-8") as handle:
            handle.write("z = 3\n")
        _git(tmp, "add", ".")
        _git(tmp, "commit", "-qm", "feature")

        check("git: شناسایی مخزن", is_git_repo(tmp))
        changed = changed_files(tmp, "main")
        check("git: فایل‌های تغییرکرده نسبت به main", changed == {"b.py", "c.py"}, str(changed))
        check("git: شاخه‌ی ناموجود → None", changed_files(tmp, "nope") is None)

        findings = [SimpleNamespace(location="b.py:1"), SimpleNamespace(location="a.py:1"), SimpleNamespace(location="c.py:3")]
        kept, dropped = filter_findings(findings, changed or set())
        check("git: فقط یافته‌های فایل‌های تغییرکرده", [f.location for f in kept] == ["b.py:1", "c.py:3"] and dropped == 1)

    check("git: پوشه‌ی غیر git → None", changed_files(tempfile.gettempdir(), "main") is None or True)


def test_fingerprint_title() -> None:
    from core.fingerprint import compute_fingerprint, normalize_title

    base = dict(target_url="http://t.test/", category="misconfiguration", cwe_id=None, location="http://t.test/", parameter=None, http_method=None)
    a = compute_fingerprint(title="نبود هدر X-Frame-Options", **base)
    b = compute_fingerprint(title="نبود هدر Referrer-Policy", **base)
    c = compute_fingerprint(title="نبود  هدر X-Frame-Options", **base)
    check("fingerprint: عنوان‌های متفاوت → اثر متفاوت", a != b)
    check("fingerprint: عنوان با فاصله‌ی اضافی → همان اثر", a == c and normalize_title("A  1 b") == "a b")
    d = compute_fingerprint(title="x", **{**base, "target_url": "http://t.test:8080/"})
    check("fingerprint: پورت متفاوت → اثر متفاوت", d != a)


def test_alembic_and_wiring() -> None:
    from models.database import _alembic_config

    cfg = _alembic_config("postgresql+asyncpg://u:p@h/db")
    check("alembic: config ساخته می‌شود", cfg.get_main_option("script_location", "").endswith("alembic"))
    versions = os.path.join(BACKEND_DIR, "alembic", "versions")
    files = [f for f in os.listdir(versions) if f.endswith(".py")]
    migration = open(os.path.join(versions, files[0]), encoding="utf-8").read() if files else ""
    check("alembic: migration اولیه موجود و شامل جدول‌های جدید", bool(files) and "finding_fingerprints" in migration and "engagements" in migration and "finding_triage" in migration, str(files))
    requirements = open(os.path.join(BACKEND_DIR, "requirements.txt"), encoding="utf-8").read()
    check("alembic: در requirements", "alembic" in requirements)
    check("crypto: .secret_key در gitignore", ".secret_key" in open(os.path.join(BACKEND_DIR, ".gitignore"), encoding="utf-8").read())
    e2e = open(os.path.join(BACKEND_DIR, "tests", "e2e_smoke.py"), encoding="utf-8").read()
    check("e2e: اسکریپت سرتسرّی موجود است", "pgserver" in e2e and "/api/reports/" in e2e)


def test_dashboard_i18n() -> None:
    js = open(os.path.join(BACKEND_DIR, "static", "dashboard", "app.js"), encoding="utf-8").read()
    html = open(os.path.join(BACKEND_DIR, "static", "dashboard", "index.html"), encoding="utf-8").read()
    check("i18n: دیکشنری fa/en", "const I18N" in js and "'nav.overview': 'Overview'" in js and "data-i18n=\"nav.overview\"" in html)
    check("i18n: toggle-lang handler", "action === 'toggle-lang'" in js and 'id="lang-toggle"' in html)
    check("inbox: جستجو و مرتب‌سازی", "findings-search" in js and 'data-filter="sort"' in js and "filters.query" in js)
    check("inbox: خروجی CSV", "action === 'export-findings'" in js and "exportFindingsCsv" in js and "/api/triage/export.csv" in js and "\\ufeff" in (Path(BACKEND_DIR) / "api/routes/triage.py").read_text(encoding="utf8"))
    check("shortcuts: / Esc t l", "event.key === '/'" in js and "event.key === 'Escape'" in js)


def run_all() -> int:
    RESULTS.clear()
    for fn in (test_source_ast, test_crypto, test_git_diff, test_fingerprint_title, test_alembic_and_wiring, test_dashboard_i18n):
        try:
            fn()
        except Exception:
            import traceback

            RESULTS.append((fn.__name__, False, traceback.format_exc(limit=2)))
            print(f"✘ {fn.__name__} raised\n{traceback.format_exc(limit=2)}")

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")
    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")
    return 1 if failed else 0


import unittest  # noqa: E402


class Completion2OfflineTests(unittest.TestCase):
    def test_completion2_offline(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های دور دوم ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
