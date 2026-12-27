"""
تست‌های آفلاین اسکن سورس‌کد (فاز ۴) — بدون شبکه، بدون دیتابیس، بدون API.

اجرا (از پوشه backend):
    python tests/test_source_scan.py
    python -m unittest discover -s tests -p "test_source_scan.py" -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from core.source_inventory import (  # noqa: E402
    MAX_FILES,
    build_inventory,
    _matches_ignore,
)
from core.source_rules import RULES, rules_for, rules_summary  # noqa: E402
from core.source_scanner import scan_path  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"))


def write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def cwes(outcome) -> list[str]:
    return [finding.cwe_id for finding in outcome.findings]


# ──────────────────────────────────────────────
def test_inventory() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(root, "src/app.py", "print('hi')\n")
        write(root, "node_modules/lib/index.js", "const a = 1;\n")
        write(root, ".venv/lib/site.py", "x = 1\n")
        write(root, "README.md", "# docs\n")
        write(root, "src/logo.png", "not really a png")
        (root / "src" / "blob.py").write_bytes(b"x = 1\x00\x02\n")
        write(root, "src/bundle.min.js", "var a=1;" * 1000 + "\n")
        write(root, "ignored_dir/skip.py", "x = 1\n")
        write(root, ".shadowscanignore", "ignored_dir/\n")

        inventory = build_inventory(root)
        paths = sorted(file.path for file in inventory.files)
        reasons = {item["path"]: item["reason"] for item in inventory.skipped}

        check("فهرست‌برداری: فایل‌های مجاز", paths == ["src/app.py", "src/bundle.min.js"], f"paths={paths}")
        check(
            "فهرست‌برداری: node_modules رد شد",
            "node_modules" in reasons
            and all("node_modules/" not in path for path in paths),
        )
        check(
            "فهرست‌برداری: .venv رد شد",
            ".venv" in reasons and all(".venv/" not in path for path in paths),
        )
        check(
            "فهرست‌برداری: زبان پشتیبانی‌نشده",
            reasons.get("README.md") == "unsupported language"
            and reasons.get("src/logo.png") == "unsupported language",
        )
        check("فهرست‌برداری: فایل باینری", reasons.get("src/blob.py") == "binary")
        check("فهرست‌برداری: فایل خط‌بلند رد نمی‌شود (در اسکنر چانک می‌شود)", "src/bundle.min.js" not in reasons and "src/bundle.min.js" in paths)
        check("فهرست‌برداری: الگوی ignore", reasons.get("ignored_dir/skip.py") == "ignored")

        summary = inventory.summary()
        check("خلاصه فهرست: تعداد و زبان‌ها", summary["files"] == 2 and summary["languages"] == {"python": 1, "javascript": 1})

        # سقف تعداد فایل‌ها
        for index in range(5):
            write(root, f"extra/f{index}.py", "x = 1\n")

        limited = build_inventory(root, max_files=2)
        check("فهرست‌برداری: سقف فایل‌ها", len(limited.files) == 2 and limited.limited is True)

        # مسیر ناموجود
        try:
            build_inventory(root / "does-not-exist")
            raised = False
        except ValueError:
            raised = True
        check("فهرست‌برداری: مسیر ناموجود خطا می‌دهد", raised)

        # رعایت الگوی ignore با مسیر
        check("الگوی ignore با مسیر", _matches_ignore("tests/a.py", ["tests/"]))
        check("الگوی ignore پسوندی", _matches_ignore("src/x.min.js", ["*.min.js"]))


def test_rules_python() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(
            root,
            "app.py",
            'import os\n'
            'def user(q):\n'
            '    cur.execute(f"SELECT * FROM users WHERE id = {q}")\n'
            '    os.system("ping " + q)\n'
            '    eval(q)\n'
            '    return hashlib.md5(q.encode()).hexdigest()\n',
        )
        outcome = scan_path(root)
        found = cwes(outcome)

        check("Python: SQLi با f-string", "CWE-89" in found, f"found={found}")
        check("Python: Command Injection", "CWE-78" in found)
        check("Python: eval", "CWE-95" in found)
        check("Python: هش ضعیف", "CWE-327" in found)
        check("Python: یافته‌ها مرتب‌شده‌اند", outcome.findings[0].severity.value == "critical")

        evidence = outcome.findings[0].evidence
        check("Python: شاهد کد ضمیمه شد", any(e.ev_type == "code" for e in evidence))
        check(
            "Python: PoC اجرا نشده",
            any(e.ev_type == "poc" and e.extra_data.get("executed") is False for e in evidence),
        )


def test_no_false_positives() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(
            root,
            "safe.py",
            'import os, secrets\n'
            'def user(q):\n'
            '    cur.execute("SELECT * FROM users WHERE id = %s", (q,))\n'
            '    subprocess.run(["ping", "-c1", q], shell=False)\n'
            '    token = secrets.token_urlsafe(32)\n'
            '    password = os.environ["DB_PASSWORD"]\n'
            '    if re.match(r"^[a-z]+$", q):\n'
            '        pass\n',
        )
        write(
            root,
            "safe.js",
            'const apiKey = process.env.API_KEY;\n'
            'const password = "changeme_placeholder";\n'
            'const re = new RegExp("a" + b);\n'
            're.exec("aaa");\n'
            'const html = userInput;\n'
            'el.textContent = html;\n',
        )
        outcome = scan_path(root)
        found = cwes(outcome)

        check("منفی کاذب: کوئری پارامتری گزارش نمی‌شود", "CWE-89" not in found, f"found={found}")
        check("منفی کاذب: subprocess امن گزارش نمی‌شود", "CWE-78" not in found)
        check("منفی کاذب: secrets امن است", "CWE-338" not in found)
        check("منفی کاذب: سکرت از env گزارش نمی‌شود", "CWE-798" not in found)
        check("منفی کاذب: textContent امن است", "CWE-79" not in found)
        check("منفی کاذب: RegExp.exec گزارش نمی‌شود", "CWE-78" not in found)


def test_rules_javascript() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(
            root,
            "server.js",
            'const { exec } = require("child_process");\n'
            'app.get("/u", (req, res) => {\n'
            '  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);\n'
            '  el.innerHTML = req.query.name;\n'
            '  exec(`ls ${req.query.dir}`);\n'
            '  eval(req.query.code);\n'
            '  crypto.createHash("md5").update(pw).digest("hex");\n'
            '  jwt.verify(token, key, { algorithms: ["none"] });\n'
            '  const token = Math.random().toString(36);\n'
            '});\n',
        )
        write(
            root,
            "config.js",
            'module.exports = { cors: { origin: "*" } };\n'
            'const https = require("https");\n'
            'https.request({ rejectUnauthorized: false });\n',
        )
        outcome = scan_path(root)
        found = cwes(outcome)

        for expected in ("CWE-89", "CWE-79", "CWE-78", "CWE-95", "CWE-327", "CWE-347", "CWE-338", "CWE-942", "CWE-295"):
            check(f"JavaScript: {expected} شناسایی شد", expected in found, f"found={found}")


def test_rules_php_java_go() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(
            root,
            "index.php",
            '<?php\n'
            '$sql = mysqli_query($conn, "SELECT * FROM users WHERE id=" . $_GET["id"]);\n'
            'system("ls " . $_GET["dir"]);\n'
            'include $_GET["page"];\n'
            'echo $_GET["name"];\n'
            'unserialize($_COOKIE["sess"]);\n'
            'md5($password);\n',
        )
        write(
            root,
            "UserDao.java",
            'class UserDao {\n'
            '  void run(String id) throws Exception {\n'
            '    Runtime.getRuntime().exec("ls " + id);\n'
            '    stmt.createStatement().executeQuery("SELECT * FROM users WHERE id=" + id);\n'
            '    new ObjectInputStream(in);\n'
            '  }\n'
            '}\n',
        )
        write(
            root,
            "main.go",
            'package main\n'
            'func handler(id string) {\n'
            '    exec.Command("sh", "-c", "ls " + id)\n'
            '    db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))\n'
            '    tls.Config{InsecureSkipVerify: true}\n'
            '    md5.New()\n'
            '}\n',
        )
        outcome = scan_path(root)
        found = cwes(outcome)

        for expected in ("CWE-89", "CWE-78", "CWE-98", "CWE-79", "CWE-502", "CWE-327", "CWE-295"):
            check(f"چندزبانه: {expected} شناسایی شد", expected in found, f"found={found}")

        languages_seen = {
            rule.languages[0] for rule in RULES if rule.id.startswith(("php.", "java.", "go."))
        }
        check("قواعد چندزبانه تعریف شده‌اند", {"php", "java", "go"} <= languages_seen)


def test_secrets_and_guards() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(
            root,
            "src/keys.py",
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
            'GITHUB = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"\n'
            'SLACK = "xoxb-1234567890-abcdefghij"\n'
            'DB = "postgresql://admin:s3cr3t@db.internal:5432/app"\n'
            'KEY = "-----BEGIN RSA PRIVATE KEY-----"\n',
        )
        write(
            root,
            "tests/test_keys.py",
            'DB_URL = "postgresql://admin:s3cr3t@db.internal:5432/app"\n',
        )
        outcome = scan_path(root)
        secret_findings = [f for f in outcome.findings if f.cwe_id == "CWE-798"]

        check("سکرت‌ها: پنج مورد شناسایی شد", len(secret_findings) == 5, f"count={len(secret_findings)}")
        check(
            "سکرت‌ها: مسیر تست نادیده گرفته شد",
            all("tests/" not in (f.location or "") for f in secret_findings),
        )
        check(
            "سکرت‌ها: مقادیر در گزارش تکرار نشدند",
            all("s3cr3t" not in (f.evidence_summary or "") for f in secret_findings),
        )
        check("سکرت‌ها: CWE-798 با شدت بالا", all(f.severity.value == "high" for f in secret_findings))


def test_dedupe_and_validate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(
            root,
            "app.py",
            'os.system("ping " + host)\n'
            'os.system("ping " + host2)\n',
        )
        outcome = scan_path(root)

        check("هر خط یک یافته جدا دارد", len(outcome.findings) == 2, f"count={len(outcome.findings)}")
        check("محل یافته‌ها درست است", sorted(f.location for f in outcome.findings) == ["app.py:1", "app.py:2"])
        check("قاعده در شمارش ثبت شد", outcome.rule_hits.get("python.command_injection") == 2)
        check(
            "PoC شامل نام فایل و شماره خط است",
            "app.py:1" in outcome.findings[0].evidence[-1].raw_data,
        )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write(root, "clean.py", "print('hello')\n")
        outcome = scan_path(root)
        check("کد سالم: بدون یافته", outcome.findings == [] and outcome.files_scanned == 1)

    # قواعد اختصاصی هر زبان از هم جدا هستند (قواعد عمومی روی همه اعمال می‌شوند)
    python_only = {rule.id for rule in rules_for("python") if rule.id.startswith("python.")}
    go_only = {rule.id for rule in rules_for("go") if rule.id.startswith("go.")}
    generic = {rule.id for rule in rules_for("go") if rule.id.startswith("generic.")}
    check(
        "قواعد اختصاصی زبان‌ها با هم تداخلی ندارند",
        python_only and go_only and python_only.isdisjoint(go_only),
    )
    check("قواعد عمومی روی زبان‌ها اعمال می‌شوند", bool(generic))

    summary = rules_summary()
    check(
        "خلاصه قواعد کامل است",
        all({"id", "title", "cwe_id", "languages"} <= set(item) for item in summary),
    )
    check("تعداد قواعد معقول است", len(summary) >= 25, f"count={len(summary)}")


def test_limits() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for index in range(4):
            write(root, f"f{index}.py", 'os.system("ls " + x)\n')

        outcome = scan_path(root, max_files=1)
        check("سقف فایل‌ها اعمال شد", outcome.files_scanned == 1 and outcome.limited is True)
        check("محدودیت در خلاصه ثبت شد", outcome.summary()["limited"] is True)

        outcome = scan_path(root, max_files=MAX_FILES, max_total_bytes=10)
        check("سقف حجم کل اعمال شد", outcome.files_scanned == 0 and outcome.limited is True)


# ──────────────────────────────────────────────
def run_all() -> int:
    RESULTS.clear()

    test_inventory()
    test_rules_python()
    test_no_false_positives()
    test_rules_javascript()
    test_rules_php_java_go()
    test_secrets_and_guards()
    test_dedupe_and_validate()
    test_limits()

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست موفق")

    if failed:
        print("تست‌های ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")

    return 1 if failed else 0


class SourceScanOfflineTests(unittest.TestCase):
    """پوشش unittest تا دستور زیر هم کار کند:
    python -m unittest discover -s tests -p "test_source_scan.py" -v
    """

    def test_source_scan_offline(self) -> None:
        self.assertEqual(run_all(), 0, "برخی از تست‌های اسکن سورس ناموفق بودند")


if __name__ == "__main__":
    sys.exit(run_all())
