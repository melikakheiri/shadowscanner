"""
diff اسکن سورس نسبت به شاخه‌ی پایه‌ی git — فقط یافته‌های فایل‌های تغییرکرده.

config: {"git_base": "main"}  →  فایل‌های تغییرکرده نسبت به main (merge-base) بررسی می‌شوند.
اگر git در دسترس نباشد یا شاخه وجود نداشته باشد، اسکن کامل انجام می‌شود و علت ثبت می‌شود.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


def _git(root: str, *args: str) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", root, *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    if completed.returncode != 0:
        return None

    return completed.stdout


def is_git_repo(root: str) -> bool:
    return _git(root, "rev-parse", "--is-inside-work-tree") is not None


BASE_NAME_RE = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,127}$")


def valid_base(base: str) -> bool:
    """نام شاخه/تگ باید شبیه ref باشد و با «-» شروع نشود (جلوگیری از تزریق آرگومان به git)."""
    return bool(base) and bool(BASE_NAME_RE.match(base)) and not base.startswith("-") and ".." not in base


def changed_files(root: str, base: str = "main", include_uncommitted: bool = True) -> set[str] | None:
    """
    مجموعه‌ی مسیرهای (نسبی، posix) فایل‌های تغییرکرده نسبت به merge-base با base.
    None یعنی git در دسترس نیست یا base نامعتبر است.
    """
    root_path = Path(root)
    if not valid_base(base):
        return None

    if _git(str(root_path), "rev-parse", "--verify", "--quiet", base) is None:
        return None

    names = _git(str(root_path), "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD")
    changed = {line.strip() for line in (names or "").splitlines() if line.strip()}

    if include_uncommitted:
        extra = _git(str(root_path), "diff", "--name-only", "--diff-filter=ACMR", "HEAD") or ""
        changed |= {line.strip() for line in extra.splitlines() if line.strip()}

    return changed


def filter_findings(findings: list, changed: set[str]) -> tuple[list, int]:
    """یافته‌هایی که مسیرشان (location = path:line) در changed است را نگه می‌دارد."""
    kept = []

    for finding in findings:
        location = str(getattr(finding, "location", "") or "")
        path = location.rsplit(":", 1)[0].replace("\\", "/")
        normalized = path[len("../"):] if path.startswith("../") else path

        if normalized in changed or path in changed or normalized.lstrip("/") in changed:
            kept.append(finding)

    return kept, len(findings) - len(kept)
