"""
فهرست‌برداری از کد منبع — معادل بخش «inventory/coverage» در OpenHack code-scanning.

این ماژول فقط فایل‌های قابل بررسی را پیدا می‌کند: کد را اجرا نمی‌کند، هیچ درخواستی
ارسال نمی‌کند و به هیچ API یا مدل زبانی نیاز ندارد.

قواعد پوشش (coverage):
  • پوشه‌های وابستگی/ساخت (node_modules، .venv، dist، …) نادیده گرفته می‌شوند.
  • الگوهای .gitignore و .shadowscanignore رعایت می‌شوند (ساده، بدون پشتیبانی از «!»).
  • Symlink دنبال نمی‌شود و هیچ فایلی بیرون از ریشه اسکن خوانده نمی‌شود.
  • سقف‌ها: حجم فایل، تعداد فایل‌ها و حجم کل. در صورت رسیدن به سقف،
    `limited=True` می‌شود و موردهای کنارگذاشته‌شده با دلیل ثبت می‌شوند.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

# ──────────────────────────────────────────────
# سقف‌ها (کم و قابل پیش‌بینی)
# ──────────────────────────────────────────────
MAX_FILE_BYTES = 512 * 1024          # ۵۱۲ کیلوبایت برای هر فایل
MAX_TOTAL_BYTES = 8 * 1024 * 1024    # ۸ مگابایت کل
MAX_FILES = 2000                     # حداکثر تعداد فایل
MAX_LINE_CHARS = 3000                # پنجرهٔ چانک برای خطوط بلند؛ خط بلندتر از این تکه‌تکه اسکن می‌شود (نه اینکه رد شود)
DEFAULT_PER_FILE_TIMEOUT_S = 10.0    # مهلت پیش‌فرض بررسی هر فایل (ثانیه)
DEFAULT_MAX_SCAN_DURATION_S = 1800     # مهلت کل اسکن سورس (ثانیه)
DEFAULT_MAX_CONCURRENT_FILES = 1       # پیش‌فرض ترتیبی؛ با تنظیمات قابل افزایش

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git", ".hg", ".svn",
        "node_modules", "bower_components", "vendor", "site-packages",
        ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache",
        "dist", "build", "out", "target", ".next", ".nuxt", "coverage",
        ".idea", ".vscode", ".tox", ".ruff_cache", ".gradle",
        "test_certs",
    }
)

IGNORE_FILES: tuple[str, ...] = (".gitignore", ".shadowscanignore")

# پسوند → زبان. فقط همین زبان‌ها اسکن می‌شوند.
LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".php": "php",
    ".java": "java",
    ".go": "go",
}


@dataclass
class SourceFile:
    """یک فایل متنی آماده بررسی."""

    path: str          # مسیر نسبی با جداکننده «/»
    language: str
    text: str
    size: int

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class Inventory:
    """نتیجه فهرست‌برداری از یک ریشه."""

    root: Path
    files: list[SourceFile] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    warnings: list[dict] = field(default_factory=list)
    total_bytes: int = 0
    limited: bool = False

    def summary(self) -> dict:
        languages: dict[str, int] = {}

        for file in self.files:
            languages[file.language] = languages.get(file.language, 0) + 1

        return {
            "root": str(self.root),
            "files": len(self.files),
            "bytes": self.total_bytes,
            "skipped": len(self.skipped),
            "warnings": len(self.warnings),
            "limited": self.limited,
            "languages": languages,
        }


# ──────────────────────────────────────────────
# IGNORE PATTERNS
# ──────────────────────────────────────────────
def _load_ignore_patterns(root: Path) -> list[str]:
    """
    الگوهای ساده از .gitignore و .shadowscanignore.
    خطوط با «#» کامنت‌اند و خطوط «!» (استثنا) پشتیبانی نمی‌شوند.
    """
    patterns: list[str] = []

    for name in IGNORE_FILES:
        candidate = root / name

        if not candidate.is_file():
            continue

        try:
            content = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for raw in content.splitlines():
            line = raw.strip()

            if not line or line.startswith("#") or line.startswith("!"):
                continue

            patterns.append(line)

    return patterns


def _matches_ignore(rel_posix: str, patterns: list[str]) -> bool:
    parts = rel_posix.split("/")

    for pattern in patterns:
        cleaned = pattern.strip("/")

        if not cleaned:
            continue

        if "/" in cleaned:
            if fnmatch.fnmatch(rel_posix, cleaned) or rel_posix.startswith(cleaned + "/"):
                return True
        elif any(fnmatch.fnmatch(part, cleaned) for part in parts):
            return True

    return False


# ──────────────────────────────────────────────
# INVENTORY
# ──────────────────────────────────────────────
def build_inventory(
    root: str | os.PathLike[str],
    *,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> Inventory:
    """
    ریشه را می‌پیماید و لیست فایل‌های قابل بررسی را برمی‌گرداند.
    ریشه می‌تواند یک پوشه یا یک فایل تنها باشد.
    """
    root_path = Path(root).expanduser()

    if not root_path.exists():
        raise ValueError(f"مسیر پیدا نشد: {root_path}")

    resolved = root_path.resolve()
    inventory = Inventory(root=resolved)

    if resolved.is_file():
        file = _read_file(resolved, resolved.parent, max_file_bytes, inventory)

        if file is not None:
            inventory.files.append(file)
            inventory.total_bytes += file.size

        return inventory

    patterns = _load_ignore_patterns(resolved)

    for current, dirnames, filenames in os.walk(resolved, topdown=True, followlinks=False):
        current_path = Path(current)

        # حذف پوشه‌های نادیده‌گرفته‌شده از پیمایش
        kept: list[str] = []

        for name in sorted(dirnames):
            candidate = current_path / name

            if name in SKIP_DIRS or name.startswith(".") and name not in {".github", ".gitlab"}:
                inventory.skipped.append(
                    {"path": _rel(candidate, resolved), "reason": "directory skipped"}
                )
                continue

            if candidate.is_symlink():
                inventory.skipped.append(
                    {"path": _rel(candidate, resolved), "reason": "symlink"}
                )
                continue

            kept.append(name)

        dirnames[:] = kept

        for name in sorted(filenames):
            candidate = current_path / name
            rel = _rel(candidate, resolved)

            if inventory.limited:
                inventory.skipped.append({"path": rel, "reason": "limit reached"})
                continue

            if len(inventory.files) >= max_files:
                inventory.limited = True
                inventory.skipped.append({"path": rel, "reason": "max_files reached"})
                continue

            if candidate.is_symlink():
                inventory.skipped.append({"path": rel, "reason": "symlink"})
                continue

            if _matches_ignore(rel, patterns):
                inventory.skipped.append({"path": rel, "reason": "ignored"})
                continue

            language = LANGUAGE_BY_SUFFIX.get(candidate.suffix.lower())

            if language is None:
                inventory.skipped.append({"path": rel, "reason": "unsupported language"})
                continue

            file = _read_file(candidate, resolved, max_file_bytes, inventory)

            if file is None:
                continue

            if inventory.total_bytes + file.size > max_total_bytes:
                inventory.limited = True
                inventory.skipped.append({"path": rel, "reason": "max_total_bytes reached"})
                continue

            file.path = rel
            inventory.files.append(file)
            inventory.total_bytes += file.size

    return inventory


# ──────────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────────
def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _read_file(
    path: Path,
    root: Path,
    max_file_bytes: int,
    inventory: Inventory,
) -> SourceFile | None:
    """فایل را می‌خواند؛ در صورت رد شدن، دلیلش را در inventory.skipped ثبت می‌کند."""
    rel = _rel(path, root)

    try:
        # محافظت: فایل باید واقعاً داخل ریشه باشد (حتی با symlink)
        resolved_file = path.resolve()
        resolved_file.relative_to(root.resolve())
    except (OSError, ValueError):
        inventory.skipped.append({"path": rel, "reason": "outside root"})
        return None

    try:
        size = path.stat().st_size
    except OSError:
        inventory.skipped.append({"path": rel, "reason": "unreadable"})
        return None

    if size > max_file_bytes:
        inventory.skipped.append({"path": rel, "reason": "too large"})
        return None

    lang = LANGUAGE_BY_SUFFIX.get(path.suffix.lower())

    if lang is None:
        inventory.skipped.append({"path": rel, "reason": "unsupported language"})
        return None

    try:
        raw = path.read_bytes()
    except OSError:
        inventory.skipped.append({"path": rel, "reason": "unreadable"})
        return None

    if b"\x00" in raw[:4096]:
        inventory.skipped.append({"path": rel, "reason": "binary"})
        return None

    text = raw.decode("utf-8", errors="replace")

    if "\ufffd" in text:
        # دیکود lossy: فایل اسکن می‌شود ولی به‌عنوان decode_error در گزارش ثبت می‌شود (پوشش ناقص)
        inventory.warnings.append({"path": rel, "reason": "decode: utf-8 lossy replacement"})

    return SourceFile(path=rel, language=lang, text=text, size=size)
