"""
خط لوله اسکن سورس‌کد — معادل `code-scanning` در OpenHack، کاملاً قاعده‌ای و بدون API.

مراحل (همان ترتیب OpenHack):
    inventory → rules (hunt) → validate (بررسی شاهد در همان فایل) → dedupe → report

نکته‌ها:
  • کد هرگز اجرا نمی‌شود؛ PoC فقط متن است.
  • هیچ درخواست شبکه‌ای و هیچ کلید/سرویس بیرونی لازم نیست.
  • شدت/CWE/CVSS از روبریك ثابت (core.severity_rubric) می‌آید.
  • این ماژول هیچ وابستگی‌ای به دیتابیس ندارد (تست آفلاین ساده است)؛
    ذخیره‌سازی در core.source_orchestrator انجام می‌شود.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import time

from analyzers.base import Confidence, EvidenceResult, FindingResult
from core.finding_factory import make_finding
from core.poc_templates import render_source_poc
from core.severity_rubric import severity_rank
from core.source_inventory import (
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_LINE_CHARS,
    MAX_TOTAL_BYTES,
    Inventory,
    build_inventory,
)
from core.source_ast import analyze_python
from core.source_rules import TEST_PATH, SourceRule, rules_for

logger = logging.getLogger("shadowscan.source_scanner")

CONTEXT_LINES = 3
MAX_EVIDENCE_CHARS = 4000

# قواعد تحلیل AST (چندخطی) — pattern استفاده نمی‌شود؛ یافته‌ها از core.source_ast می‌آیند
AST_RULES: dict[str, SourceRule] = {
    "CWE-89": SourceRule(
        id="py_ast_sqli_taint",
        title="SQL Injection — رشته‌ی SQL داینامیک به execute() می‌رسد (تحلیل AST)",
        category="sqli",
        cwe_id="CWE-89",
        languages=("python",),
        pattern=re.compile(r"$^"),
        description=(
            "یک رشته‌ی SQL با مقدار غیرثابت (f-string/format/%/الحاق) ساخته شده و به "
            "execute()/executemany() داده می‌شود. ورودی کاربر می‌تواند ساختار کوئری را تغییر دهد."
        ),
        poc_hint="از کوئری پارامتری استفاده کنید: cursor.execute('SELECT … WHERE id = %s', (user_id,))",
        confidence=Confidence.FIRM,
    ),
    "CWE-78": SourceRule(
        id="py_ast_command_taint",
        title="Command Injection — فرمان داینامیک به اجرا داده می‌شود (تحلیل AST)",
        category="command_injection",
        cwe_id="CWE-78",
        languages=("python",),
        pattern=re.compile(r"$^"),
        description=(
            "فرمان پوسته با مقدار غیرثابت به os.system/subprocess.* داده می‌شود یا با shell=True "
            "اجرا می‌شود؛ ورودی کاربر می‌تواند فرمان دلخواه اجرا کند."
        ),
        poc_hint="به‌جای پوسته از آرگومان‌های جدا استفاده کنید: subprocess.run(['ls', path]) بدون shell=True",
        confidence=Confidence.FIRM,
    ),
}

# ──────────────────────────────────────────────
# RESULT
# ──────────────────────────────────────────────
class SourceScanOutcome:
    """خروجی کامل یک اسکن سورس (بدون هیچ شیء دیتابیسی)."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.findings: list[FindingResult] = []
        self.rule_hits: dict[str, int] = {}
        self.inventory: dict = {}
        self.skipped: list[dict] = []
        self.files_scanned = 0
        self.lines_scanned = 0
        self.limited = False
        self.duration_ms = 0

    def summary(self) -> dict:
        by_severity: dict[str, int] = {}

        for finding in self.findings:
            key = finding.severity.value
            by_severity[key] = by_severity.get(key, 0) + 1

        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "lines_scanned": self.lines_scanned,
            "findings": len(self.findings),
            "by_severity": by_severity,
            "rule_hits": self.rule_hits,
            "limited": self.limited,
            "duration_ms": self.duration_ms,
            "inventory": self.inventory,
        }


# ──────────────────────────────────────────────
# API
# ──────────────────────────────────────────────
def scan_path(
    root: str | os.PathLike[str],
    *,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> SourceScanOutcome:
    """ریشه را فهرست‌برداری و قواعد را روی فایل‌های قابل بررسی اجرا می‌کند."""
    started = time.perf_counter()
    inventory = build_inventory(
        root,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    outcome = scan_inventory(inventory)
    outcome.duration_ms = int((time.perf_counter() - started) * 1000)
    return outcome


def scan_inventory(inventory: Inventory) -> SourceScanOutcome:
    """اجرای قواعد روی یک فهرست آماده (قابل تست بدون فایل)."""
    outcome = SourceScanOutcome(root=str(inventory.root))
    outcome.inventory = inventory.summary()
    outcome.skipped = list(inventory.skipped)
    outcome.limited = inventory.limited

    seen: set[tuple[str, int, str]] = set()

    for file in inventory.files:
        outcome.files_scanned += 1
        lines = file.lines
        outcome.lines_scanned += len(lines)
        in_tests = bool(TEST_PATH.search("/" + file.path))

        for rule in rules_for(file.language):
            if rule.skip_in_tests and in_tests:
                continue

            hits = 0

            for index, line in enumerate(lines):
                if not line or len(line) > MAX_LINE_CHARS:
                    continue

                match = rule.pattern.search(line)

                if match is None:
                    continue

                if rule.skip_if is not None and rule.skip_if(line):
                    continue

                dedupe_key = (file.path, index + 1, rule.cwe_id)

                if dedupe_key in seen:
                    continue

                seen.add(dedupe_key)
                hits += 1

                finding = _build_finding(
                    rule=rule,
                    file_path=file.path,
                    lines=lines,
                    index=index,
                    root=str(inventory.root),
                    line=line,
                )

                if finding is not None:
                    outcome.findings.append(finding)

            if hits:
                outcome.rule_hits[rule.id] = outcome.rule_hits.get(rule.id, 0) + hits

        # تحلیل AST پایتون: جریان داده‌ی چندخطی که regex تک‌خطی نمی‌بیند
        if file.language == "python":
            for hit in analyze_python("\n".join(lines)):
                index = int(hit["line"]) - 1
                if index < 0 or index >= len(lines):
                    continue
                dedupe_key = (file.path, index + 1, hit["cwe"])
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                rule = AST_RULES[hit["cwe"]]
                finding = _build_finding(
                    rule=rule,
                    file_path=file.path,
                    lines=lines,
                    index=index,
                    root=str(inventory.root),
                    line=lines[index],
                )
                if finding is not None:
                    finding.description = f"{hit['title']} — محل: {finding.location} (تحلیل AST)"
                    outcome.findings.append(finding)
                    outcome.rule_hits[rule.id] = outcome.rule_hits.get(rule.id, 0) + 1

    # مرتب‌سازی قطعی: ابتدا شدت، سپس مسیر و شماره خط
    outcome.findings.sort(
        key=lambda f: (severity_rank(f.severity), f.location or "")
    )

    return outcome


# ──────────────────────────────────────────────
# BUILDERS
# ──────────────────────────────────────────────
def _build_finding(
    *,
    rule: SourceRule,
    file_path: str,
    lines: list[str],
    index: int,
    root: str,
    line: str,
) -> FindingResult | None:
    """validate: خط شاهد باید همان چیزی باشد که در فایل است."""
    line_no = index + 1
    actual = lines[index] if index < len(lines) else ""

    if actual != line:
        return None  # فایل بین خواندن و بررسی تغییر کرده است

    # در گزارش، مقدار سکرت‌ها هرگز تکرار نمی‌شود
    is_secret = rule.category == "hardcoded_secret"
    excerpt = _excerpt(lines, index, redact=is_secret)
    shown_line = redact_line(line).strip() if is_secret else line.strip()
    location = f"{file_path}:{line_no}"

    finding = make_finding(
        title=rule.title,
        category=rule.category,
        location=location,
        target=root,
        description=(
            f"{rule.description} — محل: {location} (قاعده: {rule.id})"
        ),
        cwe_id=rule.cwe_id,
        severity=rule.severity,
        confidence=rule.confidence,
        http_method="",
        parameter="",
        evidence_summary=f"{location} — {shown_line[:160]}",
        include_poc=False,
        is_exploited=False,
        evidence=[
            EvidenceResult(
                ev_type="code",
                title="کد اطراف خط مشکوک",
                raw_data=excerpt[:MAX_EVIDENCE_CHARS],
                extra_data={
                    "file": file_path,
                    "line": line_no,
                    "end_line": line_no,
                    "rule": rule.id,
                },
            )
        ],
    )

    # PoC متنی (اجرا نشده) — مثل proof agent در OpenHack
    finding.evidence.append(
        EvidenceResult(
            ev_type="poc",
            title="PoC — بازتولید دستی (اجرا نشده)",
            payload=rule.poc_hint,
            raw_data=_poc_text(rule, file_path, line_no, excerpt, actual),
            extra_data={"executed": False, "cwe_id": rule.cwe_id, "rule": rule.id},
        )
    )

    return finding


def _poc_text(
    rule: SourceRule,
    file_path: str,
    line_no: int,
    excerpt: str,
    line: str,
) -> str:
    return render_source_poc(
        title=rule.title,
        file=file_path,
        line=line_no,
        cwe_id=rule.cwe_id,
        code=excerpt,
        hint=rule.poc_hint,
    )


def _excerpt(
    lines: list[str],
    index: int,
    context: int = CONTEXT_LINES,
    *,
    redact: bool = False,
) -> str:
    """چند خط اطراف شاهد با نشانگر «→» روی خط هدف."""
    start = max(0, index - context)
    end = min(len(lines), index + context + 1)
    rows: list[str] = []

    for number in range(start, end):
        marker = "→" if number == index else " "
        content = lines[number].rstrip()
        content = redact_line(content) if redact else content
        rows.append(f"{marker} {number + 1:>4} | {content[:400]}")

    return "\n".join(rows)


def fingerprint(finding: FindingResult) -> str:
    """اثر انگشت یافته (برای تشخیص تکراری‌ها در اسکن‌های بعدی)."""
    raw = f"{finding.location}|{finding.cwe_id}|{finding.evidence_summary}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


# ──────────────────────────────────────────────
# REDACTION (قانون OpenHack: مقدار سکرت در گزارش ذخیره نشود)
# ──────────────────────────────────────────────
_STRING_LITERAL = re.compile(r"([\"'])(?:(?!\1).){6,}\1")
_TOKEN_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
)
_DB_URL_CREDENTIALS = re.compile(
    r"\b(mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:[^\s@/]+@"
)
_PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)

REDACTED = "[REDACTED]"


def redact_line(line: str) -> str:
    """
    مقادیر محرمانه یک خط را جایگزین می‌کند. فقط برای یافته‌های دسته
    hardcoded_secret استفاده می‌شود تا خود گزارش به منبع افشا تبدیل نشود.
    """
    out = _DB_URL_CREDENTIALS.sub(lambda m: f"{m.group(1)}://{REDACTED}@", line)
    out = _STRING_LITERAL.sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(1)}", out)

    for pattern in _TOKEN_PATTERNS:
        out = pattern.sub(REDACTED, out)

    out = _PRIVATE_KEY_HEADER.sub(lambda m: f"-----BEGIN {m.group(1) or ''}PRIVATE KEY-----", out)

    return out
