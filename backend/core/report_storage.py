"""Centralized report file lifecycle service (Stage 08).

Reuses Stage 02 helpers from core.reports; never duplicates path/atomic-write logic.
Only files inside reports_dir with expected report extensions may be unlinked, and
only after verifying no valid Report row still references the same canonical path.
"""

from __future__ import annotations

import os
import stat
import uuid
from datetime import UTC, datetime
from pathlib import Path

from core.reports import safe_report_path
from core.secure_logging import redact_secrets

ALLOWED_SUFFIXES = frozenset((".html", ".json", ".csv", ".sarif.json"))
REPORT_SUFFIXES = tuple(sorted(ALLOWED_SUFFIXES, key=len, reverse=True))
TEMP_SUFFIX = ".tmp"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class ReportStorageError(Exception):
    """Base error for report lifecycle operations."""


class ReportPathError(ReportStorageError, ValueError):
    """Path is invalid, outside reports_dir, or suspicious."""


class ReportCleanupPermanentError(ReportStorageError):
    """Non-retryable filesystem/ownership error."""


class ReportCleanupTransientError(ReportStorageError):
    """Retryable filesystem error (e.g. Windows file lock)."""


def reports_root() -> Path:
    """Resolve the configured reports root (shared with api/routes/reports.py)."""
    from config import get_settings

    settings = get_settings()
    path = Path(settings.reports_dir)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[1] / settings.reports_dir
    return path.resolve()


def canonical_report_path(root: str | Path, stored_path: str | Path) -> str:
    """Normalize a legacy absolute or new relative path to a root-relative POSIX path."""
    root_path = Path(root).resolve()
    try:
        resolved = safe_report_path(root_path, stored_path)
    except ValueError as exc:
        raise ReportPathError(redact_secrets(str(exc))) from None
    if resolved == root_path or root_path not in resolved.parents:
        raise ReportPathError("Report path is outside the allowed reports directory")
    return resolved.relative_to(root_path).as_posix()


def is_expected_report_name(name: str) -> bool:
    """Extension AND non-temp check; extension alone never proves ownership."""
    lower = str(name or "").lower()
    if not lower or lower.endswith(TEMP_SUFFIX) or lower.startswith("."):
        return False
    return any(lower.endswith(suffix) for suffix in REPORT_SUFFIXES)


def _check_no_symlink_components(root: Path, target: Path) -> None:
    """Reject symlinks / Windows junctions / reparse points along the whole path."""
    rel = target.relative_to(root)
    cur = root
    for part in rel.parts:
        cur = cur / part
        try:
            st = cur.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise ReportCleanupPermanentError("Symlink or reparse point in report path")
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise ReportCleanupPermanentError("Windows reparse point / junction in report path")


def safe_unlink_report(root: str | Path, stored_path: str | Path) -> str:
    """Safely unlink a single report file; returns 'deleted' or 'missing'."""
    root_path = Path(root).resolve()
    rel = canonical_report_path(root_path, stored_path)
    target = safe_report_path(root_path, rel)
    if not is_expected_report_name(target.name):
        raise ReportCleanupPermanentError("Unexpected report file name or extension")
    parent = target.parent
    if parent != root_path and root_path not in parent.parents:
        raise ReportCleanupPermanentError("Report parent directory is outside reports root")
    _check_no_symlink_components(root_path, target)
    _check_no_symlink_components(root_path, parent)

    try:
        if not target.exists():
            return "missing"
        st = target.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ReportCleanupPermanentError("Report path is not a regular file")
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            os.unlink(str(target))
            return "deleted"
        try:
            os.unlink(target.name, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        return "deleted"
    except FileNotFoundError:
        return "missing"
    except ReportCleanupPermanentError:
        raise
    except OSError as exc:
        raise ReportCleanupTransientError(redact_secrets(str(exc))) from None


def classify_cleanup_error(exc: BaseException) -> str:
    """Return 'permanent' or 'transient' for retry policy."""
    if isinstance(exc, ReportCleanupPermanentError):
        return "permanent"
    if isinstance(exc, ReportCleanupTransientError):
        return "transient"
    text = str(exc).lower()
    if any(token in text for token in ("symlink", "reparse", "outside", "unexpected", "not a regular file", "ownership")):
        return "permanent"
    if any(code in text for code in ("winerror 32", "winerror 33", "ebusy", "etxtbsy", "permission denied", "eacces")):
        return "transient"
    return "transient" if isinstance(exc, OSError) else "permanent"


async def has_remaining_reference(session, root: str | Path, rel_path: str, *, exclude_report_id=None) -> bool:
    """Check whether another valid Report row still points to the same canonical file."""
    from sqlalchemy import select
    from models.schemas import Report

    target = canonical_report_path(root, rel_path)
    rows = (await session.execute(select(Report.id, Report.file_path))).all()
    for report_id, stored in rows:
        if exclude_report_id is not None and str(report_id) == str(exclude_report_id):
            continue
        if not stored:
            continue
        try:
            if canonical_report_path(root, stored) == target:
                return True
        except ReportPathError:
            continue
    return False


async def collect_target_report_paths(session, root: str | Path, target_id: uuid.UUID) -> list[str]:
    """Collect canonical relative report paths BEFORE deleting a Target."""
    from sqlalchemy import select
    from models.schemas import Report, Scan

    rows = (
        await session.execute(
            select(Report.file_path)
            .join(Scan, Report.scan_id == Scan.id)
            .where(Scan.target_id == target_id)
        )
    ).scalars().all()
    paths: list[str] = []
    for stored in rows:
        if not stored:
            continue
        try:
            path = canonical_report_path(root, stored)
        except ReportPathError:
            continue
        if path not in paths:
            paths.append(path)
    return paths


async def enqueue_cleanup_jobs(session, root: str | Path, paths: list[str], *, report_id=None) -> int:
    """Create deduplicated cleanup jobs in the caller's transaction (no file deletion)."""
    from sqlalchemy import select
    from models.schemas import ReportCleanupJob

    created = 0
    for rel in paths:
        canonical = canonical_report_path(root, rel)
        existing = (
            await session.execute(
                select(ReportCleanupJob.id).where(
                    ReportCleanupJob.relative_path == canonical,
                    ReportCleanupJob.status.in_(("pending", "processing", "retry")),
                )
            )
        ).first()
        if existing:
            continue
        now = datetime.now(UTC)
        session.add(
            ReportCleanupJob(
                report_id=report_id,
                relative_path=canonical,
                status="pending",
                attempts=0,
                max_attempts=5,
                next_retry_at=now,
                created_at=now,
                updated_at=now,
                last_error=None,
            )
        )
        created += 1
    return created


def is_temp_or_recent(path: Path, *, recent_seconds: int = 60) -> bool:
    """Avoid flagging in-flight atomic writes as definite orphans."""
    import time

    name = path.name.lower()
    if name.startswith(".") or name.endswith(TEMP_SUFFIX):
        return True
    try:
        return (time.time() - path.stat().st_mtime) < recent_seconds
    except OSError:
        return True


def inspect_reports(root, references, jobs):
    """Compare stored references with files without changing either."""
    from collections import Counter

    root = Path(root).resolve()
    refs = Counter()
    invalid = 0
    for name in references:
        try:
            refs[canonical_report_path(root, name or "")] += 1
        except (ValueError, OSError):
            invalid += 1
    existing = set()
    sizes = []
    if not root.is_dir():
        raise FileNotFoundError("Reports directory unavailable")
    for path in root.rglob("*"):
        if not is_expected_report_name(path.name):
            continue
        try:
            rel = canonical_report_path(root, path)
            if path.is_file():
                existing.add(rel)
                if rel not in refs and not is_temp_or_recent(path):
                    sizes.append(path.stat().st_size)
        except (ValueError, OSError):
            invalid += 1
    return dict(total_report_files=len(existing), referenced_files=len(existing.intersection(refs)),
                orphan_candidates=len(sizes), missing_files=len(set(refs) - existing),
                shared_files=sum(n > 1 for n in refs.values()), invalid_paths=invalid,
                pending_cleanup_jobs=sum(jobs.get(k, 0) for k in ("pending", "processing", "retry")),
                failed_cleanup_jobs=jobs.get("failed", 0), estimated_orphan_size_bytes=sum(sizes),
                dry_run=True)
