"""Persistent PostgreSQL-backed report cleanup worker (Stage 08).

Claims committed jobs atomically with FOR UPDATE SKIP LOCKED, supports lease
expiry recovery, bounded exponential retries, idempotent file deletion and
graceful shutdown. No Redis/Celery/cloud dependency.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta

from core.secure_logging import redact_secrets

logger = logging.getLogger("shadowscan.report_cleanup")
DEFAULT_RETRY_DELAYS = (30, 120, 600, 1800)
ACTIVE_STATUSES = ("pending", "processing", "retry")


def retry_delay(attempts: int, delays=DEFAULT_RETRY_DELAYS) -> int:
    """Seconds until the next retry; attempts is 1-based after increment."""
    index = max(0, int(attempts) - 1)
    return int(delays[min(index, len(delays) - 1)])


def worker_id() -> str:
    import os
    import socket

    return f"{socket.gethostname()[:40]}-{os.getpid()}"


async def claim_jobs(session, *, batch_size: int, lease_seconds: int, owner: str) -> list[dict]:
    """Atomically claim up to batch_size due/expired jobs (FOR UPDATE SKIP LOCKED)."""
    from sqlalchemy import text

    cutoff = datetime.now(UTC) - timedelta(seconds=lease_seconds)
    stmt = text(
        """
        UPDATE report_cleanup_jobs
        SET status = 'processing',
            attempts = attempts + 1,
            locked_at = :now,
            locked_by = :owner,
            updated_at = :now
        WHERE id IN (
            SELECT id FROM report_cleanup_jobs
            WHERE (status IN ('pending', 'retry') AND next_retry_at <= :now)
               OR (status = 'processing' AND locked_at < :cutoff)
            ORDER BY next_retry_at, created_at, id
            FOR UPDATE SKIP LOCKED
            LIMIT :batch_size
        )
        RETURNING id, relative_path, attempts, max_attempts, locked_by
        """
    )
    result = await session.execute(
        stmt,
        {"now": datetime.now(UTC), "cutoff": cutoff, "owner": owner, "batch_size": batch_size},
    )
    return [dict(row) for row in result.mappings().all()]


async def _finish_job(session, job: dict, *, owner: str, status: str, error: str | None = None,
                      next_retry_at=None, completed: bool = False) -> bool:
    """Only the current lease owner may finalize a job (guards re-assignment)."""
    from sqlalchemy import text

    now = datetime.now(UTC)
    result = await session.execute(
        text(
            """
            UPDATE report_cleanup_jobs
            SET status = :status, last_error = :error, next_retry_at = :next_retry_at,
                completed_at = :completed_at, locked_at = NULL, locked_by = NULL, updated_at = :now
            WHERE id = :id AND locked_by = :owner
            """
        ),
        {
            "status": status,
            "error": redact_secrets(error) if error else None,
            "next_retry_at": next_retry_at or now,
            "completed_at": now if completed else None,
            "now": now,
            "id": job["id"],
            "owner": owner,
        },
    )
    return bool(result.rowcount)


async def process_job(session, root, job: dict, *, owner: str, delays=DEFAULT_RETRY_DELAYS) -> str:
    """Process one claimed job; returns final status ('completed'/'skipped'/'retry'/'failed')."""
    from core.report_storage import (
        ReportCleanupPermanentError,
        classify_cleanup_error,
        has_remaining_reference,
        safe_unlink_report,
    )

    rel = str(job.get("relative_path") or "")
    try:
        if await has_remaining_reference(session, root, rel):
            await _finish_job(
                session, job, owner=owner, status="skipped",
                error="shared reference retained: file not deleted", completed=True,
            )
            return "skipped"
        outcome = await asyncio.to_thread(safe_unlink_report, root, rel)
        if outcome in ("deleted", "missing"):  # idempotent after crash before status update
            await _finish_job(session, job, owner=owner, status="completed", completed=True)
            return "completed"
        raise ReportCleanupPermanentError("unexpected cleanup outcome")
    except Exception as exc:
        kind = classify_cleanup_error(exc)
        attempts = int(job.get("attempts") or 1)
        max_attempts = int(job.get("max_attempts") or 5)
        if kind == "permanent":
            await _finish_job(session, job, owner=owner, status="failed", error=str(exc), completed=True)
            return "failed"
        if attempts < max_attempts:
            delay = retry_delay(attempts, delays)
            await _finish_job(
                session, job, owner=owner, status="retry", error=str(exc),
                next_retry_at=datetime.now(UTC) + timedelta(seconds=delay),
            )
            return "retry"
        await _finish_job(session, job, owner=owner, status="failed", error=str(exc), completed=True)
        return "failed"


async def run_cycle(session_factory, settings, *, stop_event: asyncio.Event | None = None) -> int:
    """Run one bounded batch on an independent session; returns number of processed jobs."""
    from core.report_storage import reports_root

    owner = worker_id()
    session = session_factory()
    processed = 0
    try:
        jobs = await claim_jobs(
            session,
            batch_size=settings.report_cleanup_batch_size,
            lease_seconds=settings.report_cleanup_lease_seconds,
            owner=owner,
        )
        root = reports_root()
        for job in jobs:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                await process_job(session, root, job, owner=owner)
                await session.commit()
                processed += 1
            except Exception as exc:
                await session.rollback()
                logger.error("Cleanup job failed (%s): %s", type(exc).__name__, redact_secrets(str(exc)))
    finally:
        await session.close()
    return processed


async def worker_loop(session_factory, settings, stop_event: asyncio.Event) -> None:
    """Long-running async loop with graceful shutdown; starts only after init_db succeeds."""
    while not stop_event.is_set():
        try:
            processed = await run_cycle(session_factory, settings, stop_event=stop_event)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Cleanup cycle failed (%s): %s", type(exc).__name__, redact_secrets(str(exc)))
            processed = 0
        interval = settings.report_cleanup_interval_seconds
        if processed >= settings.report_cleanup_batch_size:
            interval = 0
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(0.1, interval))
        except asyncio.TimeoutError:
            pass


async def start_cleanup_worker(settings) -> tuple[asyncio.Task, asyncio.Event]:
    from models.database import _session_factory

    stop_event = asyncio.Event()
    task = asyncio.create_task(worker_loop(_session_factory, settings, stop_event), name="shadowscan-report-cleanup")
    return task, stop_event


async def stop_cleanup_worker(handle: tuple[asyncio.Task, asyncio.Event]) -> None:
    task, stop_event = handle
    stop_event.set()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
