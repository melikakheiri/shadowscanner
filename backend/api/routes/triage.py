"""
روت‌های تریاژ یافته‌ها (فاز ۳ + مرحله ۶) — اینباکس Server-Side، آمار دقیق و CSV کامل.

Endpoints (پیشوند /api/triage):
    GET   /                → pagination/filter/search/sort سرور-side + counts SQL
    GET   /stats           → آمار کلی مستقل از فیلترهای اینباکس + ۵ یافته مهم
    GET   /top             → ۵ یافته مهم از کل مجموعه مجاز
    GET   /export.csv      → خروجی CSV جریانی از تمام نتایج منطبق (بدون page_size)
    GET   /{finding_id}    → تریاژ یک یافته
    PATCH /{finding_id}    → تغییر وضعیت / اعتبارسنجی / یادداشت

هیچ کلید یا توکنی از این مسیرها برنمی‌گردد (قانون OpenHack).
"""

from __future__ import annotations

import csv
import io
import math
import uuid
from datetime import UTC, datetime

import logging
import re

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.secure_logging import redact_secrets, safe_error_text
from models.database import get_session
from models.schemas import Finding
from models.triage import (
    DEFAULT_STATUS,
    DEFAULT_VALIDATION,
    MAX_NOTE_LENGTH,
    TRIAGE_STATUSES,
    TRIAGE_VALIDATIONS,
    FindingTriage,
)

router = APIRouter()

MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
MAX_SEARCH_LENGTH = 200
CSV_BATCH_SIZE = 200
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SORT_ALLOWLIST = frozenset(
    {"created_at", "updated_at", "severity", "risk_score", "title", "status"}
)
CSV_COLUMNS = (
    "finding_id", "scan_id", "title", "severity", "confidence", "category",
    "cwe_id", "location", "parameter", "risk_score", "status", "validation",
    "note", "created_at", "updated_at",
)


class TriageUpdate(BaseModel):
    """Partial update: only fields present in model_fields_set are applied.

    null for status/validation/note is treated as 'not provided'; note="" clears
    the note. expected_version (or If-Match) enables optimistic concurrency.
    """
    status: str | None = None
    validation: str | None = None
    note: str | None = Field(default=None, max_length=MAX_NOTE_LENGTH)
    expected_version: int | None = Field(default=None, ge=0)


class TriageResponse(BaseModel):
    finding_id: uuid.UUID
    status: str
    validation: str
    note: str
    updated_at: datetime
    version: int = 1

    class Config:
        from_attributes = True


# ── Helpers ──────────────────────────────────
def _validate(status: str | None, validation: str | None) -> None:
    if status is not None and status not in TRIAGE_STATUSES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid status. Allowed: {', '.join(TRIAGE_STATUSES)}",
        )
    if validation is not None and validation not in TRIAGE_VALIDATIONS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid validation. Allowed: {', '.join(TRIAGE_VALIDATIONS)}",
        )


def _validate_pagination(page: int, page_size: int) -> None:
    if page < 1:
        raise HTTPException(status_code=422, detail="page must be >= 1")
    if page_size < 1 or page_size > MAX_PAGE_SIZE:
        raise HTTPException(
            status_code=422, detail=f"page_size must be between 1 and {MAX_PAGE_SIZE}"
        )


def _validate_sort(sort_by: str, sort_order: str) -> None:
    if sort_by not in SORT_ALLOWLIST:
        raise HTTPException(
            status_code=422, detail=f"sort_by must be one of {', '.join(sorted(SORT_ALLOWLIST))}"
        )
    if sort_order not in {"asc", "desc"}:
        raise HTTPException(status_code=422, detail="sort_order must be 'asc' or 'desc'")


def _escape_like(text: str) -> str:
    """Literal handling of SQL wildcard characters (%, _, \\)."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _triage_columns():
    eff_status = func.coalesce(FindingTriage.status, DEFAULT_STATUS)
    eff_validation = func.coalesce(FindingTriage.validation, DEFAULT_VALIDATION)
    return (
        Finding.id.label("finding_id"),
        Finding.scan_id,
        Finding.title,
        Finding.severity,
        Finding.confidence,
        Finding.category,
        Finding.cwe_id,
        Finding.location,
        Finding.parameter,
        Finding.risk_score,
        Finding.created_at,
        eff_status.label("status"),
        eff_validation.label("validation"),
        func.coalesce(FindingTriage.note, "").label("note"),
        func.coalesce(FindingTriage.updated_at, Finding.created_at).label("updated_at"),
    )


def _base_statement(
    *,
    status: str | None = None,
    validation: str | None = None,
    severity: str | None = None,
    scan_id: uuid.UUID | str | None = None,
    category: str | None = None,
    cwe_id: str | None = None,
    q: str | None = None,
):
    """Shared FROM/WHERE for inbox, stats, top and CSV export.

    LEFT OUTER JOIN keeps findings without a FindingTriage row; COALESCE applies
    the project's default status/validation. All filters run in SQL before LIMIT/OFFSET.
    """
    eff_status = func.coalesce(FindingTriage.status, DEFAULT_STATUS)
    eff_validation = func.coalesce(FindingTriage.validation, DEFAULT_VALIDATION)
    stmt = select(*_triage_columns()).outerjoin(
        FindingTriage, FindingTriage.finding_id == Finding.id
    )
    conditions = []
    if severity:
        conditions.append(func.lower(func.coalesce(Finding.severity, "info")) == severity.strip().lower())
    if status:
        conditions.append(eff_status == status)
    if validation:
        conditions.append(eff_validation == validation)
    if scan_id is not None:
        conditions.append(Finding.scan_id == scan_id)
    if category:
        conditions.append(func.lower(func.coalesce(Finding.category, "")) == category.strip().lower())
    if cwe_id:
        conditions.append(func.lower(func.coalesce(Finding.cwe_id, "")) == cwe_id.strip().lower())
    if q:
        search = q.strip()
        if len(search) > MAX_SEARCH_LENGTH:
            raise HTTPException(status_code=422, detail=f"q exceeds {MAX_SEARCH_LENGTH} characters")
        pattern = _escape_like(search.lower())
        conditions.append(
            or_(
                func.lower(func.coalesce(Finding.title, "")).like(pattern, escape="\\"),
                func.lower(func.coalesce(Finding.location, "")).like(pattern, escape="\\"),
                func.lower(func.coalesce(Finding.category, "")).like(pattern, escape="\\"),
                func.lower(func.coalesce(Finding.cwe_id, "")).like(pattern, escape="\\"),
            )
        )
    if conditions:
        stmt = stmt.where(and_(*conditions))
    return stmt


def _sort_expression(sort_by: str):
    if sort_by == "created_at":
        return Finding.created_at
    if sort_by == "updated_at":
        return func.coalesce(FindingTriage.updated_at, Finding.created_at)
    if sort_by == "severity":
        return case(SEVERITY_ORDER, value=func.lower(func.coalesce(Finding.severity, "info")), else_=99)
    if sort_by == "risk_score":
        return Finding.risk_score
    if sort_by == "title":
        return func.lower(func.coalesce(Finding.title, ""))
    if sort_by == "status":
        return func.coalesce(FindingTriage.status, DEFAULT_STATUS)
    raise HTTPException(status_code=422, detail="Unsupported sort_by")


def _apply_sort(stmt, sort_by: str = "created_at", sort_order: str = "desc", *, secondary=None):
    """Deterministic order: NULLs last + Finding.id tie-breaker."""
    expr = _sort_expression(sort_by)
    ordered = expr.desc().nulls_last() if sort_order == "desc" else expr.asc().nulls_last()
    order_by = [ordered]
    if secondary is not None:
        order_by.append(secondary)
    order_by.append(Finding.id.asc())
    return stmt.order_by(*order_by)


def _row_to_dict(row) -> dict:
    data = {k: redact_secrets(v) if isinstance(v, str) else v for k,v in dict(row).items()}
    return {
        "finding_id": str(data.get("finding_id")),
        "scan_id": str(data.get("scan_id")),
        "title": data.get("title") or "",
        "severity": data.get("severity") or "info",
        "confidence": data.get("confidence") or "",
        "category": data.get("category") or "",
        "cwe_id": data.get("cwe_id"),
        "location": data.get("location"),
        "parameter": data.get("parameter"),
        "risk_score": data.get("risk_score"),
        "status": data.get("status") or DEFAULT_STATUS,
        "validation": data.get("validation") or DEFAULT_VALIDATION,
        "note": data.get("note") or "",
        "created_at": data["created_at"].isoformat() if data.get("created_at") else None,
        "updated_at": data["updated_at"].isoformat() if data.get("updated_at") else None,
    }


async def _counts(session: AsyncSession, stmt) -> dict:
    """SQL aggregate counts over ALL rows matching filters (independent of page)."""
    sub = stmt.subquery()
    total = (await session.execute(select(func.count()).select_from(sub))).scalar_one()
    severity_key = func.lower(func.coalesce(sub.c.severity, "info"))
    by_severity_rows = (
        await session.execute(
            select(severity_key, func.count())
            .select_from(sub)
            .group_by(severity_key)
        )
    ).all()
    by_status_rows = (
        await session.execute(select(sub.c.status, func.count()).select_from(sub).group_by(sub.c.status))
    ).all()
    by_validation_rows = (
        await session.execute(select(sub.c.validation, func.count()).select_from(sub).group_by(sub.c.validation))
    ).all()
    by_severity = {str(k): int(v) for k, v in by_severity_rows}
    by_status = {str(k): int(v) for k, v in by_status_rows}
    by_validation = {str(k): int(v) for k, v in by_validation_rows}
    return {
        "total": int(total),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_validation": by_validation,
        "open_findings": by_status.get(DEFAULT_STATUS, 0),
        "validated_findings": by_validation.get("validated", 0),
    }


def _csv_safe(value) -> str:
    """Excel formula injection protection plus credential redaction."""
    if value is None:
        return ""
    text = redact_secrets(str(value))
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


async def _require_finding(session: AsyncSession, finding_id: uuid.UUID) -> Finding:
    finding = await session.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


def _triage_response(row, finding=None) -> TriageResponse:
    """Read-only response; non-persisted triage uses version 0 and finding.created_at."""
    if row is None:
        return TriageResponse(
            finding_id=(finding.id if finding is not None else uuid.uuid4()),
            status=DEFAULT_STATUS,
            validation=DEFAULT_VALIDATION,
            note="",
            updated_at=(finding.created_at if finding is not None and finding.created_at else datetime.now(UTC)),
            version=0,
        )
    return TriageResponse(
        finding_id=row.finding_id,
        status=row.status,
        validation=row.validation,
        note=row.note,
        updated_at=row.updated_at,
        version=int(getattr(row, "version", 1) or 1),
    )


def _conflict_response(row, finding=None) -> HTTPException:
    current = {
        "status": row.status if row is not None else DEFAULT_STATUS,
        "validation": row.validation if row is not None else DEFAULT_VALIDATION,
        "note": row.note if row is not None else "",
        "updated_at": (
            row.updated_at if row is not None else
            (finding.created_at if finding is not None and finding.created_at else datetime.now(UTC))
        ).isoformat(),
        "version": int(getattr(row, "version", 0) or 0),
    }
    return HTTPException(
        status_code=409,
        detail={
            "code": "triage_version_conflict",
            "message": "Triage record was modified by another client.",
            "current_version": current["version"],
            "current": current,
        },
    )


# ── Endpoints ────────────────────────────────
@router.get("/stats")
async def triage_stats(
    severity: str | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
):
    """Accurate global Overview statistics and top 5 (independent of inbox filters)."""
    stmt = _base_statement(severity=severity, scan_id=scan_id)
    counts = await _counts(session, stmt)
    top_stmt = _apply_sort(
        stmt, "severity", "asc",
        secondary=Finding.risk_score.desc().nulls_last(),
    ).limit(5)
    top = [_row_to_dict(r) for r in (await session.execute(top_stmt)).mappings().all()]
    return {"counts": counts, "top_findings": top}


@router.get("/top")
async def triage_top(
    limit: int = Query(default=5, ge=1, le=50),
    session: AsyncSession = Depends(get_session),
):
    stmt = _apply_sort(
        _base_statement(), "severity", "asc",
        secondary=Finding.risk_score.desc().nulls_last(),
    ).limit(limit)
    return {"items": [_row_to_dict(r) for r in (await session.execute(stmt)).mappings().all()]}


@router.get("/export.csv")
async def export_triage_csv(
    status: str | None = Query(default=None),
    validation: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
    category: str | None = Query(default=None),
    cwe_id: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sort_by: str = Query(default="created_at"),
    sort_order: str = Query(default="desc"),
    session: AsyncSession = Depends(get_session),
):
    """Streaming CSV of ALL rows matching the inbox filters/sort (no page_size limit)."""
    _validate(status, validation)
    _validate_sort(sort_by, sort_order)
    stmt = _apply_sort(
        _base_statement(
            status=status, validation=validation, severity=severity,
            scan_id=scan_id, category=category, cwe_id=cwe_id, q=q,
        ),
        sort_by, sort_order,
    )

    async def _rows(stream_session):
        yield "\ufeff"
        buf = io.StringIO()
        writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
        writer.writerow(CSV_COLUMNS)
        yield buf.getvalue()
        result = await stream_session.stream(
            stmt.execution_options(yield_per=CSV_BATCH_SIZE)
        )
        buf = io.StringIO()
        writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
        written = 0
        async for row in result.mappings():
            item = _row_to_dict(row)
            writer.writerow([_csv_safe(item.get(col)) for col in CSV_COLUMNS])
            written += 1
            if written % CSV_BATCH_SIZE == 0:
                yield buf.getvalue()
                buf = io.StringIO()
                writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
        if buf.getvalue():
            yield buf.getvalue()

    async def _generate():
        # FastAPI 0.111 closes dependency sessions before sending the stream.
        # Keep the new session alive for the lifetime of the response iterator.
        from contextlib import nullcontext

        scope = AsyncSession(bind=session.bind) if isinstance(session, AsyncSession) else nullcontext(session)
        async with scope as stream_session:
            async for chunk in _rows(stream_session):
                yield chunk

    return StreamingResponse(
        _generate(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="shadowscanner-findings.csv"'},
    )


@router.get("/")
async def triage_inbox(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    status: str | None = Query(default=None),
    validation: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
    category: str | None = Query(default=None),
    cwe_id: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sort_by: str = Query(default="created_at"),
    sort_order: str = Query(default="desc"),
    session: AsyncSession = Depends(get_session),
):
    """SERVER-SIDE pagination, filtering, search, sorting and SQL statistics."""
    _validate_pagination(page, page_size)
    _validate(status, validation)
    _validate_sort(sort_by, sort_order)

    stmt = _base_statement(
        status=status, validation=validation, severity=severity,
        scan_id=scan_id, category=category, cwe_id=cwe_id, q=q,
    )
    counts = await _counts(session, stmt)
    ordered = _apply_sort(stmt, sort_by, sort_order)
    rows = (
        await session.execute(
            ordered.limit(page_size).offset((page - 1) * page_size)
        )
    ).mappings().all()
    total_pages = math.ceil(counts["total"] / page_size) if counts["total"] else 0
    return {
        "items": [_row_to_dict(r) for r in rows],
        "counts": counts,
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total_items": counts["total"],
            "total_pages": total_pages,
            "has_next": page < total_pages,
            "has_previous": page > 1 and total_pages > 0,
        },
    }


@router.get("/{finding_id}", response_model=TriageResponse)
async def get_triage(
    finding_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    """Strictly read-only: never inserts, updates or commits."""
    finding = await _require_finding(session, finding_id)
    row = await session.get(FindingTriage, finding_id)
    return _triage_response(row, finding)


@router.patch("/{finding_id}", response_model=TriageResponse)
async def update_triage(
    finding_id: uuid.UUID,
    data: TriageUpdate,
    if_match: str | None = Header(default=None, alias="If-Match"),
    session: AsyncSession = Depends(get_session),
):
    """Atomic partial update with optimistic version check."""
    expected = data.expected_version
    if expected is None and if_match:
        m = re.search(r"\d+", if_match)
        if m:
            expected = int(m.group(0))
    _validate(data.status, data.validation)
    if expected is not None and expected < 0:
        raise HTTPException(status_code=422, detail="expected_version must be >= 0")

    fields = set(getattr(data, "model_fields_set", set())) or {
        k for k, v in (("status", data.status), ("validation", data.validation), ("note", data.note)) if v is not None
    }
    updates = {}
    if "status" in fields and data.status is not None:
        updates["status"] = data.status
    if "validation" in fields and data.validation is not None:
        updates["validation"] = data.validation
    if "note" in fields and data.note is not None:
        updates["note"] = redact_secrets(data.note.strip())[:MAX_NOTE_LENGTH]

    finding = await _require_finding(session, finding_id)
    now = datetime.now(UTC)
    try:
        if not updates:
            row = await session.get(FindingTriage, finding_id)
            if expected is not None and expected > 0 and (row is None or int(getattr(row, "version", 0) or 0) != expected):
                raise _conflict_response(row, finding)
            return _triage_response(row, finding)

        if expected is not None and expected > 0:
            stmt = (
                update(FindingTriage)
                .where(FindingTriage.finding_id == finding_id, FindingTriage.version == expected)
                .values(**updates, updated_at=now, version=FindingTriage.version + 1)
            )
            result = await session.execute(stmt)
            if result.rowcount == 0:
                row = await session.get(FindingTriage, finding_id)
                if row is None:
                    raise HTTPException(status_code=404, detail="Finding not found")
                conflict = _conflict_response(row, finding)
                await session.rollback()
                raise conflict
            await session.commit()
            return _triage_response(await session.get(FindingTriage, finding_id), finding)

        base_values = {
            "finding_id": finding_id,
            "status": updates.get("status", DEFAULT_STATUS),
            "validation": updates.get("validation", DEFAULT_VALIDATION),
            "note": updates.get("note", ""),
            "updated_at": now,
            "version": 1,
        }
        if expected == 0:
            stmt = pg_insert(FindingTriage).values(**base_values).on_conflict_do_nothing(
                index_elements=[FindingTriage.finding_id]
            )
            result = await session.execute(stmt)
            if result.rowcount == 0:
                row = await session.get(FindingTriage, finding_id)
                conflict = _conflict_response(row, finding)
                await session.rollback()
                raise conflict
            await session.commit()
            return _triage_response(await session.get(FindingTriage, finding_id), finding)

        # Legacy client without expected_version: atomic partial upsert (no lost-update guard).
        stmt = pg_insert(FindingTriage).values(**base_values).on_conflict_do_update(
            index_elements=[FindingTriage.finding_id],
            set_={**updates, "updated_at": now, "version": FindingTriage.version + 1},
        )
        await session.execute(stmt)
        await session.commit()
        return _triage_response(await session.get(FindingTriage, finding_id), finding)
    except HTTPException:
        raise
    except IntegrityError as exc:
        await session.rollback()
        text = safe_error_text(exc).lower()
        if "foreign_key" in text or "23503" in text:
            raise HTTPException(status_code=404, detail="Finding not found")
        if "unique" in text or "23505" in text or "primary key" in text:
            raise _conflict_response(await session.get(FindingTriage, finding_id), finding)
        logging.getLogger("shadowscan.triage").error("Triage write failed: %s", safe_error_text(exc))
        raise
    except Exception as exc:
        await session.rollback()
        logging.getLogger("shadowscan.triage").error("Triage write failed: %s", safe_error_text(exc))
        raise
