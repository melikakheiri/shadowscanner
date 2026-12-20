"""
روت‌های تریاژ یافته‌ها (فاز ۳) — معادل «Findings inbox + triage» در OpenHack.

Endpoints (پیشوند /api/triage):
    GET   /                 → اینباکس: همه یافته‌ها با وضعیت تریاژ
    GET   /{finding_id}     → تریاژ یک یافته
    PATCH /{finding_id}     → تغییر وضعیت / اعتبارسنجی / یادداشت

نکته: هیچ کلید یا توکنی از این مسیرها برنمی‌گردد (قانون OpenHack).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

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


# ── Schemas ──────────────────────────────────
class TriageUpdate(BaseModel):
    status: str | None = None
    validation: str | None = None
    note: str | None = Field(default=None, max_length=MAX_NOTE_LENGTH)


class TriageResponse(BaseModel):
    finding_id: uuid.UUID
    status: str
    validation: str
    note: str
    updated_at: datetime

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


async def _require_finding(
    session: AsyncSession, finding_id: uuid.UUID
) -> Finding:
    finding = await session.get(Finding, finding_id)

    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    return finding


async def _get_or_create(
    session: AsyncSession, finding_id: uuid.UUID
) -> FindingTriage:
    row = await session.get(FindingTriage, finding_id)

    if row is None:
        row = FindingTriage(
            finding_id=finding_id,
            status=DEFAULT_STATUS,
            validation=DEFAULT_VALIDATION,
            note="",
        )
        session.add(row)
        await session.commit()
        await session.refresh(row)

    return row


# ── Endpoints ────────────────────────────────
@router.get("/")
async def triage_inbox(
    status: str | None = Query(default=None),
    validation: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
):
    """اینباکس یافته‌ها با فیلتر وضعیت/اعتبارسنجی/شدت."""
    _validate(status, validation)

    findings = (
        await session.execute(
            select(Finding).order_by(Finding.created_at.desc()).limit(500)
        )
    ).scalars().all()

    rows = (
        await session.execute(
            select(FindingTriage).where(
                FindingTriage.finding_id.in_([f.id for f in findings])
            )
        )
    ).scalars().all() if findings else []

    triage_map = {row.finding_id: row for row in rows}
    items: list[dict] = []

    for finding in findings:
        triage = triage_map.get(finding.id)

        if severity and finding.severity != severity:
            continue

        if status and (triage.status if triage else DEFAULT_STATUS) != status:
            continue

        if validation and (
            triage.validation if triage else DEFAULT_VALIDATION
        ) != validation:
            continue

        items.append(
            {
                "finding_id": str(finding.id),
                "scan_id": str(finding.scan_id),
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "category": finding.category,
                "cwe_id": finding.cwe_id,
                "location": finding.location,
                "parameter": finding.parameter,
                "risk_score": finding.risk_score,
                "status": triage.status if triage else DEFAULT_STATUS,
                "validation": triage.validation if triage else DEFAULT_VALIDATION,
                "note": triage.note if triage else "",
                "updated_at": (
                    triage.updated_at if triage else finding.created_at
                ).isoformat(),
            }
        )

    by_severity: dict[str, int] = {}
    by_status: dict[str, int] = {}

    for item in items:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
        by_status[item["status"]] = by_status.get(item["status"], 0) + 1

    return {
        "items": items,
        "counts": {"total": len(items), "by_severity": by_severity, "by_status": by_status},
    }


@router.get("/{finding_id}", response_model=TriageResponse)
async def get_triage(
    finding_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    await _require_finding(session, finding_id)
    return await _get_or_create(session, finding_id)


@router.patch("/{finding_id}", response_model=TriageResponse)
async def update_triage(
    finding_id: uuid.UUID,
    data: TriageUpdate,
    session: AsyncSession = Depends(get_session),
):
    _validate(data.status, data.validation)
    await _require_finding(session, finding_id)
    row = await _get_or_create(session, finding_id)

    if data.status is not None:
        row.status = data.status

    if data.validation is not None:
        row.validation = data.validation

    if data.note is not None:
        row.note = data.note.strip()[:MAX_NOTE_LENGTH]

    row.updated_at = datetime.now(timezone.utc)

    await session.commit()
    await session.refresh(row)

    return row
