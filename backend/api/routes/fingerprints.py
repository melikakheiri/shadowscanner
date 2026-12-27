"""اثر انگشت یافته‌ها: فهرست و مقایسه‌ی اسکن با اسکن قبلی همان هدف."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.fingerprint import scan_diff
from models.database import get_session
from models.fingerprint import FindingFingerprint

router = APIRouter()


class FingerprintResponse(BaseModel):
    fingerprint: str
    finding_id: uuid.UUID
    target_id: uuid.UUID
    category: str
    cwe_id: str | None
    location_norm: str
    severity: str
    occurrences: int
    is_new: bool
    first_seen_at: datetime
    last_seen_at: datetime


@router.get("/", response_model=list[FingerprintResponse])
async def list_fingerprints(
    target_id: uuid.UUID | None = None,
    only_new: bool = False,
    limit: int = 200,
    session: AsyncSession = Depends(get_session),
):
    query = select(FindingFingerprint).order_by(FindingFingerprint.last_seen_at.desc()).limit(min(max(limit, 1), 1000))
    if target_id:
        query = query.where(FindingFingerprint.target_id == target_id)
    if only_new:
        query = query.where(FindingFingerprint.is_new.is_(True))
    rows = (await session.execute(query)).scalars().all()
    return rows


@router.get("/scans/{scan_id}/diff")
async def diff_scan(scan_id: uuid.UUID, session: AsyncSession = Depends(get_session)):
    """جدید / تکراری / برطرف‌شده نسبت به قبلی‌ترین اسکن کامل همان هدف."""
    result = await scan_diff(session, scan_id)
    if result.get("error"):
        raise HTTPException(status_code=404, detail=result["error"])
    return result
