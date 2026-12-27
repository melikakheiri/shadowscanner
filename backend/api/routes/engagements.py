"""audit trail مجوزها — چه کسی، کِی، از چه IP، برای چه هدفی مجوز اسکن داده است."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.database import get_session
from models.engagement import EngagementRecord

router = APIRouter()


class EngagementResponse(BaseModel):
    id: str
    authorized_by: str
    target: str
    scope: str
    scan_type: str
    scan_id: str | None
    client_ip: str
    created_at: datetime


@router.get("/", response_model=list[EngagementResponse])
async def list_engagements(
    limit: int = Query(100, ge=1, le=1000),
    authorized_by: str | None = None,
    session: AsyncSession = Depends(get_session),
):
    query = select(EngagementRecord).order_by(EngagementRecord.created_at.desc()).limit(limit)
    if authorized_by:
        query = query.where(EngagementRecord.authorized_by == authorized_by)
    rows = (await session.execute(query)).scalars().all()
    return rows
