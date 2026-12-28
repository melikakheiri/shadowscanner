from datetime import datetime
from core.secure_logging import redact_record
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.database import get_session
from models.schemas import Evidence, Finding

router = APIRouter()


# ── Pydantic Schemas ─────────────────────────
class EvidenceResponse(BaseModel):
    created_at: datetime | None = None

    @field_validator("title", "request_data", "response_data", "payload", "raw_data", "extra_data")
    @classmethod
    def sanitize(cls, value):
        return redact_record(value)

    id: uuid.UUID
    ev_type: str
    title: str | None
    request_data: str | None
    response_data: str | None
    payload: str | None
    raw_data: str | None
    extra_data: dict

    class Config:
        from_attributes = True


class FindingResponse(BaseModel):
    created_at: datetime | None = None

    @field_validator("title", "description", "location", "impact", "remediation", "evidence_summary", "parameter")
    @classmethod
    def sanitize(cls, value):
        return redact_record(value)

    id: uuid.UUID
    scan_id: uuid.UUID
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    cwe_id: str | None
    cvss_score: float | None
    cvss_vector: str | None
    impact: str | None
    remediation: str | None
    location: str | None
    parameter: str | None
    http_method: str | None
    evidence_summary: str | None
    is_exploited: bool
    risk_score: float | None

    class Config:
        from_attributes = True


class FindingDetailResponse(FindingResponse):
    evidences: list[EvidenceResponse] = []


# ── Endpoints ────────────────────────────────
@router.get("/", response_model=list[FindingResponse])
async def list_findings(
    scan_id: uuid.UUID | None = None,
    severity: str | None = Query(None),
    category: str | None = Query(None),
    session: AsyncSession = Depends(get_session),
):
    query = select(Finding).order_by(Finding.risk_score.desc())

    if scan_id:
        query = query.where(Finding.scan_id == scan_id)
    if severity:
        query = query.where(Finding.severity == severity)
    if category:
        query = query.where(Finding.category == category)

    result = await session.execute(query)
    return result.scalars().all()


@router.get("/{finding_id}", response_model=FindingDetailResponse)
async def get_finding(
    finding_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    finding = await session.get(Finding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    # بارگذاری شواهد
    result = await session.execute(
        select(Evidence).where(Evidence.finding_id == finding_id)
    )
    evidences = result.scalars().all()

    # [SHADOWSCAN-PATCH] model_validate روی finding، رابطه‌ی evidences را lazy-load
    # می‌کرد و در حالت async خطای MissingGreenlet می‌داد. اینجا فیلدهای پایه از
    # FindingResponse خوانده می‌شوند و evidences از همان کوئری بالا پر می‌شود.
    response = FindingDetailResponse(
        **FindingResponse.model_validate(finding).model_dump()
    )
    response.evidences = [
        EvidenceResponse.model_validate(ev) for ev in evidences
    ]
    return response
