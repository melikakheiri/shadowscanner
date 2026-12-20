import uuid
from datetime import datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.engagement import AuthorizationError, require_authorization
from core.orchestrator import ScanOrchestrator
from models.database import get_session
from models.schemas import Scan, Target

router = APIRouter()


# ── Pydantic Schemas ─────────────────────────
class ScanStart(BaseModel):
    target_id: uuid.UUID
    scan_type: str = "full"
    auth_config_id: uuid.UUID | None = None
    config: dict = {}
    # [Safeguard] بدون این دو فیلد هیچ اسکنی شروع نمی‌شود
    authorized_by: str | None = None
    confirmed: bool = False


class ScanResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    auth_config_id: uuid.UUID | None
    status: str
    scan_type: str
    config: dict
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    created_at: datetime

    class Config:
        from_attributes = True


# ── Endpoints ────────────────────────────────
@router.get("/", response_model=list[ScanResponse])
async def list_scans(
    target_id: uuid.UUID | None = None,
    session: AsyncSession = Depends(get_session),
):
    query = select(Scan).order_by(Scan.created_at.desc())
    if target_id:
        query = query.where(Scan.target_id == target_id)
    result = await session.execute(query)
    return result.scalars().all()


@router.post("/start", response_model=ScanResponse)
async def start_scan(
    data: ScanStart,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    # بررسی وجود هدف
    target = await session.get(Target, data.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    # [Safeguard] تأیید مجوز: بدون آن اسکن شروع نمی‌شود
    try:
        engagement = require_authorization(
            authorized_by=data.authorized_by,
            confirmed=data.confirmed,
            target=target.base_url,
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    scan_config = dict(data.config or {})
    scan_config["_engagement"] = {
        "id": engagement.id,
        "authorized_by": engagement.authorized_by,
        "scope": engagement.scope,
        "confirmed": True,
    }

    # ایجاد رکورد اسکن
    scan = Scan(
        target_id=data.target_id,
        auth_config_id=data.auth_config_id,
        status="pending",
        scan_type=data.scan_type,
        config=scan_config,
    )
    session.add(scan)
    await session.commit()
    await session.refresh(scan)

    # اجرای اسکن در پس‌زمینه
    background_tasks.add_task(
        _run_scan_background,
        scan_id=str(scan.id),
        target_url=target.base_url,
        config=scan_config,
    )

    return scan


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.delete("/{scan_id}")
async def cancel_scan(
    scan_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if scan.status in ("completed", "failed"):
        raise HTTPException(status_code=400, detail="Scan already finished")

    scan.status = "cancelled"
    await session.commit()
    return {"message": "Scan cancelled"}


# ── Background Task ──────────────────────────
async def _run_scan_background(
    scan_id: str,
    target_url: str,
    config: dict,
) -> None:
    """
    اجرای اسکن در پس‌زمینه با یک session جدید.
    """
    from models.database import _session_factory

    async with _session_factory() as session:
        orchestrator = ScanOrchestrator(
            session=session,
            scan_id=scan_id,
            target_url=target_url,
            config=config,
        )
        await orchestrator.run()