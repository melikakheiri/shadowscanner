import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import get_settings
from core.cancellation import CancellationFlag, register_flag, request_cancel, unregister_flag
from core.engagement import AuthorizationError, require_authorization
from core.orchestrator import SCAN_TYPE_PHASES, ScanOrchestrator
from models.database import get_session
from models.engagement import EngagementRecord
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


def _client_ip(request: Request | None) -> str:
    if request is None:
        return ""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "")[:64]


# ── Endpoints ────────────────────────────────
@router.get("/", response_model=list[ScanResponse])
async def list_scans(
    target_id: uuid.UUID | None = None,
    scan_type: str | None = None,
    session: AsyncSession = Depends(get_session),
):
    query = select(Scan).order_by(Scan.created_at.desc())
    if target_id:
        query = query.where(Scan.target_id == target_id)
    if scan_type:
        query = query.where(Scan.scan_type == scan_type)
    result = await session.execute(query)
    return result.scalars().all()


@router.get("/types")
async def list_scan_types():
    """انواع اسکن مجاز و فازهای هرکدام (برای داشبورد/CLI)."""
    return {name: phases for name, phases in SCAN_TYPE_PHASES.items() if phases}


@router.post("/start", response_model=ScanResponse)
async def start_scan(
    data: ScanStart,
    request: Request,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    # بررسی وجود هدف
    target = await session.get(Target, data.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    # نوع اسکن باید معتبر باشد (قبل از این patch نادیده گرفته می‌شد)
    scan_type = (data.scan_type or "full").lower()
    if scan_type not in SCAN_TYPE_PHASES or not SCAN_TYPE_PHASES[scan_type]:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scan_type '{data.scan_type}'. Allowed: {', '.join(k for k, v in SCAN_TYPE_PHASES.items() if v)}",
        )

    # [Safeguard] تأیید مجوز: بدون آن اسکن شروع نمی‌شود
    try:
        engagement = require_authorization(
            authorized_by=data.authorized_by,
            confirmed=data.confirmed,
            target=target.base_url,
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    settings = get_settings()

    scan_config = dict(data.config or {})
    scan_config["_engagement"] = {
        "id": engagement.id,
        "authorized_by": engagement.authorized_by,
        "scope": engagement.scope,
        "confirmed": True,
    }
    scan_config["scan_type"] = scan_type

    # ثبت audit مجوز (چه کسی، کِی، از چه IP) — scan_id بعد از ساخت اسکن تکمیل می‌شود
    engagement_row = EngagementRecord(
        id=engagement.id,
        authorized_by=engagement.authorized_by,
        target=engagement.target,
        scope=engagement.scope,
        scan_type=scan_type,
        client_ip=_client_ip(request),
    )
    session.add(engagement_row)

    # ایجاد رکورد اسکن
    scan = Scan(
        target_id=data.target_id,
        auth_config_id=data.auth_config_id,
        status="pending",
        scan_type=scan_type,
        config=scan_config,
    )
    session.add(scan)
    await session.commit()
    await session.refresh(scan)

    engagement_row.scan_id = str(scan.id)
    await session.commit()

    # پرچم لغو برای همین پروسه
    flag = CancellationFlag()
    register_flag(str(scan.id), flag)

    # اجرای اسکن در پس‌زمینه
    background_tasks.add_task(
        _run_scan_background,
        scan_id=str(scan.id),
        target_url=target.base_url,
        config=scan_config,
        flag=flag,
        settings=settings.scanner_settings(),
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
    """لغو واقعی: وضعیت را عوض می‌کند و پرچم لغو را در پروسه‌ی اجراکننده فعال می‌کند."""
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if scan.status in ("completed", "failed", "cancelled"):
        raise HTTPException(status_code=400, detail="Scan already finished")

    scan.status = "cancelled"
    scan.completed_at = datetime.now(timezone.utc)
    await session.commit()

    flagged = request_cancel(str(scan_id))

    return {"message": "Scan cancelled", "cancel_flag_set": flagged}


# ── Background Task ──────────────────────────
async def _run_scan_background(
    scan_id: str,
    target_url: str,
    config: dict,
    flag: CancellationFlag | None = None,
    settings: dict | None = None,
) -> None:
    """
    اجرای اسکن در پس‌زمینه با یک session جدید.
    """
    from models.database import _session_factory

    try:
        async with _session_factory() as session:
            orchestrator = ScanOrchestrator(
                session=session,
                scan_id=scan_id,
                target_url=target_url,
                config=config,
                cancel_flag=flag,
                settings=settings,
            )
            await orchestrator.run()
    finally:
        unregister_flag(scan_id)
