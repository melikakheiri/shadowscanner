"""
روت‌های اسکن سورس‌کد (فاز ۴) — پیشوند /api/source-scans

Endpoints:
    POST /start          → شروع اسکن روی یک مسیر (با تأیید مجوز)
    GET  /               → لیست اسکن‌های سورس
    GET  /rules          → فهرست قواعد ثابت (زبان‌ها، CWE، دسته)
    GET  /{scan_id}      → جزئیات یک اسکن + خلاصه یافته‌ها

نکته: هیچ API یا مدل زبانی لازم نیست؛ همه‌چیز قاعده‌ای و محلی است.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.engagement import AuthorizationError, require_authorization
from core.source_inventory import LANGUAGE_BY_SUFFIX
from core.source_orchestrator import SourceScanOrchestrator
from core.source_rules import rules_summary
from models.database import get_session
from models.schemas import Finding, Scan, Target

router = APIRouter()

SOURCE_SCAN_TYPE = "source"


# ── Pydantic Schemas ─────────────────────────
class SourceScanStart(BaseModel):
    path: str
    # [Safeguard] بدون این دو فیلد هیچ اسکنی شروع نمی‌شود
    authorized_by: str | None = None
    confirmed: bool = False
    config: dict = {}


class SourceScanResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    status: str
    scan_type: str
    config: dict
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    created_at: datetime

    class Config:
        from_attributes = True


# ── Validation ───────────────────────────────
def _resolve_root(raw_path: str) -> Path:
    """
    مسیر اسکن را بررسی می‌کند.
    برای جلوگیری از اسکن ناخواسته، ریشه دیسک و مسیرهای خیلی سطح‌بالا رد می‌شوند.
    """
    if not raw_path or not isinstance(raw_path, str):
        raise HTTPException(status_code=400, detail="path is required")

    path = Path(raw_path).expanduser()

    if not path.exists():
        raise HTTPException(status_code=400, detail=f"Path not found: {path}")

    resolved = path.resolve()

    if resolved == Path(resolved.anchor):
        raise HTTPException(
            status_code=400,
            detail="Scanning a filesystem root is not allowed; point to a project directory.",
        )

    if len(resolved.parts) < 2:
        raise HTTPException(status_code=400, detail="Path is too broad to scan.")

    if resolved.is_file() and resolved.suffix.lower() not in LANGUAGE_BY_SUFFIX:
        raise HTTPException(
            status_code=400,
            detail=(
                "Unsupported file type. Supported: "
                + ", ".join(sorted(set(LANGUAGE_BY_SUFFIX)))
            ),
        )

    return resolved


async def _get_or_create_target(
    session: AsyncSession,
    root: Path,
) -> Target:
    uri = f"file://{root.as_posix()}"

    existing = (
        await session.execute(select(Target).where(Target.base_url == uri))
    ).scalars().first()

    if existing is not None:
        return existing

    target = Target(
        name=f"source: {root.name or root.as_posix()}",
        base_url=uri,
        description="اسکن سورس‌کد (ShadowScanner source scan)",
        scope_config={"kind": SOURCE_SCAN_TYPE, "root": root.as_posix()},
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    return target


# ── Endpoints ────────────────────────────────
@router.get("/rules")
async def list_rules():
    """فهرست قواعد ثابت انجین سورس (برای مستندات و داشبورد)."""
    rules = rules_summary()
    return {"count": len(rules), "languages": sorted(set(LANGUAGE_BY_SUFFIX.values())), "rules": rules}


@router.post("/start", response_model=SourceScanResponse)
async def start_source_scan(
    data: SourceScanStart,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    root = _resolve_root(data.path)

    # [Safeguard] تأیید مجوز: بدون آن اسکن شروع نمی‌شود
    try:
        engagement = require_authorization(
            authorized_by=data.authorized_by,
            confirmed=data.confirmed,
            target=root.as_posix(),
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    target = await _get_or_create_target(session, root)

    scan_config = dict(data.config or {})
    scan_config["_engagement"] = {
        "id": engagement.id,
        "authorized_by": engagement.authorized_by,
        "scope": engagement.scope,
        "confirmed": True,
    }
    scan_config["path"] = root.as_posix()

    scan = Scan(
        target_id=target.id,
        status="pending",
        scan_type=SOURCE_SCAN_TYPE,
        config=scan_config,
    )
    session.add(scan)
    await session.commit()
    await session.refresh(scan)

    background_tasks.add_task(
        _run_source_scan_background,
        scan_id=str(scan.id),
        root_path=root.as_posix(),
        config=scan_config,
    )

    return scan


@router.get("/", response_model=list[SourceScanResponse])
async def list_source_scans(
    scan_type: str | None = Query(default=SOURCE_SCAN_TYPE),
    limit: int = Query(default=50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
):
    query = select(Scan).order_by(Scan.created_at.desc()).limit(limit)

    if scan_type:
        query = query.where(Scan.scan_type == scan_type)

    result = await session.execute(query)
    return result.scalars().all()


@router.get("/{scan_id}")
async def get_source_scan(
    scan_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    scan = await session.get(Scan, scan_id)

    if scan is None or scan.scan_type != SOURCE_SCAN_TYPE:
        raise HTTPException(status_code=404, detail="Source scan not found")

    findings = (
        await session.execute(
            select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.risk_score.desc())
        )
    ).scalars().all()

    by_severity: dict[str, int] = {}

    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

    source_summary = (scan.config or {}).get("source") or {}

    return {
        "scan": SourceScanResponse.model_validate(scan).model_dump(),
        "source": source_summary,
        "findings": [
            {
                "id": str(item.id),
                "title": item.title,
                "severity": item.severity,
                "confidence": item.confidence,
                "category": item.category,
                "cwe_id": item.cwe_id,
                "location": item.location,
                "risk_score": item.risk_score,
                "evidence_summary": item.evidence_summary,
                "is_exploited": item.is_exploited,
            }
            for item in findings
        ],
        "counts": {"total": len(findings), "by_severity": by_severity},
    }


# ── Background Task ──────────────────────────
async def _run_source_scan_background(
    scan_id: str,
    root_path: str,
    config: dict,
) -> None:
    """اجرای اسکن سورس در پس‌زمینه با یک session جدید (مثل اسکن وب)."""
    from models.database import _session_factory

    async with _session_factory() as session:
        orchestrator = SourceScanOrchestrator(
            session=session,
            scan_id=scan_id,
            root_path=root_path,
            config=config,
        )
        await orchestrator.run()
