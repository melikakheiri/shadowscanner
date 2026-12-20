import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.database import get_session
from models.schemas import Target

router = APIRouter()


# ── Pydantic Schemas ─────────────────────────
class TargetCreate(BaseModel):
    name: str
    base_url: str
    description: str = ""
    scope_config: dict = {}


class TargetUpdate(BaseModel):
    name: str | None = None
    base_url: str | None = None
    description: str | None = None
    scope_config: dict | None = None


class TargetResponse(BaseModel):
    id: uuid.UUID
    name: str
    base_url: str
    description: str | None
    scope_config: dict
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


# ── Endpoints ────────────────────────────────
@router.get("/", response_model=list[TargetResponse])
async def list_targets(session: AsyncSession = Depends(get_session)):
    result = await session.execute(
        select(Target).order_by(Target.created_at.desc())
    )
    return result.scalars().all()


@router.post("/", response_model=TargetResponse)
async def create_target(
    data: TargetCreate,
    session: AsyncSession = Depends(get_session),
):
    target = Target(
        name=data.name,
        base_url=data.base_url,
        description=data.description,
        scope_config=data.scope_config,
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)
    return target


@router.get("/{target_id}", response_model=TargetResponse)
async def get_target(
    target_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    return target


@router.put("/{target_id}", response_model=TargetResponse)
async def update_target(
    target_id: uuid.UUID,
    data: TargetUpdate,
    session: AsyncSession = Depends(get_session),
):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    if data.name is not None:
        target.name = data.name
    if data.base_url is not None:
        target.base_url = data.base_url
    if data.description is not None:
        target.description = data.description
    if data.scope_config is not None:
        target.scope_config = data.scope_config

    await session.commit()
    await session.refresh(target)
    return target


@router.delete("/{target_id}")
async def delete_target(
    target_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    await session.delete(target)
    await session.commit()
    return {"message": "Target deleted"}