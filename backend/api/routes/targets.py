import uuid
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from models.database import get_session
from models.schemas import Target

router = APIRouter()


# ── Normalization Helpers (Local / Port-3000 friendly) ──
def normalize_base_url(raw: str | None) -> str:
    """اگر کاربر آدرس را بدون پروتکل نوشت (مثل pgem.ir یا 127.0.0.1:18080) به URL معتبر تبدیل می‌کند.

    - دامنه‌های عمومی مانند pgem.ir → https://pgem.ir
    - localhost، IPهای خصوصی (127.x، 192.168.x، 10.x، 172.x) و نام‌های داخلی داکر مثل test-target → http://
    """
    value = (raw or "").strip()
    if not value:
        raise HTTPException(status_code=400, detail="Base URL cannot be empty")

    lowered = value.lower()
    if not lowered.startswith(("http://", "https://")):
        host_part = value.split("/", 1)[0].split(":", 1)[0].lower()
        is_local_like = (
            host_part == "localhost"
            or "." not in host_part
            or host_part.startswith(("127.", "10.", "192.168.", "172."))
            or host_part in {"host.docker.internal", "test-target", "tls-target"}
        )
        value = ("http://" if is_local_like else "https://") + value

    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Base URL: {exc}") from exc

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(
            status_code=400,
            detail="Base URL must be a valid HTTP/HTTPS URL (مثلاً http://127.0.0.1:18080 یا https://example.com)",
        )

    return value


def clean_scope_config(scope_config: dict | None, base_url: str) -> dict:
    cfg = dict(scope_config or {})
    prefixes = cfg.get("allowed_path_prefixes")
    if not isinstance(prefixes, list) or not prefixes:
        parsed_path = urlsplit(base_url).path or "/"
        cfg["allowed_path_prefixes"] = [parsed_path if parsed_path.startswith("/") else "/"]
    else:
        cleaned: list[str] = []
        for item in prefixes:
            if not isinstance(item, str) or not item.strip():
                continue
            p = item.strip()
            if not p.startswith("/"):
                p = "/" + p
            if p.startswith("//") or "?" in p or "#" in p:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid allowed path prefix: {p} — باید با / شروع شود و ? یا # نداشته باشد.",
                )
            cleaned.append(p)
        cfg["allowed_path_prefixes"] = cleaned or ["/"]

    cfg["allow_subdomains"] = bool(cfg.get("allow_subdomains", False))
    return cfg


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
    base_url = normalize_base_url(data.base_url)
    target = Target(
        name=(data.name or "").strip() or (urlsplit(base_url).hostname or "target"),
        base_url=base_url,
        description=data.description,
        scope_config=clean_scope_config(data.scope_config, base_url),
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
        target.base_url = normalize_base_url(data.base_url)
    if data.description is not None:
        target.description = data.description
    if data.scope_config is not None:
        target.scope_config = clean_scope_config(data.scope_config, target.base_url)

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