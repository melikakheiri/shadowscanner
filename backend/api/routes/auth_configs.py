"""Crud برای پیکربندی احراز هویت هدف (AuthConfig) + تست لاگین."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth_flow import SUPPORTED_AUTH_TYPES, AuthFlowError, config_to_flow, login
from core.crypto import CryptoError, decrypt_secret, encrypt_secret
from core.scan_policy import ScopeGuard, get_scan_profile
from core.scoped_http import ScopedHTTPClient
from models.database import get_session
from models.schemas import AuthConfig, Target

router = APIRouter()


class AuthConfigCreate(BaseModel):
    target_id: uuid.UUID
    auth_type: str
    login_url: str | None = None
    username: str | None = None
    password: str | None = None
    cookies: dict = {}
    headers: dict = {}
    form_fields: dict = {}


class AuthConfigUpdate(BaseModel):
    login_url: str | None = None
    username: str | None = None
    password: str | None = None
    cookies: dict | None = None
    headers: dict | None = None
    form_fields: dict | None = None


class AuthConfigResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    auth_type: str
    login_url: str | None
    username: str | None
    has_password: bool
    cookie_names: list[str]
    header_names: list[str]
    created_at: datetime


def _response(row: AuthConfig) -> AuthConfigResponse:
    return AuthConfigResponse(
        id=row.id,
        target_id=row.target_id,
        auth_type=row.auth_type,
        login_url=row.login_url,
        username=row.username,
        has_password=bool(row.password),
        cookie_names=sorted((row.cookies or {}).keys()),
        header_names=sorted((row.headers or {}).keys()),
        created_at=row.created_at,
    )


@router.get("/types")
async def list_auth_types():
    return {"types": list(SUPPORTED_AUTH_TYPES)}


@router.get("/", response_model=list[AuthConfigResponse])
async def list_auth_configs(
    target_id: uuid.UUID | None = None,
    session: AsyncSession = Depends(get_session),
):
    query = select(AuthConfig).order_by(AuthConfig.created_at.desc())
    if target_id:
        query = query.where(AuthConfig.target_id == target_id)
    rows = (await session.execute(query)).scalars().all()
    return [_response(row) for row in rows]


@router.post("/", response_model=AuthConfigResponse, status_code=201)
async def create_auth_config(
    data: AuthConfigCreate,
    session: AsyncSession = Depends(get_session),
):
    if not await session.get(Target, data.target_id):
        raise HTTPException(status_code=404, detail="Target not found")

    try:
        normalized = config_to_flow(data.model_dump())
    except AuthFlowError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    row = AuthConfig(
        target_id=data.target_id,
        auth_type=normalized["auth_type"],
        login_url=normalized["login_url"],
        username=normalized["username"],
        password=encrypt_secret(normalized["password"]),
        cookies=normalized["cookies"],
        headers=normalized["headers"],
        form_fields=normalized["form_fields"],
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return _response(row)


@router.get("/{config_id}", response_model=AuthConfigResponse)
async def get_auth_config(config_id: uuid.UUID, session: AsyncSession = Depends(get_session)):
    row = await session.get(AuthConfig, config_id)
    if not row:
        raise HTTPException(status_code=404, detail="Auth config not found")
    return _response(row)


@router.patch("/{config_id}", response_model=AuthConfigResponse)
async def update_auth_config(
    config_id: uuid.UUID,
    data: AuthConfigUpdate,
    session: AsyncSession = Depends(get_session),
):
    row = await session.get(AuthConfig, config_id)
    if not row:
        raise HTTPException(status_code=404, detail="Auth config not found")

    payload = data.model_dump(exclude_none=True)
    for key in ("login_url", "username"):
        if key in payload:
            setattr(row, key, payload[key])
    if "password" in payload:
        row.password = encrypt_secret(payload["password"])
    for key in ("cookies", "headers", "form_fields"):
        if key in payload:
            setattr(row, key, payload[key])

    try:
        config_to_flow(
            {
                "auth_type": row.auth_type,
                "login_url": row.login_url,
                "username": row.username,
                "password": decrypt_secret(row.password),
                "cookies": row.cookies,
                "headers": row.headers,
                "form_fields": row.form_fields,
            }
        )
    except AuthFlowError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await session.commit()
    await session.refresh(row)
    return _response(row)


@router.delete("/{config_id}")
async def delete_auth_config(config_id: uuid.UUID, session: AsyncSession = Depends(get_session)):
    row = await session.get(AuthConfig, config_id)
    if not row:
        raise HTTPException(status_code=404, detail="Auth config not found")
    await session.delete(row)
    await session.commit()
    return {"message": "Auth config deleted"}


@router.post("/{config_id}/test")
async def test_auth_config(config_id: uuid.UUID, session: AsyncSession = Depends(get_session)):
    """اجرای واقعی جریان لاگین روی هدف (فقط یک درخواست، پروفایل safe)."""
    row = await session.get(AuthConfig, config_id)
    if not row:
        raise HTTPException(status_code=404, detail="Auth config not found")

    target = await session.get(Target, row.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    scope = ScopeGuard.from_target(target.base_url, target.scope_config or {})

    async with ScopedHTTPClient(scope=scope, profile=get_scan_profile({"profile": "safe"})) as client:
        try:
            state = await login(
                client,
                config_to_flow(
                    {
                        "auth_type": row.auth_type,
                        "login_url": row.login_url,
                        "username": row.username,
                        "password": decrypt_secret(row.password),
                        "cookies": row.cookies,
                        "headers": row.headers,
                        "form_fields": row.form_fields,
                    }
                ),
            )
        except AuthFlowError as exc:
            return {"ok": False, "error": str(exc)}
        except CryptoError as exc:
            return {"ok": False, "error": str(exc)}

    return {
        "ok": True,
        "auth_type": state.get("auth_type"),
        "cookie_names": sorted(state.get("cookies", {}).keys()),
        "header_names": sorted(state.get("headers", {}).keys()),
    }
