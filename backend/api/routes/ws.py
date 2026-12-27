"""به‌روزرسانی زنده‌ی وضعیت اسکن‌ها و پیشرفت فازها از طریق WebSocket (بسته‌ی websockets)."""

from __future__ import annotations

import asyncio

import hmac
import secrets

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

import models.database as database
from models.schemas import PhaseRecord, Scan

router = APIRouter()

INTERVAL_SECONDS = 1.0
COOKIE_NAME = "shadowscan_api_key"


def ws_key_ok(configured: str | None, provided: str | None) -> bool:
    """کلید WebSocket: خالی بودن تنظیم یعنی حالت توسعه؛ مقایسه‌ی زمان‌ثابت."""
    if not configured:
        return True
    return bool(provided) and hmac.compare_digest(str(configured), str(provided))


async def _snapshot() -> dict:
    # در زمان فراخوانی خوانده می‌شود، نه در زمان import (init_db در startup اجرا می‌شود)
    factory = database._session_factory

    if factory is None:
        return {"scans": []}

    async with factory() as session:
        scans = (await session.execute(select(Scan).order_by(Scan.created_at.desc()).limit(50))).scalars().all()
        phases = (
            await session.execute(
                select(PhaseRecord).where(
                    PhaseRecord.scan_id.in_([scan.id for scan in scans] or [None])  # type: ignore[list-item]
                )
            )
        ).scalars().all()

    by_scan: dict[str, list[dict]] = {}
    for phase in phases:
        by_scan.setdefault(str(phase.scan_id), []).append(
            {
                "phase": phase.phase_name,
                "status": phase.status,
                "progress": phase.progress,
                "started_at": phase.started_at.isoformat() if phase.started_at else None,
                "completed_at": phase.completed_at.isoformat() if phase.completed_at else None,
            }
        )

    return {
        "scans": [
            {
                "id": str(scan.id),
                "target_id": str(scan.target_id),
                "scan_type": scan.scan_type,
                "status": scan.status,
                "started_at": scan.started_at.isoformat() if scan.started_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "error_message": scan.error_message,
                "phases": by_scan.get(str(scan.id), []),
            }
            for scan in scans
        ]
    }


@router.websocket("/ws/scans")
async def scans_socket(ws: WebSocket):
    """هر ثانیه یک snapshot از وضعیت اسکن‌ها و پیشرفت فازها می‌فرستد."""
    from config import get_settings

    configured = get_settings().api_key.strip() or None
    provided = ws.query_params.get("api_key") or ws.cookies.get(COOKIE_NAME)
    if not ws_key_ok(configured, provided):
        await ws.close(code=4401)  # Unauthorized (custom WebSocket close code)
        return
    await ws.accept()

    try:
        while True:
            await ws.send_json(await _snapshot())
            await asyncio.sleep(INTERVAL_SECONDS)
    except WebSocketDisconnect:
        return
    except Exception:
        # کلاینت بسته شده یا دیتابیس موقتاً در دسترس نیست
        try:
            await ws.close()
        except Exception:
            pass
