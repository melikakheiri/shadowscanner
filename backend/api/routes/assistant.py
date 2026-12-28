"""
روت‌های دستیار قاعده‌ای (فاز ۶) — پیشوند /api/assistant

Endpoints:
    GET  /suggestions  → پرسش‌های پیشنهادی (برای شروع گفتگو)
    POST /ask          → پرسش کاربر → پاسخ از داده‌های واقعی دیتابیس

هیچ کلید، توکن یا سرویس بیرونی در کار نیست؛ همه‌چیز قاعده‌ای و محلی است.
دستیار فقط «می‌خواند» و هیچ وضعیتی را تغییر نمی‌دهد (اقدام‌ها در UI و با
تأیید کاربر انجام می‌شوند — همان قانون OpenHack).
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import get_settings
from core.assistant import (
    AssistantAnswer,
    ParsedQuestion,
    build_answer,
    parse_question,
    suggested_questions,
)
from core.llm import ask_ollama
from core.source_rules import RULES
from models.database import get_session
from models.schemas import Finding, Scan
from models.triage import DEFAULT_STATUS, DEFAULT_VALIDATION, FindingTriage

router = APIRouter()
logger = logging.getLogger("shadowscan.assistant")

MAX_QUESTION_LENGTH = 2000
MAX_ROWS = 500


# ── Schemas ──────────────────────────────────
class AssistantAsk(BaseModel):
    question: str = Field(min_length=1, max_length=MAX_QUESTION_LENGTH)
    history: list[dict] = []
    use_llm: bool = True


class AssistantReply(BaseModel):
    engine: str = "rule-based"
    intent: str
    text: str
    items: list[dict[str, Any]] = []
    suggestions: list[str] = []
    links: list[dict[str, str]] = []


# ── Helpers ──────────────────────────────────
async def _load_triage_rows(session: AsyncSession) -> list[dict[str, Any]]:
    """
    یافته‌ها + تری‌اژ را در یک لیست ساده ادغام می‌کند.
    همان شکل خروجی /api/triage/ تا منطق دستیار روی یک ریخت کار کند.
    """
    findings = (
        await session.execute(select(Finding).order_by(Finding.created_at.desc()).limit(MAX_ROWS))
    ).scalars().all()

    if not findings:
        return []

    triage_rows = (
        await session.execute(
            select(FindingTriage).where(FindingTriage.finding_id.in_([item.id for item in findings]))
        )
    ).scalars().all()

    triage_map = {row.finding_id: row for row in triage_rows}

    rows: list[dict[str, Any]] = []

    for finding in findings:
        triage = triage_map.get(finding.id)

        rows.append(
            {
                "finding_id": str(finding.id),
                "scan_id": str(finding.scan_id),
                "title": finding.title,
                "severity": finding.severity,
                "category": finding.category,
                "cwe_id": finding.cwe_id,
                "location": finding.location,
                "risk_score": finding.risk_score,
                "status": triage.status if triage else DEFAULT_STATUS,
                "validation": triage.validation if triage else DEFAULT_VALIDATION,
                "note": triage.note if triage else "",
            }
        )

    return rows


async def _load_scan_rows(session: AsyncSession, scan_type: str) -> list[dict[str, Any]]:
    scans = (
        await session.execute(
            select(Scan)
            .where(Scan.scan_type == scan_type)
            .order_by(Scan.created_at.desc())
            .limit(50)
        )
    ).scalars().all()

    return [
        {
            "id": str(scan.id),
            "status": scan.status,
            "config": scan.config or {},
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
        }
        for scan in scans
    ]


async def answer_question(
    session: AsyncSession,
    question: str,
) -> AssistantAnswer:
    """پرسش را می‌فهمد و پاسخ را از دیتابیس می‌سازد."""
    parsed: ParsedQuestion = parse_question(question)
    rows = await _load_triage_rows(session)

    needs_scans = parsed.intent in {"scans", "source_scans", "summary"}
    needs_source = parsed.intent in {"source_scans", "summary"}

    scans = await _load_scan_rows(session, "full") if needs_scans else []
    source_scans = await _load_scan_rows(session, "source") if needs_source else []

    return build_answer(
        parsed,
        findings=rows,
        scans=scans,
        source_scans=source_scans,
        rules_count=len(RULES),
    )


# ── Endpoints ────────────────────────────────
@router.get("/suggestions")
async def assistant_suggestions() -> dict[str, Any]:
    """پرسش‌های پیشنهادی برای شروع گفتگو."""
    return {
        "suggestions": suggested_questions(),
        "engine": "rule-based",
        "ollama_configured": bool(get_settings().ollama_url),
        "can_change_state": False,
    }


@router.post("/ask", response_model=AssistantReply)
async def assistant_ask(
    data: AssistantAsk,
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    """پرسش کاربر را پاسخ می‌دهد (فقط خواندن از دیتابیس)."""
    try:
        answer = await answer_question(session, data.question)
    except Exception as exc:  # پاسخ نباید هیچ‌گاه UI را بشکند
        logger.exception("assistant failed: %s", exc)
        return AssistantAnswer(
            intent="unknown",
            text=(
                "در پردازش پرسش خطایی رخ داد. لطفاً دوباره تلاش کنید یا سؤال را ساده‌تر بپرسید "
                "(مثلاً «یافته‌های بحرانی چیست؟»)."
            ),
            suggestions=suggested_questions()[:3],
        ).as_dict()

    payload = await _maybe_llm(data, answer.as_dict())
    return payload


# ── LLM محلی اختیاری (فاز ۷) ──────────────────
EXPLAIN_KEYWORDS = ("توضیح", "چرا", "explain", "why", "how")


async def _maybe_llm(data: AssistantAsk, payload: dict) -> dict:
    """
    اگر Ollama تنظیم شده باشد و پرسش با دستیار قاعده‌ای جواب نگرفته باشد (یا کاربر
    توضیح خواسته باشد)، پاسخ LLM محلی به ابتدای متن اضافه می‌شود. در هر خطا، پاسخ
    قاعده‌ای دست‌نخورده برمی‌گردد. هیچ سکرتی به مدل نمی‌رود (redact در core/llm).
    """
    settings = get_settings()

    if not settings.ollama_url or not getattr(data, "use_llm", True):
        return payload

    wants_explanation = payload.get("intent") == "unknown" or any(
        key in (data.question or "").lower() for key in EXPLAIN_KEYWORDS
    )

    if not wants_explanation:
        return payload

    result = await ask_ollama(
        data.question,
        {"findings": payload.get("items") or [], "summary": payload.get("text", "")},
        base_url=settings.ollama_url,
        model=settings.ollama_model,
        history=list(getattr(data, "history", None) or []),
        timeout=float(settings.ollama_timeout),
    )

    if result.get("ok"):
        payload["text"] = (result.get("text") or "").strip() + "\n\n" + payload.get("text", "")
        payload["engine"] = f"ollama ({result.get('model', settings.ollama_model)}) + rule-based"

    return payload
