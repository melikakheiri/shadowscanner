"""گزارش‌ها: تولید، ذخیره در جدول reports و دانلود (HTML / JSON / CSV / SARIF)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import get_settings
from core.reports import (
    REPORT_FORMATS,
    render_csv,
    render_html,
    render_json,
    render_sarif,
    build_report_relative_path,
    safe_report_path,
    report_summary,
)
from models.database import get_session
from models.schemas import Evidence, Finding, Report, Scan
from models.triage import FindingTriage, DEFAULT_VALIDATION

router = APIRouter()

MEDIA_TYPES = {
    "html": "text/html",
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "sarif": "application/json",
}


class ReportResponse(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    format: str
    file_size: int | None
    summary: dict
    download_url: str
    created_at: datetime


def _reports_dir() -> Path:
    settings = get_settings()
    path = Path(settings.reports_dir)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / settings.reports_dir
    path.mkdir(parents=True, exist_ok=True)
    return path


async def _collect(session: AsyncSession, scan_id: uuid.UUID):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    rows = (
        await session.execute(
            select(Finding, Evidence, FindingTriage.validation)
            .select_from(Finding)
            .outerjoin(FindingTriage, FindingTriage.finding_id == Finding.id)
            .join(Evidence, Evidence.finding_id == Finding.id, isouter=True)
            .where(Finding.scan_id == scan_id)
        )
    ).all()

    findings: dict = {}
    for finding, evidence, validation in rows:
        entry = findings.setdefault(finding.id, _finding_dict(finding))
        entry["validation"] = validation or DEFAULT_VALIDATION
        entry["analyzer_version"] = None
        entry["scan_id"] = str(scan_id)
        if evidence is not None:
            entry["evidences"].append(
                {
                    "type": evidence.ev_type,
                    "title": evidence.title,
                    "request_data": evidence.request_data,
                    "response_data": evidence.response_data,
                    "payload": evidence.payload,
                }
            )

    scan_dict = {
        "id": scan.id,
        "target_id": scan.target_id,
        "scan_type": scan.scan_type,
        "status": scan.status,
        "config": scan.config,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
    }
    return scan_dict, list(findings.values())


def _finding_dict(finding: Finding) -> dict:
    return {
        "id": str(finding.id),
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "category": finding.category,
        "cwe_id": finding.cwe_id,
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "impact": finding.impact,
        "remediation": finding.remediation,
        "location": finding.location,
        "parameter": finding.parameter,
        "http_method": finding.http_method,
        "evidence_summary": finding.evidence_summary,
        "risk_score": finding.risk_score,
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
        "evidences": [],
    }


def _render(fmt: str, scan: dict, findings: list) -> tuple[str, str]:
    root = str((scan.get("config") or {}).get("path") or "")

    if fmt == "json":
        return render_json(scan, findings), "json"
    if fmt == "csv":
        return render_csv(findings), "csv"
    if fmt == "sarif":
        return json.dumps(render_sarif(scan, findings, root), ensure_ascii=False, indent=2), "sarif.json"
    return render_html(scan, findings), "html"


@router.get("/formats")
async def list_formats():
    return {"formats": list(REPORT_FORMATS)}


@router.post("/{scan_id}", response_model=ReportResponse)
async def generate_report(
    scan_id: uuid.UUID,
    fmt: str = Query("html", alias="format"),
    session: AsyncSession = Depends(get_session),
):
    fmt = (fmt or "html").lower()
    if fmt not in REPORT_FORMATS:
        raise HTTPException(status_code=400, detail=f"format must be one of {', '.join(REPORT_FORMATS)}")

    scan, findings = await _collect(session, scan_id)
    content, ext = _render(fmt, scan, findings)

    directory = _reports_dir()
    report_id = uuid.uuid4()
    path = safe_report_path(directory, build_report_relative_path(scan_id, report_id, ext))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        output.write(content)

    report = Report(
        id=report_id,
        scan_id=scan_id,
        format=fmt,
        file_path=str(path),
        file_size=path.stat().st_size,
        summary=report_summary(scan, findings),
    )
    session.add(report)
    await session.commit()
    await session.refresh(report)

    return ReportResponse(
        id=report.id,
        scan_id=scan_id,
        format=fmt,
        file_size=report.file_size,
        summary=report.summary,
        download_url=f"/api/reports/file/{report.id}",
        created_at=report.created_at,
    )


@router.get("/{scan_id}", response_model=list[ReportResponse])
async def list_reports(scan_id: uuid.UUID, session: AsyncSession = Depends(get_session)):
    rows = (
        await session.execute(select(Report).where(Report.scan_id == scan_id).order_by(Report.created_at.desc()))
    ).scalars().all()
    return [
        ReportResponse(
            id=row.id, scan_id=row.scan_id, format=row.format, file_size=row.file_size,
            summary=dict(row.summary or {}), download_url=f"/api/reports/file/{row.id}", created_at=row.created_at,
        )
        for row in rows
    ]


@router.get("/file/{report_id}")
async def download_report(report_id: uuid.UUID, session: AsyncSession = Depends(get_session)):
    report = await session.get(Report, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    try:
        path = safe_report_path(_reports_dir(), report.file_path or "")
    except ValueError:
        raise HTTPException(status_code=404, detail="Invalid report path") from None
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report file is missing; generate it again")

    return FileResponse(
        path,
        media_type=MEDIA_TYPES.get(report.format, "application/octet-stream"),
        filename=path.name,
    )


@router.get("/{scan_id}/preview")
async def preview_report(
    scan_id: uuid.UUID,
    fmt: str = Query("html", alias="format"),
    session: AsyncSession = Depends(get_session),
):
    """خروجی بدون ذخیره در فایل (برای پیش‌نمایش در داشبورد)."""
    fmt = (fmt or "html").lower()
    if fmt not in REPORT_FORMATS:
        raise HTTPException(status_code=400, detail=f"format must be one of {', '.join(REPORT_FORMATS)}")

    scan, findings = await _collect(session, scan_id)
    content, _ = _render(fmt, scan, findings)

    if fmt == "html":
        return HTMLResponse(content)
    if fmt == "csv":
        return PlainTextResponse(content, media_type=MEDIA_TYPES["csv"])
    return PlainTextResponse(content, media_type="application/json")
