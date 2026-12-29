"""
مسیرهای API ارزیابی کیفیت شواهد — مرحله ۶/۷/۸/۹.

نکات:
  • تمام عملیات آفلاین است؛ هیچ درخواستی به اهداف اسکن ارسال نمی‌شود.
  • تصمیم‌های `finding_triage` فقط خوانده می‌شوند، هرگز بازنویسی نمی‌شوند.
  • هر بلوک دیتابیس در یک تراکنش و با آزادسازی تضمینی اتصال اجرا می‌شود
    (بدون نشت اتصال).
  • خطای یک یافته، کل اجرا را متوقف نمی‌کند (قانون ۱۱).
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import select

from core import csv_export, engine_accuracy
from core.assistant_evidence import explain_assessment, explain_many, rule_based_answer
from core.dedup import analyze_duplicates
from core.evidence_quality import (
    ASSESSMENT_VERSION,
    assessment_up_to_date,
    assess_finding,
)

log = logging.getLogger("shadowscanner.evidence_quality")

router = APIRouter(prefix="/api/evidence-quality", tags=["evidence-quality"])


@asynccontextmanager
async def _session_scope():
    """مدیریت تراکنش + آزادسازی تضمینی اتصال (جلوگیری از نشت)."""
    from models.database import get_session

    agen = get_session()
    session = await agen.__anext__()
    try:
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        try:
            await agen.aclose()
        except Exception:  # noqa: BLE001
            log.warning("session close failed", exc_info=True)


def _finding_dict(row: Any, evidences: list[Any], triage: dict[str, Any]) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": row.id,
        "scan_id": row.scan_id,
        "title": row.title,
        "description": row.description,
        "severity": row.severity,
        "confidence": row.confidence,
        "category": row.category,
        "cwe_id": row.cwe_id,
        "location": row.location,
        "parameter": row.parameter,
        "http_method": row.http_method,
        "evidence_summary": row.evidence_summary,
        "is_exploited": bool(getattr(row, "is_exploited", False)),
        "risk_score": row.risk_score,
        "created_at": row.created_at,
        "updated_at": getattr(row, "updated_at", None),
        "analyzer_version": getattr(row, "analyzer_version", None),
        "evidences": [
            {
                "id": ev.id,
                "ev_type": ev.ev_type,
                "title": ev.title,
                "request_data": ev.request_data,
                "response_data": ev.response_data,
                "payload": ev.payload,
                "raw_data": ev.raw_data,
                "extra_data": ev.extra_data or {},
                "created_at": ev.created_at,
            }
            for ev in evidences
        ],
    }
    data.update(triage)
    return data


async def _load_findings(session: Any, *, scan_id: str | None = None, limit: int = 5000) -> list[dict[str, Any]]:
    from models.schemas import Evidence, Finding
    from models.triage import FindingTriage

    stmt = select(Finding).order_by(Finding.created_at.desc()).limit(min(limit, 20000))
    if scan_id:
        stmt = select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.created_at.desc()).limit(limit)
    findings = (await session.execute(stmt)).scalars().all()

    if not findings:
        return []

    ids = [f.id for f in findings]
    ev_rows = (await session.execute(select(Evidence).where(Evidence.finding_id.in_(ids)))).scalars().all()
    tr_rows = (await session.execute(select(FindingTriage).where(FindingTriage.finding_id.in_(ids)))).scalars().all()

    ev_by_finding: dict[Any, list[Any]] = {}
    for ev in ev_rows:
        ev_by_finding.setdefault(ev.finding_id, []).append(ev)
    triage_by_finding = {
        t.finding_id: {"status": t.status, "validation": t.validation, "note": t.note}
        for t in tr_rows
    }

    return [
        _finding_dict(f, ev_by_finding.get(f.id, []), triage_by_finding.get(f.id, {}))
        for f in findings
    ]


@router.get("/summary")
async def summary(scan_id: str | None = None) -> dict[str, Any]:
    """آمار کیفیت شواهد — داشبورد همه اعداد را از اینجا می‌گیرد."""
    try:
        async with _session_scope() as session:
            findings = await _load_findings(session, scan_id=scan_id)
            if not findings:
                return {
                    "total_findings": 0, "by_status": {}, "average_quality_score": None,
                    "assessment_version": ASSESSMENT_VERSION, "note_fa": "داده‌ای یافت نشد.",
                }
            dedup = analyze_duplicates(findings)
            assessments = [
                assess_finding(f, external_duplicate_count=dedup.duplicate_counts.get(str(f["id"]), 0)).to_dict()
                for f in findings
            ]
            from core.evidence_quality import summarize

            return summarize([assess_finding(f) for f in findings]) | {
                "deduplication": dedup.to_dict(),
            }
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("evidence-quality summary failed")
        raise HTTPException(status_code=500, detail=f"summary failed: {type(exc).__name__}") from exc


@router.post("/assess")
async def assess(scan_id: str | None = None, force: bool = Query(default=False)) -> dict[str, Any]:
    """
    ارزیابی و ذخیره‌سازی کیفیت شواهد.
    - idempotent: اگر نسخه ارزیابی و زمان آن به‌روز باشد، دوباره نوشته نمی‌شود.
    - ستون‌های triage (تصمیم انسانی) دست نمی‌خورند.
    """
    try:
        async with _session_scope() as session:
            from models.schemas import Finding

            findings = await _load_findings(session, scan_id=scan_id)
            dedup = analyze_duplicates(findings)

            updated = skipped = failed = 0
            assessments: list[dict[str, Any]] = []
            for item in findings:
                fid = str(item["id"])
                try:
                    if not force and assessment_up_to_date(item, finding_updated_at=item.get("updated_at")):
                        skipped += 1
                        continue
                    result = assess_finding(
                        item, external_duplicate_count=dedup.duplicate_counts.get(fid, 0)
                    )
                    assessments.append(result.to_dict())
                    row = (await session.execute(select(Finding).where(Finding.id == item["id"]))).scalar_one_or_none()
                    if row is None:
                        failed += 1
                        continue
                    changed: dict[str, Any] = {}
                    for key, value in (
                        ("evidence_quality", result.evidence_quality),
                        ("evidence_quality_score", result.evidence_quality_score),
                        ("assessment_reason", result.assessment_reason),
                        ("evidence_source", result.evidence_source),
                        ("duplicate_count", result.duplicate_count),
                        ("requires_review", result.requires_review),
                        ("consistency_status", result.consistency_status),
                        ("missing_fields", result.missing_fields),
                        ("assessment_timestamp", result.assessment_timestamp),
                        ("assessment_version", result.assessment_version),
                    ):
                        if getattr(row, key, None) != value:
                            changed[key] = True
                            setattr(row, key, value)
                    if changed:
                        await session.execute(
                            __import__("sqlalchemy").text(
                                "INSERT INTO evidence_assessment_history "
                                "(finding_id, evidence_quality, evidence_quality_score, assessment_reason, "
                                " evidence_source, duplicate_count, requires_review, consistency_status, "
                                " missing_fields, assessment_version, assessment_timestamp, changed_fields) "
                                "VALUES (:fid, :q, :s, :r, :src, :d, :rr, :cs, CAST(:mf AS JSONB), :v, :ts, "
                                " CAST(:cf AS JSONB))"
                            ),
                            {
                                "fid": str(item["id"]), "q": result.evidence_quality,
                                "s": result.evidence_quality_score, "r": result.assessment_reason,
                                "src": result.evidence_source, "d": result.duplicate_count,
                                "rr": result.requires_review, "cs": result.consistency_status,
                                "mf": __import__("json").dumps(result.missing_fields, ensure_ascii=False),
                                "v": result.assessment_version, "ts": result.assessment_timestamp,
                                "cf": __import__("json").dumps(sorted(changed), ensure_ascii=False),
                            },
                        )
                        updated += 1
                    else:
                        skipped += 1
                except Exception as exc:  # noqa: BLE001 — یک خطا کل اجرا را متوقف نمی‌کند
                    failed += 1
                    log.warning("assessment failed for %s: %s", fid, exc)

            return {
                "ok": True,
                "assessment_version": ASSESSMENT_VERSION,
                "total": len(findings),
                "updated": updated,
                "skipped_up_to_date": skipped,
                "failed": failed,
                "deduplication": dedup.to_dict(),
                "assessments": assessments[:200],
            }
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("assess failed")
        raise HTTPException(status_code=500, detail=f"assess failed: {type(exc).__name__}") from exc


@router.get("/findings")
async def findings_with_quality(
    scan_id: str | None = None,
    quality: str | None = None,
    severity: str | None = None,
    validation: str | None = None,
    requires_review: str | None = None,
    search: str | None = None,
    limit: int = Query(default=500, le=5000),
) -> dict[str, Any]:
    """
    فهرست یافته‌ها همراه با ارزیابی کیفیت شواهد — منبع داده داشبورد
    `/dashboard/evidence.html`. همه داده‌ها از پایگاه‌داده می‌آید.
    """
    try:
        async with _session_scope() as session:
            rows = await _load_findings(session, scan_id=scan_id, limit=5000)
            dedup = analyze_duplicates(rows)
            items: list[dict[str, Any]] = []
            for row in rows:
                fid = str(row["id"])
                try:
                    assessment = assess_finding(
                        row, external_duplicate_count=dedup.duplicate_counts.get(fid, 0)
                    ).to_dict()
                except Exception as exc:  # noqa: BLE001 — یک خطا کل اجرا را متوقف نمی‌کند
                    log.warning("assessment failed for %s: %s", fid, exc)
                    continue
                stored_quality = row.get("evidence_quality")
                if quality == "NOT_ASSESSED":
                    if stored_quality is not None:
                        continue
                elif quality and assessment["evidence_quality"] != quality:
                    continue
                if severity and row.get("severity") != severity:
                    continue
                if validation and (row.get("validation") or "uncertain") != validation:
                    continue
                if requires_review in ("true", "false"):
                    want = requires_review == "true"
                    if bool(assessment["requires_review"]) is not want:
                        continue
                if search:
                    needle = search.lower()
                    blob = " ".join(
                        str(row.get(k) or "").lower()
                        for k in ("title", "category", "location", "cwe_id", "description")
                    )
                    if needle not in blob:
                        continue
                items.append({
                    "id": fid,
                    "title": row.get("title"),
                    "severity": row.get("severity"),
                    "confidence": row.get("confidence"),
                    "category": row.get("category"),
                    "cwe_id": row.get("cwe_id"),
                    "location": row.get("location"),
                    "parameter": row.get("parameter"),
                    "status": row.get("status") or "open",
                    "validation": row.get("validation") or "uncertain",
                    "assessment": assessment,
                    "stored": {
                        "evidence_quality": stored_quality,
                        "evidence_quality_score": row.get("evidence_quality_score"),
                        "assessment_timestamp": row.get("assessment_timestamp"),
                    },
                })
                if len(items) >= limit:
                    break
            return {"ok": True, "count": len(items), "items": items, "deduplication": dedup.to_dict()}
    except Exception as exc:  # noqa: BLE001
        log.exception("findings_with_quality failed")
        raise HTTPException(status_code=500, detail=f"findings failed: {type(exc).__name__}") from exc


@router.get("/export.csv")
async def export_csv(dataset: str = Query(default="all"), scan_id: str | None = None) -> Any:
    """خروجی CSV ارتقایافته (۲۷ ستون) با UTF-8 BOM و محافظت از تزریق فرمول."""
    from fastapi.responses import Response

    if dataset not in csv_export.DATASETS:
        raise HTTPException(status_code=400, detail=f"dataset must be one of {csv_export.DATASETS}")
    try:
        async with _session_scope() as session:
            findings = await _load_findings(session, scan_id=scan_id, limit=20000)
            dedup = analyze_duplicates(findings)
            assessments = {
                str(f["id"]): assess_finding(
                    f, external_duplicate_count=dedup.duplicate_counts.get(str(f["id"]), 0)
                ).to_dict()
                for f in findings
            }
            content = csv_export.render_csv_v2(findings, dataset=dataset, assessments=assessments)
        filename = csv_export.DATASET_FILENAME[dataset]
        return Response(
            content=content.encode("utf-8-sig"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("csv export failed")
        raise HTTPException(status_code=500, detail=f"export failed: {type(exc).__name__}") from exc


@router.get("/duplicates")
async def duplicates(scan_id: str | None = None) -> dict[str, Any]:
    try:
        async with _session_scope() as session:
            findings = await _load_findings(session, scan_id=scan_id, limit=20000)
            return analyze_duplicates(findings).to_dict()
    except Exception as exc:  # noqa: BLE001
        log.exception("duplicates failed")
        raise HTTPException(status_code=500, detail=f"duplicates failed: {type(exc).__name__}") from exc


@router.get("/engine-quality")
async def engine_quality() -> dict[str, Any]:
    """گزارش آفلاین دقت انجین‌ها — بدون هیچ درخواست شبکه‌ای به اهداف."""
    from core.severity_rubric import get_rubric
    from core.risk_scorer import calculate_risk_score

    def _severity_predictor(case: Any) -> dict[str, Any]:
        rubric = get_rubric(case.payload.get("category", ""), None)
        return {
            "predicted_positive": rubric.severity.value in ("critical", "high", "medium"),
            "evidence_complete": bool(case.payload.get("evidence_types")),
            "duplicate": bool(case.payload.get("duplicate_of")),
        }

    def _evidence_quality_predictor(case: Any) -> dict[str, Any]:
        finding = {
            "id": case.case_id,
            "title": case.payload.get("title", ""),
            "category": case.payload.get("category", ""),
            "location": case.payload.get("location", ""),
            "parameter": case.payload.get("parameter", ""),
            "cwe_id": "",
            "created_at": "2026-12-28T00:00:00+00:00",
            "evidences": [
                {"id": f"{case.case_id}-{t}", "ev_type": t, "title": t, "request_data": "GET / HTTP/1.1",
                 "response_data": "HTTP/1.1 200 OK", "payload": "x", "raw_data": "",
                 "extra_data": {"analyzer_version": "test"}, "created_at": "2026-12-28T00:00:00+00:00"}
                for t in (case.payload.get("evidence_types") or [])
            ],
        }
        result = assess_finding(finding)
        return {
            "predicted_positive": result.evidence_quality == "COMPLETE",
            "evidence_complete": result.evidence_quality == "COMPLETE",
            "duplicate": bool(case.payload.get("duplicate_of")),
        }

    def _risk_predictor(case: Any) -> dict[str, Any]:
        from analyzers.base import Confidence, FindingResult, Severity

        try:
            severity = Severity(case.payload.get("severity", "info"))
        except ValueError:
            severity = Severity.INFO
        finding = FindingResult(
            title="synthetic", description="synthetic", severity=severity,
            confidence=Confidence.FIRM, category=case.payload.get("category", "sqli"),
            impact="", remediation="", location="/synthetic",
        )
        score = calculate_risk_score(finding)
        return {
            "predicted_positive": score >= 25.0,
            "evidence_complete": bool(case.payload.get("evidence_types")),
            "duplicate": bool(case.payload.get("duplicate_of")),
        }

    report = engine_accuracy.run_offline_evaluation(
        {
            "severity_rubric": _severity_predictor,
            "evidence_quality": _evidence_quality_predictor,
            "risk_scorer": _risk_predictor,
        }
    )
    return report


@router.get("/assistant")
async def assistant(
    question: str = Query(default=""),
    finding_id: str | None = None,
    use_llm: bool = Query(default=True),
) -> dict[str, Any]:
    """توضیح فارسی وضعیت کیفیت شواهد — با بازگشت خودکار به موتور قاعده‌ای."""
    try:
        async with _session_scope() as session:
            findings = await _load_findings(session, limit=20000)
        if not finding_id and question.strip() in ("", "خلاصه", "summary"):
            return {"ok": True, **rule_based_answer(
                {"evidence_quality": "", "evidence_quality_score": None}, {}, question=question
            ).to_dict(), "summary": explain_many(
                [assess_finding(f).to_dict() for f in findings[:500]]
            )}

        target = next((f for f in findings if str(f["id"]) == finding_id), None)
        if target is None and finding_id:
            raise HTTPException(status_code=404, detail="finding not found")
        target = target or (findings[0] if findings else {})
        assessment = assess_finding(target).to_dict()

        if not use_llm:
            return {"ok": True, **rule_based_answer(assessment, target, question=question).to_dict()}

        answer = await explain_assessment(question, assessment, target)
        return {"ok": True, **answer.to_dict()}
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        log.warning("assistant fell back to rule-based: %s", exc)
        fallback = rule_based_answer({}, {}, question=question, reason=f"خطا در دریافت داده: {type(exc).__name__}")
        return {"ok": True, "degraded": True, **fallback.to_dict()}
