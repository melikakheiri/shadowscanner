"""
ارکستراتور اسکن سورس — ذخیره نتایج در همان جدول‌های `scans`/`findings`/`evidence`.

به این ترتیب یافته‌های سورس هم در اینباکس تریاژ (`/api/triage`) و هم در
`/api/findings` دیده می‌شوند؛ لازم نیست جدول جدیدی ساخته شود.

جریان کار (الگو گرفته از src/harnesses/code-scanning/scanner.ts در OpenHack):

    inventory  → فهرست فایل‌های قابل بررسی
    rules      → اجرای قواعد ثابت (بدون مدل زبانی)
    validate   → تأیید شاهد روی همان خط فایل
    dedupe     → یکی‌سازی یافته‌های هم‌مکان/هم‌CWE
    report     → ذخیره Finding + Evidence + خلاصه در Scan.config
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from analyzers.base import FindingResult
from core.fingerprint import record_fingerprints
from core.risk_scorer import calculate_risk_score
from core.source_git import changed_files, filter_findings
from core.source_inventory import (
    DEFAULT_MAX_CONCURRENT_FILES,
    DEFAULT_MAX_SCAN_DURATION_S,
    DEFAULT_PER_FILE_TIMEOUT_S,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
)
from core.source_scanner import SourceScanOutcome, scan_path
from models.schemas import (
    AnalyzerLog,
    PhaseRecord,
    Scan,
)
from models.schemas import Evidence as EvidenceDB
from models.schemas import Finding as FindingDB

logger = logging.getLogger("shadowscan.source_orchestrator")

# سقف سخت برای جلوگیری از درخواست‌های غیرمنطقی از سمت API
HARD_MAX_FILES = MAX_FILES
HARD_MAX_FILE_BYTES = MAX_FILE_BYTES
HARD_MAX_TOTAL_BYTES = MAX_TOTAL_BYTES
HARD_PER_FILE_TIMEOUT_S = 600.0
HARD_MAX_SCAN_DURATION_S = 86_400.0
HARD_MAX_CONCURRENT_FILES = 32


def _now() -> datetime:
    return datetime.now(UTC)


def resource_limits(config: dict | None = None) -> dict:
    """سقف‌های اسکن سورس را از config اسکن و در نبود آن از Settings می‌خواند و در محدوده مجاز نگه می‌دارد."""
    raw = (config or {}).get("limits") or {}

    try:
        from config import get_settings

        settings = get_settings()
    except Exception:
        settings = None

    def pick(key: str, hard: int, fallback: int) -> int:
        try:
            value = int(raw.get(key, fallback))
        except (TypeError, ValueError):
            return fallback
        return max(1, min(value, hard))

    def pick_float(keys: tuple[str, ...], hard: float, fallback: float) -> float:
        value = None
        for key in keys:
            if key in raw:
                value = raw.get(key)
                break
        if value is None:
            value = fallback
        try:
            number = float(value)
        except (TypeError, ValueError):
            return fallback
        return max(0.1, min(number, hard))

    return {
        "max_files": pick("max_files", HARD_MAX_FILES, HARD_MAX_FILES),
        "max_file_bytes": pick("max_file_bytes", HARD_MAX_FILE_BYTES, HARD_MAX_FILE_BYTES),
        "max_total_bytes": pick("max_total_bytes", HARD_MAX_TOTAL_BYTES, HARD_MAX_TOTAL_BYTES),
        "per_file_timeout_s": pick_float(
            ("per_file_timeout_s", "per_file_timeout"),
            HARD_PER_FILE_TIMEOUT_S,
            float(getattr(settings, "per_file_timeout", DEFAULT_PER_FILE_TIMEOUT_S)),
        ),
        "max_scan_duration_s": pick_float(
            ("max_scan_duration_s", "max_scan_duration"),
            HARD_MAX_SCAN_DURATION_S,
            float(getattr(settings, "max_scan_duration", DEFAULT_MAX_SCAN_DURATION_S)),
        ),
        "max_concurrent_files": pick(
            "max_concurrent_files",
            HARD_MAX_CONCURRENT_FILES,
            int(getattr(settings, "max_concurrent_files", DEFAULT_MAX_CONCURRENT_FILES)),
        ),
    }

class SourceScanOrchestrator:
    """اجرای اسکن سورس و ثبت یافته‌ها در دیتابیس."""

    def __init__(
        self,
        session: AsyncSession,
        scan_id: str,
        root_path: str,
        config: dict | None = None,
    ) -> None:
        self.session = session
        self.scan_id = scan_id
        self.root_path = root_path
        self.config = config or {}

    async def run(self) -> None:
        scan = await self.session.get(Scan, uuid.UUID(str(self.scan_id)))

        if scan is None:
            logger.error("Source scan %s not found", self.scan_id)
            return

        scan.status = "running"
        scan.started_at = _now()
        await self.session.commit()

        phase = self._start_phase("inventory")

        try:
            limits = resource_limits(self.config)
            outcome = scan_path(self.root_path, **limits)

            # حالت diff: فقط یافته‌های فایل‌های تغییرکرده نسبت به شاخه‌ی پایه
            git_base = str(self.config.get("git_base") or "").strip()
            if git_base:
                changed = changed_files(self.root_path, git_base)
                if changed is None:
                    outcome.skipped.append(f"git_base '{git_base}' not available; full scan done")
                else:
                    outcome.findings, dropped = filter_findings(outcome.findings, changed)
                    outcome.inventory = {
                        **(outcome.inventory or {}),
                        "git_base": git_base,
                        "changed_files": len(changed),
                        "dropped_unchanged": dropped,
                    }

            self._finish_phase(phase, raw_output=outcome.inventory)
            phase = self._start_phase("rules")

            saved = await self._save_findings(outcome)

            # اثر انگشت: تشخیص «جدید / تکراری» نسبت به اسکن‌های قبلی همین مسیر
            rows = (
                await self.session.execute(
                    select(FindingDB).where(FindingDB.scan_id == scan.id)
                )
            ).scalars().all()
            fp_counts = await record_fingerprints(
                self.session,
                scan_id=scan.id,
                target_id=scan.target_id,
                target_url=f"file://{self.root_path}",
                findings=rows,
            )

            self._finish_phase(
                phase,
                raw_output=outcome.summary(),
                progress=100,
            )
            self._log_analyzer(outcome)

            merged = dict(scan.config or {})
            merged["source"] = outcome.summary()
            merged["fingerprints"] = fp_counts
            merged["engine"] = "rule-based (no LLM/API)"
            scan.config = merged
            scan.status = outcome.status
            scan.completed_at = _now()
            await self.session.commit()

            logger.info(
                "Source scan %s completed: %d findings in %d files",
                self.scan_id,
                saved,
                outcome.files_scanned,
            )

        except Exception as exc:
            logger.exception("Source scan %s failed", self.scan_id)

            scan.status = "failed"
            scan.error_message = f"{type(exc).__name__}: {exc}"
            self._finish_phase(phase, status="failed", raw_output={"error": str(exc)})
            await self.session.commit()

    # ──────────────────────────────────────────
    # PHASES / LOGS
    # ──────────────────────────────────────────
    def _start_phase(self, name: str) -> PhaseRecord:
        record = PhaseRecord(
            scan_id=uuid.UUID(str(self.scan_id)),
            phase_name=name,
            status="running",
            started_at=_now(),
        )
        self.session.add(record)
        return record

    def _finish_phase(
        self,
        record: PhaseRecord,
        *,
        status: str = "completed",
        progress: int = 100,
        raw_output: dict | None = None,
    ) -> None:
        record.status = status
        record.progress = progress
        record.completed_at = _now()
        record.raw_output = raw_output or {}

    def _log_analyzer(self, outcome: SourceScanOutcome) -> None:
        """یک ردیف AnalyzerLog برای کل موتور قاعده‌ای (شبیه agent tasks در OpenHack)."""
        summary = outcome.summary()

        self.session.add(
            AnalyzerLog(
                scan_id=uuid.UUID(str(self.scan_id)),
                analyzer_name="source_rules",
                status=outcome.status,
                duration_ms=outcome.duration_ms,
                items_checked=outcome.lines_scanned,
                items_found=len(outcome.findings),
                raw_output={
                    "kind": "source",
                    "total_lines": summary["lines_scanned"],
                    "files": summary["files_scanned"],
                    "rule_hits": summary["rule_hits"],
                    "by_severity": summary["by_severity"],
                },
            )
        )

    # ──────────────────────────────────────────
    # PERSISTENCE
    # ──────────────────────────────────────────
    async def _save_findings(self, outcome: SourceScanOutcome) -> int:
        scan_uuid = uuid.UUID(str(self.scan_id))
        saved = 0

        for result in outcome.findings:
            db_finding = _to_db_finding(scan_uuid, result)
            self.session.add(db_finding)
            await self.session.flush()

            for item in result.evidence:
                self.session.add(
                    EvidenceDB(
                        finding_id=db_finding.id,
                        ev_type=item.ev_type,
                        title=item.title,
                        request_data=item.request_data or None,
                        response_data=item.response_data or None,
                        payload=item.payload or None,
                        raw_data=item.raw_data or None,
                        extra_data=item.extra_data or {},
                    )
                )

            saved += 1

        await self.session.commit()
        return saved


def _to_db_finding(scan_id: uuid.UUID, result: FindingResult) -> FindingDB:
    """تبدیل FindingResult به مدل دیتابیس (همان نگاشت orchestrator وب)."""
    return FindingDB(
        scan_id=scan_id,
        title=result.title,
        description=result.description,
        severity=result.severity.value,
        confidence=result.confidence.value,
        category=result.category,
        cwe_id=result.cwe_id or None,
        cvss_score=result.cvss_score or None,
        cvss_vector=result.cvss_vector or None,
        impact=result.impact,
        remediation=result.remediation,
        location=result.location,
        parameter=result.parameter or None,
        http_method=result.http_method or None,
        evidence_summary=result.evidence_summary,
        is_exploited=False,
        risk_score=calculate_risk_score(result),
    )
