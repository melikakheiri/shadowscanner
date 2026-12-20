import logging
import traceback
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from analyzers.base import ScanContext
from core.plugin_loader import PluginLoader
from core.risk_scorer import calculate_risk_score
from core.scan_policy import ScopeGuard, get_scan_profile
from core.scoped_http import ScopedHTTPClient
from models.schemas import (
    AnalyzerLog,
    Evidence as EvidenceDB,
    Finding as FindingDB,
    PhaseRecord,
    Scan,
    Target,
)

logger = logging.getLogger("shadowscan.orchestrator")

PHASE_ORDER = ["discovery", "analysis", "vuln_testing"]


class ScanOrchestrator:
    """
    موتور هماهنگ‌کننده اسکن.
    فازها را به ترتیب اجرا کرده، تحلیلگرها را موازی می‌سازد
    و نتایج را در دیتابیس ذخیره می‌کند.
    """

    def __init__(
        self,
        session: AsyncSession,
        scan_id: str,
        target_url: str,
        config: dict | None = None,
    ) -> None:
        self.session = session
        self.scan_id = scan_id
        self.target_url = target_url
        self.config = config or {}

        self.plugin_loader = PluginLoader()
        self.plugin_loader.discover_analyzers()

        self.context = ScanContext(
            target_url=target_url,
            base_url=target_url,
        )

    async def run(self) -> None:
        scan = await self.session.get(Scan, self.scan_id)

        if not scan:
            logger.error("Scan %s not found", self.scan_id)
            return

        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        await self.session.commit()

        timeout = self.config.get("timeout", 30)

        try:
            target = await self.session.get(Target, scan.target_id)
            if not target:
                raise ValueError("Target not found")

            scope = ScopeGuard.from_target(
                self.target_url,
                target.scope_config or {},
            )
            profile = get_scan_profile(self.config)

            # شناسه engagement برای هدر نشانگر ترافیک (Safeguard)
            engagement_id = (self.config.get("_engagement") or {}).get("id")

            async with ScopedHTTPClient(
                scope=scope,
                profile=profile,
                timeout=timeout,
                verify=False,
                engagement_id=engagement_id,
            ) as http_session:
                all_findings = []

                for phase_name in PHASE_ORDER:
                    phase_findings = await self._run_phase(
                        phase_name,
                        http_session,
                    )
                    all_findings.extend(phase_findings)

                await self._save_findings(all_findings)

            scan.status = "completed"
            scan.completed_at = datetime.now(timezone.utc)
            await self.session.commit()

            logger.info("Scan %s completed", self.scan_id)

        except Exception as exc:
            logger.exception("Scan %s failed", self.scan_id)

            scan.status = "failed"
            scan.error_message = f"{type(exc).__name__}: {exc}"
            await self.session.commit()

    async def _run_phase(
        self,
        phase_name: str,
        http_session: ScopedHTTPClient,
    ) -> list:
        phase_record = PhaseRecord(
            scan_id=self.scan_id,
            phase_name=phase_name,
            status="running",
            started_at=datetime.now(timezone.utc),
        )

        self.session.add(phase_record)
        await self.session.commit()

        analyzers = self.plugin_loader.get_analyzers_by_phase(
            phase_name
        )
        findings = []

        for analyzer in analyzers:
            try:
                result = await self._run_analyzer(
                    analyzer,
                    http_session,
                )
                findings.extend(result)
            except Exception:
                logger.exception(
                    "Analyzer %s failed unexpectedly",
                    analyzer.name,
                )

        phase_record.status = "completed"
        phase_record.progress = 100
        phase_record.completed_at = datetime.now(timezone.utc)
        await self.session.commit()

        return findings

    async def _run_analyzer(
        self,
        analyzer,
        http_session: ScopedHTTPClient,
    ) -> list:
        log = AnalyzerLog(
            scan_id=self.scan_id,
            analyzer_name=analyzer.name,
            status="running",
            raw_output={},
        )

        self.session.add(log)
        await self.session.commit()

        start = datetime.now(timezone.utc)

        try:
            if not await analyzer.should_run(self.context):
                log.status = "skipped"
                return []

            results = await analyzer.analyze(
                self.target_url,
                self.context,
                http_session,
            )

            log.status = "completed"
            log.items_found = len(results)

            return results

        except Exception as exc:
            detail = str(exc).strip()
            error_text = (
                f"{type(exc).__name__}: {detail}"
                if detail
                else type(exc).__name__
            )

            log.status = "failed"
            log.error_message = error_text
            log.raw_output = {
                "traceback": traceback.format_exc(),
            }

            logger.exception(
                "Analyzer %s failed: %s",
                analyzer.name,
                error_text,
            )

            return []

        finally:
            elapsed = (
                datetime.now(timezone.utc) - start
            ).total_seconds()

            log.duration_ms = int(elapsed * 1000)
            await self.session.commit()

    async def _save_findings(self, findings: list) -> None:
        for fr in findings:
            fr.risk_score = calculate_risk_score(fr)

            db_finding = FindingDB(
                scan_id=self.scan_id,
                title=fr.title,
                description=fr.description,
                severity=fr.severity.value,
                confidence=fr.confidence.value,
                category=fr.category,
                cwe_id=fr.cwe_id or None,
                cvss_score=(
                    fr.cvss_score if fr.cvss_score else None
                ),
                cvss_vector=fr.cvss_vector or None,
                impact=fr.impact,
                remediation=fr.remediation,
                location=fr.location,
                parameter=fr.parameter or None,
                http_method=fr.http_method or None,
                evidence_summary=fr.evidence_summary or None,
                is_exploited=fr.is_exploited,
                risk_score=fr.risk_score,
            )

            self.session.add(db_finding)
            await self.session.flush()

            for ev in fr.evidence:
                db_ev = EvidenceDB(
                    finding_id=db_finding.id,
                    ev_type=ev.ev_type,
                    title=ev.title,
                    request_data=ev.request_data or None,
                    response_data=ev.response_data or None,
                    payload=ev.payload or None,
                    raw_data=ev.raw_data or None,
                    extra_data=ev.extra_data,
                )

                self.session.add(db_ev)

        await self.session.commit()
