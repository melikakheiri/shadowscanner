import logging
import traceback
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from analyzers.base import ScanContext
from core.auth_flow import AuthFlowError, config_to_flow, login
from core.crypto import decrypt_secret
from core.cancellation import CancellationFlag, ScanCancelled
from core.fingerprint import record_fingerprints
from core.limits import engine_limits
from core.plugin_loader import PluginLoader
from core.risk_scorer import calculate_risk_score
from core.scan_policy import ScopeGuard, get_scan_profile
from core.scoped_http import ScopedHTTPClient
from models.schemas import (
    AnalyzerLog,
    AuthConfig,
    Evidence as EvidenceDB,
    Finding as FindingDB,
    PhaseRecord,
    Scan,
    Target,
)

logger = logging.getLogger("shadowscan.orchestrator")

# هر نوع اسکن چه فازهایی را اجرا می‌کند (قبل از این patch scan_type نادیده گرفته می‌شد)
SCAN_TYPE_PHASES: dict[str, list[str]] = {
    "full": ["discovery", "analysis", "vuln_testing"],
    "active": ["discovery", "analysis", "vuln_testing"],
    "passive": ["discovery", "analysis"],
    "quick": ["analysis"],
    "source": [],
}


def phases_for(scan_type: str | None) -> list[str]:
    return list(SCAN_TYPE_PHASES.get((scan_type or "full").lower(), SCAN_TYPE_PHASES["full"]))


class ScanOrchestrator:
    """
    موتور هماهنگ‌کننده اسکن.
    فازها را به ترتیب اجرا کرده، تحلیلگرها را اجرا می‌کند و نتایج را در دیتابیس ذخیره می‌کند.

    این نسخه: لغو واقعی، پیشرفت واقعی، سقف ترافیک (rate_limit / max_concurrency)،
    انتخاب فاز بر اساس scan_type، احراز هویت هدف (AuthConfig) و اثر انگشت یافته‌ها.
    """

    def __init__(
        self,
        session: AsyncSession,
        scan_id: str,
        target_url: str,
        config: dict | None = None,
        cancel_flag: CancellationFlag | None = None,
        settings: dict | None = None,
    ) -> None:
        self.session = session
        self.scan_id = scan_id
        self.target_url = target_url
        self.config = config or {}
        self.settings = settings or {}
        self.cancel_flag = cancel_flag

        self.plugin_loader = PluginLoader()
        self.plugin_loader.discover_analyzers()

        self.context = ScanContext(
            target_url=target_url,
            base_url=target_url,
        )
        self.scan: Scan | None = None

    # ── لغو ──────────────────────────────────
    async def is_cancelled(self) -> bool:
        """پرچم در حافظه یا وضعیت «cancelled» در دیتابیس."""
        if self.cancel_flag is not None and self.cancel_flag.cancelled:
            return True

        if self.scan is not None:
            try:
                await self.session.refresh(self.scan)
            except Exception:
                return False
            return self.scan.status == "cancelled"

        return False

    async def _raise_if_cancelled(self) -> None:
        if await self.is_cancelled():
            raise ScanCancelled("scan cancelled")

    # ── اجرا ─────────────────────────────────
    async def run(self) -> None:
        scan = await self.session.get(Scan, self.scan_id)

        if not scan:
            logger.error("Scan %s not found", self.scan_id)
            return

        self.scan = scan
        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        await self.session.commit()

        try:
            timeout = float(self.config.get("timeout", self.settings.get("request_timeout", 30)))
        except (TypeError, ValueError):
            timeout = 30.0
        timeout = min(max(timeout, 1.0), 120.0)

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

            limits = engine_limits(
                self.config,
                self.settings,
                allow_active_checks=profile.allow_active_checks,
            )

            phases = phases_for(scan.scan_type)
            fingerprint_counts: dict = {}

            async with ScopedHTTPClient(
                scope=scope,
                profile=profile,
                timeout=timeout,
                verify=bool(self.config.get("verify_tls", False)),
                engagement_id=engagement_id,
                rate_limit=limits["rate_limit"],
                max_concurrency=limits["max_concurrency"],
            ) as http_session:
                http_session.cancel_check = self.is_cancelled
                http_session.scan_config = {**self.config, "crawl": limits["crawl"]}

                # احراز هویت هدف (AuthConfig) — قبل از این patch نادیده گرفته می‌شد
                await self._authenticate(http_session, scan)

                all_findings = []
                self._analyzer_failures = 0
                self._analyzer_completed = 0

                for index, phase_name in enumerate(phases):
                    await self._raise_if_cancelled()

                    phase_findings = await self._run_phase(
                        phase_name,
                        http_session,
                        phase_index=index,
                        phase_total=len(phases),
                    )
                    all_findings.extend(phase_findings)

                await self._raise_if_cancelled()

                saved = await self._save_findings(all_findings)
                fingerprint_counts = await record_fingerprints(
                    self.session,
                    scan_id=scan.id,
                    target_id=target.id,
                    target_url=target.base_url,
                    findings=saved,
                )

            await self._raise_if_cancelled()

            merged = dict(scan.config or {})
            merged["limits"] = limits
            merged["fingerprints"] = fingerprint_counts
            if self.context.login_session:
                merged["auth"] = dict(self.context.login_session)
            analyzer_failures = getattr(self, "_analyzer_failures", 0)
            analyzer_completed = getattr(self, "_analyzer_completed", 0)
            merged["analyzer_stats"] = {"failed": analyzer_failures, "completed": analyzer_completed}
            scan.config = merged

            if analyzer_failures and analyzer_completed == 0:
                scan.status = "failed"
                scan.error_message = f"All {analyzer_failures} executed analyzer(s) failed"
            elif analyzer_failures:
                scan.status = "partial"
                scan.error_message = f"{analyzer_failures} analyzer(s) failed; results are partial"
            else:
                scan.status = "completed"
            scan.completed_at = datetime.now(timezone.utc)
            await self.session.commit()

            logger.info("Scan %s completed", self.scan_id)

        except ScanCancelled:
            # وضعیت «cancelled» را بازنویسی نمی‌کنیم
            scan.status = "cancelled"
            scan.completed_at = datetime.now(timezone.utc)
            await self.session.commit()
            logger.info("Scan %s cancelled by user", self.scan_id)

        except Exception as exc:
            logger.exception("Scan %s failed", self.scan_id)

            scan.status = "failed"
            scan.error_message = f"{type(exc).__name__}: {exc}"
            await self.session.commit()

    async def _authenticate(self, http_session: ScopedHTTPClient, scan: Scan) -> None:
        auth_config_id = scan.auth_config_id

        if not auth_config_id:
            return

        auth_config = await self.session.get(AuthConfig, auth_config_id)

        if auth_config is None:
            raise AuthFlowError(f"auth config {auth_config_id} not found")

        cfg = config_to_flow(
            {
                "auth_type": auth_config.auth_type,
                "login_url": auth_config.login_url,
                "username": auth_config.username,
                "password": decrypt_secret(auth_config.password),
                "cookies": auth_config.cookies,
                "headers": auth_config.headers,
                "form_fields": auth_config.form_fields,
            }
        )

        try:
            await http_session.get(auth_config.login_url or self.target_url)
        except Exception:
            pass
        pre_login = http_session.get_cookies()
        state = await login(http_session, cfg)
        http_session.set_auth(state)
        post_login = http_session.get_cookies()
        kept = sorted(name for name, value in pre_login.items() if post_login.get(name) == value)
        rotated = sorted(name for name in pre_login if name in post_login and post_login[name] != pre_login[name])

        # هیچ مقدار سکرت در context ذخیره نمی‌شود
        self.context.login_session = {
            "auth_type": state.get("auth_type"),
            "cookie_names": sorted(state.get("cookies", {}).keys()),
            "header_names": sorted(state.get("headers", {}).keys()),
            "cookie_rotation": {"kept": kept, "rotated": rotated},
        }

    async def _run_phase(
        self,
        phase_name: str,
        http_session: ScopedHTTPClient,
        phase_index: int = 0,
        phase_total: int = 1,
    ) -> list:
        phase_record = PhaseRecord(
            scan_id=self.scan_id,
            phase_name=phase_name,
            status="running",
            started_at=datetime.now(timezone.utc),
        )

        self.session.add(phase_record)
        await self.session.commit()

        analyzers = self.plugin_loader.get_analyzers_by_phase(phase_name)
        failures_before = getattr(self, "_analyzer_failures", 0)
        findings = []
        span = 100.0 / max(phase_total, 1)
        base = phase_index * span

        for position, analyzer in enumerate(analyzers):
            await self._raise_if_cancelled()

            try:
                result = await self._run_analyzer(
                    analyzer,
                    http_session,
                )
                findings.extend(result)
            except ScanCancelled:
                phase_record.status = "cancelled"
                phase_record.completed_at = datetime.now(timezone.utc)
                await self.session.commit()
                raise
            except Exception:
                logger.exception(
                    "Analyzer %s failed unexpectedly",
                    analyzer.name,
                )
                self._analyzer_failures = getattr(self, "_analyzer_failures", 0) + 1

            # پیشرفت واقعی: بر اساس تعداد تحلیل‌گر اجراشده
            phase_record.progress = int(base + span * ((position + 1) / len(analyzers)))
            await self.session.commit()

        phase_record.status = "partial" if getattr(self, "_analyzer_failures", 0) > failures_before else "completed"
        phase_record.progress = int(base + span)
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
        requests_before = http_session.requests_sent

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
            self._analyzer_completed = getattr(self, "_analyzer_completed", 0) + 1
            log.items_found = len(results)

            return results

        except ScanCancelled:
            log.status = "cancelled"
            raise

        except Exception as exc:
            detail = str(exc).strip()
            error_text = (
                f"{type(exc).__name__}: {detail}"
                if detail
                else type(exc).__name__
            )

            log.status = "failed"
            self._analyzer_failures = getattr(self, "_analyzer_failures", 0) + 1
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
            log.items_checked = http_session.requests_sent - requests_before
            await self.session.commit()

    async def _save_findings(self, findings: list) -> list:
        saved: list = []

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
            saved.append(db_finding)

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
        return saved
