from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx


class ScanPhase(str, Enum):  # noqa: UP042  # keep str(member) unchanged (StrEnum would alter string format)
    DISCOVERY = "discovery"
    ANALYSIS = "analysis"
    VULN_TESTING = "vuln_testing"


class Severity(str, Enum):  # noqa: UP042  # keep str(member) unchanged (StrEnum would alter string format)
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):  # noqa: UP042  # keep str(member) unchanged (StrEnum would alter string format)
    CERTAIN = "certain"
    FIRM = "firm"
    TENTATIVE = "tentative"


# ──────────────────────────────────────────────
# DATA CLASSES
# ──────────────────────────────────────────────
@dataclass
class EvidenceResult:
    ev_type: str  # 'request' | 'response' | 'raw' | 'diff' | 'poc'
    title: str
    request_data: str = ""
    response_data: str = ""
    payload: str = ""
    raw_data: str = ""
    extra_data: dict = field(default_factory=dict)


@dataclass
class FindingResult:
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: str
    impact: str
    remediation: str
    location: str
    cwe_id: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    parameter: str = ""
    http_method: str = ""
    evidence_summary: str = ""
    is_exploited: bool = False
    risk_score: float = 0.0
    evidence: list[EvidenceResult] = field(default_factory=list)


@dataclass
class ScanContext:
    """
    زمینه مشترک بین تحلیلگرها در طول یک اسکن.
    هر تحلیلگر نتایج خود را اینجا قرار می‌دهد
    تا تحلیلگرهای بعدی از آن استفاده کنند.
    """
    target_url: str = ""
    base_url: str = ""

    # Discovery
    dns_records: dict = field(default_factory=dict)
    ip_addresses: list[str] = field(default_factory=list)
    technologies: list[dict] = field(default_factory=list)
    server_info: dict = field(default_factory=dict)
    waf_detected: str = ""

    # Crawling
    discovered_urls: list[str] = field(default_factory=list)
    discovered_endpoints: list[dict] = field(default_factory=list)
    discovered_params: dict[str, list[str]] = field(default_factory=dict)
    discovered_forms: list[dict] = field(default_factory=list)
    discovered_files: list[str] = field(default_factory=list)
    # متن صفحات خوانده‌شده توسط کشف/کرال (برای تحلیل‌های پسیو مثل DOM XSS)
    page_bodies: dict[str, str] = field(default_factory=dict)

    # Analysis
    response_headers: dict[str, str] = field(default_factory=dict)
    cookies: list[dict] = field(default_factory=list)
    cors_config: dict = field(default_factory=dict)
    ssl_info: dict = field(default_factory=dict)

    # Vulnerability testing
    login_session: dict = field(default_factory=dict)


# ──────────────────────────────────────────────
# BASE ANALYZER
# ──────────────────────────────────────────────
class BaseAnalyzer(ABC):
    """
    کلاس پایه تمام تحلیلگرهای امنیتی.
    هر تحلیلگر جدید باید این کلاس را ارث‌بری کند.
    """

    name: str = ""
    description: str = ""
    phase: ScanPhase = ScanPhase.DISCOVERY
    category: str = ""
    dependencies: list[str] = []
    enabled: bool = True

    @abstractmethod
    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session: "httpx.AsyncClient",
    ) -> list[FindingResult]:
        """
        تحلیل امنیتی را اجرا کرده و یافته‌ها را برگرداند.
        """
        ...

    async def should_run(self, context: ScanContext) -> bool:
        """
        بررسی کند آیا این تحلیلگر باید اجرا شود یا نه.
        """
        return self.enabled

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name} phase={self.phase.value}>"
