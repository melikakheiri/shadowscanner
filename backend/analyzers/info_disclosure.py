"""
آنالایزر افشای فایل/اطلاعات حساس (فاز analysis، کاملاً پسیو و بدون هزینه).

معادل بخشی از «hunt» در OpenHack، ولی به‌جای مدل زبانی از فهرست ثابت مسیرها
و امضای محتوا استفاده می‌کند. برای هر مسیر فقط یک درخواست GET در Scope ارسال می‌شود.

نکته امنیتی: مقدار سکرت‌های کشف‌شده هرگز در گزارش ذخیره نمی‌شود؛ فقط نام کلیدها
و تعدادشان ثبت می‌شود تا گزارش خودش به منبع افشا تبدیل نشود.
"""

from __future__ import annotations

import logging
import re

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
)
from core.finding_factory import make_finding

logger = logging.getLogger("shadowscan.analyzers.info_disclosure")

ENV_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{2,})\s*=\s*\S+", re.MULTILINE)
GIT_HEAD = re.compile(r"^(ref:\s|\[core\]|dir)", re.MULTILINE)
PHPINFO = re.compile(r"phpinfo\(\)\s*</title>|PHP Version \d", re.IGNORECASE)
APACHE_STATUS = re.compile(r"Apache Server Status", re.IGNORECASE)
SPRING_ENV = re.compile(r"propertySources|activeProfiles", re.IGNORECASE)
OPENAPI = re.compile(r'"(openapi|swagger)"\s*:\s*"', re.IGNORECASE)
DIRECTORY_INDEX = re.compile(r"<title>\s*Index of /", re.IGNORECASE)

SECRET_HINTS = (
    "SECRET",
    "PASSWORD",
    "TOKEN",
    "API_KEY",
    "APP_KEY",
    "PRIVATE",
    "DATABASE_URL",
    "DB_",
    "ACCESS_KEY",
    "CLIENT_SECRET",
)


def _redact_env(text: str, max_keys: int = 12) -> str:
    """نام کلیدهای .env را برمی‌گرداند؛ مقدارها همیشه حذف می‌شوند."""
    keys = ENV_ASSIGNMENT.findall(text)
    shown = keys[:max_keys]
    return ", ".join(shown) + (" …" if len(keys) > max_keys else "")


class SensitiveFileExposureAnalyzer(BaseAnalyzer):
    name = "info_disclosure"
    description = "بررسی افشای فایل‌های حساس (env، git، وضعیت سرور، مستندات API)"
    phase = ScanPhase.ANALYSIS
    category = "sensitive_file_exposure"

    # مسیرهایی که بررسی می‌شوند (همه فقط GET و در Scope)
    probes: tuple[str, ...] = (
        "/.env",
        "/.git/HEAD",
        "/server-status",
        "/actuator/env",
        "/phpinfo.php",
        "/openapi.json",
    )

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        base = target_url.rstrip("/")
        findings: list[FindingResult] = []

        # ── خط پایه: صفحه‌ای که قطعاً وجود ندارد ──
        # اگر اپ برای هر مسیری همین محتوا را برگرداند (soft-404 / SPA)،
        # هیچ‌کدام از بررسی‌ها نباید یافته بسازد.
        baseline_body: str | None = None
        baseline_status: int | None = None

        try:
            baseline = await session.get(f"{base}/shsxq-not-found-9z")
            baseline_body = (getattr(baseline, "text", "") or "")[:8000]
            baseline_status = getattr(baseline, "status_code", 0)
        except Exception:
            # اگر مسیر تصادفی خارج از Scope باشد، خط پایه نداریم؛ تحلیل ادامه می‌یابد
            pass

        if baseline_status == 200 and "shsxq" in (baseline_body or "").lower():
            # صفحه خطای سفارشی که مسیر را بازتاب می‌دهد؛ برای مقایسه بی‌اعتبار است
            baseline_body = None

        for path in self.probes:
            url = f"{base}{path}"

            try:
                response = await session.get(url)
            except Exception:
                continue  # خارج از Scope یا خطای شبکه

            status = getattr(response, "status_code", 0)

            if status != 200:
                continue

            body = (getattr(response, "text", "") or "")[:20000]

            if not body.strip():
                continue

            if baseline_body and body[:8000].strip() == baseline_body.strip():
                continue  # همان محتوای soft-404

            hit = self._classify(path, body, url)

            if hit is None:
                continue

            title, description, confidence, excerpt = hit

            findings.append(
                make_finding(
                    title=title,
                    category="sensitive_file_exposure",
                    location=url,
                    target=target_url,
                    description=description,
                    confidence=confidence,
                    http_method="GET",
                    evidence_summary=f"GET {url} → 200 ({len(body)} بایت)",
                    evidence=[
                        EvidenceResult(
                            ev_type="request",
                            title="درخواست",
                            request_data=f"GET {path} HTTP/1.1\nHost: {_host_of(url)}",
                        ),
                        EvidenceResult(
                            ev_type="response",
                            title="بخشی از پاسخ (مقادیر سکرت حذف شده)",
                            response_data=excerpt,
                        ),
                    ],
                )
            )

        # ── Directory Listing در ریشه ──
        try:
            root_response = await session.get(base + "/")
            root_body = (getattr(root_response, "text", "") or "")

            if DIRECTORY_INDEX.search(root_body[:5000]):
                findings.append(
                    make_finding(
                        title="فهرست‌شدن پوشه‌ها (Directory Listing) فعال است",
                        category="directory_listing",
                        location=base + "/",
                        target=target_url,
                        description=(
                            "پاسخ صفحه اصلی فهرست فایل‌ها و پوشه‌ها را نشان می‌دهد. "
                            "این کار شناسایی فایل‌های پشتیبان، تنظیمات و سورس را برای مهاجم ساده می‌کند."
                        ),
                        confidence=Confidence.CERTAIN,
                        http_method="GET",
                        evidence_summary="عنوان صفحه «Index of /» بود.",
                        evidence=[
                            EvidenceResult(
                                ev_type="response",
                                title="بخشی از پاسخ",
                                response_data=root_body[:800],
                            )
                        ],
                    )
                )
        except Exception:
            pass

        return findings

    # ──────────────────────────────────────────
    def _classify(
        self,
        path: str,
        body: str,
        url: str,
    ) -> tuple[str, str, Confidence, str] | None:
        """بررسی امضای محتوا؛ خروجی: (عنوان، توضیح، اطمینان، نمونه پاسخ)"""
        if path == "/.env":
            keys = ENV_ASSIGNMENT.findall(body)
            upper = body.upper()

            if len(keys) >= 2 and any(hint in upper for hint in SECRET_HINTS):
                return (
                    "فایل محیطی (.env) به‌صورت عمومی قابل خواندن است",
                    (
                        f"مسیر {path} پاسخ 200 با {len(keys)} متغیر محیطی برگرداند که "
                        "نام کلیدهای حساس در آن‌ها دیده می‌شود. مهاجم می‌تواند با همین "
                        "اعتبارنامه‌ها به پایگاه داده یا سرویس‌های جانبی دسترسی بگیرد."
                    ),
                    Confidence.CERTAIN if len(keys) >= 4 else Confidence.FIRM,
                    f"کلیدهای یافت‌شده ({len(keys)}): {_redact_env(body)}",
                )
            return None

        if path == "/.git/HEAD":
            if GIT_HEAD.search(body[:500]):
                return (
                    "مخزن Git از طریق وب قابل خواندن است",
                    (
                        "مسیر /.git/HEAD محتوای مخزن Git را برمی‌گرداند. با این دسترسی "
                        "می‌توان کل تاریخچه کد و سکرت‌های حذف‌شده را استخراج کرد."
                    ),
                    Confidence.CERTAIN,
                    "نمونه پاسخ: " + body[:200].replace("\n", " | "),
                )
            return None

        if path == "/server-status":
            if APACHE_STATUS.search(body[:4000]):
                return (
                    "صفحه وضعیت سرور (server-status) عمومی است",
                    (
                        "این صفحه نشانی درخواست‌های جاری، مسیرهای داخلی و نسخه سرور را "
                        "افشا می‌کند و برای شناسایی و حمله مفید است."
                    ),
                    Confidence.CERTAIN,
                    body[:300],
                )
            return None

        if path == "/actuator/env":
            if SPRING_ENV.search(body[:6000]):
                return (
                    "Endpoint محیطی Spring Actuator افشا شده است",
                    (
                        "این مسیر پیکربندی و متغیرهای محیطی اپلیکیشن را نشان می‌دهد که "
                        "معمولاً شامل اعتبارنامه‌های داخلی است."
                    ),
                    Confidence.FIRM,
                    body[:300],
                )
            return None

        if path == "/phpinfo.php":
            if PHPINFO.search(body[:6000]):
                return (
                    "صفحه phpinfo() عمومی است",
                    (
                        "phpinfo نسخه دقیق PHP، ماژول‌ها، مسیرهای فایل و گاهی متغیرهای "
                        "محیطی را افشا می‌کند."
                    ),
                    Confidence.CERTAIN,
                    body[:300],
                )
            return None

        if path == "/openapi.json":
            if OPENAPI.search(body[:4000]):
                return (
                    "مستندات API (OpenAPI/Swagger) عمومی است",
                    (
                        "مشخصات کامل API در دسترس است و نقشه راه حمله را برای مهاجم "
                        "رسم می‌کند. این مورد پایین‌ترین اثر را دارد ولی باید محدود شود."
                    ),
                    Confidence.CERTAIN,
                    body[:300],
                )
            return None

        return None


def _host_of(url: str) -> str:
    try:
        from urllib.parse import urlsplit

        return urlsplit(url).netloc or "localhost"
    except Exception:
        return "localhost"
