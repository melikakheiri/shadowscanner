"""
Security Headers Analyzer — SHADOWSCAN
بررسی وجود و صحت هدرهای امنیتی در پاسخ HTTP سرور
"""

import httpx

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)

# حداقل max-age توصیه‌شده برای HSTS (یک سال)
HSTS_MIN_MAX_AGE = 31536000

# ──────────────────────────────────────────────
# تعریف بررسی‌های هدرهای امنیتی
# ──────────────────────────────────────────────
HEADER_CHECKS: list[dict] = [
    {
        "header": "strict-transport-security",
        "title": "نبود هدر Strict-Transport-Security (HSTS)",
        "description": (
            "سرور هدر HSTS را در پاسخ برنمی‌گرداند. این هدر به مرورگر می‌گوید "
            "تمام ارتباط‌ها فقط از طریق HTTPS انجام شود و از حملات downgrade "
            "و ربودن کوکی‌ها در شبکه جلوگیری می‌کند."
        ),
        "severity": Severity.MEDIUM,
        "https_only": True,
        "cwe_id": "CWE-319",
        "cvss_score": 5.9,
        "impact": (
            "مهاجم در موقعیت MITM می‌تواند کاربر را به نسخه HTTP هدایت کند "
            "و ترافیک را شنود یا دستکاری کند."
        ),
        "remediation": (
            "افزودن هدر زیر در وب‌سرور:\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        ),
    },
    {
        "header": "content-security-policy",
        "title": "نبود هدر Content-Security-Policy (CSP)",
        "description": (
            "هدر CSP تعیین می‌کند چه منابعی (اسکریپت، استایل، فریم و...) "
            "اجازه اجرا در صفحه دارند و مهم‌ترین لایه دفاعی در برابر XSS است."
        ),
        "severity": Severity.INFO,
        "https_only": False,
        "cwe_id": "",
        "cvss_score": 0.0,
        "impact": (
            "در صورت وجود آسیب‌پذیری تزریق کد، لایه دفاعی در برابر XSS وجود نخواهد داشت."
        ),
        "remediation": (
            "تعریف CSP به‌صورت مرحله‌ای؛ ابتدا حالت گزارش‌دهی:\n"
            "Content-Security-Policy-Report-Only: default-src 'self'\n"
            "سپس سخت‌گیرانه‌تر کردن سیاست‌ها به‌مرور."
        ),
    },
    {
        "header": "x-frame-options",
        "title": "نبود هدر X-Frame-Options",
        "description": (
            "این هدر جلوی نمایش سایت در iframe سایت‌های دیگر را می‌گیرد "
            "و از حملات Clickjacking جلوگیری می‌کند."
        ),
        "severity": Severity.LOW,
        "https_only": False,
        "replaced_by_csp": "frame-ancestors",
        "cwe_id": "CWE-1021",
        "cvss_score": 3.7,
        "impact": (
            "کاربر ممکن است با فریب، روی عناصر مخفی سایت کلیک کند (Clickjacking)."
        ),
        "remediation": (
            "افزودن هدر:\nX-Frame-Options: DENY\n"
            "یا در CSP استفاده از: frame-ancestors 'none'"
        ),
    },
    {
        "header": "x-content-type-options",
        "title": "نبود هدر X-Content-Type-Options",
        "description": (
            "با مقدار nosniff از حدس زدن نوع محتوا (MIME sniffing) "
            "توسط مرورگر جلوگیری می‌کند."
        ),
        "severity": Severity.LOW,
        "https_only": False,
        "cwe_id": "CWE-693",
        "cvss_score": 3.1,
        "impact": (
            "مرورگر ممکن است فایل‌ها را با نوع اشتباه تفسیر کند "
            "و این می‌تواند به اجرای کد منجر شود."
        ),
        "remediation": "افزودن هدر:\nX-Content-Type-Options: nosniff",
    },
    {
        "header": "referrer-policy",
        "title": "نبود هدر Referrer-Policy",
        "description": (
            "کنترل می‌کند چه اطلاعاتی از URL مبدأ به سایت‌های دیگر ارسال شود؛ "
            "نبود آن ممکن است نشتی اطلاعات به سایت‌های ثالث ایجاد کند."
        ),
        "severity": Severity.LOW,
        "https_only": False,
        "cwe_id": "CWE-200",
        "cvss_score": 2.7,
        "impact": (
            "نشت URLهای داخلی (که گاهی شامل توکن یا شناسه حساس است) به سایت‌های دیگر."
        ),
        "remediation": (
            "افزودن هدر:\nReferrer-Policy: strict-origin-when-cross-origin"
        ),
    },
    {
        "header": "permissions-policy",
        "title": "نبود هدر Permissions-Policy",
        "description": (
            "این هدر مشخص می‌کند کدام قابلیت‌های مرورگر (دوربین، میکروفون، "
            "موقعیت مکانی و...) برای سایت و سایت‌های ثالث مجاز است."
        ),
        "severity": Severity.INFO,
        "https_only": False,
        "cwe_id": "",
        "cvss_score": 0.0,
        "impact": (
            "قابلیت‌های حساس مرورگر بدون محدودیت در اختیار اسکریپت‌ها قرار می‌گیرد."
        ),
        "remediation": (
            "افزودن هدر، مثال:\n"
            "Permissions-Policy: camera=(), microphone=(), geolocation=()"
        ),
    },
]


# ──────────────────────────────────────────────
# کمکی: ساخت شواهد از هدرهای پاسخ
# ──────────────────────────────────────────────
def _headers_evidence(response: httpx.Response) -> EvidenceResult:
    lines = [f"{k}: {v}" for k, v in response.headers.items()]
    raw = f"HTTP {response.status_code}\n" + "\n".join(lines)
    return EvidenceResult(
        ev_type="response",
        title="هدرهای پاسخ سرور",
        response_data=raw,
        extra_data={"status_code": response.status_code},
    )


# ──────────────────────────────────────────────
# تحلیلگر
# ──────────────────────────────────────────────
class HeaderAnalyzer(BaseAnalyzer):
    name = "security_headers"
    description = "بررسی وجود و صحت هدرهای امنیتی HTTP"
    phase = ScanPhase.ANALYSIS
    category = "misconfiguration"

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session: httpx.AsyncClient,
    ) -> list[FindingResult]:
        response = await session.get(target_url)

        final_url = str(response.url)
        is_https = final_url.startswith("https")
        csp_value = response.headers.get("content-security-policy", "")

        # ذخیره در زمینه مشترک برای تحلیلگرهای بعدی
        context.response_headers = {
            k.lower(): v for k, v in response.headers.items()
        }
        context.server_info = {
            "final_url": final_url,
            "status_code": response.status_code,
            "server": response.headers.get("server", ""),
        }

        evidence = _headers_evidence(response)
        findings: list[FindingResult] = []

        # ── بررسی هدرهای غایب ──
        for check in HEADER_CHECKS:
            # HSTS فقط برای HTTPS معنا دارد
            if check.get("https_only") and not is_https:
                continue

            # اگر CSP مدرن جایگزینِ آن هدر را دارد، گزارش نمی‌کنیم
            replaced_by = check.get("replaced_by_csp")
            if replaced_by and replaced_by in csp_value:
                continue

            if not response.headers.get(check["header"]):
                findings.append(
                    self._missing_finding(check, final_url, evidence)
                )

        # ── بررسی پیکربندی ناامن CSP ──
        if csp_value:
            findings.extend(
                self._csp_weaknesses(csp_value, final_url, evidence)
            )

        # ── بررسی پیکربندی ناامن HSTS ──
        hsts_value = response.headers.get("strict-transport-security", "")
        if hsts_value and is_https:
            findings.extend(
                self._hsts_weaknesses(hsts_value, final_url, evidence)
            )

        return findings

    # ──────────────────────────────────────────
    # یافته برای هدر غایب
    # ──────────────────────────────────────────
    def _missing_finding(
        self,
        check: dict,
        url: str,
        evidence: EvidenceResult,
    ) -> FindingResult:
        return FindingResult(
            title=check["title"],
            description=check["description"],
            severity=check["severity"],
            confidence=Confidence.CERTAIN,
            category="misconfiguration",
            cwe_id=check["cwe_id"],
            cvss_score=check["cvss_score"],
            impact=check["impact"],
            remediation=check["remediation"],
            location=url,
            evidence_summary=(
                f"هدر '{check['header']}' در پاسخ سرور وجود ندارد."
            ),
            evidence=[evidence],
        )

    # ──────────────────────────────────────────
    # پیکربندی ناامن CSP
    # ──────────────────────────────────────────
    def _csp_weaknesses(
        self,
        csp: str,
        url: str,
        evidence: EvidenceResult,
    ) -> list[FindingResult]:
        csp_lower = csp.lower()
        weak: list[str] = []

        if "'unsafe-inline'" in csp_lower:
            weak.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            weak.append("'unsafe-eval'")

        if not weak:
            return []

        return [
            FindingResult(
                title="CSP شامل دستورات ناامن است",
                description=(
                    "با وجود وجود هدر CSP، استفاده از 'unsafe-inline' و "
                    "'unsafe-eval' بخش بزرگی از محافظت CSP را خنثی می‌کند "
                    "و تزریق اسکریپت درون‌خطی را ممکن می‌سازد."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CERTAIN,
                category="misconfiguration",
                cwe_id="CWE-79",
                cvss_score=5.4,
                impact="کاهش شدید اثرگذاری CSP در جلوگیری از حملات XSS.",
                remediation=(
                    "حذف 'unsafe-inline' و 'unsafe-eval' از CSP و استفاده از "
                    "nonce یا hash برای اسکریپت‌های موردنیاز."
                ),
                location=url,
                evidence_summary=(
                    f"دستورات ناامن یافت‌شده در CSP: {', '.join(weak)}"
                ),
                evidence=[
                    evidence,
                    EvidenceResult(
                        ev_type="raw",
                        title="مقدار کامل هدر CSP",
                        raw_data=csp,
                    ),
                ],
            )
        ]

    # ──────────────────────────────────────────
    # پیکربندی ناامن HSTS
    # ──────────────────────────────────────────
    def _hsts_weaknesses(
        self,
        hsts: str,
        url: str,
        evidence: EvidenceResult,
    ) -> list[FindingResult]:
        findings: list[FindingResult] = []
        hsts_lower = hsts.lower()

        # استخراج max-age
        max_age: int | None = None
        for part in hsts_lower.split(";"):
            part = part.strip()
            if part.startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1].strip())
                except ValueError:
                    pass

        if max_age is not None and max_age < HSTS_MIN_MAX_AGE:
            findings.append(
                FindingResult(
                    title="مقدار max-age در HSTS کمتر از حد توصیه‌شده است",
                    description=(
                        f"مقدار max-age برابر {max_age} ثانیه است؛ "
                        "توصیه می‌شود حداقل یک سال (31536000 ثانیه) باشد "
                        "تا حافظه مرورگرها کافی باشد."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.CERTAIN,
                    category="misconfiguration",
                    cwe_id="CWE-319",
                    cvss_score=3.1,
                    impact="پنجره حمله MITM پس از اولین بازدید کوتاه‌تر می‌ماند.",
                    remediation=(
                        "افزایش max-age به 31536000 یا بیشتر:\n"
                        "Strict-Transport-Security: max-age=31536000; includeSubDomains"
                    ),
                    location=url,
                    evidence_summary=f"مقدار فعلی هدر: {hsts}",
                    evidence=[
                        evidence,
                        EvidenceResult(
                            ev_type="raw",
                            title="مقدار کامل هدر HSTS",
                            raw_data=hsts,
                        ),
                    ],
                )
            )

        if "includesubdomains" not in hsts_lower:
            findings.append(
                FindingResult(
                    title="هدر HSTS فاقد includeSubDomains است",
                    description=(
                        "بدون includeSubDomains، زیردامنه‌ها از محافظت HSTS "
                        "مستثنا می‌مانند و در برابر MITM آسیب‌پذیر می‌شوند."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.CERTAIN,
                    category="misconfiguration",
                    cwe_id="CWE-319",
                    cvss_score=0.0,
                    impact="زیردامنه‌ها تحت پوشش HSTS قرار نمی‌گیرند.",
                    remediation=(
                        "افزودن includeSubDomains به هدر HSTS."
                    ),
                    location=url,
                    evidence_summary=f"مقدار فعلی هدر: {hsts}",
                    evidence=[evidence],
                )
            )

        return findings
