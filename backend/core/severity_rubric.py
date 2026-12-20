"""
روبریك شدت — معادل SEVERITY_RUBRIC در OpenHack
(منبع: src/harnesses/code-scanning/types.ts)

هدف: همه تحلیلگرها یک درجه‌بندی یکسان بدهند تا شدت‌ها با هم قابل مقایسه باشند.
اینجا هیچ مدل زبانی/API دخیل نیست؛ نگاشت ثابت و قابل بازبینی است.

نحوه استفاده:
    from core.severity_rubric import get_rubric
    rubric = get_rubric("sqli")
    rubric.severity  # Severity.CRITICAL
    rubric.cwe_id    # "CWE-89"
    rubric.cvss_score
"""

from __future__ import annotations

from dataclasses import dataclass

from analyzers.base import Confidence, Severity

# ──────────────────────────────────────────────
# متن روبریك (همان تعریف OpenHack)
# ──────────────────────────────────────────────
RUBRIC: dict[str, str] = {
    "critical": (
        "بحرانی: مهاجم بدون احراز هویت — یا هر کاربر خودثبت‌نام‌شده — می‌تواند "
        "کد/دستور اجرا کند، احراز هویت را دور بزند، حساب کاربران دیگر را تصاحب کند، "
        "دسترسی ادمین بگیرد، یا داده/فایل سایر کاربران یا فایل‌های دلخواه سرور را "
        "بخواند، تغییر دهد یا حذف کند."
    ),
    "high": (
        "بالا: همان اثرها، ولی با یک پیش‌شرط معنادار (حساب با دسترسی بالا، تعامل قربانی "
        "مثل XSS ذخیره‌شده، پیکربندی غیرپیش‌فرض) یا افشای سکرت/اعتبارنامه."
    ),
    "medium": (
        "متوسط: اثر محدود، مثل افشای بخشی از داده، SSRF بدون دسترسی داخلی اثبات‌شده، "
        "CSRF، Open Redirect، یا سوءاستفاده از منطق کسب‌وکار با خسارت کران‌دار."
    ),
    "low": "کم: شکاف‌های سخت‌سازی و دفاع لایه‌ای با اثر مستقیم کم.",
    "info": "اطلاعاتی: یافته بدون ریسک مستقیم؛ فقط برای کامل بودن پوشش.",
}

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


def severity_rank(severity: Severity | str) -> int:
    """رتبه عددی شدت (۰ = بحرانی). برای مرتب‌سازی یافته‌ها."""
    value = severity.value if isinstance(severity, Severity) else str(severity)
    for idx, item in enumerate(SEVERITY_ORDER):
        if item.value == value:
            return idx
    return len(SEVERITY_ORDER)


@dataclass(frozen=True)
class Rubric:
    """نتیجه نگاشت یک دسته/CWE به شدت، CVSS و توضیح‌های پیش‌فرض."""

    category: str
    severity: Severity
    cwe_id: str
    cvss_score: float
    cvss_vector: str
    impact: str
    remediation: str
    confidence: Confidence = Confidence.FIRM


# ──────────────────────────────────────────────
# نگاشت دسته → روبریك
# دسته‌های جدید را همین‌جا اضافه کنید؛ همه تحلیلگرها از همین منبع می‌خوانند.
# ──────────────────────────────────────────────
CATEGORY_RUBRICS: dict[str, Rubric] = {
    # ── فاز ۱: آنالایزرهای جدید این پچ ──
    "sqli": Rubric(
        category="sqli",
        severity=Severity.CRITICAL,
        cwe_id="CWE-89",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="خواندن/تغییر/حذف کل پایگاه داده، دور زدن ورود، استخراج داده کاربران.",
        remediation=(
            "از کوئری پارامتری/Prepared Statement استفاده کنید و هرگز ورودی کاربر را "
            "با الحاق رشته وارد SQL نکنید. اعتبارسنجی نوع داده و کمترین دسترسی برای کاربر DB."
        ),
    ),
    "xss": Rubric(
        category="xss",
        severity=Severity.HIGH,
        cwe_id="CWE-79",
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        impact="اجرای اسکریپت در مرورگر قربانی: دزدیدن نشست/کوکی، تغییر محتوا، فیشینگ.",
        remediation=(
            "خروجی را بر اساس Context کدگذاری کنید (HTML/Attribute/JS/URL)، "
            "از متن ساده به‌جای HTML خام استفاده کنید، CSP سخت‌گیرانه و کوکی HttpOnly بگذارید."
        ),
    ),
    "open_redirect": Rubric(
        category="open_redirect",
        severity=Severity.MEDIUM,
        cwe_id="CWE-601",
        cvss_score=5.4,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        impact="هدایت کاربر به دامنه مهاجم برای فیشینگ یا دزدیدن توکن در جریان ورود.",
        remediation=(
            "مقصد Redirect را با فهرست مجاز (allow-list) مسیرهای داخلی بسنجید؛ "
            "مقادیر خارجی را رد کنید و فقط مسیر نسبی بپذیرید."
        ),
    ),
    "sensitive_file_exposure": Rubric(
        category="sensitive_file_exposure",
        severity=Severity.HIGH,
        cwe_id="CWE-538",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="افشای سکرت‌ها (کلید DB، توکن، کلید API) یا سورس کد؛ امکان حرکت جانبی.",
        remediation=(
            "فایل‌های حساس را از ریشه وب جدا کنید، دسترسی مسیرهای dot-file را در وب‌سرور ببندید "
            "و سکرت‌های افشاشده را فوراً بچرخانید (rotate)."
        ),
    ),
    "http_methods": Rubric(
        category="http_methods",
        severity=Severity.MEDIUM,
        cwe_id="CWE-693",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="متدهای غیرضروری (TRACE/TRACK) امکان دستکاری/افشای اطلاعات و XST را می‌دهند.",
        remediation="متدهای مجاز را در وب‌سرور محدود کنید؛ TRACE/TRACK را غیرفعال کنید.",
    ),
    "info_disclosure": Rubric(
        category="info_disclosure",
        severity=Severity.LOW,
        cwe_id="CWE-200",
        cvss_score=3.7,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="افشای اطلاعات داخلی که نقشه راه حمله را برای مهاجم ساده می‌کند.",
        remediation="پاسخ‌های خطا را عمومی کنید، مسیرهای مدیریتی/مستندات را محدود یا احراز هویت‌دار کنید.",
    ),
    "directory_listing": Rubric(
        category="directory_listing",
        severity=Severity.MEDIUM,
        cwe_id="CWE-548",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="مرورگر فهرست پوشه‌ها را نشان می‌دهد؛ مهاجم فایل‌های پشتیبان/داخلی را پیدا می‌کند.",
        remediation="Directory Listing را در وب‌سرور غیرفعال کنید و فایل‌های غیرعمومی را حذف/جابه‌جا کنید.",
    ),
    # ── دسته‌های آنالایزرهای فعلی شما (برای یکدست‌سازی) ──
    "headers": Rubric(
        category="headers",
        severity=Severity.LOW,
        cwe_id="CWE-693",
        cvss_score=3.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        impact="نبود هدرهای امنیتی، دفاع مرورگر را ضعیف می‌کند (XSS، Clickjacking، MIME sniffing).",
        remediation="هدرهای CSP، X-Content-Type-Options، X-Frame-Options و HSTS را اضافه کنید.",
    ),
    "tls": Rubric(
        category="tls",
        severity=Severity.MEDIUM,
        cwe_id="CWE-326",
        cvss_score=5.9,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="پیکربندی ضعیف TLS امکان شنود یا جعل سرویس را فراهم می‌کند.",
        remediation="TLS 1.2+، غیرفعال‌کردن الگوریتم‌های ضعیف، زنجیره گواهی معتبر و HSTS.",
    ),
    "cors": Rubric(
        category="cors",
        severity=Severity.MEDIUM,
        cwe_id="CWE-942",
        cvss_score=5.4,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        impact="سایت مهاجم می‌تواند پاسخ‌های احراز هویت‌شده را بخواند.",
        remediation="Origin مجاز را allow-list کنید و هرگز * را همراه با credentials نپذیرید.",
    ),
    "cookies": Rubric(
        category="cookies",
        severity=Severity.MEDIUM,
        cwe_id="CWE-614",
        cvss_score=4.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        impact="کوکی بدون Secure/HttpOnly/SameSite در معرض سرقت یا استفاده میان‌سایتی است.",
        remediation="پرچم‌های Secure، HttpOnly و SameSite را روی کوکی‌های نشست بگذارید.",
    ),
}

# ──────────────────────────────────────────────
# نگاشت CWE → شدت (وقتی دسته ناشناس است)
# ──────────────────────────────────────────────
CWE_SEVERITY: dict[str, Severity] = {
    "CWE-89": Severity.CRITICAL,   # SQLi
    "CWE-78": Severity.CRITICAL,   # OS command injection
    "CWE-95": Severity.CRITICAL,   # eval
    "CWE-22": Severity.HIGH,       # path traversal
    "CWE-79": Severity.HIGH,       # XSS
    "CWE-918": Severity.MEDIUM,    # SSRF
    "CWE-924": Severity.MEDIUM,    # request smuggling
    "CWE-601": Severity.MEDIUM,    # open redirect
    "CWE-942": Severity.MEDIUM,    # permissive CORS
    "CWE-538": Severity.HIGH,      # file/sensitive file exposure
    "CWE-200": Severity.LOW,       # info exposure
    "CWE-693": Severity.LOW,       # protection mechanism failure
    "CWE-614": Severity.MEDIUM,    # cookie without Secure
}

# اگر همه چیز ناشناس بود
DEFAULT_SEVERITY = Severity.MEDIUM
DEFAULT_CONFIDENCE = Confidence.FIRM
DEFAULT_CWE = "CWE-200"


def get_rubric(
    category: str,
    cwe_id: str | None = None,
    *,
    default_severity: Severity | None = None,
    default_confidence: Confidence | None = None,
) -> Rubric:
    """
    روبریك یک دسته را برمی‌گرداند. اگر دسته ناشناس بود، از CWE و در نهایت از
    مقادیر پیش‌فرض استفاده می‌کند تا هیچ یافته‌ای بدون شدت نماند.
    """
    key = (category or "").strip().lower()
    base = CATEGORY_RUBRICS.get(key)

    if base is not None:
        if cwe_id and cwe_id != base.cwe_id:
            return Rubric(
                category=base.category,
                severity=base.severity,
                cwe_id=cwe_id,
                cvss_score=base.cvss_score,
                cvss_vector=base.cvss_vector,
                impact=base.impact,
                remediation=base.remediation,
                confidence=default_confidence or base.confidence,
            )
        if default_confidence is not None:
            return Rubric(
                category=base.category,
                severity=base.severity,
                cwe_id=base.cwe_id,
                cvss_score=base.cvss_score,
                cvss_vector=base.cvss_vector,
                impact=base.impact,
                remediation=base.remediation,
                confidence=default_confidence,
            )
        return base

    resolved_cwe = cwe_id or DEFAULT_CWE
    severity = (
        default_severity
        or CWE_SEVERITY.get(resolved_cwe)
        or DEFAULT_SEVERITY
    )

    return Rubric(
        category=key or "general",
        severity=severity,
        cwe_id=resolved_cwe,
        cvss_score=0.0,
        cvss_vector="",
        impact="اثر این یافته در گزارش توضیح داده شده است.",
        remediation="بر اساس توصیه‌های گزارش، ورودی کاربر را اعتبارسنجی و اصلاح کنید.",
        confidence=default_confidence or DEFAULT_CONFIDENCE,
    )


def assign_severity(category: str, cwe_id: str | None = None) -> Severity:
    """میان‌بر: فقط شدت."""
    return get_rubric(category, cwe_id).severity
