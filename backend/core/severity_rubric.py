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
    # ── آنالایزرهای جدید: JWT / CSRF / Host Header ──
    "jwt": Rubric(
        category="jwt",
        severity=Severity.HIGH,
        cwe_id="CWE-347",
        cvss_score=9.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        impact="جعل هویت هر کاربر (از جمله admin) با ساختن یا دستکاری توکن؛ دور زدن کامل احراز هویت.",
        remediation=(
            "همیشه امضا را با الگوریتم مجاز (allow-list از alg) تأیید کنید، alg=none را رد کنید، "
            "رمز امضای قوی و تصادفی (≥256 بیت) و چرخش کلید داشته باشید و issuer/audience/exp را بررسی کنید."
        ),
    ),
    "csrf": Rubric(
        category="csrf",
        severity=Severity.MEDIUM,
        cwe_id="CWE-352",
        cvss_score=6.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        impact="اجبار کاربر لاگین‌شده به انجام اقدام ناخواسته (تغییر رمز، ایمیل، انتقال، حذف).",
        remediation=(
            "توکن CSRF یکتا و غیرقابل حدس در هر فرم state-changing بگذارید و آن را سمت سرور بررسی کنید؛ "
            "کوکی نشست را با SameSite=Lax/Strict تنظیم کنید و برای APIهای state-changing از Authorization header استفاده کنید."
        ),
    ),
    "host_header_injection": Rubric(
        category="host_header_injection",
        severity=Severity.HIGH,
        cwe_id="CWE-644",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        impact="مسموم‌کردن لینک‌های بازنشانی رمز یا ایمیل‌ها با میزبان مهاجم → سرقت توکن‌ها و حساب کاربری.",
        remediation=(
            "میزبان را از هدرهای درخواست نسازید؛ مقدار ثابت/تنظیمات راستین (trusted host) استفاده کنید، "
            "X-Forwarded-Host را فقط از پروکسی معتبر بپذیرید و Absolute URLها را اعتبارسنجی کنید."
        ),
    ),
    # ── دور سوم: SSRF / XXE / CRLF / IDOR / File Upload / DOM XSS ──
    "ssrf": Rubric(
        category="ssrf",
        severity=Severity.CRITICAL,
        cwe_id="CWE-918",
        cvss_score=9.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        impact="دسترسی مهاجم به سرویس‌های داخلی، metadata ابر، فایل‌های محلی و دور زدن فایروال شبکه.",
        remediation=(
            "فهرست مجاز (allow-list) برای مقاصد URL، رد کردن آدرس‌های خصوصی/حلقه‌ای و schemeهای غیر HTTP، "
            "غیرفعال‌کردن redirectهای خودکار و اعتبارسنجی DNS بعد از resolve."
        ),
    ),
    "xxe": Rubric(
        category="xxe",
        severity=Severity.HIGH,
        cwe_id="CWE-611",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="خواندن فایل‌های محلی، SSRF داخلی و در برخی پارسرها denial-of-service.",
        remediation=(
            "در پارسر XML موجودیت بیرونی و DTD را غیرفعال کنید (Python: defusedxml؛ Java: disallow-doctype-decl=true؛ "
            "PHP: libxml_disable_entity_loader(true)) و از فرمت‌های ساده مثل JSON استفاده کنید."
        ),
    ),
    "crlf_injection": Rubric(
        category="crlf_injection",
        severity=Severity.HIGH,
        cwe_id="CWE-93",
        cvss_score=7.4,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N",
        impact="جعل هدرهای پاسخ (Set-Cookie/Location)، cache poisoning و XSS از طریق بدنه‌ی تزریق‌شده.",
        remediation="کاراکترهای CR/LF (و encodeهای %0d/%0a) را از ورودی قبل از ساخت هدر یا URL حذف/encode کنید.",
    ),
    "idor": Rubric(
        category="idor",
        severity=Severity.MEDIUM,
        cwe_id="CWE-639",
        cvss_score=5.4,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        impact="خواندن یا تغییر اشیاء متعلق به کاربران دیگر با تغییر شناسه.",
        remediation="مالکیت هر شیء را در سرور با هویت کاربر بررسی کنید (object-level authorization) و از شناسه‌های تصادفی/غیرقابل حدس استفاده کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "file_upload": Rubric(
        category="file_upload",
        severity=Severity.HIGH,
        cwe_id="CWE-434",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        impact="آپلود فایل اجرایی → اجرای کد روی سرور (webshell) و کنترل کامل.",
        remediation=(
            "نوع فایل را با محتوا (magic bytes) نه فقط پسوند بررسی کنید، پسوندهای اجرایی را رد کنید، "
            "نام تصادفی، ذخیره خارج از webroot یا با Content-Type اجباری و غیرفعال‌بودن اجرای اسکریپت در پوشه‌ی آپلود."
        ),
    ),
    "dom_xss": Rubric(
        category="dom_xss",
        severity=Severity.MEDIUM,
        cwe_id="CWE-79",
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        impact="اجرای اسکریپت در مرورگر قربانی از طریق بخشی از URL که در DOM به مقصد اجرایی می‌رسد.",
        remediation="از innerHTML/document.write با داده‌ی کاربر پرهیز کنید، مقدارها را با textContent قرار دهید و ورودی URL را اعتبارسنجی/کدگذاری کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    # ── دور چهارم: تزریق پیشرفته، نشست، کنترل دسترسی، منطق ──
    "nosql_injection": Rubric(
        category="nosql_injection",
        severity=Severity.HIGH,
        cwe_id="CWE-943",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        impact="دور زدن احراز هویت و استخراج/تغییر کل داده‌ها در دیتابیس‌های NoSQL.",
        remediation="ورودی را به نوع اعتبارسنجی کنید، کلیدهای شروع‌شده با $ را رد کنید و از schema/allow-list استفاده کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "ldap_injection": Rubric(
        category="ldap_injection",
        severity=Severity.HIGH,
        cwe_id="CWE-90",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        impact="دور زدن ورود و خواندن دایرکتوری سازمان (LDAP) با تزریق فیلتر.",
        remediation="کاراکترهای ( ) * \ ' و NUL را escape/رد کنید و از پارامترهای LDAP.escape_filter استفاده کنید.",
    ),
    "ssti": Rubric(
        category="ssti",
        severity=Severity.CRITICAL,
        cwe_id="CWE-1336",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="اجرای کد دلخواه روی سرور (RCE) از طریق موتور قالب.",
        remediation="ورودی کاربر را هرگز به‌عنوان قالب کامپایل نکنید؛ قالب را ثابت و داده را به‌صورت پارامتر بدهید و از موتورهای sandbox‌شده استفاده کنید.",
    ),
    "lfi": Rubric(
        category="lfi",
        severity=Severity.HIGH,
        cwe_id="CWE-98",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="خواندن کد و فایل‌های سرور از طریق wrapperهای PHP (php://filter، data://).",
        remediation="allow-list مسیرها، غیرفعال‌کردن allow_url_include، رد کردن schemeها و نرمال‌سازی مسیر.",
    ),
    "prototype_pollution": Rubric(
        category="prototype_pollution",
        severity=Severity.HIGH,
        cwe_id="CWE-1321",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="آلوده‌کردن Object.prototype → دور زدن منطق، XSS یا RCE.",
        remediation="کلیدهای __proto__/constructor/prototype را در ادغام JSON رد کنید و از Object.create(null) استفاده کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "graphql": Rubric(
        category="graphql",
        severity=Severity.MEDIUM,
        cwe_id="CWE-770",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        impact="کشف کامل schema و misuse از طریق کوئری‌های سنگین.",
        remediation="introspection را در production محدود کنید، depth/complexity limit و احراز هویت اعمال کنید.",
    ),
    "session_fixation": Rubric(
        category="session_fixation",
        severity=Severity.HIGH,
        cwe_id="CWE-384",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
        impact="ربودن نشست کاربر بعد از ورود با کوکی از پیش تعیین‌شده.",
        remediation="بعد از ورود موفق شناسه‌ی نشست جدید صادر کنید (rotate) و کوکی را HttpOnly/Secure/SameSite کنید.",
    ),
    "session_logout": Rubric(
        category="session_logout",
        severity=Severity.MEDIUM,
        cwe_id="CWE-613",
        cvss_score=5.4,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        impact="نشست کاربر بعد از خروج معتبر می‌ماند (کامپیوتر مشترک/کوکی ذخیره‌شده).",
        remediation="در سرور نشست را باطل کنید، نه فقط کوکی مرورگر را.",
    ),
    "user_enumeration": Rubric(
        category="user_enumeration",
        severity=Severity.LOW,
        cwe_id="CWE-204",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="کشف نام کاربری معتبر برای حمله‌ی رمز.",
        remediation="پیام یکسان برای «کاربر نیست» و «رمز غلط» و پاسخ‌های هم‌زمان.",
        confidence=Confidence.TENTATIVE,
    ),
    "rate_limit": Rubric(
        category="rate_limit",
        severity=Severity.MEDIUM,
        cwe_id="CWE-307",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="حدس‌زدن رمز با تلاش‌های نامحدود.",
        remediation="محدودیت نرخ، قفل موقت و کپچا بعد از چند تلاش ناموفق.",
    ),
    "mass_assignment": Rubric(
        category="mass_assignment",
        severity=Severity.HIGH,
        cwe_id="CWE-915",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        impact="ارتقای دسترسی با اضافه‌کردن فیلد role/is_admin به فرم.",
        remediation="فقط فیلدهای مجاز (allow-list) را از ورودی بگیرید و نقش‌ها را جداگانه و با کنترل دسترسی تغییر دهید.",
        confidence=Confidence.TENTATIVE,
    ),
    "hpp": Rubric(
        category="hpp",
        severity=Severity.LOW,
        cwe_id="CWE-473",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="تفسیر متفاوت یک پارامتر توسط لایه‌ها (دور زدن اعتبارسنجی/WAF).",
        remediation="پارامترهای تکراری را رد یا به‌صراحت یکتا تفسیر کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "forced_browsing": Rubric(
        category="forced_browsing",
        severity=Severity.MEDIUM,
        cwe_id="CWE-200",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="دسترسی به کنسول مدیریتی یا فایل حساس بدون احراز هویت.",
        remediation="احراز هویت روی همه‌ی مسیرهای مدیریتی، حذف صفحات/فایل‌های بی‌استفاده و محدودسازی IP.",
        confidence=Confidence.TENTATIVE,
    ),
    "business_logic": Rubric(
        category="business_logic",
        severity=Severity.LOW,
        cwe_id="CWE-840",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        impact="زیان مالی یا نقض قواعد کسب‌وکار با مقادیر غیرمنتظره.",
        remediation="اعتبارسنجی بازه‌ی مقدارها در سرور و بررسی ترتیب مراحل با وضعیت سمت سرور.",
        confidence=Confidence.TENTATIVE,
    ),
    "race_condition": Rubric(
        category="race_condition",
        severity=Severity.MEDIUM,
        cwe_id="CWE-362",
        cvss_score=6.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        impact="استفاده‌ی چندباره از منبع یک‌بارمصرف (کوپن، امتیاز، برداشت).",
        remediation="قفل/تراکنش اتمیک و idempotency key برای عملیات حساس.",
        confidence=Confidence.TENTATIVE,
    ),
    "cache_poisoning": Rubric(
        category="cache_poisoning",
        severity=Severity.MEDIUM,
        cwe_id="CWE-349",
        cvss_score=6.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        impact="ذخیره‌ی پاسخ مسموم در کش برای همه‌ی کاربران.",
        remediation="هدرهای غیرکلیدی را نادیده بگیرید/کدگذاری کنید و کلیدهای کش را صریح تعریف کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "postmessage": Rubric(
        category="postmessage",
        severity=Severity.LOW,
        cwe_id="CWE-346",
        cvss_score=4.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        impact="پذیرش پیام جعلی از سایت‌های دیگر.",
        remediation="همیشه event.origin را با allow-list بررسی کنید و از «*» برای پیام‌های حساس استفاده نکنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "waf_bypass": Rubric(
        category="waf_bypass",
        severity=Severity.LOW,
        cwe_id="CWE-693",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        impact="عبور payload خطرناک از فایروال وب.",
        remediation="WAF را با قواعد دقیق‌تر به‌روز کنید و به آن به‌عنوان تنها لایه‌ی دفاع تکیه نکنید.",
    ),
    "request_smuggling": Rubric(
        category="request_smuggling",
        severity=Severity.CRITICAL,
        cwe_id="CWE-444",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="صف‌برداریِ پاسخ‌ها: دسترسی به درخواست/کوکی کاربران دیگر، دور زدن احراز هویت و cache poisoning.",
        remediation=(
            "همه‌ی لایه‌ها (پروکسی، load balancer، سرور) را به یک تفسیر از HTTP وادارید: درخواست با هر دو هدر Content-Length و "
            "Transfer-Encoding را رد کنید، HTTP/2 بین لایه‌ها استفاده کنید و سرورها/پروکسی‌ها را به‌روز نگه دارید."
        ),
    ),
    # ── دور پنجم: تست‌های تهاجمی ──
    "default_credentials": Rubric(
        category="default_credentials",
        severity=Severity.CRITICAL,
        cwe_id="CWE-798",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="ورود کامل به سیستم با رمز پیش‌فرض؛ معمولاً دسترسی مدیریتی.",
        remediation="رمزهای پیش‌فرض را در نصب اجباری به تغییر وادارید، حساب‌های پیش‌فرض را غیرفعال کنید و سیاست رمز قوی + قفل موقت داشته باشید.",
    ),
    "dos_limits": Rubric(
        category="dos_limits",
        severity=Severity.MEDIUM,
        cwe_id="CWE-400",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        impact="مصرف حافظه/CPU با درخواست بزرگ یا تودرتو → قطعی سرویس.",
        remediation="حداکثر اندازه‌ی بدنه، عمق JSON، غیرفعال‌کردن DTD/موجودیت XML و محدودیت طول پارامتر را تنظیم کنید.",
    ),
    "xss_stored": Rubric(
        category="xss_stored",
        severity=Severity.HIGH,
        cwe_id="CWE-79",
        cvss_score=8.0,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N",
        impact="اجرای اسکریپت در مرورگر همه‌ی بازدیدکنندگان (سرقت نشست، دستکاری، بدافزار).",
        remediation="خروجی را هنگام نمایش کدگذاری کنید (نه فقط هنگام ذخیره)، از sanitizer مجاز برای HTML استفاده کنید و CSP سخت‌گیرانه بگذارید.",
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
    # ── فاز ۴: دسته‌های اسکن سورس‌کد (بدون API) ──
    "hardcoded_secret": Rubric(
        category="hardcoded_secret",
        severity=Severity.HIGH,
        cwe_id="CWE-798",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact=(
            "افشای اعتبارنامه/کلید در سورس: دسترسی به سرویس‌های داخلی یا ابری، "
            "حرکت جانبی و در مواردی تصاحب حساب."
        ),
        remediation=(
            "مقدار را به متغیر محیطی یا Secret Manager منتقل کنید، سکرت افشاشده را "
            "فوراً بچرخانید (rotate) و تاریخچه گیت را پاک‌سازی کنید."
        ),
        confidence=Confidence.FIRM,
    ),
    "command_injection": Rubric(
        category="command_injection",
        severity=Severity.CRITICAL,
        cwe_id="CWE-78",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="اجرای دستور دلخواه سیستمی با دسترسی برنامه (RCE).",
        remediation=(
            "دستور را با آرگومان‌های جدا و بدون shell اجرا کنید (execFile / subprocess.run با shell=False)، "
            "ورودی را با allow-list اعتبارسنجی کنید و کمترین دسترسی را به کاربر سرویس بدهید."
        ),
    ),
    "code_injection": Rubric(
        category="code_injection",
        severity=Severity.CRITICAL,
        cwe_id="CWE-95",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="اجرای کد دلخواه در فرایند برنامه؛ در سمت کلاینت منجر به XSS و تصاحب نشست می‌شود.",
        remediation=(
            "eval/exec را حذف کنید و از پارسرهای ساخت‌یافته (JSON، ast.literal_eval) استفاده کنید؛ "
            "CSP را بدون unsafe-eval تنظیم کنید."
        ),
    ),
    "path_traversal": Rubric(
        category="path_traversal",
        severity=Severity.HIGH,
        cwe_id="CWE-22",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="خواندن فایل‌های دلخواه سرور (مثل .env یا کلیدها) و افشای سورس.",
        remediation=(
            "مسیر را resolve کنید و بررسی کنید داخل پوشه مجاز بماند، «..» را رد کنید و "
            "از allow-list نام فایل یا path.basename استفاده کنید."
        ),
    ),
    "insecure_deserialization": Rubric(
        category="insecure_deserialization",
        severity=Severity.CRITICAL,
        cwe_id="CWE-502",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="اجرای کد از طریق داده سریالایزشده (pickle/yaml/ObjectInputStream/unserialize).",
        remediation=(
            "برای داده غیرقابل‌اعتماد از JSON یا فرمت‌های امن استفاده کنید؛ در Python از "
            "yaml.safe_load، در Java از ObjectInputFilter و در PHP از json_decode استفاده کنید."
        ),
    ),
    "weak_crypto": Rubric(
        category="weak_crypto",
        severity=Severity.MEDIUM,
        cwe_id="CWE-327",
        cvss_score=5.9,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="شکستن هش/رمزنگاری ضعیف: بازیابی رمز عبور، جعل امضا یا توکن.",
        remediation="برای رمز عبور از bcrypt/argon2، برای هش از SHA-256+ و برای توکن از CSPRNG استفاده کنید.",
    ),
    "insecure_random": Rubric(
        category="insecure_random",
        severity=Severity.MEDIUM,
        cwe_id="CWE-338",
        cvss_score=5.9,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        impact="پیش‌بینی توکن‌های نشست/بازیابی رمز و تصاحب حساب.",
        remediation="از مولد امن استفاده کنید: secrets در Python، crypto.randomBytes/randomUUID در Node، SecureRandom در Java.",
    ),
    "debug_mode": Rubric(
        category="debug_mode",
        severity=Severity.MEDIUM,
        cwe_id="CWE-489",
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        impact="افشای صفحه خطای تعاملی/اطلاعات داخلی؛ در برخی چارچوب‌ها تا اجرای کد.",
        remediation="Debug را تنها در توسعه فعال کنید و مقدارش را از متغیر محیطی بخوانید.",
    ),
    "ssti": Rubric(
        category="ssti",
        severity=Severity.HIGH,
        cwe_id="CWE-1336",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        impact="تزریق قالب و در بسیاری از موتورها اجرای کد سمت سرور.",
        remediation="قالب را در فایل نگه دارید و داده کاربر را فقط به‌صورت متغیر پاس دهید.",
    ),
    "insecure_jwt": Rubric(
        category="insecure_jwt",
        severity=Severity.HIGH,
        cwe_id="CWE-347",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        impact="جعل توکن JWT و دور زدن احراز هویت/تعیین هویت.",
        remediation="همیشه verify را با الگوریتم مشخص صدا بزنید و الگوریتم none را رد کنید.",
        confidence=Confidence.TENTATIVE,
    ),
    "file_inclusion": Rubric(
        category="file_inclusion",
        severity=Severity.CRITICAL,
        cwe_id="CWE-98",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        impact="خواندن/اجرای فایل دلخواه روی سرور و در نتیجه اجرای کد.",
        remediation="از allow-list نام فایل استفاده کنید و عبارت‌های پوشه‌ای را رد کنید.",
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
    # فاز ۴: اسکن سورس
    "CWE-798": Severity.HIGH,      # hardcoded credential
    "CWE-502": Severity.CRITICAL,  # insecure deserialization
    "CWE-327": Severity.MEDIUM,    # weak crypto
    "CWE-338": Severity.MEDIUM,    # insecure random
    "CWE-489": Severity.MEDIUM,    # debug mode enabled
    "CWE-1336": Severity.HIGH,     # template injection
    "CWE-347": Severity.HIGH,      # improper JWT verification
    "CWE-98": Severity.CRITICAL,   # file inclusion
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
