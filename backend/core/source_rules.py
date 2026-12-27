"""
قواعد اسکن سورس‌کد — جایگزین بدون هزینه برای «hunt/validate» مدل‌زبانی در OpenHack.

هر قاعده یک الگوی متنی + روبریك ثابت (دسته/CWE) + یک راهنمای بازتولید دستی دارد.
هیچ مدل زبانی، هیچ API و هیچ اجرای کدی در کار نیست: فقط تطبیق الگو روی خطوط.

نکته‌های کاهش مثبت کاذب:
  • برای «سکرت‌ها» خطوطی که از env/تنظیمات می‌خوانند یا مقدارشان placeholder است حذف می‌شوند.
  • قواعد سکرت در مسیرهای تست (tests/, __tests__/, *.test.*, *_test.py …) اعمال نمی‌شوند.
  • الگوهای مربوط به minified/یک‌خطی‌های غول‌آسا در فهرست‌برداری کنار گذاشته می‌شوند.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from analyzers.base import Confidence, Severity

ALL: tuple[str, ...] = ("python", "javascript", "php", "java", "go")


@dataclass(frozen=True)
class SourceRule:
    """یک قاعده اسکن سورس."""

    id: str
    title: str
    category: str            # دسته‌ای که روبریك را تعیین می‌کند (core.severity_rubric)
    cwe_id: str
    languages: tuple[str, ...]
    pattern: re.Pattern[str]
    description: str
    poc_hint: str            # فقط متن راهنما؛ هرگز اجرا نمی‌شود
    severity: Severity | None = None      # اگر None باشد، روبریك تعیین می‌کند
    confidence: Confidence = Confidence.FIRM
    skip_if: Callable[[str], bool] | None = None
    skip_in_tests: bool = False


# ──────────────────────────────────────────────
# GUARDS (کاهش مثبت کاذب)
# ──────────────────────────────────────────────
ENV_LOOKUP = re.compile(
    r"(process\.env|import\.meta\.env|os\.environ|os\.getenv|System\.getenv|System\.getProperty"
    r"|getenv\(|ENV\[|\$_ENV|\$_SERVER|viper\.|config\.|settings\.|Settings\(|dotenv)",
    re.IGNORECASE,
)

PLACEHOLDER = re.compile(
    r"(example|changeme|change_me|your[_-]|placeholder|dummy|sample|test123|secret_here|"
    r"<[a-z_]+>|\$\{|\{\{|xxx+|\.\.\.|redacted|todo|fixed_?in|insert_|put_your|"
    r"random_?string|abcdef|123456|qwerty)",
    re.IGNORECASE,
)

TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|specs?|fixtures?|mocks?)/"
    r"|(_test\.|\.test\.|\.spec\.|(^|/)test_[^/]+\.py$|_spec\.(rb|js)$)",
    re.IGNORECASE,
)

NOT_A_REGEX = re.compile(r"(RegExp|new\s+RegExp|\.match\(|regex|regexp|pattern\s*=)", re.IGNORECASE)


def _secret_noise(line: str) -> bool:
    """خط سرشار از اشاره به env یا مقدار نمونه است."""
    return bool(ENV_LOOKUP.search(line) or PLACEHOLDER.search(line))


def _regex_noise(line: str) -> bool:
    """خط مربوط به ساخت RegExp است (برای جلوگیری از اشتباه با exec)."""
    return bool(NOT_A_REGEX.search(line))


def _config_noise(line: str) -> bool:
    """خط مربوط به نمونه‌سازی/خواندن تنظیمات است (نه مقدار ثابت)."""
    return bool(ENV_LOOKUP.search(line))


# ──────────────────────────────────────────────
# قواعد عمومی (همه زبان‌ها)
# ──────────────────────────────────────────────
_GENERIC: tuple[SourceRule, ...] = (
    SourceRule(
        id="generic.private_key",
        title="کلید خصوصی داخل سورس",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=ALL,
        pattern=re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        description=(
            "بلوک کلید خصوصی به‌صورت متنی در سورس قرار دارد. هر کسی با دسترسی به "
            "مخزن می‌تواند از آن برای جعل هویت یا رمزگشایی استفاده کند."
        ),
        poc_hint=(
            "کلید را از سورس حذف و آن را باطل (revoke/rotate) کنید؛ سپس بررسی کنید "
            "که این کلید در تاریخچه گیت هم پاک شده باشد."
        ),
        confidence=Confidence.CERTAIN,
    ),
    SourceRule(
        id="generic.aws_access_key",
        title="کلید دسترسی AWS در سورس",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=ALL,
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        description=(
            "شناسه کلید دسترسی AWS (AKIA/ASIA) در کد دیده می‌شود. این کلیدها معمولاً "
            "به‌همراه یک Secret Key هستند و امکان دسترسی به منابع ابری را می‌دهند."
        ),
        poc_hint=(
            "کلید را در AWS IAM غیرفعال کنید، کلید جدید بسازید و از متغیر محیطی یا "
            "Secret Manager استفاده کنید."
        ),
        confidence=Confidence.CERTAIN,
    ),
    SourceRule(
        id="generic.github_token",
        title="توکن GitHub در سورس",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=ALL,
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        description="توکن دسترسی GitHub در کد قرار دارد؛ مهاجم می‌تواند از آن برای دسترسی به مخازن استفاده کند.",
        poc_hint="توکن را در GitHub باطل (revoke) کنید و از Secrets/Actions استفاده کنید.",
        confidence=Confidence.CERTAIN,
    ),
    SourceRule(
        id="generic.slack_token",
        title="توکن Slack در سورس",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=ALL,
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        description="توکن Slack در سورس قرار دارد و امکان ارسال/خواندن پیام‌های فضای کاری را می‌دهد.",
        poc_hint="توکن را از Slack باطل کنید و آن را در متغیر محیطی نگه دارید.",
        confidence=Confidence.CERTAIN,
    ),
    SourceRule(
        id="generic.db_url_with_password",
        title="رشته اتصال پایگاه داده با رمز عبور",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=ALL,
        pattern=re.compile(r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:[^\s@/]+@"),
        description="اعتبارنامه پایگاه داده به‌صورت ثابت در سورس نوشته شده است.",
        poc_hint="اعتبارنامه را عوض (rotate) کنید و رشته اتصال را از env بخوانید.",
        confidence=Confidence.FIRM,
        skip_if=_secret_noise,
        skip_in_tests=True,
    ),
)

# ──────────────────────────────────────────────
# PYTHON
# ──────────────────────────────────────────────
_PYTHON: tuple[SourceRule, ...] = (
    SourceRule(
        id="python.sqli_dynamic_query",
        title="SQL Injection: ساخت کوئری با رشته الحاقی در Python",
        category="sqli",
        cwe_id="CWE-89",
        languages=("python",),
        pattern=re.compile(
            r"\.(execute|executemany|raw|query)\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))"
        ),
        description=(
            "کوئری با f-string/format/الحاق رشته ساخته می‌شود. اگر مقداری از ورودی کاربر "
            "در این رشته بیاید، امکان تزریق SQL وجود دارد."
        ),
        poc_hint=(
            "با یک کوتیشن در ورودی (مثلاً id=') خطای SQL را بررسی کنید؛ سپس کوئری را "
            "پارامتری کنید: cursor.execute('... WHERE id=%s', (user_id,))"
        ),
    ),
    SourceRule(
        id="python.command_injection",
        title="Command Injection: اجرای دستور سیستمی با ورودی/رشته",
        category="command_injection",
        cwe_id="CWE-78",
        languages=("python",),
        pattern=re.compile(r"(os\.system\(|os\.popen\(|subprocess\.(run|call|Popen|check_output)\([^)]*shell\s*=\s*True)"),
        description=(
            "دستور سیستمی از طریق shell اجرا می‌شود. هر مقدار تحت کنترل مهاجم در آن "
            "می‌تواند به اجرای دستور دلخواه منجر شود."
        ),
        poc_hint=(
            "به‌جای os.system از subprocess.run([...], shell=False) با آرگومان‌های جدا استفاده کنید "
            "و ورودی را با allow-list اعتبارسنجی کنید."
        ),
    ),
    SourceRule(
        id="python.eval_exec",
        title="اجرای کد پویا با eval/exec",
        category="code_injection",
        cwe_id="CWE-95",
        languages=("python",),
        pattern=re.compile(r"(?<![\w.])(eval|exec)\(\s*[^)\s]"),
        description=(
            "eval یا exec روی یک مقدار پویا صدا زده می‌شود. اگر این مقدار از ورودی کاربر "
            "بیاید، اجرای کد دلخواه ممکن است."
        ),
        poc_hint=(
            "به‌جای eval از ast.literal_eval یا پارسر ساخت‌یافته (json.loads) استفاده کنید "
            "و ورودی را نوع‌سنجی کنید."
        ),
        confidence=Confidence.FIRM,
    ),
    SourceRule(
        id="python.unsafe_deserialization",
        title="Deserialization ناامن (pickle/yaml/marshal)",
        category="insecure_deserialization",
        cwe_id="CWE-502",
        languages=("python",),
        pattern=re.compile(r"(pickle\.loads?\(|marshal\.loads?\(|yaml\.load\((?!.{0,200}?(?:Loader=|SafeLoader|safe_load)))"),
        description=(
            "داده غیرقابل‌اعتماد با یک deserializer ناامن بارگذاری می‌شود. pickle و "
            "yaml.load بدون Loader امن می‌توانند منجر به اجرای کد شوند."
        ),
        poc_hint=(
            "از yaml.safe_load استفاده کنید. برای داده غیرقابل‌اعتماد به‌جای pickle از "
            "json یا فرمت‌های ساخت‌یافته و امضاشده استفاده کنید."
        ),
    ),
    SourceRule(
        id="python.tls_verify_disabled",
        title="تأیید گواهی TLS غیرفعال است",
        category="tls",
        cwe_id="CWE-295",
        languages=("python",),
        pattern=re.compile(r"(verify\s*=\s*False|_create_unverified_context\(\))"),
        description=(
            "درخواست‌های خروجی بدون بررسی گواهی TLS ارسال می‌شوند. این کار شنود "
            "میان‌افزاری (MitM) را ممکن می‌کند."
        ),
        poc_hint="گواهی معتبر را در trust store قرار دهید یا CA سفارشی را با verify='/path/ca.pem' بدهید.",
    ),
    SourceRule(
        id="python.weak_hash",
        title="هش ضعیف (MD5/SHA1)",
        category="weak_crypto",
        cwe_id="CWE-327",
        languages=("python",),
        pattern=re.compile(r"hashlib\.(md5|sha1)\("),
        description=(
            "MD5/SHA1 برای هش استفاده می‌شود. این الگوریتم‌ها برای رمز عبور و توکن "
            "امن نیستند و شکستنشان ارزان است."
        ),
        poc_hint="برای رمز عبور از bcrypt/argon2 و برای توکن از secrets.token_urlsafe استفاده کنید.",
    ),
    SourceRule(
        id="python.insecure_random_token",
        title="تولید توکن/رمز با random غیرامن",
        category="insecure_random",
        cwe_id="CWE-338",
        languages=("python",),
        pattern=re.compile(
            r"(token|password|secret|otp|reset|session|nonce).*(random\.(random|randint|choice|randrange)\()"
            r"|(random\.(random|randint|choice|randrange)\().*(token|password|secret|otp|reset|session|nonce)",
            re.IGNORECASE,
        ),
        description="ماژول random برای مقدار امنیتی استفاده شده است؛ خروجی آن قابل پیش‌بینی است.",
        poc_hint="از secrets (مثلاً secrets.token_urlsafe(32)) یا os.urandom استفاده کنید.",
    ),
    SourceRule(
        id="python.flask_debug",
        title="حالت Debug در برنامه فعال است",
        category="debug_mode",
        cwe_id="CWE-489",
        languages=("python",),
        pattern=re.compile(r"(app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True\b)"),
        description=(
            "اجرای برنامه با Debug فعال، صفحه خطای تعاملی و اطلاعات داخلی را در معرض "
            "قرار می‌دهد و می‌تواند به اجرای کد منجر شود."
        ),
        poc_hint="Debug را فقط در محیط توسعه و از متغیر محیطی بخوانید: debug=os.getenv('DEBUG')=='1'",
    ),
    SourceRule(
        id="python.ssti",
        title="Template Injection در قالب رشته‌ای",
        category="ssti",
        cwe_id="CWE-1336",
        languages=("python",),
        pattern=re.compile(r"render_template_string\("),
        description=(
            "قالب از یک رشته ساخته می‌شود. اگر این رشته ورودی کاربر را شامل شود، "
            "امکان تزریق قالب و در مواردی اجرای کد وجود دارد."
        ),
        poc_hint="قالب را در فایل نگه دارید و داده کاربر را فقط به‌عنوان متغیر پاس دهید.",
    ),
    SourceRule(
        id="python.path_traversal",
        title="دسترسی به فایل با مسیر ورودی کاربر",
        category="path_traversal",
        cwe_id="CWE-22",
        languages=("python",),
        pattern=re.compile(r"open\(\s*(request\.|req\.|input\(|sys\.argv)"),
        description=(
            "مسیر فایل مستقیماً از ورودی کاربر ساخته می‌شود و می‌تواند شامل «../» باشد."
        ),
        poc_hint="مسیر را با os.path.realpath بررسی کنید که داخل پوشه مجاز بماند و از allow-list نام فایل استفاده کنید.",
    ),
)

# ──────────────────────────────────────────────
# JAVASCRIPT / TYPESCRIPT
# ──────────────────────────────────────────────
_JAVASCRIPT: tuple[SourceRule, ...] = (
    SourceRule(
        id="javascript.eval",
        title="اجرای کد پویا با eval/new Function",
        category="code_injection",
        cwe_id="CWE-95",
        languages=("javascript",),
        pattern=re.compile(r"(?<![\w.])(eval|new\s+Function)\s*\("),
        description="eval یا new Function روی مقدار پویا اجرا می‌شود؛ ورودی کاربر می‌تواند به اجرای کد منجر شود.",
        poc_hint="از JSON.parse یا پارسر ساخت‌یافته استفاده کنید و CSP را بدون unsafe-eval تنظیم کنید.",
    ),
    SourceRule(
        id="javascript.xss_sink",
        title="XSS: درج HTML خام در DOM",
        category="xss",
        cwe_id="CWE-79",
        languages=("javascript",),
        pattern=re.compile(r"(\.(innerHTML|outerHTML)\s*(\+?=)|document\.write\(|dangerouslySetInnerHTML)"),
        description=(
            "داده در DOM به‌صورت HTML تفسیر می‌شود. اگر منبع آن ورودی کاربر باشد، "
            "امکان اجرای اسکریپت در مرورگر قربانی وجود دارد."
        ),
        poc_hint="از textContent استفاده کنید یا مقدار را با DOMPurify پاک‌سازی کنید و CSP سخت‌گیرانه بگذارید.",
    ),
    SourceRule(
        id="javascript.command_injection",
        title="Command Injection: exec با رشته پویا",
        category="command_injection",
        cwe_id="CWE-78",
        languages=("javascript",),
        pattern=re.compile(
            r"(execSync|exec)\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"
        ),
        description=(
            "دستور shell با رشته‌ای ساخته می‌شود که می‌تواند شامل ورودی کاربر باشد؛ "
            "این کار به اجرای دستور دلخواه منجر می‌شود."
        ),
        poc_hint="از execFile با آرگومان‌های جدا (بدون shell) استفاده کنید و ورودی را allow-list کنید.",
        skip_if=_regex_noise,
    ),
    SourceRule(
        id="javascript.sqli",
        title="SQL Injection: کوئری با رشته الحاقی",
        category="sqli",
        cwe_id="CWE-89",
        languages=("javascript",),
        pattern=re.compile(r"(\.query|\.execute|\.raw)\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"),
        description="کوئری با template literal یا الحاق رشته ساخته می‌شود و می‌تواند تزریق‌پذیر باشد.",
        poc_hint="از placeholder‌های پارامتری استفاده کنید: db.query('SELECT … WHERE id = $1', [id])",
    ),
    SourceRule(
        id="javascript.secret_literal",
        title="سکرت ثابت در سورس",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=("javascript",),
        pattern=re.compile(
            r"\b(api[_-]?key|secret|password|passwd|passphrase|access[_-]?token|auth[_-]?token)\b"
            r"\s*[:=]\s*[\"'][^\"']{8,}[\"']",
            re.IGNORECASE,
        ),
        description="یک مقدار محرمانه به‌صورت رشته ثابت در سورس نوشته شده است.",
        poc_hint="مقدار را به متغیر محیطی منتقل کنید، سکرت را بچرخانید و در صورت لزوم تاریخچه گیت را پاک کنید.",
        skip_if=_secret_noise,
        skip_in_tests=True,
    ),
    SourceRule(
        id="javascript.tls_verify_disabled",
        title="تأیید گواهی TLS غیرفعال است",
        category="tls",
        cwe_id="CWE-295",
        languages=("javascript",),
        pattern=re.compile(r"(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0)"),
        description="کلاینت HTTPS گواهی سرور را بررسی نمی‌کند؛ شنود ترافیک ممکن می‌شود.",
        poc_hint="گواهی معتبر را در trust store قرار دهید یا CA داخلی را به‌درستی تنظیم کنید.",
    ),
    SourceRule(
        id="javascript.weak_hash",
        title="هش ضعیف (MD5/SHA1)",
        category="weak_crypto",
        cwe_id="CWE-327",
        languages=("javascript",),
        pattern=re.compile(r"createHash\(\s*[\"'](md5|sha1)[\"']"),
        description="MD5/SHA1 برای هش استفاده می‌شود که برای رمز عبور و امضا امن نیست.",
        poc_hint="برای رمز عبور از bcrypt/scrypt/argon2 و برای توکن از crypto.randomBytes استفاده کنید.",
    ),
    SourceRule(
        id="javascript.insecure_random_token",
        title="تولید توکن با Math.random",
        category="insecure_random",
        cwe_id="CWE-338",
        languages=("javascript",),
        pattern=re.compile(
            r"(token|password|secret|otp|reset|session|nonce).{0,160}?Math\.random\(\)"
            r"|Math\.random\(\).{0,160}?(token|password|secret|otp|reset|session|nonce)",
            re.IGNORECASE,
        ),
        description="Math.random برای مقدار امنیتی استفاده شده و قابل پیش‌بینی است.",
        poc_hint="از crypto.randomUUID() یا crypto.randomBytes(32) استفاده کنید.",
    ),
    SourceRule(
        id="javascript.cors_wildcard",
        title="CORS باز برای همه دامنه‌ها",
        category="cors",
        cwe_id="CWE-942",
        languages=("javascript",),
        pattern=re.compile(r"(origin\s*:\s*[\"']\*[\"']|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"'])"),
        description="هدر CORS همه دامنه‌ها را مجاز می‌کند؛ سایت مهاجم می‌تواند پاسخ‌های مجاز را بخواند.",
        poc_hint="Origin را با allow-list مشخص کنید و هرگز «*» را همراه credentials نپذیرید.",
    ),
    SourceRule(
        id="javascript.jwt_none_or_decode",
        title="JWT بدون تأیید امضا / الگوریتم none",
        category="insecure_jwt",
        cwe_id="CWE-347",
        languages=("javascript",),
        pattern=re.compile(r"(algorithms\s*:\s*\[[^\]]*[\"']none[\"']|jwt\.decode\(\s*[^,)]*\s*\))"),
        description=(
            "یا الگوریتم none پذیرفته می‌شود یا توکن بدون verify خوانده می‌شود. "
            "در نتیجه می‌توان توکن با امضای نامعتبر ساخت."
        ),
        poc_hint="همیشه jwt.verify(token, key, {algorithms:['HS256']}) را با الگوریتم مشخص صدا بزنید.",
        confidence=Confidence.TENTATIVE,
    ),
    SourceRule(
        id="javascript.path_traversal",
        title="دسترسی به فایل با مسیر ورودی کاربر",
        category="path_traversal",
        cwe_id="CWE-22",
        languages=("javascript",),
        pattern=re.compile(r"(res\.sendFile|readFile(Sync)?)\(\s*[^)]*(req\.(params|query|body)|request\.(params|query|body))"),
        description="مسیر فایل از درخواست کاربر ساخته می‌شود و می‌تواند شامل «../» باشد.",
        poc_hint="نام فایل را با path.basename بگیرید، «..» را رد کنید و مسیر نهایی را داخل پوشه مجاز بررسی کنید.",
    ),
)

# ──────────────────────────────────────────────
# PHP
# ──────────────────────────────────────────────
_PHP: tuple[SourceRule, ...] = (
    SourceRule(
        id="php.sqli",
        title="SQL Injection در کوئری PHP",
        category="sqli",
        cwe_id="CWE-89",
        languages=("php",),
        pattern=re.compile(r"(mysqli_query|mysql_query|->query|->exec)\([^)]*(\$_(GET|POST|REQUEST|COOKIE)|\$\w+\s*\.)"),
        description="کوئری با متغیر/ورودی کاربر ساخته می‌شود و تزریق SQL ممکن است.",
        poc_hint="از PDO با prepared statement استفاده کنید: $stmt = $pdo->prepare('… WHERE id = ?'); $stmt->execute([$id]);",
    ),
    SourceRule(
        id="php.command_injection",
        title="اجرای دستور سیستمی در PHP",
        category="command_injection",
        cwe_id="CWE-78",
        languages=("php",),
        pattern=re.compile(r"\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\("),
        description="تابع اجرای دستور سیستمی صدا زده می‌شود؛ ورودی کاربر می‌تواند به اجرای دستور منجر شود.",
        poc_hint="از escapeshellarg/escapeshellcmd و allow-list استفاده کنید یا اجرا را به سرویس جدا منتقل کنید.",
    ),
    SourceRule(
        id="php.eval",
        title="اجرای کد پویا با eval/assert",
        category="code_injection",
        cwe_id="CWE-95",
        languages=("php",),
        pattern=re.compile(r"\b(eval|assert)\s*\(\s*\$"),
        description="eval روی مقدار پویا اجرا می‌شود و می‌تواند به اجرای کد دلخواه منجر شود.",
        poc_hint="eval را حذف کنید و از پارسر/نگاشت صریح استفاده کنید.",
    ),
    SourceRule(
        id="php.xss",
        title="XSS: چاپ مستقیم ورودی کاربر",
        category="xss",
        cwe_id="CWE-79",
        languages=("php",),
        pattern=re.compile(r"echo\s+\$_(GET|POST|REQUEST|SERVER)\b"),
        description="ورودی کاربر بدون کدگذاری در HTML چاپ می‌شود.",
        poc_hint="از htmlspecialchars($v, ENT_QUOTES, 'UTF-8') استفاده کنید.",
    ),
    SourceRule(
        id="php.file_inclusion",
        title="File Inclusion از ورودی کاربر",
        category="file_inclusion",
        cwe_id="CWE-98",
        languages=("php",),
        pattern=re.compile(r"(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)"),
        description="مسیر فایل برای include/require از ورودی کاربر می‌آید؛ امکان خواندن یا اجرای فایل دلخواه وجود دارد.",
        poc_hint="فقط از allow-list نام فایل استفاده کنید و عبارت‌های پوشه‌ای را رد کنید.",
    ),
    SourceRule(
        id="php.unsafe_deserialization",
        title="Deserialization ناامن (unserialize)",
        category="insecure_deserialization",
        cwe_id="CWE-502",
        languages=("php",),
        pattern=re.compile(r"unserialize\s*\(\s*\$"),
        description="unserialize روی داده غیرقابل‌اعتماد می‌تواند به اجرای کد (از طریق gadget chain) منجر شود.",
        poc_hint="از json_decode استفاده کنید یا داده را امضا و تأیید کنید.",
    ),
    SourceRule(
        id="php.weak_hash",
        title="هش ضعیف برای رمز عبور (md5/sha1)",
        category="weak_crypto",
        cwe_id="CWE-327",
        languages=("php",),
        pattern=re.compile(r"\b(md5|sha1)\s*\(\s*\$(password|pass|pwd|passwd)\b", re.IGNORECASE),
        description="رمز عبور با md5/sha1 هش می‌شود؛ این هش‌ها به‌سرعت قابل شکستن هستند.",
        poc_hint="از password_hash($pw, PASSWORD_DEFAULT) و password_verify استفاده کنید.",
    ),
)

# ──────────────────────────────────────────────
# JAVA
# ──────────────────────────────────────────────
_JAVA: tuple[SourceRule, ...] = (
    SourceRule(
        id="java.command_injection",
        title="اجرای دستور سیستمی با Runtime.exec",
        category="command_injection",
        cwe_id="CWE-78",
        languages=("java",),
        pattern=re.compile(r"Runtime\.getRuntime\(\)\.exec\("),
        description="دستور سیستمی از داخل برنامه اجرا می‌شود؛ ورودی کاربر می‌تواند به اجرای دستور منجر شود.",
        poc_hint="از ProcessBuilder با آرگومان‌های جدا و allow-list استفاده کنید.",
    ),
    SourceRule(
        id="java.sqli",
        title="SQL Injection: Statement با رشته الحاقی",
        category="sqli",
        cwe_id="CWE-89",
        languages=("java",),
        pattern=re.compile(r"(createStatement\(\)\s*\.\s*execute\w*\(\s*\"[^\"]*\"\s*\+|executeQuery\(\s*\"[^\"]*\"\s*\+)"),
        description="کوئری با الحاق رشته ساخته می‌شود و می‌تواند تزریق‌پذیر باشد.",
        poc_hint="از PreparedStatement با placeholder «?» استفاده کنید.",
    ),
    SourceRule(
        id="java.unsafe_deserialization",
        title="Deserialization ناامن (ObjectInputStream)",
        category="insecure_deserialization",
        cwe_id="CWE-502",
        languages=("java",),
        pattern=re.compile(r"new\s+ObjectInputStream\("),
        description="داده غیرقابل‌اعتماد با ObjectInputStream خوانده می‌شود؛ در Java این کار می‌تواند به اجرای کد منجر شود.",
        poc_hint="از فرمت‌های امن (JSON) یا فیلترهای ObjectInputFilter استفاده کنید.",
    ),
    SourceRule(
        id="java.secret_literal",
        title="سکرت ثابت در سورس جاوا",
        category="hardcoded_secret",
        cwe_id="CWE-798",
        languages=("java",),
        pattern=re.compile(
            r"\b(password|passwd|secret|apiKey|api_key|token)\b\s*=\s*\"[^\"]{8,}\"",
            re.IGNORECASE,
        ),
        description="یک مقدار محرمانه به‌صورت رشته ثابت در سورس نوشته شده است.",
        poc_hint="از System.getenv یا Secret Manager استفاده کنید و سکرت را بچرخانید.",
        skip_if=_secret_noise,
        skip_in_tests=True,
    ),
)

# ──────────────────────────────────────────────
# GO
# ──────────────────────────────────────────────
_GO: tuple[SourceRule, ...] = (
    SourceRule(
        id="go.command_injection",
        title="اجرای دستور از طریق shell",
        category="command_injection",
        cwe_id="CWE-78",
        languages=("go",),
        pattern=re.compile(r"exec\.Command\(\s*\"(sh|bash|cmd|powershell)\"\s*,\s*\"-c\""),
        description="دستور از طریق shell اجرا می‌شود؛ هر مقدار پویا در آن به اجرای دستور منجر می‌شود.",
        poc_hint="از exec.Command با آرگومان‌های جدا (بدون shell) و allow-list استفاده کنید.",
    ),
    SourceRule(
        id="go.sqli",
        title="SQL Injection: کوئری با fmt.Sprintf/الحاق",
        category="sqli",
        cwe_id="CWE-89",
        languages=("go",),
        pattern=re.compile(r"\.(Query|Exec|QueryRow)(Context)?\(\s*(fmt\.Sprintf\(|[^)]*\+)"),
        description="کوئری با Sprintf یا الحاق رشته ساخته می‌شود و می‌تواند تزریق‌پذیر باشد.",
        poc_hint="از placeholder پارامتری استفاده کنید: db.QueryContext(ctx, \"SELECT … WHERE id=$1\", id)",
    ),
    SourceRule(
        id="go.tls_verify_disabled",
        title="تأیید گواهی TLS غیرفعال است",
        category="tls",
        cwe_id="CWE-295",
        languages=("go",),
        pattern=re.compile(r"InsecureSkipVerify\s*:\s*true"),
        description="کلاینت TLS گواهی سرور را بررسی نمی‌کند؛ شنود ترافیک ممکن می‌شود.",
        poc_hint="گواهی معتبر را در RootCAs قرار دهید یا CA داخلی را درست تنظیم کنید.",
    ),
    SourceRule(
        id="go.weak_hash",
        title="هش ضعیف (MD5)",
        category="weak_crypto",
        cwe_id="CWE-327",
        languages=("go",),
        pattern=re.compile(r"md5\.(New|Sum)\("),
        description="MD5 برای هش استفاده می‌شود که برای رمز عبور و امضا امن نیست.",
        poc_hint="از golang.org/x/crypto/bcrypt یا sha256 استفاده کنید.",
    ),
)

# ──────────────────────────────────────────────
# همه قواعد
# ──────────────────────────────────────────────
RULES: tuple[SourceRule, ...] = (*_GENERIC, *_PYTHON, *_JAVASCRIPT, *_PHP, *_JAVA, *_GO)

RULES_BY_ID: dict[str, SourceRule] = {rule.id: rule for rule in RULES}


def rules_for(language: str) -> list[SourceRule]:
    """قواعد قابل اعمال روی یک زبان."""
    return [rule for rule in RULES if language in rule.languages]


def rules_summary() -> list[dict]:
    """خلاصه قواعد برای API/مستندات."""
    return [
        {
            "id": rule.id,
            "title": rule.title,
            "category": rule.category,
            "cwe_id": rule.cwe_id,
            "languages": list(rule.languages),
            "severity": rule.severity.value if rule.severity else None,
        }
        for rule in RULES
    ]
