import pathlib
import re

root = pathlib.Path(__file__).resolve().parents[2]
B = root / "backend"


def patch(path, old, new, count=1):
    p = root / path
    s = p.read_text()
    assert old in s, f"ANCHOR {path}: {old[:60]!r}"
    p.write_text(s.replace(old, new, count))


# ── A) middleware: نرمال‌سازی مسیر + docs با کلید ──
patch("backend/core/api_auth.py", '''PUBLIC_PREFIXES = (
    "/api/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/dashboard",
    "/ws/",
)
PUBLIC_PATHS = ("/",)


def is_public_path(path: str) -> bool:
    if not path:
        return True
    if path in PUBLIC_PATHS:
        return True
    return any(path.startswith(prefix) for prefix in PUBLIC_PREFIXES)
''', '''import posixpath

# مسیرهایی که کلید نمی‌خواهند (فقط رابط کاربری و health؛ هیچ داده‌ای برنمی‌گردانند)
PUBLIC_PREFIXES = ("/api/health", "/dashboard")
PUBLIC_PATHS = ("/",)
# وقتی کلید تنظیم شده باشد، این‌ها هم کلید می‌خواهند
DOCS_PREFIXES = ("/docs", "/redoc", "/openapi.json")


def normalize_path(path: str) -> str:
    """مسیر را نرمال می‌کند (/dashboard/../api/x → /api/x) و اسلش انتهایی را برمی‌دارد."""
    if not path:
        return "/"
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    normalized = posixpath.normpath(path)
    return normalized.rstrip("/") or "/"


def is_public_path(path: str) -> bool:
    path = normalize_path(path)
    if path in PUBLIC_PATHS:
        return True
    return any(path == prefix or path.startswith(prefix + "/") for prefix in PUBLIC_PREFIXES)


def is_docs_path(path: str) -> bool:
    path = normalize_path(path)
    return any(path == prefix or path.startswith(prefix + "/") for prefix in DOCS_PREFIXES)
''')

patch("backend/core/api_auth.py", '''    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or not self.api_key:
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        if is_public_path(path):''', '''    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or not self.api_key:
            await self.app(scope, receive, send)
            return

        path = normalize_path(scope.get("path", ""))

        if is_public_path(path):''')

# ── B) WebSocket: کلید از query یا کوکی ──
patch("backend/api/routes/ws.py", '''from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

import models.database as database
from models.schemas import PhaseRecord, Scan

router = APIRouter()

INTERVAL_SECONDS = 1.0
''', '''import hmac
import secrets

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

import models.database as database
from models.schemas import PhaseRecord, Scan

router = APIRouter()

INTERVAL_SECONDS = 1.0
COOKIE_NAME = "shadowscan_api_key"


def ws_key_ok(configured: str | None, provided: str | None) -> bool:
    """کلید WebSocket: خالی بودن تنظیم یعنی حالت توسعه؛ مقایسه‌ی زمان‌ثابت."""
    if not configured:
        return True
    return bool(provided) and hmac.compare_digest(str(configured), str(provided))
''')
patch("backend/api/routes/ws.py", '''    """هر ثانیه یک snapshot از وضعیت اسکن‌ها و پیشرفت فازها می‌فرستد."""
    await ws.accept()
''', '''    """هر ثانیه یک snapshot از وضعیت اسکن‌ها و پیشرفت فازها می‌فرستد."""
    from config import get_settings

    configured = get_settings().api_key.strip() or None
    provided = ws.query_params.get("api_key") or ws.cookies.get(COOKIE_NAME)
    if not ws_key_ok(configured, provided):
        await ws.close(code=4401)  # Unauthorized (custom WebSocket close code)
        return
    await ws.accept()
''')

# ── C) داشبورد: کلید را به WebSocket هم بدهد + برچسب دسته‌ها + متن نسخه ──
patch("backend/static/dashboard/app.js", "    socket = new WebSocket(`${proto}://${location.host}/ws/scans`);",
      "    const key = apiKey();\n    socket = new WebSocket(`${proto}://${location.host}/ws/scans${key ? `?api_key=${encodeURIComponent(key)}` : ''}`);")
patch("backend/static/dashboard/index.html", "<div>ShadowScanner · فاز ۵</div>", "<div>ShadowScanner · نسخه‌ی ۰.۳</div>")

# ── D) git base: جلوگیری از تزریق آرگومان ──
patch("backend/core/source_git.py", '''def changed_files(root: str, base: str = "main", include_uncommitted: bool = True) -> set[str] | None:
    """
    مجموعه‌ی مسیرهای (نسبی، posix) فایل‌های تغییرکرده نسبت به merge-base با base.
    None یعنی git در دسترس نیست یا base نامعتبر است.
    """
    root_path = Path(root)
''', '''BASE_NAME_RE = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._/\\-]{0,127}$")


def valid_base(base: str) -> bool:
    """نام شاخه/تگ باید شبیه ref باشد و با «-» شروع نشود (جلوگیری از تزریق آرگومان به git)."""
    return bool(base) and bool(BASE_NAME_RE.match(base)) and not base.startswith("-") and ".." not in base


def changed_files(root: str, base: str = "main", include_uncommitted: bool = True) -> set[str] | None:
    """
    مجموعه‌ی مسیرهای (نسبی، posix) فایل‌های تغییرکرده نسبت به merge-base با base.
    None یعنی git در دسترس نیست یا base نامعتبر است.
    """
    root_path = Path(root)
    if not valid_base(base):
        return None
''')

# ── E) سقف تنظیمات ──
patch("backend/core/limits.py", '''PASSIVE_CRAWL_URLS = 10        # سقف کوچکتر وقتی پروفایل تست فعال ندارد
''', '''PASSIVE_CRAWL_URLS = 10        # سقف کوچکتر وقتی پروفایل تست فعال ندارد

# سقفهای سخت: هیچ تنظیماتی نمی‌تواند اسکن را به ابزار فشار تبدیل کند
HARD_MAX_RATE_LIMIT = 200.0
HARD_MAX_CONCURRENCY = 50
HARD_MAX_CRAWL_DEPTH = 10
HARD_MAX_CRAWL_URLS = 200
''')
patch("backend/core/limits.py", '''    return {
        "rate_limit": rate_limit,
        "max_concurrency": max_concurrency,
        "crawl": {
            "enabled": bool(crawl.get("enabled", True)),
            "max_depth": max_depth,
            "max_urls": max_urls,
        },
    }''', '''    return {
        "rate_limit": min(rate_limit, HARD_MAX_RATE_LIMIT),
        "max_concurrency": min(max_concurrency, HARD_MAX_CONCURRENCY),
        "crawl": {
            "enabled": bool(crawl.get("enabled", True)),
            "max_depth": min(max_depth, HARD_MAX_CRAWL_DEPTH),
            "max_urls": min(max_urls, HARD_MAX_CRAWL_URLS),
        },
    }''')

# ── F) orchestrator: timeout محدود ──
patch("backend/core/orchestrator.py", '''        timeout = self.config.get("timeout", self.settings.get("request_timeout", 30))''',
      '''        try:
            timeout = float(self.config.get("timeout", self.settings.get("request_timeout", 30)))
        except (TypeError, ValueError):
            timeout = 30.0
        timeout = min(max(timeout, 1.0), 120.0)''')

# ── G) نسخه و هشدار پیش‌فرض‌ها ──
patch("backend/config.py", '''    app_name: str = "SHADOWSCAN"
    debug: bool = False
''', '''    app_name: str = "SHADOWSCAN"
    app_version: str = "0.3.0"
    debug: bool = False
''')
patch("backend/config.py", '''    @property
    def cors_origin_list(self) -> list[str]:''', '''    @property
    def uses_default_db_password(self) -> bool:
        return "shadowscan123" in self.database_url

    def security_warnings(self) -> list[str]:
        """هشدارهای پیکربندی ناامن (بدون افشای مقدار سکرت‌ها)."""
        warnings: list[str] = []
        if self.uses_default_db_password:
            warnings.append("DATABASE_URL still uses the default password; change it in production.")
        if not self.api_key:
            warnings.append("API_KEY is empty: anyone who can reach the API can start scans (development mode).")
        if not self.secret_key and not (Path(__file__).resolve().parent / ".secret_key").is_file():
            warnings.append("SECRET_KEY is empty; a key file .secret_key will be auto-generated for encrypting stored credentials.")
        if "*" in self.cors_origins:
            warnings.append("CORS origins contain '*'; restrict them to your dashboard origin.")
        return warnings

    @property
    def cors_origin_list(self) -> list[str]:''')
patch("backend/config.py", "from functools import lru_cache\n", "from functools import lru_cache\nfrom pathlib import Path\n")
patch("backend/main.py", '''    version="0.2.0",''', '''    version=settings.app_version,''')
patch("backend/main.py", '''    print(f"🚀 {settings.app_name} started")''', '''    for warning in settings.security_warnings():
        logging.getLogger("shadowscan.security").warning("SECURITY: %s", warning)
    print(f"🚀 {settings.app_name} {settings.app_version} started")''')
patch("backend/main.py", '''        "version": "0.2.0",
        "api_key_required": bool(settings.api_key),''', '''        "version": settings.app_version,
        "api_key_required": bool(settings.api_key),
        "security_warnings": settings.security_warnings(),''')
patch("pyproject.toml", 'version = "0.2.0"', 'version = "0.3.0"')
patch("pyproject.toml", '  "websockets>=12.0",\n]', '  "websockets>=12.0",\n  "alembic>=1.13",\n]')

# ── H) .env.example ──
p = root / ".env.example"
p.write_text('''# Application
APP_NAME=SHADOWSCAN
DEBUG=false

# Backend -> PostgreSQL
# "postgres" is the database hostname inside the Docker network.
# Replace CHANGE_ME only in your local .env file, never in this example.
DATABASE_URL=postgresql+asyncpg://shadowscan:CHANGE_ME@postgres:5432/shadowscanner

# API security
# Empty = development mode (no key required). Set a random value in production:
#   python -c "import secrets; print(secrets.token_urlsafe(32))"
API_KEY=
# Key for encrypting stored target credentials (Fernet). Empty = auto-generated backend/.secret_key
SECRET_KEY=
# Comma-separated allowed dashboard origins
CORS_ORIGINS=http://localhost:8000,http://127.0.0.1:8000

# Scanner settings (hard caps are enforced: rate<=200/s, workers<=50, depth<=10, urls<=200)
MAX_WORKERS=5
RATE_LIMIT=10
REQUEST_TIMEOUT=30
MAX_CRAWL_DEPTH=2
MAX_CRAWL_URLS=20

# Optional local LLM (Ollama) for the assistant; empty = rule-based only
OLLAMA_URL=
OLLAMA_MODEL=llama3
''')

# ── I) CI ──
ci = root / ".github/workflows/tests.yml"
ci.write_text('''name: tests

on:
  push:
    branches: [main, wip/**, feat/**]
  pull_request:

jobs:
  offline-tests:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - name: Install dependencies
        run: pip install -r backend/requirements.txt
      - name: Run all offline test suites
        working-directory: backend
        run: python -m unittest discover -s tests -p "test_*.py" -v

  e2e-postgres:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install dependencies + embedded PostgreSQL
        run: pip install -r backend/requirements.txt pgserver
      - name: End-to-end smoke test (real PostgreSQL, local lab target)
        working-directory: backend
        run: python tests/e2e_smoke.py

  lint:
    runs-on: ubuntu-latest
    continue-on-error: true
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install ruff
      - run: ruff check backend --select F
''')

# ── J) PATCH_NOTES: اشاره به دورهای بعدی ──
pn = root / "PATCH_NOTES.md"
pn.write_text(pn.read_text().rstrip() + '''

---

# فاز ۷ به بعد — تکمیل فیچرها و آنالایزرهای جدید

از کامیت‌های بعدی، این فایل دیگر به‌روزرسانی نمی‌شود؛ مرجع اصلی **README.md** است. خلاصه‌ی تغییرات:

| دور | موضوع |
|---|---|
| تکمیل | لغو واقعی اسکن، rate-limit، پروفایل‌ها، کرال، Recon، API key، AuthConfig با رمزگذاری، گزارش HTML/JSON/CSV/SARIF، اثر انگشت و diff، Alembic، CLI، i18n داشبورد |
| آنالایزرها | JWT، CSRF، Command Injection، Path Traversal، Host Header، SSRF (callback/متادیتا)، XXE، CRLF، IDOR، File Upload (+اثبات RCE)، SSTI، LFI، Deserialization، Prototype Pollution، GraphQL، Session/Logout/Enumeration/Rate-limit، رمزهای پیش‌فرض، Mass Assignment، HPP، Forced Browsing، منطق/Cache، Request/h2c Smuggling، نشانه‌های DoS |
| اصل | تست‌های تهاجمی «اثبات بدون خراب‌کاری» هستند؛ DoS واقعی و C2 خودکار عمداً وجود ندارند (توضیح در README). |
''')

print("security/cohesion patch applied")
