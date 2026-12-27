import logging
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

import models.engagement  # noqa: F401
import models.fingerprint  # noqa: F401

# مدل‌های جدید را صریح import می‌کنیم تا create_all آن‌ها را بسازد
from api.routes.assistant import router as assistant_router
from api.routes.auth_configs import router as auth_configs_router
from api.routes.engagements import router as engagements_router
from api.routes.findings import router as findings_router
from api.routes.fingerprints import router as fingerprints_router
from api.routes.reports import router as reports_router
from api.routes.scans import router as scans_router
from api.routes.source_scans import router as source_scans_router
from api.routes.targets import router as targets_router
from api.routes.triage import router as triage_router
from api.routes.ws import router as ws_router
from config import get_settings
from core.api_auth import ApiKeyMiddleware
from models.database import close_db, init_db

logging.basicConfig(level=logging.INFO)

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    settings.enforce_production_config()
    from core.crypto import check_key_configuration

    check_key_configuration(settings)
    await init_db(settings.database_url)
    reports_dir = Path(settings.reports_dir)
    if not reports_dir.is_absolute():
        reports_dir = Path(__file__).parent / settings.reports_dir
    reports_dir.mkdir(parents=True, exist_ok=True)
    for warning in settings.security_warnings():
        logging.getLogger("shadowscan.security").warning("SECURITY: %s", warning)
    print(f"🚀 {settings.app_name} {settings.app_version} started")
    yield
    # Shutdown
    await close_db()
    print(f"🛑 {settings.app_name} stopped")


app = FastAPI(
    title="SHADOWSCAN API",
    description="پلتفرم ارزیابی امنیت وب",
    version=settings.app_version,
    lifespan=lifespan,
)

# احراز هویت API (اگر API_KEY تنظیم شده باشد) — قبل از CORS
app.add_middleware(ApiKeyMiddleware, api_key=settings.api_key)

# CORS: origen‌های مجاز + اجازه به هر پورت محلی (localhost / 127.0.0.1 مثل پورت 3000) برای توسعه محلی
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    # در production فقط originهای صریح CORS_ORIGINS مجازند؛ رگکس «هر پورت لوکال» فقط برای توسعه است.
    allow_origin_regex=(
        None
        if settings.is_production
        else r"https?://(localhost|127\.0\.0\.1)(:\d+)?"
    ),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── نرمال‌سازی مسیرهای ویندوزی (%5C) و ضدکش داشبورد ──
# اگر لینک از فایل‌پیکر ساخته شده باشد، مسیر URL ممکن است بک‌اسلش ویندوزی داشته باشد
# (مثل /backend/static/%5Cbackend%5Cstatic%5Cdashboard/)؛ آن را به مسیر تمیز ریدایرکت می‌کنیم.
@app.middleware("http")
async def normalize_windows_path(request, call_next):
    path = request.url.path
    if "\\" in path:
        cleaned = re.sub(r"/{2,}", "/", path.replace("\\", "/"))
        for _ in range(3):
            new = (
                cleaned.replace("/backend/static/backend/static/", "/backend/static/")
                .replace("/dashboard/dashboard/", "/dashboard/")
            )
            if new == cleaned:
                break
            cleaned = new
        return RedirectResponse(url=str(request.url.replace(path=cleaned)), status_code=308)
    response = await call_next(request)
    if path.startswith(("/dashboard", "/backend/static/dashboard")):
        response.headers["Cache-Control"] = "no-store"
    return response


# ── روت‌ها ──────────────────────────────────


# [SHADOWSCAN-PATCH] فاز ۶: دستیار قاعده‌ای (بدون API)

# [SHADOWSCAN-PATCH] تکمیل فیچرهای ناقص

# [SHADOWSCAN-PATCH] فاز ۴: اسکن سورس‌کد

# [SHADOWSCAN-PATCH] فاز ۳: تریاژ یافته‌ها

app.include_router(targets_router, prefix="/api/targets", tags=["Targets"])
app.include_router(scans_router, prefix="/api/scans", tags=["Scans"])
app.include_router(findings_router, prefix="/api/findings", tags=["Findings"])
# [SHADOWSCAN-PATCH] اینباکس و تریاژ یافته‌ها
app.include_router(triage_router, prefix="/api/triage", tags=["Triage"])
# [SHADOWSCAN-PATCH] اسکن سورس‌کد (قاعده‌ای، بدون API)
app.include_router(source_scans_router, prefix="/api/source-scans", tags=["Source Scans"])
# [SHADOWSCAN-PATCH] دستیار قاعده‌ای — بدون مدل زبانی
app.include_router(assistant_router, prefix="/api/assistant", tags=["Assistant"])
# [SHADOWSCAN-PATCH] تکمیل فیچرهای ناقص
app.include_router(auth_configs_router, prefix="/api/auth-configs", tags=["Auth Configs"])
app.include_router(reports_router, prefix="/api/reports", tags=["Reports"])
app.include_router(fingerprints_router, prefix="/api/fingerprints", tags=["Fingerprints"])
app.include_router(engagements_router, prefix="/api/engagements", tags=["Engagements"])
app.include_router(ws_router, tags=["Live"])


# ── داشبورد وب (فاز ۵) ─────────────────────
# فایل‌های استاتیک در backend/static/dashboard هستند.
# بدون Node، بدون build و بدون وابستگی جدید سرو می‌شوند.
DASHBOARD_DIR = Path(__file__).parent / "static" / "dashboard"

if DASHBOARD_DIR.is_dir():
    # مسیر استاندارد داشبورد
    app.mount(
        "/dashboard",
        StaticFiles(directory=str(DASHBOARD_DIR), html=True),
        name="dashboard",
    )
    # مسیر جایگزین برای کسانی که آدرس مسیر فایل (/backend/static/dashboard/) را عادت کرده‌اند
    # تا وقتی FastAPI روی پورت ۳۰۰۰ اجراست این آدرس هم بدون Live Server کار کند.
    app.mount(
        "/backend/static/dashboard",
        StaticFiles(directory=str(DASHBOARD_DIR), html=True),
        name="dashboard-alt",
    )

    @app.get("/", include_in_schema=False)
    async def dashboard_redirect():
        """آدرس ریشه را به داشبورد هدایت می‌کند."""
        return RedirectResponse(url="/dashboard/")


# ── Health ──────────────────────────────────
@app.get("/api/health", tags=["System"])
async def health_check():
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": settings.app_version,
        "api_key_required": bool(settings.api_key),
        "security_warnings": settings.security_warnings(),
        "llm_enabled": bool(settings.ollama_url),
    }
