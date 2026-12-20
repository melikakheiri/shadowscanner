import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from config import get_settings
from models.database import close_db, init_db

logging.basicConfig(level=logging.INFO)

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    await init_db(settings.database_url)
    print(f"🚀 {settings.app_name} started")
    yield
    # Shutdown
    await close_db()
    print(f"🛑 {settings.app_name} stopped")


app = FastAPI(
    title="SHADOWSCAN API",
    description="پلتفرم ارزیابی امنیت وب",
    version="0.1.0",
    lifespan=lifespan,
)

# CORS (برای اتصال فرانت‌اند)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── روت‌ها ──────────────────────────────────
from api.routes.findings import router as findings_router
from api.routes.scans import router as scans_router
from api.routes.targets import router as targets_router
# [SHADOWSCAN-PATCH] فاز ۳: تریاژ یافته‌ها
from api.routes.triage import router as triage_router
# [SHADOWSCAN-PATCH] فاز ۴: اسکن سورس‌کد
from api.routes.source_scans import router as source_scans_router
# [SHADOWSCAN-PATCH] فاز ۶: دستیار قاعده‌ای (بدون API)
from api.routes.assistant import router as assistant_router

app.include_router(targets_router, prefix="/api/targets", tags=["Targets"])
app.include_router(scans_router, prefix="/api/scans", tags=["Scans"])
app.include_router(findings_router, prefix="/api/findings", tags=["Findings"])
# [SHADOWSCAN-PATCH] اینباکس و تریاژ یافته‌ها
app.include_router(triage_router, prefix="/api/triage", tags=["Triage"])
# [SHADOWSCAN-PATCH] اسکن سورس‌کد (قاعده‌ای، بدون API)
app.include_router(source_scans_router, prefix="/api/source-scans", tags=["Source Scans"])
# [SHADOWSCAN-PATCH] دستیار قاعده‌ای — بدون مدل زبانی
app.include_router(assistant_router, prefix="/api/assistant", tags=["Assistant"])


# ── داشبورد وب (فاز ۵) ─────────────────────
# فایل‌های استاتیک در backend/static/dashboard هستند.
# بدون Node، بدون build و بدون وابستگی جدید سرو می‌شوند.
DASHBOARD_DIR = Path(__file__).parent / "static" / "dashboard"

if DASHBOARD_DIR.is_dir():
    app.mount(
        "/dashboard",
        StaticFiles(directory=str(DASHBOARD_DIR), html=True),
        name="dashboard",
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
        "version": "0.1.0",
    }
