#!/usr/bin/env python3
"""اجرای محلی تک‌فایلی ShadowScanner روی پورت ۳۰۰۰ (بدون نیاز به Docker یا نصب دستی Postgres).

اجرا از ریشه پروژه (یا هر پوشه‌ای):
    python run_local.py                # FastAPI + داشبورد + API روی پورت 3000
    python run_local.py --port 8010    # اجرای بک‌اند روی پورت دیگر (مثلاً کنار Live Server پورت ۳۰۰۰)
    python run_local.py --no-lab       # بدون بالا آوردن خودکار هدف آزمایشگاهی

ویژگی‌ها:
  - دیتابیس: اگر Postgres محلی یا Postgres داکر (پورت 5434) در دسترس باشد استفاده می‌کند؛
    وگرنه خودکار PostgreSQL جاسازی‌شده (pgserver) را در ~/.shadowscanner-pgdata بالا می‌آورد.
  - داشبورد و API هم‌زمان روی یک پورت (پیش‌فرض ۳۰۰۰) با آدرس‌های:
      http://127.0.0.1:3000/dashboard/
      http://127.0.0.1:3000/backend/static/dashboard/
  - هدف آزمایشگاهی داخلی پروژه روی http://127.0.0.1:18080 و ثبت خودکار هدف lab-local اگر لیست خالی باشد.
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"

if str(sys.stdout).encode("utf-8", errors="ignore"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def tcp_reachable(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ensure_backend_packages() -> None:
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        import sqlalchemy  # noqa: F401
        import asyncpg  # noqa: F401
        import alembic  # noqa: F401
        return
    except ImportError:
        print("[run_local] Installing backend requirements (first run only)...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", str(BACKEND / "requirements.txt")],
            check=True,
        )


def read_root_env() -> dict[str, str]:
    env_path = ROOT / ".env"
    values: dict[str, str] = {}
    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def _effective_app_env(env_file_values: dict[str, str]) -> str:
    raw = (os.environ.get("APP_ENV") or env_file_values.get("APP_ENV") or "development").strip().lower()
    return {"prod": "production", "dev": "development", "test": "testing"}.get(raw, raw)


def choose_database_url(env_file_values: dict[str, str]) -> str:
    """انتخاب دیتابیس برای اجرای محلی؛ در APP_ENV=production هرگز دیتابیس جاسازی‌شده یا پیش‌فرض نمی‌سازد."""
    app_env = _effective_app_env(env_file_values)
    if app_env == "production":
        prod_url = (os.environ.get("DATABASE_URL") or env_file_values.get("DATABASE_URL") or "").strip()
        if not prod_url or "shadowscan123" in prod_url or "CHANGE_ME" in prod_url:
            raise RuntimeError(
                "APP_ENV=production: run_local.py refuses embedded/default database URLs. "
                "Set an explicit DATABASE_URL with a strong password via environment or .env."
            )
        print("[run_local] APP_ENV=production: using configured DATABASE_URL without fallback.")
        return prod_url
    # ۱) اگر کاربر خودش DATABASE_URL معتبر در محیط (Environment) ست کرده باشد، استفاده شود
    explicit_env = os.environ.get("DATABASE_URL", "").strip()
    if explicit_env and "CHANGE_ME" not in explicit_env and "@postgres:" not in explicit_env:
        print(f"[run_local] Using explicit DATABASE_URL from environment")
        return explicit_env

    sys.path.insert(0, str(BACKEND))
    from core.local_fallback_db import find_local_tcp_database_url, get_embedded_pg_url

    tcp_url = find_local_tcp_database_url()
    if tcp_url:
        print(f"[run_local] Found running local PostgreSQL (5434/5432); using {tcp_url}")
        return tcp_url

    # اگر در .env رمز داکر را عوض کرده باشند هم امتحانش می‌کنیم
    pw_from_envfile = env_file_values.get("POSTGRES_PASSWORD")
    if pw_from_envfile and tcp_reachable("127.0.0.1", 5434):
        cand = f"postgresql+asyncpg://shadowscan:{pw_from_envfile}@127.0.0.1:5434/shadowscan"
        print("[run_local] Using DATABASE_URL from .env POSTGRES_PASSWORD on port 5434")
        return cand

    print("[run_local] Local PostgreSQL on 5434/5432 not found; starting embedded PostgreSQL (pgserver)...")
    print("[run_local] (Data will be saved in ~/.shadowscanner-pgdata and reused on next runs)")
    url = get_embedded_pg_url(allow_auto_install=True)
    print("[run_local] Embedded PostgreSQL is up and running!")
    return url


def start_lab_target_in_thread(port: int = 18080) -> None:
    if tcp_reachable("127.0.0.1", port):
        print(f"[run_local] Lab target already running on http://127.0.0.1:{port}")
        return

    def _run():
        try:
            import uvicorn
            cfg = uvicorn.Config("test_target:app", host="127.0.0.1", port=port, log_level="warning")
            server = uvicorn.Server(cfg)
            server.run()
        except Exception as exc:
            print(f"[run_local] Lab target could not start on {port}: {exc}")

    t = threading.Thread(target=_run, name="shadowscan-lab-target", daemon=True)
    t.start()
    for _ in range(30):
        if tcp_reachable("127.0.0.1", port, timeout=0.3):
            print(f"[run_local] Lab target ready at http://127.0.0.1:{port}")
            return
        time.sleep(0.2)


def seed_default_lab_target(api_port: int, lab_port: int = 18080) -> None:
    """اگر لیست تارگت‌ها خالی بود، از طریق خود API واقعی یک هدف آزمایشگاهی آماده می‌سازد (ایمن برای Loop پایتون)."""
    base = f"http://127.0.0.1:{api_port}"
    for _ in range(90):
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=2) as r:
                if r.status == 200:
                    break
        except Exception:
            time.sleep(1)
            continue
    else:
        return

    try:
        with urllib.request.urlopen(f"{base}/api/targets/", timeout=5) as r:
            existing = json.loads(r.read().decode("utf-8"))
        if isinstance(existing, list) and len(existing) == 0:
            payload = json.dumps({
                "name": "lab-local",
                "base_url": f"http://127.0.0.1:{lab_port}",
                "description": "هدف آزمایشگاهی محلی خودکار برای تست اولیه",
                "scope_config": {"allowed_path_prefixes": ["/"], "allow_subdomains": False},
            }).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/targets/",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                created = json.loads(r.read().decode("utf-8"))
            print(f"[run_local] Default target 'lab-local' registered (id={created.get('id')}) -> {created.get('base_url')}")
    except Exception as exc:
        print(f"[run_local] Note: could not auto-register default lab target ({exc})")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ShadowScanner locally on port 3000")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "3000")), help="Port for FastAPI + dashboard (default: 3000)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--no-lab", action="store_true", help="Do not start the built-in lab target on port 18080")
    parser.add_argument("--no-browser", action="store_true", help="Do not open browser automatically")
    args = parser.parse_args()

    ensure_backend_packages()

    backend_path = str(BACKEND)
    if backend_path not in sys.path:
        sys.path.insert(0, backend_path)
    os.chdir(BACKEND)

    env_file_values = read_root_env()
    for key in ("OLLAMA_URL", "OLLAMA_MODEL", "OLLAMA_TIMEOUT"):
        if key in env_file_values:
            os.environ.setdefault(key, env_file_values[key])
    db_url = choose_database_url(env_file_values)
    os.environ["DATABASE_URL"] = db_url
    if not os.environ.get("APP_ENV") and env_file_values.get("APP_ENV"):
        os.environ["APP_ENV"] = env_file_values["APP_ENV"]
    if "API_KEY" not in os.environ and "API_KEY" not in env_file_values:
        os.environ["API_KEY"] = ""
    os.environ["CORS_ORIGINS"] = ",".join([
        f"http://localhost:{args.port}", f"http://127.0.0.1:{args.port}",
        "http://localhost:3000", "http://127.0.0.1:3000",
        "http://localhost:8000", "http://127.0.0.1:8000",
        "http://localhost:8010", "http://127.0.0.1:8010",
    ])

    from config import get_settings
    get_settings.cache_clear()

    lab_port = 18080
    if not args.no_lab:
        start_lab_target_in_thread(lab_port)
        t_seed = threading.Thread(target=seed_default_lab_target, args=(args.port, lab_port), daemon=True)
        t_seed.start()

    import uvicorn

    print("")
    print("=" * 64)
    print("  SHADOWSCANNER — LOCAL LIVE ON PORT", args.port)
    print("=" * 64)
    print(f"  Dashboard : http://{args.host}:{args.port}/dashboard/")
    if args.port == 3000:
        print(f"  Alt URL   : http://127.0.0.1:3000/backend/static/dashboard/")
    print(f"  Swagger   : http://{args.host}:{args.port}/docs")
    print(f"  Health    : http://{args.host}:{args.port}/api/health")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)
    print("", flush=True)

    if not args.no_browser:
        def _open_browser():
            time.sleep(4)
            import webbrowser
            webbrowser.open(f"http://{args.host}:{args.port}/dashboard/")
        threading.Thread(target=_open_browser, daemon=True).start()

    uvicorn.run("main:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
