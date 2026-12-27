"""پشتیبان خودکار PostgreSQL جاسازی‌شده برای اجرای محلی بدون نصب دستی دیتابیس.

زمانی که PostgreSQL سیستم یا داکر در دسترس نیست (مثلاً در اجرای uvicorn روی ویندوز)،
این ماژول یک PostgreSQL واقعی با کمک پکیج pgserver روی همین سیستم بالا می‌آورد
تا سرور و داشبورد (از جمله روی پورت ۳۰۰۰) بدون خطای startup بالا بیایند.
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

logger = logging.getLogger("shadowscan.local_db")


def autostart_enabled() -> bool:
    if os.environ.get("APP_ENV", "").strip().lower() in {"production", "prod"}:
        return False
    return os.environ.get("PGSERVER_AUTOSTART", "1").strip().lower() not in {"0", "false", "no", "off"}


def tcp_reachable(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def add_scheme_if_missing(raw_url: str) -> str:
    """افزودن https:// یا http:// به آدرس‌هایی که پروتکل ندارند (مثل pgem.ir یا 127.0.0.1:18080)."""
    value = (raw_url or "").strip()
    if not value or "://" in value.lower():
        return value
    lower = value.lower()
    if lower.startswith(("http://", "https://")):
        return value
    host_part = value.split("/", 1)[0].split(":", 1)[0].strip().strip("[]").lower()
    # فقط آدرس‌های هاستی معتبر نرمال می‌شوند (نه رشته‌های اسکریپت)
    if not host_part or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for ch in host_part):
        return value
    is_local_like = (
        host_part == "localhost"
        or host_part.startswith(("127.", "10.", "192.168.", "172."))
        or "." not in host_part
    )
    return ("http://" if is_local_like else "https://") + value


def _pgserver_uri_to_asyncpg(server) -> str:
    """تبدیل خروجی pgserver.get_uri به URL سازگار با SQLAlchemy asyncpg (یونیکس سوکت و ویندوز TCP)."""
    raw_uri = server.get_uri("postgres")
    parts = urlsplit(raw_uri)
    q = dict(parse_qsl(parts.query))
    user = parts.username or "postgres"
    if q.get("host"):
        # لینوکس و مک: اتصال از طریق Unix socket
        host_param = quote(q["host"], safe="")
        port_param = q.get("port", "5432")
        return f"postgresql+asyncpg://{user}@/postgres?host={host_param}&port={port_param}"
    # ویندوز: اتصال TCP روی 127.0.0.1 با پورتی که pgserver انتخاب کرده
    host = parts.hostname or q.get("host", "127.0.0.1")
    port = parts.port or int(q.get("port", "5432"))
    return f"postgresql+asyncpg://{user}@{host}:{port}/postgres"


def get_embedded_pg_url(allow_auto_install: bool = True) -> str:
    """بالا آوردن (یا استفاده مجدد از) PostgreSQL جاسازی‌شده دائمی در ~/.shadowscanner-pgdata."""
    try:
        import pgserver  # type: ignore
    except ImportError as exc:
        if not allow_auto_install:
            raise
        if sys.version_info >= (3, 13):
            raise RuntimeError(
                "پکیج pgserver برای پایتون 3.13 بیلد آماده ندارد. پایتون 3.11/3.12 را استفاده کنید یا Docker Postgres را روی پورت 5434 روشن کنید."
            ) from exc
        logger.warning("pgserver is not installed; installing it automatically for embedded PostgreSQL...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "pgserver==0.1.4"],
            check=True,
            timeout=360,
        )
        import pgserver  # type: ignore

    data_dir = Path(os.path.expanduser("~/.shadowscanner-pgdata"))
    try:
        # اگر مسیر کاربر روی ویندوز حروف غیرانگلیسی داشته باشد، initdb ممکن است به مشکل بخورد
        str(data_dir).encode("ascii")
    except UnicodeEncodeError:
        data_dir = Path(tempfile.gettempdir()) / "shadowscanner-pgdata-ascii"

    try:
        server = pgserver.get_server(data_dir)
    except Exception:
        alt_dir = Path(tempfile.gettempdir()) / "ss-pgdata-local"
        logger.warning("pgserver failed at %s; retrying in %s", data_dir, alt_dir)
        server = pgserver.get_server(alt_dir)

    url = _pgserver_uri_to_asyncpg(server)
    logger.info("Embedded PostgreSQL ready (%s)", data_dir)
    return url


def find_local_tcp_database_url() -> str | None:
    """اگر Postgres داکر (پورت 5434) یا Postgres محلی (پورت 5432) روشن باشد، URL مناسب آن را برمی‌گرداند."""
    password = os.environ.get("POSTGRES_PASSWORD") or "shadowscan123"
    if tcp_reachable("127.0.0.1", 5434, timeout=0.8):
        return f"postgresql+asyncpg://shadowscan:{password}@127.0.0.1:5434/shadowscan"
    if tcp_reachable("127.0.0.1", 5432, timeout=0.8):
        return f"postgresql+asyncpg://shadowscan:{password}@127.0.0.1:5432/shadowscan"
    return None
