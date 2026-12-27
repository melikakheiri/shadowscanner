"""
اثر انگشت یافته (fingerprint) — مبنای تشخیص «جدید / تکراری / برطرف‌شده».

قبل از این patch، Finding هیچ کلید پایداری نداشت و هر اسکن مجدد، همان یافته
را دوباره «open» می‌ساخت. تابع fingerprint() در source_scanner هم تعریف شده
بود ولی هیچ‌جا استفاده نمی‌شد.

الگوریتم: (هدف، دسته، CWE، محل نرمال‌شده، پارامتر، متد) → sha1 → ۱۶ hex.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Iterable
from urllib.parse import urlsplit

MAX_SEEN_SCANS = 100


def normalize_location(location: str | None, target_url: str = "") -> str:
    """
    محل یافته را نرمال می‌کند تا تغییرات بی‌اهمیت (ترتیب query، حروف بزرگ میزبان،
    اسلش انتهایی) اثر انگشت را عوض نکند.
    """
    loc = (location or "").strip()

    if not loc:
        return ""

    # اسکن سورس: «path:line» — فقط نام مسیر نسبت به ریشه را نگه می‌داریم
    if "://" not in loc:
        parts = loc.rsplit(":", 1)
        path = parts[0].replace("\\", "/")
        line = parts[1] if len(parts) == 2 and parts[1].isdigit() else ""
        segments = [seg for seg in path.split("/") if seg not in ("", ".")]
        tail = "/".join(segments[-4:])
        return f"{tail}:{line}" if line else tail

    try:
        parsed = urlsplit(loc)
    except ValueError:
        return loc.lower()

    host = (parsed.hostname or "").lower()
    path = (parsed.path or "/").rstrip("/")
    return f"{host}{path or '/'}"


def normalize_title(title: str | None) -> str:
    """عنوان را برای اثر انگشت نرمال می‌کند (بدون فاصله/علائم اضافی و رقم)."""
    text = (title or "").lower()
    text = re.sub(r"[«»\"'`()\[\]:،,.!؟?/\\]|\d+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def compute_fingerprint(
    *,
    target_url: str,
    category: str,
    cwe_id: str | None,
    location: str | None,
    parameter: str | None = None,
    http_method: str | None = None,
    title: str | None = None,
) -> str:
    target_host = ""
    if target_url:
        parsed = urlsplit(target_url)
        # میزبان + پورت تا اهداف روی پورت‌های مختلف با هم یکی نشوند
        target_host = (parsed.netloc or parsed.path or target_url).lower().rstrip("/")

    raw = "|".join(
        (
            target_host,
            (category or "").lower(),
            (cwe_id or "").upper(),
            normalize_location(location, target_url),
            (parameter or "").lower(),
            (http_method or "").upper(),
            normalize_title(title),
        )
    )
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def fingerprint_of(finding, target_url: str = "") -> str:
    """محاسبه اثر انگشت برای یک ردیف Finding (SQLAlchemy) یا FindingResult."""
    return compute_fingerprint(
        target_url=target_url,
        category=getattr(finding, "category", "") or "",
        cwe_id=getattr(finding, "cwe_id", None),
        location=getattr(finding, "location", None),
        parameter=getattr(finding, "parameter", None),
        http_method=getattr(finding, "http_method", None),
        title=getattr(finding, "title", None),
    )


def merge_scan_ids(existing: Iterable, scan_id) -> list:
    """فهرست اسکن‌های دیده‌شده را به‌روز می‌کند (با سقف MAX_SEEN_SCANS)."""
    items = [str(item) for item in (existing or [])]
    wanted = str(scan_id)

    if wanted in items:
        return items[-MAX_SEEN_SCANS:]

    items.append(wanted)
    return items[-MAX_SEEN_SCANS:]


def diff_fingerprints(
    current: Iterable[str],
    previous: Iterable[str],
) -> dict:
    """مقایسه‌ی دو مجموعه اثر انگشت: جدید، تکراری، برطرف‌شده."""
    current_set = set(current)
    previous_set = set(previous or ())

    return {
        "new": len(current_set - previous_set),
        "recurring": len(current_set & previous_set),
        "resolved": len(previous_set - current_set),
        "new_fingerprints": sorted(current_set - previous_set),
        "resolved_fingerprints": sorted(previous_set - current_set),
    }


# ── عملیات دیتابیس (async) ─────────────────────────
async def record_fingerprints(session, *, scan_id, target_id, target_url: str, findings) -> dict:
    """
    برای هر یافته‌ی تازه ذخیره‌شده اثر انگشت می‌سازد و ردیف FindingFingerprint را
    به‌روز می‌کند. خروجی: تعداد «جدید» و «تکراری» در این اسکن.
    """
    # import محلی تا ماژول در تست‌های آفلاین (بدون SQLAlchemy) قابل import باشد
    from sqlalchemy import select

    from models.fingerprint import FindingFingerprint

    counts = {"new": 0, "recurring": 0}

    for finding in findings:
        fp = fingerprint_of(finding, target_url)

        if not fp:
            continue

        row = (
            await session.execute(
                select(FindingFingerprint).where(
                    FindingFingerprint.target_id == target_id,
                    FindingFingerprint.fingerprint == fp,
                )
            )
        ).scalars().first()

        now = datetime.now(timezone.utc)
        scan_uuid = getattr(finding, "scan_id", None)

        if row is None:
            session.add(
                FindingFingerprint(
                    fingerprint=fp,
                    finding_id=finding.id,
                    target_id=target_id,
                    category=finding.category,
                    cwe_id=finding.cwe_id,
                    location_norm=normalize_location(finding.location, target_url),
                    severity=finding.severity,
                    first_seen_scan_id=scan_uuid,
                    last_seen_scan_id=scan_uuid,
                    seen_in_scans=[str(scan_uuid)] if scan_uuid else [],
                    occurrences=1,
                    is_new=True,
                    first_seen_at=now,
                    last_seen_at=now,
                )
            )
            counts["new"] += 1
            continue

        already_seen_in_this_scan = str(scan_uuid) in (row.seen_in_scans or [])

        row.finding_id = finding.id
        row.last_seen_scan_id = scan_uuid
        row.last_seen_at = now
        row.severity = finding.severity
        row.seen_in_scans = merge_scan_ids(row.seen_in_scans, scan_uuid)

        if not already_seen_in_this_scan:
            row.occurrences = (row.occurrences or 1) + 1
            counts["recurring"] += 1
        else:
            counts["recurring"] += 1

        row.is_new = False

    return counts


async def scan_diff(session, scan_id) -> dict:
    """مقایسه‌ی اسکن داده‌شده با قبلی‌ترین اسکن کامل همان هدف."""
    from sqlalchemy import select

    from models.fingerprint import FindingFingerprint
    from models.schemas import Scan

    scan = await session.get(Scan, scan_id)

    if scan is None:
        return {"error": "scan not found"}

    rows = (
        await session.execute(
            select(FindingFingerprint).where(
                FindingFingerprint.target_id == scan.target_id
            )
        )
    ).scalars().all()

    current = {
        row.fingerprint
        for row in rows
        if str(scan.id) in (row.seen_in_scans or [])
    }

    previous_scan = (
        await session.execute(
            select(Scan)
            .where(
                Scan.target_id == scan.target_id,
                Scan.id != scan.id,
                Scan.status == "completed",
            )
            .order_by(Scan.created_at.desc())
        )
    ).scalars().first()

    previous: set[str] = set()

    if previous_scan is not None:
        previous = {
            row.fingerprint
            for row in rows
            if str(previous_scan.id) in (row.seen_in_scans or [])
        }

    result = diff_fingerprints(current, previous)
    result["total"] = len(current)
    result["previous_scan_id"] = str(previous_scan.id) if previous_scan else None
    return result
