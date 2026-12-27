"""جدول اثر انگشت یافته — برای تشخیص «جدید / تکراری / برطرف‌شده» بین اسکن‌ها."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FindingFingerprint(Base):
    """
    برای هر (هدف، اثر انگشت) یک ردیف. finding_id به آخرین یافته با این اثر
    انگشت اشاره میکند و seen_in_scans فهرست اسکنهایی است که این یافته را دیده‌اند.
    جدول جدا است تا like finding_triage نیاز به migration نداشته باشد.
    """

    __tablename__ = "finding_fingerprints"

    # کلید مرکب: یک اثر انگشت برای هر (هدف، اثر) — تا ردیف‌های هدف‌های مختلف با هم یکی نشوند
    fingerprint: Mapped[str] = mapped_column(String(32), primary_key=True)
    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("targets.id", ondelete="CASCADE"),
        primary_key=True,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(20))
    location_norm: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="info")
    first_seen_scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    last_seen_scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    seen_in_scans: Mapped[list] = mapped_column(JSONB, default=list)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    is_new: Mapped[bool] = mapped_column(Boolean, default=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )
