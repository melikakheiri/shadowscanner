"""
مدل تریاژ یافته — معادل بخش «triage» در OpenHack.

در OpenHack وضعیت هر یافته (open/resolved/dismissed)، اعتبارسنجی و یادداشت
کنار گزارش نگه داشته می‌شود. اینجا در یک جدول جدا (`finding_triage`) ذخیره
می‌شود تا به جدول `findings` دست نزنیم و مهاجرت (migration) لازم نباشد.

جدول در استارتاپ توسط Base.metadata.create_all ساخته می‌شود.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base

# وضعیت تریاژ
TRIAGE_STATUSES: tuple[str, ...] = ("open", "resolved", "dismissed")

# اعتبارسنجی (معادل validated/rejected/uncertain در OpenHack)
TRIAGE_VALIDATIONS: tuple[str, ...] = ("validated", "rejected", "uncertain")

DEFAULT_STATUS = "open"
DEFAULT_VALIDATION = "uncertain"
MAX_NOTE_LENGTH = 10000
INITIAL_VERSION = 1


def utcnow() -> datetime:
    return datetime.now(UTC)


class FindingTriage(Base):
    __tablename__ = "finding_triage"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("findings.id", ondelete="CASCADE"),
        primary_key=True,
    )

    status: Mapped[str] = mapped_column(
        String(20), default=DEFAULT_STATUS, nullable=False
    )

    validation: Mapped[str] = mapped_column(
        String(20), default=DEFAULT_VALIDATION, nullable=False
    )

    note: Mapped[str] = mapped_column(Text, default="", nullable=False)

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    # Optimistic concurrency control: initial stored version = 1; non-persisted default = 0.
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=INITIAL_VERSION, server_default="1"
    )
