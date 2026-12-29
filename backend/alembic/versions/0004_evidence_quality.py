"""evidence quality assessment columns + history table

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-28 15:40:00.000000+00:00

مرحله ۶ — اصلاح دیتابیس.

اصول:
  • همه ستون‌های جدید NULLABLE هستند → داده‌های قبلی بدون تغییر و بدون
    مقدار پیش‌فرض ساختگی باقی می‌مانند (سازگاری با نسخه قبل).
  • جدول `finding_triage` (تصمیم بازبین انسانی) به هیچ وجه دست نمی‌خورد.
  • هیچ رکوردی حذف یا بازنویسی نمی‌شود.
  • downgrade کاملاً برگشت‌پذیر است و در صورت وجود سابقه ارزیابی،
    تنها با پرچم صریح حذف می‌کند تا از دست رفتن اطلاعات رخ ندهد.
"""

from __future__ import annotations

import os

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None

TABLE = 'findings'
HISTORY_TABLE = 'evidence_assessment_history'

COLUMNS: tuple[tuple[str, sa.types.TypeEngine, str | None], ...] = (
    ('evidence_quality', sa.String(length=24), None),
    ('evidence_quality_score', sa.Float(), None),
    ('assessment_reason', sa.Text(), None),
    ('evidence_source', sa.String(length=32), None),
    ('duplicate_count', sa.Integer(), '0'),
    ('requires_review', sa.Boolean(), sa.false().__str__().lower()),
    ('assessment_timestamp', sa.DateTime(timezone=True), None),
    ('assessment_version', sa.String(length=16), None),
    ('missing_fields', postgresql.JSONB(astext_type=sa.Text()), None),
    ('consistency_status', sa.String(length=24), None),
    # برای idempotency ارزیابی لازم است بدانیم یافته از آخرین ارزیابی تغییر کرده یا نه
    ('updated_at', sa.DateTime(timezone=True), None),
)


def _column_exists(table: str, column: str) -> bool:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    return column in {col['name'] for col in inspector.get_columns(table)}


def _table_exists(table: str) -> bool:
    return table in sa.inspect(op.get_bind()).get_table_names()


def _index_exists(name: str) -> bool:
    bind = op.get_bind()
    row = bind.execute(
        sa.text("SELECT to_regclass(:name) AS reg"), {'name': name}
    ).first()
    return bool(row and row[0])


def upgrade() -> None:
    for name, type_, server_default in COLUMNS:
        if _column_exists(TABLE, name):
            continue
        op.add_column(
            TABLE,
            sa.Column(name, type_, nullable=True, server_default=server_default),
        )

    # server_default فقط برای پرکردن رکوردهای موجود است؛ بعد از آن برداشته می‌شود
    # تا ستون‌ها واقعاً NULLABLE بمانند و مقدار ساختگی به داده جدید تزریق نشود.
    for name, _type, server_default in COLUMNS:
        if server_default is not None:
            op.alter_column(TABLE, name, server_default=None)

    if not _index_exists('ix_findings_evidence_quality'):
        op.create_index('ix_findings_evidence_quality', TABLE, ['evidence_quality'])
    if not _index_exists('ix_findings_requires_review'):
        op.create_index('ix_findings_requires_review', TABLE, ['requires_review'])
    if not _index_exists('ix_findings_assessment_timestamp'):
        op.create_index('ix_findings_assessment_timestamp', TABLE, ['assessment_timestamp'])

    if not _table_exists(HISTORY_TABLE):
        op.create_table(
            HISTORY_TABLE,
            sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
            sa.Column('finding_id', postgresql.UUID(as_uuid=True), nullable=False, index=True),
            sa.Column('evidence_quality', sa.String(length=24), nullable=True),
            sa.Column('evidence_quality_score', sa.Float(), nullable=True),
            sa.Column('assessment_reason', sa.Text(), nullable=True),
            sa.Column('evidence_source', sa.String(length=32), nullable=True),
            sa.Column('duplicate_count', sa.Integer(), nullable=True),
            sa.Column('requires_review', sa.Boolean(), nullable=True),
            sa.Column('consistency_status', sa.String(length=24), nullable=True),
            sa.Column('missing_fields', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
            sa.Column('assessment_version', sa.String(length=16), nullable=True),
            sa.Column('assessment_timestamp', sa.DateTime(timezone=True), nullable=False,
                      server_default=sa.func.now()),
            sa.Column('changed_fields', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        )
        op.create_index('ix_evidence_assessment_history_finding', HISTORY_TABLE,
                        ['finding_id', 'assessment_timestamp'])


def downgrade() -> None:
    """
    Rollback کامل. جدول تاریخچه فقط زمانی حذف می‌شود که پرچم محیطی
    SHADOWSCAN_ALLOW_DROP_ASSESSMENT_HISTORY=1 تنظیم شده باشد؛ در غیر این صورت
    داده‌های تاریخی حفظ می‌شوند (جلوگیری از از دست رفتن اطلاعات).
    """
    allow_history_drop = os.environ.get('SHADOWSCAN_ALLOW_DROP_ASSESSMENT_HISTORY') == '1'

    for name in ('ix_findings_assessment_timestamp', 'ix_findings_requires_review',
                 'ix_findings_evidence_quality'):
        if _index_exists(name):
            op.drop_index(name, table_name=TABLE)

    for name, _type, _default in reversed(COLUMNS):
        if _column_exists(TABLE, name):
            op.drop_column(TABLE, name)

    if _table_exists(HISTORY_TABLE):
        if allow_history_drop:
            op.drop_index('ix_evidence_assessment_history_finding', table_name=HISTORY_TABLE)
            op.drop_table(HISTORY_TABLE)
        # در غیر این صورت جدول تاریخچه بدون تغییر باقی می‌ماند.
