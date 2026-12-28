"""report cleanup queue

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-28 00:30:00.000000+00:00

Creates a persistent PostgreSQL cleanup queue for report files orphaned by
cascade deletion. No FK to reports.id (ON DELETE CASCADE would destroy the job
before processing). Does not delete any physical file or enqueue existing files.
Downgrade refuses to drop the table while active jobs exist.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'report_cleanup_jobs',
        sa.Column('id', sa.UUID(), nullable=False),
        sa.Column('report_id', sa.UUID(), nullable=True),
        sa.Column('relative_path', sa.String(length=2048), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False, server_default='pending'),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('max_attempts', sa.Integer(), nullable=False, server_default='5'),
        sa.Column('next_retry_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('locked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('locked_by', sa.String(length=100), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_report_cleanup_jobs_status_next_retry', 'report_cleanup_jobs', ['status', 'next_retry_at'])
    op.create_index('ix_report_cleanup_jobs_relative_path', 'report_cleanup_jobs', ['relative_path'])


def downgrade() -> None:
    bind = op.get_bind()
    active = bind.execute(
        sa.text("SELECT count(*) FROM report_cleanup_jobs WHERE status IN ('pending','processing','retry')")
    ).scalar()
    if active:
        raise RuntimeError(
            f"Refusing to drop report_cleanup_jobs: {active} active job(s). "
            "Drain or resolve them manually before downgrading."
        )
    op.drop_index('ix_report_cleanup_jobs_relative_path', table_name='report_cleanup_jobs')
    op.drop_index('ix_report_cleanup_jobs_status_next_retry', table_name='report_cleanup_jobs')
    op.drop_table('report_cleanup_jobs')
