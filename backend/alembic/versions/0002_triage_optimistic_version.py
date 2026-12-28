"""triage optimistic version

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-28 00:00:00.000000+00:00

Upgrade:
  - If finding_triage exists (legacy create_all): add NOT NULL version column with
    server_default='1'. Existing rows receive version 1; finding_id, status,
    validation, note and updated_at are preserved unchanged.
  - If finding_triage does not exist (clean 0001 upgrade): create it including
    version=1 and FK to findings.id ON DELETE CASCADE.
Downgrade:
  - Drop only the version column (or the table if it was created by this revision);
    all other columns and data remain untouched.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def _table_exists(name: str) -> bool:
    bind = op.get_bind()
    return name in sa.inspect(bind).get_table_names()


def upgrade() -> None:
    if not _table_exists('finding_triage'):
        op.create_table(
            'finding_triage',
            sa.Column('finding_id', sa.UUID(), nullable=False),
            sa.Column('status', sa.String(length=20), nullable=False, server_default='open'),
            sa.Column('validation', sa.String(length=20), nullable=False, server_default='uncertain'),
            sa.Column('note', sa.Text(), nullable=False, server_default=''),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
            sa.Column('version', sa.Integer(), nullable=False, server_default='1'),
            sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ondelete='CASCADE'),
            sa.PrimaryKeyConstraint('finding_id'),
        )
        return
    op.add_column(
        'finding_triage',
        sa.Column('version', sa.Integer(), nullable=False, server_default='1'),
    )


def downgrade() -> None:
    if not _table_exists('finding_triage'):
        return
    cols = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('finding_triage')}
    if 'version' not in cols:
        return
    op.drop_column('finding_triage', 'version')
