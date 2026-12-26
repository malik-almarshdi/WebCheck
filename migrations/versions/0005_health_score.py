"""M1.6: health score per scan (see webcheck/scoring.py), with the formula version.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('scans', sa.Column('health_score', sa.SmallInteger(), nullable=True))
    op.add_column('scans', sa.Column('score_version', sa.SmallInteger(), nullable=True))
    op.add_column('scans', sa.Column('score_breakdown', postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    # autogenerate does not detect CHECK constraints on existing tables: added by hand
    op.create_check_constraint('ck_scans_health_score', 'scans', 'health_score IS NULL OR health_score BETWEEN 0 AND 100')


def downgrade() -> None:
    op.drop_constraint('ck_scans_health_score', 'scans', type_='check')
    op.drop_column('scans', 'score_breakdown')
    op.drop_column('scans', 'score_version')
    op.drop_column('scans', 'health_score')
