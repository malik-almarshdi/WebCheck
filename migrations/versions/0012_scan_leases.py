"""P0 (F-19, F-09 groundwork): scan leases and cancel requests across processes.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa


revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('scans', sa.Column('lease_owner', sa.String(length=64), nullable=True))
    op.add_column('scans', sa.Column('cancel_requested_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column('scans', 'cancel_requested_at')
    op.drop_column('scans', 'lease_owner')
