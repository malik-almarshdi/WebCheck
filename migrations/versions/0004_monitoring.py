"""M1.5: scheduled monitoring per website (daily or weekly).

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa


revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('websites', sa.Column('monitoring_enabled', sa.Boolean(), server_default=sa.text('false'), nullable=False))
    op.add_column('websites', sa.Column('monitoring_frequency', sa.String(length=8), server_default='daily', nullable=False))
    op.add_column('websites', sa.Column('next_scan_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('websites', sa.Column('last_scheduled_at', sa.DateTime(timezone=True), nullable=True))
    op.create_index('ix_websites_due', 'websites', ['next_scan_at'], unique=False, postgresql_where=sa.text('monitoring_enabled'))
    # autogenerate does not detect CHECK constraints on existing tables: added by hand
    op.create_check_constraint('ck_websites_frequency', 'websites', "monitoring_frequency IN ('daily', 'weekly')")


def downgrade() -> None:
    op.drop_constraint('ck_websites_frequency', 'websites', type_='check')
    op.drop_index('ix_websites_due', table_name='websites', postgresql_where=sa.text('monitoring_enabled'))
    op.drop_column('websites', 'last_scheduled_at')
    op.drop_column('websites', 'next_scan_at')
    op.drop_column('websites', 'monitoring_frequency')
    op.drop_column('websites', 'monitoring_enabled')
