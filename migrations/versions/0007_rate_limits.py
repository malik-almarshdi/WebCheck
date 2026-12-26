"""M1 review: rate-limit counters shared by all processes (sign-in, registration).

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa


revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('rate_limits',
    sa.Column('bucket', sa.String(length=120), nullable=False),
    sa.Column('window_start', sa.BigInteger(), nullable=False),
    sa.Column('hits', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('bucket', 'window_start')
    )
    op.create_index('ix_rate_limits_window', 'rate_limits', ['window_start'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_rate_limits_window', table_name='rate_limits')
    op.drop_table('rate_limits')
