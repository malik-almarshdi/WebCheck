"""P1: durable scan queue and worker registry.

Scans become jobs that any worker process claims from PostgreSQL. owner_key with a partial
unique index enforces one active scan per owner across every process; priority, attempts
and available_at drive claiming and retries; scan_workers records live worker pools.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-29
"""
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal
import sqlalchemy as sa


revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('scans', sa.Column('owner_key', sa.String(length=100), nullable=True))
    op.add_column('scans', sa.Column('priority', sa.SmallInteger(), server_default=sa.text('0'), nullable=False))
    op.add_column('scans', sa.Column('attempts', sa.SmallInteger(), server_default=sa.text('0'), nullable=False))
    op.add_column('scans', sa.Column('available_at', sa.DateTime(timezone=True), server_default=sa.text('now()'),
                                     nullable=False))
    op.create_index('uq_scans_owner_active', 'scans', ['owner_key'], unique=True,
                    postgresql_where=sa.text("status IN ('queued', 'running') AND owner_key IS NOT NULL"))
    op.create_index('ix_scans_claim', 'scans', ['priority', 'created_at'], unique=False,
                    postgresql_where=sa.text("status = 'queued'"))
    op.create_table('scan_workers',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('threads', sa.SmallInteger(), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_scan_workers_seen', 'scan_workers', ['last_seen_at'], unique=False)


def downgrade_refusal(conn) -> str | None:
    active = conn.scalar(sa.text("SELECT count(*) FROM scans WHERE status IN ('queued', 'running')"))
    return (f"{active} scan(s) are queued or running in the durable queue (stop the workers and let them "
            "finish, or cancel them)" if active else None)


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_index('ix_scan_workers_seen', table_name='scan_workers')
    op.drop_table('scan_workers')
    op.drop_index('ix_scans_claim', table_name='scans', postgresql_where=sa.text("status = 'queued'"))
    op.drop_index('uq_scans_owner_active', table_name='scans',
                  postgresql_where=sa.text("status IN ('queued', 'running') AND owner_key IS NOT NULL"))
    op.drop_column('scans', 'available_at')
    op.drop_column('scans', 'attempts')
    op.drop_column('scans', 'priority')
    op.drop_column('scans', 'owner_key')
