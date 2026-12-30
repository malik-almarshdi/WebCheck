"""P0 (F-05): internal targets a project may test after a platform administrator approves them.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-29
"""
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('internal_targets',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('hostname', sa.String(length=253), nullable=False),
    sa.Column('networks', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('ports', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('reason', sa.Text(), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='pending', nullable=False),
    sa.Column('requested_by', sa.UUID(), nullable=True),
    sa.Column('requested_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('decided_by', sa.UUID(), nullable=True),
    sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('requested_days', sa.SmallInteger(), nullable=False),
    sa.CheckConstraint("status IN ('pending', 'approved', 'rejected', 'revoked')", name='ck_internal_targets_status'),
    sa.CheckConstraint("status <> 'approved' OR (expires_at IS NOT NULL AND decided_by IS NOT NULL)",
                       name='ck_internal_targets_approval'),
    sa.ForeignKeyConstraint(['decided_by'], ['users.id'], name=op.f('fk_internal_targets_decided_by_users'),
                            ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_internal_targets_project_id_projects'),
                            ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['requested_by'], ['users.id'], name=op.f('fk_internal_targets_requested_by_users'),
                            ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_internal_targets_project_host', 'internal_targets', ['project_id', 'hostname'], unique=False)
    op.create_index('ix_internal_targets_status', 'internal_targets', ['status'], unique=False)


def downgrade_refusal(conn) -> str | None:
    # Review R-03: refuse rather than drop internal-target requests and approvals.
    count = conn.scalar(sa.text("SELECT count(*) FROM internal_targets"))
    return (f"internal_targets holds {count} row(s) (internal-target requests and approvals), which would be "
            "deleted" if count else None)


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_index('ix_internal_targets_status', table_name='internal_targets')
    op.drop_index('ix_internal_targets_project_host', table_name='internal_targets')
    op.drop_table('internal_targets')
