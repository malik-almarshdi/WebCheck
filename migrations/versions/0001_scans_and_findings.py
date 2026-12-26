"""M1.1/M1.2: scans and findings.

scans keeps the full engine result (JSONB) plus summary columns; findings holds one
row per finding with a stable fingerprint for comparison across scans.

Revision ID: 0001
Revises: (none)
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('scans',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('owner_session', sa.String(length=64), nullable=True),
    sa.Column('trigger', sa.String(length=16), server_default='manual', nullable=False),
    sa.Column('url', sa.Text(), nullable=False),
    sa.Column('final_url', sa.Text(), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('options', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('progress', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('availability_state', sa.String(length=32), nullable=True),
    sa.Column('pages_scanned', sa.Integer(), nullable=True),
    sa.Column('total_issues', sa.Integer(), nullable=True),
    sa.Column('severity_counts', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('result', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('result_schema_version', sa.SmallInteger(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('heartbeat_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("status IN ('queued', 'running', 'completed', 'failed', 'cancelled')", name='ck_scans_status'),
    sa.CheckConstraint("trigger IN ('manual', 'scheduled')", name='ck_scans_trigger'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_scans_active_heartbeat', 'scans', ['heartbeat_at'], unique=False, postgresql_where=sa.text("status IN ('queued', 'running')"))
    op.create_index('ix_scans_owner_session_created', 'scans', ['owner_session', sa.literal_column('created_at DESC')], unique=False)
    op.create_table('findings',
    sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
    sa.Column('scan_id', sa.String(length=32), nullable=False),
    sa.Column('position', sa.Integer(), nullable=False),
    sa.Column('fingerprint', sa.String(length=64), nullable=False),
    sa.Column('check_id', sa.String(length=64), nullable=False),
    sa.Column('issue_type', sa.Text(), nullable=False),
    sa.Column('category', sa.String(length=32), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('url', sa.Text(), nullable=False),
    sa.Column('source_page', sa.Text(), nullable=True),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('solution', sa.Text(), nullable=False),
    sa.Column('impact', sa.Text(), nullable=True),
    sa.Column('evidence', sa.Text(), nullable=True),
    sa.Column('locations', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.CheckConstraint("severity IN ('critical', 'high', 'medium', 'low', 'info')", name='ck_findings_severity'),
    sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_findings_fingerprint', 'findings', ['fingerprint'], unique=False)
    op.create_index('ix_findings_scan', 'findings', ['scan_id', 'position'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_findings_scan', table_name='findings')
    op.drop_index('ix_findings_fingerprint', table_name='findings')
    op.drop_table('findings')
    op.drop_index('ix_scans_owner_session_created', table_name='scans')
    op.drop_index('ix_scans_active_heartbeat', table_name='scans', postgresql_where=sa.text("status IN ('queued', 'running')"))
    op.drop_table('scans')
