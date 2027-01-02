"""Production readiness: the target owner's authorisation for real-site browser testing.

``browser_authorizations``: per website, who authorised browser testing outside WebCheck (name, contact, where
the written authorisation is kept), the exact origin and host scope, whether other public hosts may load,
whether intrusive probes were separately authorised, and a limited validity. Requested by a project owner,
approved by a platform administrator who never belonged to the project (two-person rule), checked by the
worker when each browser run starts. Row-level security: members of the project and platform administrators,
as for internal targets.

Revision ID: 0025
Revises: 0024
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0025'
down_revision = '0024'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('browser_authorizations',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('website_id', sa.UUID(), nullable=False),
        sa.Column('origin', sa.String(length=300), nullable=False),
        sa.Column('scope', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('third_party', sa.String(length=8), server_default='block', nullable=False),
        sa.Column('intrusive_allowed', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('owner_name', sa.String(length=200), nullable=False),
        sa.Column('owner_contact', sa.String(length=254), nullable=False),
        sa.Column('evidence_ref', sa.String(length=500), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=16), server_default='pending', nullable=False),
        sa.Column('requested_by', sa.UUID(), nullable=True),
        sa.Column('requested_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('decided_by', sa.UUID(), nullable=True),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('requested_days', sa.SmallInteger(), nullable=False),
        sa.CheckConstraint("status IN ('pending', 'approved', 'rejected', 'revoked')",
                           name='ck_browser_authorizations_status'),
        sa.CheckConstraint("third_party IN ('block', 'public')", name='ck_browser_authorizations_third_party'),
        sa.CheckConstraint("status <> 'approved' OR (expires_at IS NOT NULL AND decided_by IS NOT NULL)",
                           name='ck_browser_authorizations_approval'),
        sa.CheckConstraint("requested_days BETWEEN 1 AND 90", name='ck_browser_authorizations_days'),
        sa.CheckConstraint("jsonb_typeof(scope) = 'array' AND jsonb_array_length(scope) BETWEEN 1 AND 10",
                           name='ck_browser_authorizations_scope'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['website_id'], ['websites.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['requested_by'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['decided_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_browser_authorizations_website', 'browser_authorizations', ['website_id', 'status'])
    member = "webcheck_is_system() OR project_id IN (SELECT webcheck_member_projects()) OR webcheck_is_platform_admin()"
    op.execute("ALTER TABLE browser_authorizations ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY browser_authorizations_member_or_platform_admin ON browser_authorizations FOR ALL "
               f"USING ({member}) WITH CHECK ({member})")


def downgrade_refusal(conn) -> str | None:
    n = conn.scalar(sa.text("SELECT count(*) FROM browser_authorizations"))
    return (f"browser_authorizations holds {n} row(s) (the target owners' authorisations for browser testing, "
            "with who approved them), which would be lost") if n else None


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_index('ix_browser_authorizations_website', table_name='browser_authorizations')
    op.drop_table('browser_authorizations')
