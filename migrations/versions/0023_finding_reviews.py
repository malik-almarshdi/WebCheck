"""Phase 9: finding review and retest status, per website and finding fingerprint.

A finding is identified across scans by its fingerprint (webcheck/history.py). A review records a person's
decision about it on one website: confirmed, false positive, accepted risk or fixed (awaiting retest).
Row-level security: members of the website's project, and the row's project must be the website's.

Revision ID: 0023
Revises: 0022
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0023'
down_revision = '0022'
branch_labels = None
depends_on = None

STATUSES = ("open", "confirmed", "false_positive", "accepted_risk", "fixed")


def upgrade() -> None:
    statuses = ", ".join(f"'{s}'" for s in STATUSES)
    op.create_table('finding_reviews',
        sa.Column('website_id', sa.UUID(), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('fingerprint', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('note', sa.Text(), server_default='', nullable=False),
        sa.Column('updated_by', sa.UUID(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint(f"status IN ({statuses})", name='ck_finding_reviews_status'),
        sa.CheckConstraint("length(note) <= 1000", name='ck_finding_reviews_note'),
        sa.CheckConstraint("fingerprint ~ '^[0-9a-f]{16,64}$'", name='ck_finding_reviews_fingerprint'),
        sa.ForeignKeyConstraint(['website_id'], ['websites.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['updated_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('website_id', 'fingerprint'),
    )
    own = ("EXISTS (SELECT 1 FROM websites w WHERE w.id = finding_reviews.website_id "
           "AND w.project_id = finding_reviews.project_id)")
    using = f"webcheck_is_system() OR (project_id IN (SELECT webcheck_member_projects()) AND {own})"
    op.execute("ALTER TABLE finding_reviews ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY finding_reviews_member ON finding_reviews FOR ALL USING ({using}) WITH CHECK ({using})")


def downgrade_refusal(conn) -> str | None:
    n = conn.scalar(sa.text("SELECT count(*) FROM finding_reviews"))
    return f"would delete {n} finding review(s)" if n else None


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_table('finding_reviews')
