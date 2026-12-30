"""Phase 5: each website's test profile (browser, credential, API specification, restricted paths).

A JSON object on the website row, so it shares the website's row-level security. The credential it names
is checked against the website's project when the profile is saved and again when a worker opens it
(credentials are only ever opened for the scan's own project). Data-changing API tests are off unless an
admin turns them on; every change is audited.

Revision ID: 0022
Revises: 0021
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0022'
down_revision = '0021'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('websites', sa.Column('test_profile', sa.dialects.postgresql.JSONB(), server_default='{}',
                                        nullable=False))
    op.create_check_constraint('ck_websites_test_profile', 'websites',
                               "jsonb_typeof(test_profile) = 'object' AND pg_column_size(test_profile) <= 16384")


def downgrade_refusal(conn) -> str | None:
    n = conn.scalar(sa.text("SELECT count(*) FROM websites WHERE test_profile <> '{}'::jsonb"))
    return f"would delete {n} website test profile(s)" if n else None


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_constraint('ck_websites_test_profile', 'websites')
    op.drop_column('websites', 'test_profile')
