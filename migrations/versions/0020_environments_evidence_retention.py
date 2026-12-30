"""Phase 2: environments, evidence storage and per-project retention.

* ``environments``: a project's named environments (development, test, staging, production, other).
  A website may belong to one environment of its own project (composite foreign key, so a website can
  never point at another project's environment); deleting the environment clears only that column.
* ``evidence``: artefacts a scan produced (screenshots, page HTML, console and network logs, JSON),
  stored in PostgreSQL so they are covered by row-level security (through their scan, like findings),
  by backups and by the restore drill. At most 10 MiB each; the size column must match the data; the
  SHA-256 is recorded for integrity. The web role may read evidence, not write it (workers produce it).
* ``projects.retention_days`` (7–3650, default 365): scans older than this, with their findings and
  evidence, are deleted by the worker role's maintenance (webcheck/retention.py).

Revision ID: 0020
Revises: 0019
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0020'
down_revision = '0019'
branch_labels = None
depends_on = None

ENVIRONMENT_KINDS = ("development", "test", "staging", "production", "other")
EVIDENCE_KINDS = ("screenshot", "html", "console", "network", "har", "json", "text")
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024


def upgrade() -> None:
    op.add_column('projects', sa.Column('retention_days', sa.Integer(), server_default='365', nullable=False))
    op.create_check_constraint('ck_projects_retention_days', 'projects', 'retention_days BETWEEN 7 AND 3650')

    kinds = ", ".join(f"'{k}'" for k in ENVIRONMENT_KINDS)
    op.create_table('environments',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('name', sa.String(length=60), nullable=False),
        sa.Column('kind', sa.String(length=16), server_default='other', nullable=False),
        sa.Column('description', sa.Text(), server_default='', nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint(f"kind IN ({kinds})", name='ck_environments_kind'),
        sa.CheckConstraint("length(btrim(name)) BETWEEN 1 AND 60", name='ck_environments_name'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('project_id', 'name', name='uq_environments_project_name'),
        sa.UniqueConstraint('project_id', 'id', name='uq_environments_project_id'),
    )
    op.add_column('websites', sa.Column('environment_id', sa.UUID(), nullable=True))
    # PostgreSQL 15+: ON DELETE SET NULL (column) clears only environment_id, never project_id
    op.execute("ALTER TABLE websites ADD CONSTRAINT fk_websites_environment "
               "FOREIGN KEY (project_id, environment_id) REFERENCES environments (project_id, id) "
               "ON DELETE SET NULL (environment_id)")
    op.create_index('ix_websites_environment', 'websites', ['environment_id'])

    ekinds = ", ".join(f"'{k}'" for k in EVIDENCE_KINDS)
    op.create_table('evidence',
        sa.Column('id', sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column('scan_id', sa.String(length=32), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('content_type', sa.String(length=100), nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('size_bytes', sa.Integer(), nullable=False),
        sa.Column('data', sa.LargeBinary(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint(f"kind IN ({ekinds})", name='ck_evidence_kind'),
        sa.CheckConstraint(f"size_bytes BETWEEN 0 AND {MAX_EVIDENCE_BYTES} AND size_bytes = octet_length(data)",
                           name='ck_evidence_size'),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name='ck_evidence_sha256'),
        sa.ForeignKeyConstraint(['scan_id'], ['scans.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_evidence_scan', 'evidence', ['scan_id'])
    op.create_index('ix_scans_finished_at', 'scans', ['finished_at'])

    member = "project_id IN (SELECT webcheck_member_projects())"
    sysx = "webcheck_is_system()"
    visible_scan = "EXISTS (SELECT 1 FROM scans WHERE scans.id = scan_id)"
    for table, name, using in (("environments", "member", f"{sysx} OR {member}"),
                               ("evidence", "of_visible_scans", f"{sysx} OR {visible_scan}")):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_{name} ON {table} FOR ALL USING ({using}) WITH CHECK ({using})")


def downgrade_refusal(conn) -> str | None:
    n_env = conn.scalar(sa.text("SELECT count(*) FROM environments"))
    n_ev = conn.scalar(sa.text("SELECT count(*) FROM evidence"))
    custom = conn.scalar(sa.text("SELECT count(*) FROM projects WHERE retention_days <> 365"))
    parts = [f"{n_env} environment(s)" if n_env else "", f"{n_ev} evidence item(s)" if n_ev else "",
             f"{custom} project retention setting(s)" if custom else ""]
    parts = [p for p in parts if p]
    return ("would delete " + ", ".join(parts)) if parts else None


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_index('ix_scans_finished_at', table_name='scans')
    op.drop_table('evidence')
    op.drop_index('ix_websites_environment', table_name='websites')
    op.execute("ALTER TABLE websites DROP CONSTRAINT fk_websites_environment")
    op.drop_column('websites', 'environment_id')
    op.drop_table('environments')
    op.drop_constraint('ck_projects_retention_days', 'projects', type_='check')
    op.drop_column('projects', 'retention_days')
