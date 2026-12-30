"""Phase 4: the credential vault's sealed credentials.

``credentials`` holds each credential sealed to the vault's public key (webcheck/vault.py): the X25519
ephemeral public key, the AES-GCM nonce and the ciphertext, with the key id and a version that are bound
into the associated data. Nothing secret is stored in the clear: name and kind are labels; the list of
field names is kept so the UI can show what a credential contains. Row-level security by project. The web
role may write sealed rows (it cannot open them); the worker role may read them and record when one was
used; re-sealing under a new key is done by the owner role (python -m webcheck vault-rekey).

Revision ID: 0021
Revises: 0020
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0021'
down_revision = '0020'
branch_labels = None
depends_on = None

KINDS = ("form_login", "http_basic", "bearer_token", "header", "cookie")


def upgrade() -> None:
    kinds = ", ".join(f"'{k}'" for k in KINDS)
    op.create_table('credentials',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('project_id', sa.UUID(), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('fields', sa.dialects.postgresql.JSONB(), server_default='[]', nullable=False),
        sa.Column('key_id', sa.String(length=32), nullable=False),
        sa.Column('version', sa.Integer(), server_default='1', nullable=False),
        sa.Column('ephemeral_public', sa.LargeBinary(), nullable=False),
        sa.Column('nonce', sa.LargeBinary(), nullable=False),
        sa.Column('ciphertext', sa.LargeBinary(), nullable=False),
        sa.Column('created_by', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('rotated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(f"kind IN ({kinds})", name='ck_credentials_kind'),
        sa.CheckConstraint("length(btrim(name)) BETWEEN 1 AND 100", name='ck_credentials_name'),
        sa.CheckConstraint("octet_length(ephemeral_public) = 32 AND octet_length(nonce) = 12 "
                           "AND octet_length(ciphertext) BETWEEN 17 AND 20000", name='ck_credentials_sealed'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('project_id', 'name', name='uq_credentials_project_name'),
    )
    member = "project_id IN (SELECT webcheck_member_projects())"
    using = f"webcheck_is_system() OR {member}"
    op.execute("ALTER TABLE credentials ENABLE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY credentials_member ON credentials FOR ALL USING ({using}) WITH CHECK ({using})")


def downgrade_refusal(conn) -> str | None:
    n = conn.scalar(sa.text("SELECT count(*) FROM credentials"))
    return f"would delete {n} sealed credential(s)" if n else None


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.drop_table('credentials')
