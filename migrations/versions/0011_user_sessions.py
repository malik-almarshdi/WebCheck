"""P0 (F-06): server-side sessions, so sign-out and revocation take effect at once.

Existing cookie sessions (from before this revision) carry no session token and
are treated as signed out: users sign in once more after the upgrade.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa


revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('user_sessions',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_reason', sa.String(length=32), nullable=True),
    sa.Column('client', sa.String(length=64), nullable=True),
    sa.Column('user_agent', sa.String(length=200), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_user_sessions_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('uq_user_sessions_token_hash', 'user_sessions', ['token_hash'], unique=True)
    op.create_index('ix_user_sessions_user_active', 'user_sessions', ['user_id'], unique=False,
                    postgresql_where=sa.text('revoked_at IS NULL'))
    op.create_index('ix_user_sessions_expires', 'user_sessions', ['expires_at'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_user_sessions_expires', table_name='user_sessions')
    op.drop_index('ix_user_sessions_user_active', table_name='user_sessions', postgresql_where=sa.text('revoked_at IS NULL'))
    op.drop_index('uq_user_sessions_token_hash', table_name='user_sessions')
    op.drop_table('user_sessions')
