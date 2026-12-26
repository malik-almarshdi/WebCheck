"""M1.3: users, and the owner of each scan.

E-mail is unique regardless of case (unique index on lower(email)). Passwords are
stored only as Werkzeug scrypt hashes. scans.user_id is NULL for anonymous scans.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('users',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('email', sa.String(length=254), nullable=False),
    sa.Column('password_hash', sa.Text(), nullable=False),
    sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
    sa.Column('session_version', sa.Integer(), server_default=sa.text('1'), nullable=False),
    sa.Column('failed_logins', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('uq_users_email_lower', 'users', [sa.literal_column('lower(email)')], unique=True)
    op.add_column('scans', sa.Column('user_id', sa.UUID(), nullable=True))
    op.create_index('ix_scans_user_created', 'scans', ['user_id', sa.literal_column('created_at DESC')], unique=False)
    op.create_foreign_key('fk_scans_user_id_users', 'scans', 'users', ['user_id'], ['id'], ondelete='CASCADE')


def downgrade() -> None:
    op.drop_constraint('fk_scans_user_id_users', 'scans', type_='foreignkey')
    op.drop_index('ix_scans_user_created', table_name='scans')
    op.drop_column('scans', 'user_id')
    op.drop_index('uq_users_email_lower', table_name='users')
    op.drop_table('users')
