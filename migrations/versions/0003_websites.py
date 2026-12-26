"""M1.4: websites, and the website each scan belongs to.

uq_scans_website_active (partial unique index) guarantees at most one queued or
running scan per website, across every process.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('websites',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('url', sa.Text(), nullable=False),
    sa.Column('normalized_url', sa.Text(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_websites_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_websites_user_name', 'websites', ['user_id', 'name'], unique=False)
    op.create_index('uq_websites_user_url', 'websites', ['user_id', 'normalized_url'], unique=True)
    op.add_column('scans', sa.Column('website_id', sa.UUID(), nullable=True))
    op.create_index('ix_scans_website_created', 'scans', ['website_id', sa.literal_column('created_at DESC')], unique=False)
    op.create_index('uq_scans_website_active', 'scans', ['website_id'], unique=True, postgresql_where=sa.text("status IN ('queued', 'running')"))
    op.create_foreign_key(op.f('fk_scans_website_id_websites'), 'scans', 'websites', ['website_id'], ['id'], ondelete='CASCADE')


def downgrade() -> None:
    op.drop_constraint(op.f('fk_scans_website_id_websites'), 'scans', type_='foreignkey')
    op.drop_index('uq_scans_website_active', table_name='scans', postgresql_where=sa.text("status IN ('queued', 'running')"))
    op.drop_index('ix_scans_website_created', table_name='scans')
    op.drop_column('scans', 'website_id')
    op.drop_index('uq_websites_user_url', table_name='websites')
    op.drop_index('ix_websites_user_name', table_name='websites')
    op.drop_table('websites')
