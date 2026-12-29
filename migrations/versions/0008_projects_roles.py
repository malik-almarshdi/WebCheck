"""P0 (F-01): projects, project roles and platform administrators.

Every existing user gets a personal project (owner role), and their websites
move into it, so nothing changes for current users. Websites are now unique
per project; ``websites.user_id`` becomes "added by" (SET NULL when the user
row goes).

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-29
"""
from alembic import op

from webcheck.migration_preflight import preflight_downgrade, step_refusal
import sqlalchemy as sa


revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('is_platform_admin', sa.Boolean(), server_default=sa.text('false'),
                                     nullable=False))
    op.create_table('projects',
    sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('personal_owner_id', sa.UUID(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['personal_owner_id'], ['users.id'], name=op.f('fk_projects_personal_owner_id_users'),
                            ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('uq_projects_personal_owner', 'projects', ['personal_owner_id'], unique=True,
                    postgresql_where=sa.text('personal_owner_id IS NOT NULL'))
    op.create_table('project_members',
    sa.Column('project_id', sa.UUID(), nullable=False),
    sa.Column('user_id', sa.UUID(), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('added_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("role IN ('viewer', 'tester', 'admin', 'owner')", name='ck_project_members_role'),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_project_members_project_id_projects'),
                            ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_project_members_user_id_users'),
                            ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('project_id', 'user_id')
    )
    op.create_index('ix_project_members_user', 'project_members', ['user_id'], unique=False)

    # backfill: one personal project per user, owned by them
    op.execute("INSERT INTO projects (name, personal_owner_id) SELECT 'Personal', id FROM users")
    op.execute("INSERT INTO project_members (project_id, user_id, role) "
               "SELECT id, personal_owner_id, 'owner' FROM projects WHERE personal_owner_id IS NOT NULL")

    op.add_column('websites', sa.Column('project_id', sa.UUID(), nullable=True))
    op.execute("UPDATE websites w SET project_id = p.id FROM projects p WHERE p.personal_owner_id = w.user_id")
    op.alter_column('websites', 'project_id', nullable=False)
    op.create_foreign_key(op.f('fk_websites_project_id_projects'), 'websites', 'projects', ['project_id'], ['id'],
                          ondelete='CASCADE')
    op.drop_index('uq_websites_user_url', table_name='websites')
    op.drop_index('ix_websites_user_name', table_name='websites')
    op.create_index('uq_websites_project_url', 'websites', ['project_id', 'normalized_url'], unique=True)
    op.create_index('ix_websites_project_name', 'websites', ['project_id', 'name'], unique=False)
    op.drop_constraint(op.f('fk_websites_user_id_users'), 'websites', type_='foreignkey')
    op.alter_column('websites', 'user_id', nullable=True)
    op.create_foreign_key(op.f('fk_websites_user_id_users'), 'websites', 'users', ['user_id'], ['id'],
                          ondelete='SET NULL')


def downgrade_refusal(conn) -> str | None:
    # Review R-03: never delete data to make a rollback fit. Refuse instead, and say what is in the way.
    problems = []
    orphans = conn.scalar(sa.text("SELECT count(*) FROM websites WHERE user_id IS NULL"))
    if orphans:
        problems.append(f"{orphans} website(s) whose creator no longer exists (they and their scans would be lost)")
    dups = conn.scalar(sa.text("SELECT count(*) FROM (SELECT user_id, normalized_url FROM websites "
                               "GROUP BY user_id, normalized_url HAVING count(*) > 1) d"))
    if dups:
        problems.append(f"{dups} address(es) one user has in more than one project (0007 allows one per user)")
    teams = conn.scalar(sa.text("SELECT count(*) FROM projects WHERE personal_owner_id IS NULL"))
    if teams:
        problems.append(f"{teams} team project(s) (their members would lose access to its websites)")
    return ("below 0008 data would be lost: " + "; ".join(problems)) if problems else None


def downgrade() -> None:
    preflight_downgrade()                       # review N-05: every check on the way down, before any change
    step_refusal(downgrade_refusal)
    op.drop_constraint(op.f('fk_websites_user_id_users'), 'websites', type_='foreignkey')
    op.alter_column('websites', 'user_id', nullable=False)
    op.create_foreign_key(op.f('fk_websites_user_id_users'), 'websites', 'users', ['user_id'], ['id'],
                          ondelete='CASCADE')
    op.drop_index('ix_websites_project_name', table_name='websites')
    op.drop_index('uq_websites_project_url', table_name='websites')
    op.create_index('ix_websites_user_name', 'websites', ['user_id', 'name'], unique=False)
    op.create_index('uq_websites_user_url', 'websites', ['user_id', 'normalized_url'], unique=True)
    op.drop_constraint(op.f('fk_websites_project_id_projects'), 'websites', type_='foreignkey')
    op.drop_column('websites', 'project_id')
    op.drop_index('ix_project_members_user', table_name='project_members')
    op.drop_table('project_members')
    op.drop_index('uq_projects_personal_owner', table_name='projects')
    op.drop_table('projects')
    op.drop_column('users', 'is_platform_admin')
