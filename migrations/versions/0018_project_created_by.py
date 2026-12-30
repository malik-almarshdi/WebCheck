"""Only a project's creator may use the "no members yet" exception (independent review of P1, P1-R06).

The row-level-security policies let a signed-in user see an empty project and add themselves as
its first member, so that creating a project (insert the project, then the creator's membership)
works under RLS. But a project can also be empty later, for example a team project whose last
member's account was deleted, and then any signed-in user could find it and make themselves its
owner. ``projects.created_by`` (set by the database from the request context) now limits the
exception to the user who created the project. Existing projects get NULL, so none of them can be
claimed this way.

The projects policy checks the row's own ``created_by`` (a function cannot see the row an
``INSERT ... RETURNING`` is still inserting); adding the first member checks it through
``webcheck_project_claimable``, a definer function like the others.

Revision ID: 0018
Revises: 0017
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = '0018'
down_revision = '0017'
branch_labels = None
depends_on = None

SYS = "webcheck_is_system()"
MEMBER = "id IN (SELECT webcheck_member_projects())"
MEMBER_ROWS = "project_id IN (SELECT webcheck_member_projects())"


def _projects_expr(empty: str) -> str:
    return f"{SYS} OR {MEMBER} OR personal_owner_id = webcheck_uid() OR (webcheck_uid() IS NOT NULL AND {empty})"


def upgrade() -> None:
    op.add_column('projects', sa.Column('created_by', UUID(as_uuid=True), nullable=True,
                                        server_default=sa.text('webcheck_uid()')))
    op.execute("""
        CREATE FUNCTION webcheck_project_claimable(p uuid) RETURNS boolean LANGUAGE sql STABLE
            SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
            SELECT NOT EXISTS (SELECT 1 FROM public.project_members WHERE project_id = p)
               AND EXISTS (SELECT 1 FROM public.projects WHERE id = p AND created_by = public.webcheck_uid())
        $$;
        REVOKE ALL ON FUNCTION webcheck_project_claimable(uuid) FROM PUBLIC;
    """)
    e = _projects_expr("created_by = webcheck_uid() AND webcheck_project_is_empty(id)")
    op.execute(f"ALTER POLICY projects_read_write ON projects USING ({e}) WITH CHECK ({e})")
    op.execute("ALTER POLICY project_members_add ON project_members WITH CHECK "
               f"({SYS} OR {MEMBER_ROWS} OR (user_id = webcheck_uid() AND webcheck_project_claimable(project_id)))")


def downgrade() -> None:
    e = _projects_expr("webcheck_project_is_empty(id)")
    op.execute(f"ALTER POLICY projects_read_write ON projects USING ({e}) WITH CHECK ({e})")
    op.execute("ALTER POLICY project_members_add ON project_members WITH CHECK "
               f"({SYS} OR {MEMBER_ROWS} OR (user_id = webcheck_uid() AND webcheck_project_is_empty(project_id)))")
    op.execute("DROP FUNCTION webcheck_project_claimable(uuid)")
    op.drop_column('projects', 'created_by')
