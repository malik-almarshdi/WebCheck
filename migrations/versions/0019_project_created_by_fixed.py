"""projects.created_by is set by the database, never by a client (P1 re-review, finding V5).

0018 gave ``created_by`` only a server default, so the web role could insert an empty project
naming another user as its creator, which that user could then see and join; and a member could
change it later. A BEFORE INSERT OR UPDATE trigger now sets it from the request context on insert
and keeps it unchanged on update, for every role but the table owner (operators, migrations).

Revision ID: 0019
Revises: 0018
"""
from __future__ import annotations

from alembic import op

revision = '0019'
down_revision = '0018'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION projects_created_by() RETURNS trigger LANGUAGE plpgsql
            SET search_path = pg_catalog, public, pg_temp AS $$
        BEGIN
            IF pg_has_role(current_user, (SELECT relowner FROM pg_catalog.pg_class WHERE oid = TG_RELID), 'USAGE') THEN
                RETURN NEW;                                   -- the owner (operators, migrations)
            END IF;
            IF TG_OP = 'INSERT' THEN
                NEW.created_by := public.webcheck_uid();
            ELSE
                NEW.created_by := OLD.created_by;
            END IF;
            RETURN NEW;
        END $$;
        CREATE TRIGGER projects_created_by BEFORE INSERT OR UPDATE ON projects
            FOR EACH ROW EXECUTE FUNCTION projects_created_by();
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER projects_created_by ON projects")
    op.execute("DROP FUNCTION projects_created_by()")
