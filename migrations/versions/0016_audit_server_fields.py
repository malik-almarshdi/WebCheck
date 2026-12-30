"""Audit events: server-set time and database-observed writer (review N-04).

The web role could insert audit events with any ``at`` and any actor. A BEFORE INSERT trigger now:

* sets ``at = now()`` (the transaction's time) for every role except the table owner (operators
  importing an archive, and test fixtures, run as the owner, who could disable the trigger anyway);
* records ``db_role`` (the PostgreSQL role that wrote the row) and ``context_user_id`` (the user the
  request was acting for, from the row-level-security context, migration 0015). The application's
  ``actor_id`` is still what it says; a forged one no longer matches what the database saw.

Remaining (documented in SECURITY.md): a compromised web role can still choose its own request
context; a hash chain or a write-once copy of the trail is the later fix.

Revision ID: 0016
Revises: 0015
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

from webcheck.migration_preflight import preflight_downgrade, step_refusal

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('audit_events', sa.Column('db_role', sa.String(63), nullable=True))
    op.add_column('audit_events', sa.Column('context_user_id', UUID(as_uuid=True), nullable=True))
    op.execute("""
        CREATE FUNCTION audit_events_server_fields() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT pg_has_role(current_user, (SELECT relowner FROM pg_class WHERE oid = TG_RELID), 'USAGE') THEN
                NEW.at := now();
            ELSIF NEW.at IS NULL THEN
                NEW.at := now();
            END IF;
            NEW.db_role := session_user;
            NEW.context_user_id := webcheck_uid();
            RETURN NEW;
        END $$;
    """)
    op.execute("CREATE TRIGGER audit_events_server_fields BEFORE INSERT ON audit_events "
               "FOR EACH ROW EXECUTE FUNCTION audit_events_server_fields()")


def downgrade_refusal(conn) -> str | None:
    # R-03 rule: the observed writer of each event is evidence; don't drop it silently.
    n = conn.scalar(sa.text("SELECT count(*) FROM audit_events WHERE db_role IS NOT NULL"))
    return (f"{n} audit event(s) record the database role that wrote them, which would be lost"
            if n else None)


def downgrade() -> None:
    preflight_downgrade()
    step_refusal(downgrade_refusal)
    op.execute("DROP TRIGGER audit_events_server_fields ON audit_events")
    op.execute("DROP FUNCTION audit_events_server_fields()")
    op.drop_column('audit_events', 'context_user_id')
    op.drop_column('audit_events', 'db_role')
