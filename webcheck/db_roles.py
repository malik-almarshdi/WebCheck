"""Database role separation for the audit trail (review R-06).

Two roles:

* the **owner / migration role** owns every table (it runs ``python -m webcheck migrate``)
  and is the only role the audit trigger lets DELETE or TRUNCATE audit_events (retention);
* the **application role** (``WEBCHECK_DATABASE_URL`` of the running app) may read and write
  ordinary tables but only INSERT and SELECT audit_events. It cannot change the trigger, its
  function or the table (it owns none of them), so it cannot switch the protection off.

``python -m webcheck grant-app-role ROLE`` (run with the owner's URL) applies the grants;
``migrate`` re-applies them when ``WEBCHECK_APP_DB_ROLE`` is set, so new tables are covered.
Creating the role itself (``CREATE ROLE ... LOGIN``) needs a database administrator.
"""
from __future__ import annotations

import re

from sqlalchemy import text

ROLE_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def grant_statements(role: str) -> list[str]:
    if not ROLE_RE.match(role or ""):
        raise ValueError("Role names may use lower-case letters, digits and underscores only.")
    q = f'"{role}"'
    return [
        f"GRANT USAGE ON SCHEMA public TO {q}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {q}",
        f"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON audit_events FROM {q}",
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON alembic_version FROM {q}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {q}",
        "REVOKE ALL ON FUNCTION audit_events_append_only() FROM PUBLIC",
    ]


def apply_app_role_grants(engine, role: str) -> None:
    with engine.begin() as c:
        exists = c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role})
        if not exists:
            raise ValueError(f"Database role {role!r} does not exist. Ask a database administrator to run: "
                             f"CREATE ROLE {role} LOGIN PASSWORD '...'")
        for stmt in grant_statements(role):
            c.execute(text(stmt))


def audit_tamper_risk(conn) -> str | None:
    """Why the connected role could alter or delete audit events, or None if it cannot."""
    row = conn.execute(text("""
        SELECT r.rolsuper,
               pg_has_role(current_user, c.relowner, 'MEMBER'),
               -- MEMBER also covers NOINHERIT membership: such a role can SET ROLE to the owner (review N-03)
               has_table_privilege(current_user, 'audit_events', 'UPDATE'),
               has_table_privilege(current_user, 'audit_events', 'DELETE'),
               has_table_privilege(current_user, 'audit_events', 'TRUNCATE'),
               has_table_privilege(current_user, 'audit_events', 'TRIGGER')
        FROM pg_class c, pg_roles r
        WHERE c.oid = 'audit_events'::regclass AND r.rolname = current_user
    """)).first()
    if row is None:
        return "the audit_events table is missing"
    superuser, owner, can_update, can_delete, can_truncate, can_trigger = row
    if superuser:
        return "the application connects as a database superuser"
    if owner:
        return "the application connects as the owner of audit_events (the migration role), or a member of it"
    granted = [n for n, v in (("UPDATE", can_update), ("DELETE", can_delete), ("TRUNCATE", can_truncate),
                              ("TRIGGER", can_trigger)) if v]
    if granted:
        return f"the application role has {', '.join(granted)} on audit_events"
    return None
