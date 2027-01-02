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
        # final verification N-1: nothing beyond those four, even if granted before
        f"REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM {q}",
        # N-3: no one but the owner creates objects in public (PostgreSQL 14 and older allowed PUBLIC to)
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        f"REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON audit_events FROM {q}",
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON alembic_version FROM {q}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {q}",
        "REVOKE ALL ON FUNCTION audit_events_append_only() FROM PUBLIC",
        # P1 (F-11, N-10): membership history and the system-role list are read-only for the app; the
        # definer functions the row-level-security policies call must be executable
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON project_membership_events, webcheck_system_roles FROM {q}",
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON evidence FROM {q}",       # Phase 2: read-only for the web app
        f"GRANT EXECUTE ON FUNCTION webcheck_member_projects(), webcheck_project_is_empty(uuid), "
        f"webcheck_scan_counts(text, uuid), webcheck_project_claimable(uuid) TO {q}",
        # 0024 (FR-10): invitations and monitoring counts, for the web app only
        f"GRANT EXECUTE ON FUNCTION webcheck_invitation_lookup(text), webcheck_accept_invitation(text), "
        f"webcheck_scan_metrics() TO {q}",
        # P1-R01: no temporary tables for the app and worker roles (a temporary table can shadow the
        # tables a function reads; the functions also pin their search_path, migration 0017). TEMP is a
        # PUBLIC default, so it is revoked from PUBLIC and kept for the owner running this.
        "DO $$ BEGIN "
        "EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()); "
        f"EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM {q}', current_database()); "
        "EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO CURRENT_USER', current_database()); "
        "END $$",
    ]


# Review Q-04: the scan workers parse untrusted web content, so their role gets only what the worker,
# the scheduler and alerting use: no access to sessions, and no write to accounts, projects or members.
WORKER_TABLE_GRANTS = {
    "scans": "SELECT, INSERT, UPDATE, DELETE",
    "findings": "SELECT, INSERT, UPDATE, DELETE",
    "notifications": "SELECT, INSERT, UPDATE",
    "alerted_issues": "SELECT, INSERT, UPDATE, DELETE",
    "scan_workers": "SELECT, INSERT, UPDATE, DELETE",
    "rate_limits": "SELECT, INSERT, UPDATE, DELETE",
    "websites": "SELECT",                         # plus the two scheduler columns below (review F3-01)
    "audit_events": "SELECT, INSERT",
    "projects": "SELECT",
    "project_members": "SELECT",
    "project_membership_events": "SELECT",
    "webcheck_system_roles": "SELECT",
    "internal_targets": "SELECT",
    "browser_authorizations": "SELECT",           # 0025: checked when each browser run starts; never written
    "alembic_version": "SELECT",
    "environments": "SELECT",                     # Phase 2
    "evidence": "SELECT, INSERT, DELETE",         # produced by scans; retention deletes it
    "credentials": "SELECT",                      # Phase 4: opened at run time (+ last_used_at below)
    "finding_reviews": "SELECT",                  # Phase 9: read for retest notes; never written by workers
}
WORKER_COLUMN_GRANTS = {"users": ("id", "is_active")}       # alert recipients only: no e-mail, no hash
# Review F3-01: a table-level UPDATE let a compromised worker move any website into another project or
# change its URL. Column UPDATE is enough for the scheduler and for the row locks it takes.
WORKER_COLUMN_UPDATES = {"websites": ("next_scan_at", "last_scheduled_at"), "credentials": ("last_used_at",)}


APP_ONLY_FUNCTIONS = ("webcheck_invitation_lookup(text)", "webcheck_accept_invitation(text)",
                      "webcheck_scan_metrics()")


def worker_grant_statements(role: str) -> list[str]:
    q = grant_statements(role)[0].split(" TO ")[1]          # validated, quoted role name
    out = [f"GRANT USAGE ON SCHEMA public TO {q}",
           f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {q}"]
    out += [f"GRANT {privs} ON {table} TO {q}" for table, privs in WORKER_TABLE_GRANTS.items()]
    out += [f"GRANT SELECT ({', '.join(cols)}) ON {table} TO {q}" for table, cols in WORKER_COLUMN_GRANTS.items()]
    out += [f"GRANT UPDATE ({', '.join(cols)}) ON {table} TO {q}" for table, cols in WORKER_COLUMN_UPDATES.items()]
    out += [f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {q}"]
    out += [s for s in grant_statements(role) if s.startswith(("REVOKE ALL ON FUNCTION", "GRANT EXECUTE", "DO $$",
                                                                "REVOKE CREATE ON SCHEMA public"))
            and not any(f in s for f in APP_ONLY_FUNCTIONS)]
    # FR-10: the invitation and monitoring functions are the web app's only (acceptance writes project_members,
    # which workers are denied on purpose, review Q-04)
    out += [f"REVOKE ALL ON FUNCTION {f} FROM {q}" for f in APP_ONLY_FUNCTIONS]
    return out


def apply_worker_role_grants(engine, role: str) -> None:
    """The scan workers' role: least-privilege grants, listed as a system role for row-level security."""
    with engine.begin() as c:
        if not c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}):
            raise ValueError(f"Database role {role!r} does not exist. Ask a database administrator to run: "
                             f"CREATE ROLE {role} LOGIN PASSWORD '...'")
        for stmt in worker_grant_statements(role):
            c.execute(text(stmt))
    with engine.begin() as c:
        c.execute(text("INSERT INTO webcheck_system_roles (rolname) VALUES (:r) ON CONFLICT DO NOTHING"), {"r": role})


def rls_risk(conn) -> str | None:
    """Why row-level security would not restrict the connected role, or None if it does."""
    row = conn.execute(text("""
        SELECT r.rolsuper, r.rolbypassrls,
               pg_has_role(current_user, (SELECT relowner FROM pg_class WHERE oid = 'websites'::regclass), 'MEMBER'),
               -- registered as a system role, or a member of one (could SET ROLE to it: review of P1)
               EXISTS (SELECT 1 FROM webcheck_system_roles s JOIN pg_roles g ON g.rolname = s.rolname
                       WHERE pg_has_role(current_user, g.oid, 'MEMBER')),
               -- a member of a superuser or BYPASSRLS role could SET ROLE to it (final review)
               EXISTS (SELECT 1 FROM pg_roles g WHERE (g.rolsuper OR g.rolbypassrls) AND g.rolname <> current_user
                       AND pg_has_role(current_user, g.oid, 'MEMBER')),
               -- may add itself to the system roles, even through a column grant (review F3-02)
               has_any_column_privilege(current_user, 'webcheck_system_roles', 'INSERT')
                 OR has_any_column_privilege(current_user, 'webcheck_system_roles', 'UPDATE'),
               -- every protective trigger is skipped unless this is "origin" (review F3-03)
               current_setting('session_replication_role')
        FROM pg_roles r WHERE r.rolname = current_user
    """)).first()
    if row is None:
        return "the connected role is unknown"
    superuser, bypass, owner, system, privileged_member, can_add_system, replication_role = row
    if replication_role != "origin":
        return (f"session_replication_role is {replication_role!r} for this role, which switches off the audit, "
                "membership-history and created_by triggers")
    if privileged_member:
        return "the web application's role is a member of a superuser or BYPASSRLS role (it could SET ROLE to it)"
    if can_add_system:
        return "the web application's role may write webcheck_system_roles (it could make itself a system role)"
    if superuser:
        return "the web application connects as a superuser"
    if bypass:
        return "the web application's role has BYPASSRLS"
    if owner:
        return "the web application connects as the tables' owner (the migration role), or a member of it"
    if system:
        return "the web application's role is registered as a system (worker) role"
    return None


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
               -- any column: has_table_privilege ignores column grants (review F3-02)
               has_any_column_privilege(current_user, 'audit_events', 'UPDATE'),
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
