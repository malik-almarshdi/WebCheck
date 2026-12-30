"""The complete database privilege policy for WebCheck's web-app and worker roles.

One definition, enforced in three places: the web app's start-up (webcheck/app.py), the worker's
start-up (webcheck/worker.py) and ``python -m webcheck verify-db``. Production refuses to start
when ``privilege_problems`` returns anything; development warns.

The policy covers the role itself **and every role it is a member of, directly or indirectly**
(``pg_has_role(..., 'MEMBER')`` follows the whole membership graph and includes NOINHERIT
memberships, whose privileges a role can still use with SET ROLE):

* no superuser, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION attribute anywhere in that set;
* no membership in the owner of WebCheck's tables, or in a powerful predefined role;
* no table or column privilege beyond the role's allow-list below (column grants included);
* no TEMPORARY or CREATE on the database, no CREATE on schema public;
* the protective triggers on (``session_replication_role = origin``);
* the web app is not (and is not a member of) a system role; the worker is registered as one.
"""
from __future__ import annotations

from sqlalchemy import text

PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")
POWERFUL_PREDEFINED = ("pg_read_all_data", "pg_write_all_data", "pg_execute_server_program",
                       "pg_read_server_files", "pg_write_server_files", "pg_signal_backend",
                       "pg_create_subscription", "pg_use_reserved_connections",
                       # read other sessions' queries and server settings (final verification, Info)
                       "pg_monitor", "pg_read_all_settings", "pg_read_all_stats")

_APP_DEFAULT = {"SELECT", "INSERT", "UPDATE", "DELETE"}
APP_TABLES = {                                   # table -> allowed privileges (others: _APP_DEFAULT)
    "audit_events": {"SELECT", "INSERT"},
    "alembic_version": {"SELECT"},
    "project_membership_events": {"SELECT"},
    "webcheck_system_roles": {"SELECT"},
    "evidence": {"SELECT"},                        # Phase 2: produced by the workers, read by the web app
}


def _worker_allowed():
    from webcheck.db_roles import WORKER_COLUMN_GRANTS, WORKER_COLUMN_UPDATES, WORKER_TABLE_GRANTS
    tables = {t: {p.strip() for p in privs.split(",")} for t, privs in WORKER_TABLE_GRANTS.items()}
    columns = {}                                  # (table, privilege) -> allowed columns
    for t, cols in WORKER_COLUMN_GRANTS.items():
        columns[(t, "SELECT")] = set(cols)
    for t, cols in WORKER_COLUMN_UPDATES.items():
        columns[(t, "UPDATE")] = set(cols)
    return tables, columns


def _allowed(kind: str, table: str) -> tuple[set, dict]:
    if kind == "app":
        return APP_TABLES.get(table, _APP_DEFAULT), {}
    tables, columns = _worker_allowed()
    return tables.get(table, set()), {p: cols for (t, p), cols in columns.items() if t == table}


def privilege_problems(conn, kind: str, role: str | None = None) -> list[str]:
    """Every way ``role`` (default: the connected role) breaks the policy for ``kind`` ("app" or "worker")."""
    assert kind in ("app", "worker")
    role = role or conn.scalar(text("SELECT current_user"))
    label = "the web app's role" if kind == "app" else "the worker's role"
    problems: list[str] = []

    # the role and everything it is a member of, directly or indirectly (NOINHERIT included)
    rows = conn.execute(text("""
        SELECT g.rolname, g.rolsuper, g.rolbypassrls, g.rolcreaterole, g.rolcreatedb, g.rolreplication
        FROM pg_roles g WHERE pg_has_role(:r, g.oid, 'MEMBER') ORDER BY g.rolname = :r DESC, g.rolname
    """), {"r": role}).all()
    if not rows:
        return [f"{label} {role!r} does not exist"]
    closure = [r[0] for r in rows]
    for name, sup, bypass, createrole, createdb, repl in rows:
        attrs = [a for a, v in (("SUPERUSER", sup), ("BYPASSRLS", bypass), ("CREATEROLE", createrole),
                                ("CREATEDB", createdb), ("REPLICATION", repl)) if v]
        if attrs:
            where = "has" if name == role else f"is a member of {name!r}, which has"
            problems.append(f"{label} {where} {', '.join(attrs)}")
    owner = conn.scalar(text("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'audit_events'::regclass"))
    if owner in closure:
        problems.append(f"{label} is (or is a member of) the owner of WebCheck's tables ({owner!r})")
    for name in closure:
        if name in POWERFUL_PREDEFINED:
            problems.append(f"{label} is a member of the predefined role {name!r}")
    system = {n for (n,) in conn.execute(text("SELECT rolname FROM webcheck_system_roles"))}
    if kind == "app" and system & set(closure):
        problems.append(f"{label} is (or is a member of) a system role: {', '.join(sorted(system & set(closure)))}")
    if kind == "worker" and role not in system:
        problems.append(f"{label} is not registered as a system role (python -m webcheck grant-worker-role)")

    # table and column privileges, for the role and every role it can SET ROLE to: one set-based query
    held = conn.execute(text("""
        SELECT m.rolname, c.relname, p.priv
        FROM (SELECT rolname FROM pg_roles WHERE pg_has_role(:r, oid, 'MEMBER')) m
        CROSS JOIN (SELECT oid, relname FROM pg_class WHERE relnamespace = 'public'::regnamespace
                    AND relkind IN ('r', 'p', 'v', 'm')) c
        CROSS JOIN unnest(CAST(:privs AS text[])) AS p(priv)
        WHERE CASE WHEN p.priv = ANY(CAST(:colprivs AS text[])) THEN has_any_column_privilege(m.rolname, c.oid, p.priv)
                   ELSE has_table_privilege(m.rolname, c.oid, p.priv) END
        ORDER BY 1, 2, 3
    """), {"r": role, "privs": list(PRIVILEGES), "colprivs": list(COLUMN_PRIVILEGES)}).all()
    for member, table, priv in held:
        allowed, column_allowed = _allowed(kind, table)
        if priv in allowed:
            continue
        who = "" if member == role else f" (through {member!r})"
        if priv in column_allowed:
            extra = [c for (c,) in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('public.' || :t) "
                "AND attnum > 0 AND NOT attisdropped "
                "AND has_column_privilege(:m, attrelid, attnum, :p) ORDER BY attnum"),
                {"t": table, "m": member, "p": priv}) if c not in column_allowed[priv]]
            if extra:
                problems.append(f"{label}{who} has {priv} on {table} columns {', '.join(extra)}")
            continue
        problems.append(f"{label}{who} has {priv} on {table}")
    for member, temp, create_db, create_schema in conn.execute(text(
            "SELECT rolname, has_database_privilege(oid, current_database(), 'TEMPORARY'), "
            "has_database_privilege(oid, current_database(), 'CREATE'), has_schema_privilege(oid, 'public', 'CREATE') "
            "FROM pg_roles WHERE pg_has_role(:r, oid, 'MEMBER') ORDER BY 1"), {"r": role}):
        if member == owner:
            continue                                       # already reported as owner membership
        who = "" if member == role else f" (through {member!r})"
        for name, has in (("TEMPORARY on the database", temp), ("CREATE on the database", create_db),
                          ("CREATE on schema public", create_schema)):
            if has:
                problems.append(f"{label}{who} has {name}")

    # N-4: any applicable setting that is not "origin" (role, database or cluster-wide; precedence aside),
    # and the connection's own value when checking the connected role
    bad = [v for (v,) in conn.execute(text(
        "SELECT split_part(c, '=', 2) FROM pg_db_role_setting s, unnest(s.setconfig) c "
        "WHERE c LIKE 'session\\_replication\\_role=%' "
        "AND s.setrole IN (0, (SELECT oid FROM pg_roles WHERE rolname = :r)) "
        "AND s.setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))"), {"r": role})
        if v != "origin"]
    if role == conn.scalar(text("SELECT current_user")):
        current = conn.scalar(text("SELECT current_setting('session_replication_role')"))
        if current != "origin":
            bad.append(current)
    if bad:
        problems.append(f"session_replication_role is {sorted(set(bad))[0]!r} for {label}: the audit, "
                        "membership-history and created_by triggers would not fire")

    # N-1: default privileges for future tables (ALTER DEFAULT PRIVILEGES) aimed at the role, its memberships
    # or PUBLIC: the next migration's tables would carry them. WebCheck's grant steps never create any.
    defaults = [f"{grantee or 'PUBLIC'} by {grantor}" for grantor, grantee in conn.execute(text(
        "SELECT DISTINCT pg_get_userbyid(d.defaclrole), CASE WHEN a.grantee = 0 THEN NULL "
        "ELSE pg_get_userbyid(a.grantee) END FROM pg_default_acl d, aclexplode(d.defaclacl) a "
        "WHERE (a.grantee = 0 OR pg_has_role(:r, a.grantee, 'MEMBER')) "
        "AND a.grantee <> d.defaclrole ORDER BY 1, 2"), {"r": role})]
    if defaults:
        problems.append(f"default privileges for future objects apply to {label} ({', '.join(defaults)}); "
                        "remove them with ALTER DEFAULT PRIVILEGES ... REVOKE")

    # N-2: rights on any schema other than public and the system schemas
    schemas = [f"{n} ({', '.join(p for p, v in (('USAGE', u), ('CREATE', c)) if v)})"
               for n, u, c in conn.execute(text(
        "SELECT n.nspname, bool_or(has_schema_privilege(m.oid, n.oid, 'USAGE')), "
        "bool_or(has_schema_privilege(m.oid, n.oid, 'CREATE')) "
        "FROM pg_namespace n, (SELECT oid FROM pg_roles WHERE pg_has_role(:r, oid, 'MEMBER')) m "
        "WHERE n.nspname NOT IN ('public', 'information_schema') AND n.nspname NOT LIKE 'pg\\_%' "
        "GROUP BY n.nspname ORDER BY 1"), {"r": role}) if u or c]
    if schemas:
        problems.append(f"{label} has rights on schemas besides public: {', '.join(schemas)}")
    return problems
