"""``python -m webcheck verify-db``: is this database complete and still protected?

Run it after a restore (docs/OPERATIONS.md), after a migration, or any time. It reads only: it never
changes the database. Each check prints PASS or FAIL; the exit status is 1 if any check failed.

It checks what a restore can silently lose: the schema revision, row-level security and its
policies, the append-only and server-field triggers, the SECURITY DEFINER functions, the roles the
grants refer to (roles live outside pg_dump), and that the application role does not bypass RLS.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import text

RLS_TABLES = ("projects", "project_members", "websites", "scans", "findings", "notifications",
              "alerted_issues", "internal_targets", "project_membership_events")
TRIGGERS = {
    "audit_events": ("audit_events_no_update_delete", "audit_events_no_truncate", "audit_events_server_fields"),
    "project_members": ("project_members_history",),
    "projects": ("projects_created_by",),
    "project_membership_events": ("project_membership_events_no_update_delete",
                                  "project_membership_events_no_truncate"),
}
PINNED_FUNCTIONS = ("audit_events_append_only", "audit_events_server_fields", "project_membership_events_append_only",
                    "project_membership_record", "webcheck_uid", "webcheck_is_system", "webcheck_is_platform_admin",
                    "webcheck_member_projects", "webcheck_project_is_empty", "webcheck_scan_counts",
                    "webcheck_project_claimable", "projects_created_by")
SAFE_PATH = "search_path=pg_catalog, public, pg_temp"
DEFINER_FUNCTIONS = ("webcheck_member_projects", "webcheck_project_is_empty", "webcheck_scan_counts",
                     "webcheck_project_claimable",
                     "project_membership_record")
COUNTED = ("users", "projects", "project_members", "websites", "scans", "findings", "audit_events",
           "project_membership_events", "internal_targets")


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


def _head() -> str:
    from alembic.script import ScriptDirectory

    from webcheck.db import alembic_config
    return ScriptDirectory.from_config(alembic_config("postgresql://unused/unused")).get_current_head()


def verify(conn, *, app_role: str | None = None, worker_role: str | None = None) -> tuple[list[Check], dict]:
    checks: list[Check] = []
    rev = conn.scalar(text("SELECT version_num FROM alembic_version"))
    head = _head()
    checks.append(Check("schema revision is the latest", rev == head, f"database {rev}, code {head}"))

    rows = dict(conn.execute(text("SELECT relname, relrowsecurity FROM pg_class "
                                  "WHERE relkind = 'r' AND relname = ANY(:t)"), {"t": list(RLS_TABLES)}).all())
    policies = dict(conn.execute(text("SELECT tablename, count(*) FROM pg_policies WHERE tablename = ANY(:t) "
                                      "GROUP BY tablename"), {"t": list(RLS_TABLES)}).all())
    off = [t for t in RLS_TABLES if not rows.get(t)]
    bare = [t for t in RLS_TABLES if not policies.get(t)]
    checks.append(Check("row-level security enabled on every project table", not off,
                        "missing: " + ", ".join(off) if off else f"{len(RLS_TABLES)} tables"))
    checks.append(Check("every project table has its policies", not bare,
                        "none on: " + ", ".join(bare) if bare else f"{sum(policies.values())} policies"))

    found = {(t, n): e for t, n, e in conn.execute(text(
        "SELECT c.relname, g.tgname, g.tgenabled FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid "
        "WHERE NOT g.tgisinternal")).all()}
    bad = [f"{t}.{n}" + ("" if (t, n) in found else " (missing)") for t, names in TRIGGERS.items()
           for n in names if found.get((t, n), "D") == "D"]
    checks.append(Check("append-only and server-field triggers present and enabled", not bad,
                        ", ".join(bad) if bad else f"{sum(len(v) for v in TRIGGERS.values())} triggers"))

    definers = {n for (n,) in conn.execute(text(
        "SELECT proname FROM pg_proc WHERE prosecdef AND proname = ANY(:f)"), {"f": list(DEFINER_FUNCTIONS)})}
    missing = sorted(set(DEFINER_FUNCTIONS) - definers)
    checks.append(Check("SECURITY DEFINER functions present", not missing,
                        "missing: " + ", ".join(missing) if missing else f"{len(definers)} functions"))

    configs = dict(conn.execute(text("SELECT proname, proconfig FROM pg_proc WHERE proname = ANY(:f)"),
                                {"f": list(PINNED_FUNCTIONS)}).all())
    unpinned = [f for f in PINNED_FUNCTIONS if SAFE_PATH not in (configs.get(f) or [])]
    checks.append(Check("every trigger and definer function pins its search_path (temporary schema last)",
                        not unpinned, "not pinned: " + ", ".join(unpinned) if unpinned
                        else f"{len(PINNED_FUNCTIONS)} functions"))

    system = [r for (r,) in conn.execute(text("SELECT rolname FROM webcheck_system_roles"))]
    existing = {r for (r,) in conn.execute(text("SELECT rolname FROM pg_roles"))}
    gone = [r for r in system if r not in existing]
    checks.append(Check("system (worker) roles exist on this server", not gone,
                        "missing roles: " + ", ".join(gone) + " (restore roles first: see docs/OPERATIONS.md)"
                        if gone else ", ".join(system) or "none registered"))

    if worker_role:
        checks.append(Check(f"worker role {worker_role} is registered as a system role", worker_role in system,
                            "run: python -m webcheck grant-worker-role " + worker_role
                            if worker_role not in system else ""))
    if app_role:
        r = conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r"),
                         {"r": app_role}).first()
        if r is None:
            checks.append(Check(f"application role {app_role} exists", False, "create it, then grant-app-role"))
        else:
            owner = conn.scalar(text("SELECT pg_has_role(:r, relowner, 'MEMBER') FROM pg_class "
                                     "WHERE oid = 'audit_events'::regclass"), {"r": app_role})   # MEMBER: also NOINHERIT
            problems = [p for p, v in (("superuser", r[0]), ("BYPASSRLS", r[1]), ("owner of the tables", owner),
                                       ("registered as a system role", app_role in system)) if v]
            checks.append(Check(f"application role {app_role} is subject to row-level security", not problems,
                                ", ".join(problems)))
            ins = conn.scalar(text("SELECT has_table_privilege(:r, 'audit_events', 'INSERT') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'UPDATE') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'DELETE') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'TRUNCATE') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'TRIGGER')"), {"r": app_role})
            checks.append(Check(f"application role {app_role} may only add and read audit events", bool(ins),
                                "" if ins else "re-run: python -m webcheck grant-app-role " + app_role))
            writable = [f"{t} {p}" for t in ("project_membership_events", "webcheck_system_roles")
                        for p in ("INSERT", "UPDATE", "DELETE", "TRUNCATE")
                        if conn.scalar(text("SELECT has_table_privilege(:r, :t, :p)"), {"r": app_role, "t": t, "p": p})]
            checks.append(Check(f"application role {app_role} cannot change membership history or system roles",
                                not writable, ", ".join(writable)))
            temp = conn.scalar(text("SELECT has_database_privilege(:r, current_database(), 'TEMPORARY')"),
                               {"r": app_role})
            checks.append(Check(f"application role {app_role} cannot create temporary tables", not temp,
                                "re-run: python -m webcheck grant-app-role " + app_role if temp else ""))

    counts = {t: conn.scalar(text(f"SELECT count(*) FROM {t}")) for t in COUNTED}
    return checks, counts


def main(url: str, app_role: str | None, worker_role: str | None) -> int:
    from webcheck.db import Database
    db = Database(url, pool_size=1)
    try:
        with db.engine.connect() as conn:
            checks, counts = verify(conn, app_role=app_role, worker_role=worker_role)
    finally:
        db.dispose()
    for c in checks:
        print(f"{'PASS' if c.ok else 'FAIL'}  {c.name}" + (f": {c.detail}" if c.detail else ""))
    print("rows: " + ", ".join(f"{t}={n}" for t, n in counts.items()))
    return 0 if all(c.ok for c in checks) else 1
