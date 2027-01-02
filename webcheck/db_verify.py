"""``python -m webcheck verify-db``: is this database complete and still protected?

Run it after a restore (docs/OPERATIONS.md), after a migration, or any time. It reads only: it never
changes the database. Each check prints PASS or FAIL; the exit status is 1 if any check failed.

It checks what a restore can silently lose: the schema revision, row-level security and its
policies, the append-only and server-field triggers, the SECURITY DEFINER functions, the roles the
grants refer to (roles live outside pg_dump), and that the application role does not bypass RLS.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from sqlalchemy import text

RLS_TABLES = ("projects", "project_members", "websites", "scans", "findings", "notifications",
              "alerted_issues", "internal_targets", "project_membership_events", "environments", "evidence",
              "credentials", "finding_reviews", "project_invitations", "browser_authorizations")
PINNED_FUNCTIONS = ("audit_events_append_only", "audit_events_server_fields", "project_membership_events_append_only",
                    "project_membership_record", "webcheck_uid", "webcheck_is_system", "webcheck_is_platform_admin",
                    "webcheck_member_projects", "webcheck_project_is_empty", "webcheck_scan_counts",
                    "webcheck_project_claimable", "projects_created_by", "webcheck_invitation_lookup",
                    "webcheck_accept_invitation", "webcheck_scan_metrics")
SAFE_PATH = "search_path=pg_catalog, public, pg_temp"
DEFINER_FUNCTIONS = ("webcheck_member_projects", "webcheck_project_is_empty", "webcheck_scan_counts",
                     "webcheck_project_claimable",
                     "project_membership_record", "webcheck_invitation_lookup", "webcheck_accept_invitation",
                     "webcheck_scan_metrics")
# Review Q-03: what the protections must look like, not only that they exist. Regenerate from a freshly
# migrated database with `python -m webcheck verify-db --print-fingerprints` whenever a migration changes a
# policy or one of these functions (tests/test_review_p1.py checks a fresh database matches).
FUNCTION_SHA256 = {                               # sha256(prosrc)[:16]: the stored body, the same on any version
    "audit_events_append_only": "2ca208d02a3e9bf8",
    "audit_events_server_fields": "b1a9a419f6e208d8",
    "project_membership_events_append_only": "8a40cb6116d3c1d0",
    "project_membership_record": "6f6ecc1276fc35f5",
    "projects_created_by": "b9836f2024de0653",
    "webcheck_is_platform_admin": "cf5ea8a04ab23ce2",
    "webcheck_is_system": "11b27c3b4be10b77",
    "webcheck_member_projects": "fd040496cb99f0e3",
    "webcheck_project_claimable": "d4e09cc4544d9b32",
    "webcheck_project_is_empty": "fa08e800fd068327",
    "webcheck_scan_counts": "6191686d51e03e47",
    "webcheck_uid": "f32fec1377de1d08",
    "webcheck_invitation_lookup": "95a89ff8da627cc9",      # 0024 (production readiness)
    "webcheck_accept_invitation": "7b1642831598adbd",
    "webcheck_scan_metrics": "13ea9af15487a42d",
}
POLICIES = {                                      # (table, name, command); all permissive
    ("alerted_issues", "alerted_issues_member", "ALL"), ("findings", "findings_of_visible_scans", "ALL"),
    ("internal_targets", "internal_targets_member_or_platform_admin", "ALL"), ("notifications", "notifications_own", "ALL"),
    ("browser_authorizations", "browser_authorizations_member_or_platform_admin", "ALL"),       # 0025
    ("project_members", "project_members_add", "INSERT"), ("project_members", "project_members_change", "UPDATE"),
    ("project_members", "project_members_platform_admin_lock", "UPDATE"), ("project_members", "project_members_read", "SELECT"),
    ("project_members", "project_members_remove", "DELETE"),
    ("project_membership_events", "project_membership_events_insert", "INSERT"),
    ("project_membership_events", "project_membership_events_read", "SELECT"),
    ("projects", "projects_create", "INSERT"), ("projects", "projects_platform_admin_read", "SELECT"),
    ("projects", "projects_read_write", "ALL"), ("scans", "scans_visible", "ALL"), ("websites", "websites_member", "ALL"),
    ("environments", "environments_member", "ALL"), ("evidence", "evidence_of_visible_scans", "ALL"),
    ("credentials", "credentials_member", "ALL"), ("finding_reviews", "finding_reviews_member", "ALL"),
    ("project_invitations", "project_invitations_member", "ALL"),
}
TRIGGER_DEFS = {                                  # (table, trigger) -> (function, tgtype); every one enabled "O"
    ("audit_events", "audit_events_no_truncate"): ("audit_events_append_only", 34),
    ("audit_events", "audit_events_no_update_delete"): ("audit_events_append_only", 27),
    ("audit_events", "audit_events_server_fields"): ("audit_events_server_fields", 7),
    ("project_members", "project_members_history"): ("project_membership_record", 29),
    ("project_membership_events", "project_membership_events_no_truncate"): ("project_membership_events_append_only", 34),
    ("project_membership_events", "project_membership_events_no_update_delete"): ("project_membership_events_append_only", 27),
    ("projects", "projects_created_by"): ("projects_created_by", 23),
}
# Policy expressions are printed by the server, and the printing can differ between major versions: the hash
# is checked on the version WebCheck is tested on, and reported (not passed) on others.
POLICY_EXPR_SHA256 = {16: "a3862724e405354b"}   # 0025 added browser_authorizations_member_or_platform_admin

COUNTED = ("users", "projects", "project_members", "websites", "scans", "findings", "audit_events",
           "project_membership_events", "internal_targets", "environments", "evidence", "credentials",
           "finding_reviews", "project_invitations", "password_resets", "mfa_recovery_codes", "oidc_identities",
           "browser_authorizations")


# Review F3-02: has_table_privilege ignores column-level grants; a column INSERT on webcheck_system_roles was
# enough for the app role to make itself a system role. Column-capable privileges are checked on any column.
_PRIV = ("SELECT CASE WHEN :p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') "
         "THEN has_any_column_privilege(:r, :t, :p) ELSE has_table_privilege(:r, :t, :p) END")


@dataclass
class Check:
    name: str
    ok: bool | None                               # None: could not be verified here (WARN, not PASS)
    detail: str = ""


def fingerprints(conn) -> dict:
    fns = {n: hashlib.sha256(src.encode()).hexdigest()[:16] for n, src in conn.execute(text(
        "SELECT proname, prosrc FROM pg_proc WHERE pronamespace = 'public'::regnamespace"))}
    pol = conn.execute(text("SELECT tablename, policyname, cmd, permissive, coalesce(qual, ''), "
                            "coalesce(with_check, '') FROM pg_policies WHERE schemaname = 'public' "
                            "ORDER BY 1, 2")).all()
    return {"functions": fns,
            "policies": {(t, n, cmd) for t, n, cmd, perm, _, _ in pol if perm == "PERMISSIVE"},
            "restrictive": [(t, n) for t, n, _, perm, _, _ in pol if perm != "PERMISSIVE"],
            "expr_sha256": hashlib.sha256("\n".join("|".join(r) for r in pol).encode()).hexdigest()[:16],
            "major": int(conn.scalar(text("SHOW server_version_num"))) // 10000}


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

    fp = fingerprints(conn)
    changed = sorted(f for f, h in FUNCTION_SHA256.items() if fp["functions"].get(f) != h)
    checks.append(Check("protected function bodies are unmodified", not changed,
                        "changed or missing: " + ", ".join(changed) if changed else f"{len(FUNCTION_SHA256)} functions"))
    extra, missing_p = sorted(fp["policies"] - POLICIES), sorted(POLICIES - fp["policies"])
    checks.append(Check("the policy set is exactly the expected one", not extra and not missing_p,
                        "; ".join(filter(None, ["unexpected: " + ", ".join(f"{t}.{n}" for t, n, _ in extra) if extra else "",
                                                "missing: " + ", ".join(f"{t}.{n}" for t, n, _ in missing_p) if missing_p else ""]))
                        or f"{len(POLICIES)} policies"))
    expected_expr = POLICY_EXPR_SHA256.get(fp["major"])
    if expected_expr is None:
        checks.append(Check("policy expressions are unmodified", None,
                            f"not fingerprinted for PostgreSQL {fp['major']}: compare pg_policies with a fresh database"))
    else:
        checks.append(Check("policy expressions are unmodified", fp["expr_sha256"] == expected_expr,
                            "" if fp["expr_sha256"] == expected_expr else "a USING or WITH CHECK expression differs"))

    # Re-review of Q-03: the exact trigger set, each with its function, type (timing, events, row or
    # statement) and enabled state "O" (a REPLICA or ALWAYS trigger, an extra trigger, or one re-pointed
    # at another function all switch the protections off while keeping the name).
    # Final re-check: also no WHEN condition, no UPDATE OF column list, no arguments, and the function in
    # public (where its body is fingerprinted above); catalog fields, the same on every PostgreSQL version.
    found = {(t, n): (f, int(ty), e, fns == "public" and not has_when and not cols and nargs == 0 and plain)
             for t, n, f, ty, e, fns, has_when, cols, nargs, plain in conn.execute(text(
        "SELECT c.relname, g.tgname, p.proname, g.tgtype, g.tgenabled, p.pronamespace::regnamespace::text, "
        "g.tgqual IS NOT NULL, cardinality(g.tgattr::int2[]) > 0, g.tgnargs, "
        "g.tgconstraint = 0 AND NOT g.tgdeferrable FROM pg_trigger g "
        "JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_proc p ON p.oid = g.tgfoid "
        "WHERE NOT g.tgisinternal AND c.relnamespace = 'public'::regnamespace")).all()}
    bad = []
    for key, (fn, tgtype) in TRIGGER_DEFS.items():
        got = found.get(key)
        if got is None:
            bad.append(f"{key[0]}.{key[1]} missing")
        elif got != (fn, tgtype, "O", True):
            bad.append(f"{key[0]}.{key[1]} changed (function {got[0]}, type {got[1]}, enabled {got[2]!r}"
                       + ("" if got[3] else "; a WHEN condition, a column list, arguments or a function "
                          "outside public") + ")")
    bad += [f"{t}.{n} unexpected" for t, n in sorted(set(found) - set(TRIGGER_DEFS))]
    checks.append(Check("append-only and server-field triggers exactly as created, and enabled", not bad,
                        "; ".join(bad) if bad else f"{len(TRIGGER_DEFS)} triggers"))

    # Final review: other ways to bypass triggers and policies while all of the above still match.
    rules = [f"{t}.{r}" for t, r in conn.execute(text(
        "SELECT c.relname, r.rulename FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class "
        "WHERE c.relnamespace = 'public'::regnamespace AND r.rulename <> '_RETURN' ORDER BY 1, 2"))]
    checks.append(Check("no rewrite rules on WebCheck tables", not rules,
                        "rules (they can silently drop or redirect writes): " + ", ".join(rules) if rules else ""))
    children = [f"{c} inherits {p}" for c, p in conn.execute(text(
        "SELECT i.inhrelid::regclass::text, i.inhparent::regclass::text FROM pg_inherits i "
        "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relnamespace = 'public'::regnamespace ORDER BY 1"))]
    checks.append(Check("no tables inherit from WebCheck tables", not children,
                        "child tables (their rows show in the parent without its triggers): " + ", ".join(children)
                        if children else ""))
    foreign = [n for (n,) in conn.execute(text(
        "SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') "
        "AND c.relowner <> (SELECT relowner FROM pg_class WHERE oid = 'audit_events'::regclass) "
        "UNION ALL SELECT p.proname || '()' FROM pg_proc p WHERE p.proname = ANY(:f) "
        "AND p.pronamespace = 'public'::regnamespace "
        "AND p.proowner <> (SELECT relowner FROM pg_class WHERE oid = 'audit_events'::regclass) ORDER BY 1"),
        {"f": list(FUNCTION_SHA256)})]
    # Final review Q-14: a schema searched before public (named after a role, or set in a database or role
    # setting) could shadow WebCheck's tables with views that bypass RLS. WebCheck pins its connections'
    # search_path; anything else connecting must not be misled either.
    schemas = [n for (n,) in conn.execute(text(
        "SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('public', 'information_schema') "
        "AND nspname NOT LIKE 'pg\\_%' ORDER BY 1"))]
    checks.append(Check("no schemas besides public", not schemas,
                        "extra schemas (they can shadow WebCheck's tables): " + ", ".join(schemas) if schemas else ""))
    # Any preset setting, not only search_path: e.g. a default webcheck.user_id or webcheck.platform_admin
    # for a WebCheck role would make its background transactions act for that user (final review, Info).
    settings = [f"{r}: {', '.join(cfg)}" for r, cfg in conn.execute(text(
        "SELECT CASE WHEN s.setrole = 0 THEN 'all roles' ELSE pg_get_userbyid(s.setrole) END, s.setconfig "
        "FROM pg_db_role_setting s "
        "WHERE s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()) "
        "   OR (s.setdatabase = 0 AND s.setrole = 0) "                      # ALTER ROLE ALL SET (review F3-03)
        "   OR (s.setdatabase = 0 AND s.setrole IN (SELECT oid FROM pg_roles WHERE rolname = ANY(:roles)))"),
        {"roles": [r for r in (app_role, worker_role) if r] + [conn.scalar(text("SELECT current_user"))]})]
    checks.append(Check("no database or role settings are preset for WebCheck", not settings,
                        "; ".join(settings) + " (search_path or webcheck.* defaults can mislead connections)"
                        if settings else ""))
    srr = conn.scalar(text("SELECT current_setting('session_replication_role')"))
    checks.append(Check("triggers fire normally (session_replication_role = origin)", srr == "origin",
                        "" if srr == "origin" else f"it is {srr!r}: the audit, history and created_by triggers are off"))
    checks.append(Check("every WebCheck table and protected function belongs to the owner role", not foreign,
                        "owned by another role: " + ", ".join(foreign) if foreign else ""))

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
        # review Q-04: the workers parse untrusted content; they must not reach sessions or change accounts
        too_much = [f"{t} {p}" for t, p in (("user_sessions", "SELECT"), ("user_sessions", "INSERT"),
                                             ("users", "UPDATE"), ("users", "INSERT"), ("projects", "UPDATE"),
                                             ("project_members", "UPDATE"), ("project_members", "INSERT"),
                                             ("internal_targets", "UPDATE"), ("audit_events", "DELETE"))
                    if conn.scalar(text(_PRIV), {"r": worker_role, "t": t, "p": p})]
        other_cols = conn.scalar(text(
            "SELECT coalesce(bool_or(has_column_privilege(:r, 'websites', attname::text, 'UPDATE')), false) "
            "FROM pg_attribute WHERE attrelid = 'websites'::regclass AND attnum > 0 AND NOT attisdropped "
            "AND attname NOT IN ('next_scan_at', 'last_scheduled_at')"), {"r": worker_role})
        if other_cols:                                        # review F3-01
            too_much.append("websites UPDATE beyond next_scan_at/last_scheduled_at")
        hash_readable = conn.scalar(text("SELECT has_column_privilege(:r, 'users', 'password_hash', 'SELECT')"),
                                    {"r": worker_role})
        if hash_readable:
            too_much.append("users.password_hash SELECT")
        checks.append(Check(f"worker role {worker_role} has least-privilege grants", not too_much,
                            ", ".join(too_much) + " (re-run: python -m webcheck grant-worker-role " + worker_role + ")"
                            if too_much else ""))
    if app_role:
        r = conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r"),
                         {"r": app_role}).first()
        if r is None:
            checks.append(Check(f"application role {app_role} exists", False, "create it, then grant-app-role"))
        else:
            owner = conn.scalar(text("SELECT pg_has_role(:r, relowner, 'MEMBER') FROM pg_class "
                                     "WHERE oid = 'audit_events'::regclass"), {"r": app_role})   # MEMBER: also NOINHERIT
            sys_member = conn.scalar(text("SELECT EXISTS (SELECT 1 FROM webcheck_system_roles s JOIN pg_roles g "
                                          "ON g.rolname = s.rolname WHERE pg_has_role(:r, g.oid, 'MEMBER'))"),
                                     {"r": app_role})
            privileged = conn.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_roles g WHERE (g.rolsuper OR g.rolbypassrls) "
                                          "AND g.rolname <> :r AND pg_has_role(:r, g.oid, 'MEMBER'))"), {"r": app_role})
            problems = [p for p, v in (("superuser", r[0]), ("BYPASSRLS", r[1]), ("owner of the tables", owner),
                                       ("registered as (or a member of) a system role", sys_member),
                                       ("a member of a superuser or BYPASSRLS role", privileged)) if v]
            checks.append(Check(f"application role {app_role} is subject to row-level security", not problems,
                                ", ".join(problems)))
            ins = conn.scalar(text("SELECT has_table_privilege(:r, 'audit_events', 'INSERT') AND "
                                   "NOT has_any_column_privilege(:r, 'audit_events', 'UPDATE') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'DELETE') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'TRUNCATE') AND "
                                   "NOT has_table_privilege(:r, 'audit_events', 'TRIGGER')"), {"r": app_role})
            checks.append(Check(f"application role {app_role} may only add and read audit events", bool(ins),
                                "" if ins else "re-run: python -m webcheck grant-app-role " + app_role))
            writable = [f"{t} {p}" for t in ("project_membership_events", "webcheck_system_roles")
                        for p in ("INSERT", "UPDATE", "DELETE", "TRUNCATE")
                        if conn.scalar(text(_PRIV), {"r": app_role, "t": t, "p": p})]
            checks.append(Check(f"application role {app_role} cannot change membership history or system roles",
                                not writable, ", ".join(writable)))
            temp = conn.scalar(text("SELECT has_database_privilege(:r, current_database(), 'TEMPORARY')"),
                               {"r": app_role})
            checks.append(Check(f"application role {app_role} cannot create temporary tables", not temp,
                                "re-run: python -m webcheck grant-app-role " + app_role if temp else ""))

    # the complete privilege policy, the same one both start-up checks enforce (webcheck/db_policy.py)
    from webcheck.db_policy import privilege_problems
    for kind, r in (("app", app_role), ("worker", worker_role)):
        if r:
            found = privilege_problems(conn, kind, r)
            checks.append(Check(f"{kind} role {r} meets the complete privilege policy (memberships included)",
                                not found, "; ".join(found)))

    counts = {t: conn.scalar(text(f"SELECT count(*) FROM {t}")) for t in COUNTED}
    return checks, counts


def main(url: str, app_role: str | None, worker_role: str | None, print_fingerprints: bool = False) -> int:
    from webcheck.db import Database
    db = Database(url, pool_size=1)
    try:
        with db.engine.connect() as conn:
            if print_fingerprints:
                fp = fingerprints(conn)
                print("FUNCTION_SHA256 =", {f: fp["functions"].get(f) for f in sorted(FUNCTION_SHA256)})
                print("POLICIES =", sorted(fp["policies"]))
                print(f"POLICY_EXPR_SHA256 = {{{fp['major']}: {fp['expr_sha256']!r}}}")
                return 0
            checks, counts = verify(conn, app_role=app_role, worker_role=worker_role)
    finally:
        db.dispose()
    for c in checks:
        label = "PASS" if c.ok else ("WARN" if c.ok is None else "FAIL")
        print(f"{label}  {c.name}" + (f": {c.detail}" if c.detail else ""))
    print("rows: " + ", ".join(f"{t}={n}" for t, n in counts.items()))
    return 0 if all(c.ok is not False for c in checks) else 1
