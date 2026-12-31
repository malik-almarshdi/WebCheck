"""Final hardening of PR #4: both start-up checks enforce the complete privilege policy
(webcheck/db_policy.py), including inherited and indirect role memberships.

Each unsafe configuration is applied, checked, and reverted. For every one, the policy itself must
flag it, and the real start-up path must refuse: the production web app (create_app) for the app
role, and the worker's check (worker_role_problem, which `python -m webcheck worker` runs) for the
worker role. Configurations that only a superuser can create (role attributes, membership chains,
predefined roles, per-role settings) run where the owner role is one, as in CI.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from test_review_round2 import PROD

ROOT = Path(__file__).resolve().parents[1]


def _roles(db, app_role_url, worker_role_url):
    return {"app": make_url(app_role_url).username, "worker": make_url(worker_role_url).username,
            "db": make_url(db.url).database}


def _run(db, statements):
    with db.engine.begin() as c:
        for s in statements:
            c.execute(text(s))


def _policy(db, kind, role):
    from webcheck.db_policy import privilege_problems
    with db.engine.connect() as c:
        return privilege_problems(c, kind, role)


def _app_refuses(app_role_url):
    from app import create_app
    from config import load_settings
    from webcheck.db import DatabaseError
    with pytest.raises(DatabaseError) as e:
        create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_SECURE_COOKIES": "1"}),
                   start_background=False)
    return str(e.value)


def _worker_problem(worker_role_url):
    from webcheck.db import Database
    from webcheck.worker import worker_role_problem
    d = Database(worker_role_url, pool_size=1)
    try:
        return worker_role_problem(d)
    finally:
        d.dispose()


def _is_superuser(db):
    with db.engine.connect() as c:
        return c.scalar(text("select rolsuper from pg_roles where rolname = current_user"))


# ---- the clean roles pass ---------------------------------------------------------------------------------
def test_the_granted_roles_meet_the_policy_and_start(db, app_role_url, worker_role_url):
    from app import create_app
    from config import load_settings
    r = _roles(db, app_role_url, worker_role_url)
    assert _policy(db, "app", r["app"]) == []
    assert _policy(db, "worker", r["worker"]) == []
    assert _worker_problem(worker_role_url) is None
    a = create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_SECURE_COOKIES": "1"}),
                   start_background=False)
    a.extensions["webcheck_jobs"].shutdown(timeout=10)
    a.extensions["webcheck_db"].dispose()


# ---- configurations the owner role can create (run everywhere) ---------------------------------------------
LOCAL = [
    # (kind, grant, revoke, expected words in the problem)
    ("app", "GRANT TRUNCATE ON scans TO {r}", "REVOKE TRUNCATE ON scans FROM {r}", "TRUNCATE on scans"),
    ("app", "GRANT INSERT (rolname) ON webcheck_system_roles TO {r}",
     "REVOKE INSERT (rolname) ON webcheck_system_roles FROM {r}", "INSERT on webcheck_system_roles"),
    ("app", "GRANT UPDATE (details) ON audit_events TO {r}", "REVOKE UPDATE (details) ON audit_events FROM {r}",
     "UPDATE on audit_events"),
    ("app", "GRANT TRIGGER ON users TO {r}", "REVOKE TRIGGER ON users FROM {r}", "TRIGGER on users"),
    ("app", "GRANT TEMPORARY ON DATABASE {db} TO {r}", "REVOKE TEMPORARY ON DATABASE {db} FROM {r}", "TEMPORARY"),
    ("app", "GRANT CREATE ON SCHEMA public TO {r}", "REVOKE CREATE ON SCHEMA public FROM {r}",
     "CREATE on schema public"),
    ("app", "GRANT CREATE ON DATABASE {db} TO {r}", "REVOKE CREATE ON DATABASE {db} FROM {r}",
     "CREATE on the database"),
    ("worker", "GRANT INSERT ON user_sessions TO {r}", "REVOKE INSERT ON user_sessions FROM {r}",
     "INSERT on user_sessions"),
    ("worker", "GRANT SELECT (password_hash) ON users TO {r}", "REVOKE SELECT (password_hash) ON users FROM {r}",
     "SELECT on users columns password_hash"),
    ("worker", "GRANT UPDATE (project_id) ON websites TO {r}", "REVOKE UPDATE (project_id) ON websites FROM {r}",
     "UPDATE on websites columns project_id"),
    ("worker", "GRANT UPDATE (role) ON project_members TO {r}", "REVOKE UPDATE (role) ON project_members FROM {r}",
     "UPDATE on project_members"),
    ("worker", "GRANT DELETE ON audit_events TO {r}", "REVOKE DELETE ON audit_events FROM {r}",
     "DELETE on audit_events"),
    ("worker", "GRANT TEMPORARY ON DATABASE {db} TO {r}", "REVOKE TEMPORARY ON DATABASE {db} FROM {r}", "TEMPORARY"),
    ("worker", "GRANT CREATE ON SCHEMA public TO {r}", "REVOKE CREATE ON SCHEMA public FROM {r}",
     "CREATE on schema public"),
    # final verification N-1, N-2
    ("app", "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT TRUNCATE, TRIGGER ON TABLES TO {r}",
     "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE TRUNCATE, TRIGGER ON TABLES FROM {r}", "default privileges"),
    ("worker", "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC",
     "ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM PUBLIC", "default privileges"),
    ("app", "CREATE SCHEMA zz_extra_test; GRANT USAGE ON SCHEMA zz_extra_test TO {r}",
     "DROP SCHEMA zz_extra_test CASCADE", "schemas besides public"),
    ("worker", "CREATE SCHEMA zz_extra_test; GRANT CREATE ON SCHEMA zz_extra_test TO {r}",
     "DROP SCHEMA zz_extra_test CASCADE", "schemas besides public"),
]


@pytest.mark.parametrize("kind,grant,revoke,expected", LOCAL, ids=[f"{k}:{g.split(' TO ')[0]}" for k, g, _, _ in LOCAL])
def test_start_up_refuses_an_over_granted_role(db, app_role_url, worker_role_url, kind, grant, revoke, expected):
    r = _roles(db, app_role_url, worker_role_url)
    role = r[kind]
    fmt = {"r": f'"{role}"', "db": f'"{r["db"]}"'}
    _run(db, [grant.format(**fmt)])
    try:
        assert any(expected in p for p in _policy(db, kind, role)), _policy(db, kind, role)
        if kind == "app":
            _app_refuses(app_role_url)
        else:
            assert expected in (_worker_problem(worker_role_url) or "")
    finally:
        _run(db, [revoke.format(**fmt)])
    assert _policy(db, kind, role) == []                    # reverted cleanly


@pytest.mark.parametrize("grant", ["GRANT TRUNCATE, TRIGGER, REFERENCES ON scans TO {r}",
                                   "GRANT CREATE ON SCHEMA public TO PUBLIC"])
def test_re_running_the_grant_steps_clears_what_they_should(db, app_role_url, worker_role_url, grant):
    """N-1, N-3: the refusal says to re-run grant-app-role / grant-worker-role, so those must fix it."""
    from webcheck.db_roles import apply_app_role_grants, apply_worker_role_grants
    r = _roles(db, app_role_url, worker_role_url)
    _run(db, [grant.format(r=f'"{r["app"]}"'), grant.format(r=f'"{r["worker"]}"')])
    try:
        assert _policy(db, "app", r["app"]) and _policy(db, "worker", r["worker"])
        apply_app_role_grants(db.engine, r["app"])
        apply_worker_role_grants(db.engine, r["worker"])
        assert _policy(db, "app", r["app"]) == [] and _policy(db, "worker", r["worker"]) == []
    finally:
        _run(db, ['REVOKE CREATE ON SCHEMA public FROM PUBLIC',
                  f'REVOKE TRUNCATE, TRIGGER, REFERENCES ON scans FROM "{r["app"]}", "{r["worker"]}"'])
        apply_worker_role_grants(db.engine, r["worker"])


def test_a_noinherit_member_of_the_owner_is_refused(db, app_role_url):
    """Indirect privileges without inheritance: webcheck_noinherit is a NOINHERIT member of the owner role, so
    has_table_privilege shows nothing, but it can SET ROLE to the owner."""
    url = make_url(app_role_url).set(username="webcheck_noinherit", password="webcheck-noinherit-dev")
    eng = create_engine(url.set(drivername="postgresql+psycopg"))
    try:
        with eng.connect() as c:
            if c.scalar(text("select not exists (select 1 from pg_roles where rolname = 'webcheck_noinherit')")):
                pytest.skip("the webcheck_noinherit test role is not set up here")
    except Exception as exc:                                  # no such login on this server
        if os.environ.get("WEBCHECK_DB_REQUIRED") == "1" and "password authentication" not in str(exc):
            raise
        pytest.skip(f"cannot connect as webcheck_noinherit: {exc.__class__.__name__}")
    finally:
        eng.dispose()
    problems = _policy(db, "app", "webcheck_noinherit")
    assert any("owner of WebCheck's tables" in p for p in problems), problems
    # production refuses it (as a NOINHERIT role it cannot even read the schema version, its first check)
    _app_refuses(url.render_as_string(hide_password=False))


def test_the_worker_command_refuses_to_start_in_production(db, worker_role_url):
    r = make_url(worker_role_url).username
    database = make_url(db.url).database
    _run(db, [f'GRANT TEMPORARY ON DATABASE "{database}" TO "{r}"'])
    try:
        env = {k: v for k, v in os.environ.items()                 # neither is allowed in production
               if k not in ("WEBCHECK_DEV_ALLOW_HOSTS", "WEBCHECK_BROWSER_ALLOW_HOST_ROOT")}
        env |= {"WEBCHECK_ENV": "production", "WEBCHECK_DATABASE_URL": worker_role_url,
               "WEBCHECK_SECRET_KEY": PROD["WEBCHECK_SECRET_KEY"], "WEBCHECK_LOG_LEVEL": "INFO"}
        p = subprocess.run([sys.executable, "-m", "webcheck", "worker", "--threads", "1"], cwd=ROOT, env=env,
                           capture_output=True, text=True, timeout=60)
        assert p.returncode == 2, p.stdout + p.stderr
        assert "privilege policy" in p.stdout + p.stderr and "TEMPORARY" in p.stdout + p.stderr
    finally:
        _run(db, [f'REVOKE TEMPORARY ON DATABASE "{database}" FROM "{r}"'])


# ---- configurations only a superuser can create (run where the owner is one, as in CI) ----------------------
SUPER = [
    # (kind, setup, teardown, expected)
    ("app", ["CREATE ROLE zz_top_test NOLOGIN CREATEROLE", "CREATE ROLE zz_mid_test NOLOGIN",
             "GRANT zz_top_test TO zz_mid_test", "GRANT zz_mid_test TO {r}"],
     ["REVOKE zz_mid_test FROM {r}", "DROP ROLE zz_mid_test", "DROP ROLE zz_top_test"],
     "is a member of 'zz_top_test', which has CREATEROLE"),
    ("worker", ["CREATE ROLE zz_top_test NOLOGIN SUPERUSER", "CREATE ROLE zz_mid_test NOLOGIN NOINHERIT",
                "GRANT zz_top_test TO zz_mid_test", "GRANT zz_mid_test TO {r}"],
     ["REVOKE zz_mid_test FROM {r}", "DROP ROLE zz_mid_test", "DROP ROLE zz_top_test"],
     "is a member of 'zz_top_test', which has SUPERUSER"),
    ("app", ["CREATE ROLE zz_top_test NOLOGIN BYPASSRLS", "GRANT zz_top_test TO {r} WITH INHERIT FALSE"],
     ["REVOKE zz_top_test FROM {r}", "DROP ROLE zz_top_test"], "which has BYPASSRLS"),
    ("worker", ["GRANT pg_write_all_data TO {r}"], ["REVOKE pg_write_all_data FROM {r}"],
     "predefined role 'pg_write_all_data'"),
    ("app", ["GRANT pg_read_all_data TO {r}"], ["REVOKE pg_read_all_data FROM {r}"],
     "predefined role 'pg_read_all_data'"),
    ("app", ["ALTER ROLE {r} CREATEDB"], ["ALTER ROLE {r} NOCREATEDB"], "has CREATEDB"),
    ("worker", ["ALTER ROLE {r} REPLICATION"], ["ALTER ROLE {r} NOREPLICATION"], "has REPLICATION"),
    ("app", ["GRANT {w} TO {r}"], ["REVOKE {w} FROM {r}"], "system role"),
    ("worker", ["CREATE ROLE zz_mid_test NOLOGIN", "GRANT TRUNCATE ON audit_events TO zz_mid_test",
                "GRANT zz_mid_test TO {r} WITH INHERIT FALSE"],
     ["REVOKE zz_mid_test FROM {r}", "REVOKE TRUNCATE ON audit_events FROM zz_mid_test", "DROP ROLE zz_mid_test"],
     "(through 'zz_mid_test') has TRUNCATE on audit_events"),
    ("worker", ["ALTER ROLE {r} SET session_replication_role = 'replica'"],
     ["ALTER ROLE {r} RESET session_replication_role"], "session_replication_role is 'replica'"),
    # N-4: a cluster-wide "origin" row must not hide the database-specific "replica" one
    ("app", ["ALTER ROLE ALL SET session_replication_role = 'origin'",
             "ALTER ROLE {r} IN DATABASE {db} SET session_replication_role = 'replica'"],
     ["ALTER ROLE {r} IN DATABASE {db} RESET session_replication_role",
      "ALTER ROLE ALL RESET session_replication_role"], "session_replication_role is 'replica'"),
    ("app", ["GRANT pg_read_all_stats TO {r}"], ["REVOKE pg_read_all_stats FROM {r}"],
     "predefined role 'pg_read_all_stats'"),
]


@pytest.mark.parametrize("kind,setup,teardown,expected", SUPER, ids=[f"{k}:{s[-1].split(' TO ')[0]}" for k, s, _, _ in SUPER])
def test_start_up_refuses_privileged_memberships_and_attributes(db, app_role_url, worker_role_url,
                                                               kind, setup, teardown, expected):
    if not _is_superuser(db):
        pytest.skip("creating these configurations needs a superuser owner (CI's owner is one)")
    r = _roles(db, app_role_url, worker_role_url)
    role = r[kind]
    fmt = {"r": f'"{role}"', "w": f'"{r["worker"]}"', "db": f'"{r["db"]}"'}
    _run(db, [s.format(**fmt) for s in setup])
    try:
        problems = _policy(db, kind, role)
        assert any(expected in p for p in problems), problems
        if kind == "app":
            _app_refuses(app_role_url)
        else:
            assert (_worker_problem(worker_role_url) or "")
    finally:
        _run(db, [s.format(**fmt) for s in teardown])
    assert _policy(db, kind, role) == []


# ---- the grant commands report what they could not fix (final verification, Low) -------------------------
@pytest.mark.parametrize("command,kind", [("grant-app-role", "app"), ("grant-worker-role", "worker")])
def test_the_grant_commands_exit_non_zero_when_the_role_still_breaks_the_policy(db, app_role_url, worker_role_url,
                                                                               command, kind):
    r = _roles(db, app_role_url, worker_role_url)
    role = r[kind]
    env = {**os.environ, "WEBCHECK_DATABASE_URL": db.url}

    def grant():
        return subprocess.run([sys.executable, "-m", "webcheck", command, role], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=120)
    ok = grant()
    assert ok.returncode == 0 and "meets the privilege policy" in ok.stdout, ok.stdout + ok.stderr
    _run(db, ["CREATE SCHEMA zz_extra_test", f'GRANT USAGE ON SCHEMA zz_extra_test TO "{role}"'])
    try:                                              # something the grant step does not (and should not) undo
        bad = grant()
        assert bad.returncode == 1, bad.stdout + bad.stderr
        assert "still breaks the privilege policy" in bad.stderr and "zz_extra_test" in bad.stderr
    finally:
        _run(db, ["DROP SCHEMA zz_extra_test CASCADE"])
    assert grant().returncode == 0
