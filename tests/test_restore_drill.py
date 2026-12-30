"""P1 work package F: backup and restore drill (docs/OPERATIONS.md), run on every CI push.

A populated database is dumped with pg_dump (custom format), restored with pg_restore into a new
database, and checked with ``python -m webcheck verify-db``: the same steps the runbook gives
operators. The restored copy must have the same rows and still enforce row-level security, the
append-only audit trail and the role separation. A restore that drops the grants (--no-acl) must
be caught by verify-db. Only databases whose names end in ``_restore_test`` are created or dropped.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from test_auth import make_app
from test_review_round2 import team, uid

ROOT = Path(__file__).resolve().parent.parent


def _tool(name, major):
    """The client tool of the server's major version (a newer pg_dump writes settings, such as
    transaction_timeout in 17+, that an older server's restore rejects: docs/OPERATIONS.md)."""
    configured = os.environ.get("WEBCHECK_TEST_PG_BIN")          # CI: wrappers around the postgres image
    if configured:
        return str(Path(configured) / name)
    matching = Path(f"/usr/lib/postgresql/{major}/bin/{name}")
    return str(matching) if matching.exists() else shutil.which(name)


def _major(url):
    eng = create_engine(make_url(url).set(drivername="postgresql+psycopg"))
    try:
        with eng.connect() as c:
            return int(c.scalar(text("SHOW server_version_num"))) // 10000
    finally:
        eng.dispose()


def _tool_major(path):
    out = subprocess.run([path, "--version"], capture_output=True, text=True).stdout
    return int(out.split()[-1].split(".")[0])


@pytest.fixture()
def tools(db):
    major = _major(db.url)
    dump, restore = _tool("pg_dump", major), _tool("pg_restore", major)
    problem = None
    if not (dump and restore):
        problem = "pg_dump/pg_restore are not installed"
    elif _tool_major(restore) != major:
        problem = f"pg_restore is version {_tool_major(restore)}, the server {major}: install postgresql-client-{major}"
    if problem:
        if os.environ.get("WEBCHECK_DB_REQUIRED") == "1":      # CI: the drill must run, not skip
            pytest.fail(f"WEBCHECK_DB_REQUIRED=1 but {problem}")
        pytest.skip(f"restore drill: {problem}")
    return dump, restore


def _pg_env(url):
    u = make_url(url)
    env = dict(os.environ, PGHOST=u.host or "127.0.0.1", PGPORT=str(u.port or 5432), PGUSER=u.username,
               PGPASSWORD=u.password or "", PGDATABASE=u.database)   # never on the command line
    return env


def _admin(url):
    return create_engine(make_url(url).set(drivername="postgresql+psycopg", database="postgres"),
                         isolation_level="AUTOCOMMIT")


def _recreate(url, name):
    assert name.endswith("_restore_test"), name                   # never touch any other database
    eng = _admin(url)
    try:
        with eng.connect() as c:
            c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            c.execute(text(f'CREATE DATABASE "{name}"'))
    finally:
        eng.dispose()


def _drop(url, name):
    assert name.endswith("_restore_test"), name
    eng = _admin(url)
    try:
        with eng.connect() as c:
            # closed connections' server processes exit asynchronously, and a non-superuser may not
            # terminate another role's: wait for them instead of relying on FORCE
            # (60 s: under heavy load an exiting backend took longer than the earlier 10 s)
            import time
            end = time.time() + 60
            others = lambda: c.execute(text(                                        # noqa: E731
                "select usename, state, backend_start from pg_stat_activity "
                "where datname = :d and usename <> current_user"), {"d": name}).all()
            while time.time() < end and others():
                time.sleep(0.1)
            left = others()
            assert not left, f"other roles still connected to {name} after 60 s: {left}"
            c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    finally:
        eng.dispose()


def _verify(url, app_role, worker_role):
    env = dict(os.environ, WEBCHECK_DATABASE_URL=url, WEBCHECK_APP_DB_ROLE=app_role,
               WEBCHECK_WORKER_DB_ROLE=worker_role)
    return subprocess.run([sys.executable, "-m", "webcheck", "verify-db"], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


@pytest.fixture()
def populated(db, tmp_path, site, app_role_url, worker_role_url):
    app = make_app(db, tmp_path)
    try:
        pid, wid, c = team(app, db, site, **{"bob@example.com": "viewer", "cy@example.com": "tester"})
        c["ana@example.com"].patch(f"/api/projects/{pid}/members/{uid(db, 'cy@example.com')}",
                                   json={"role": "viewer"})
        assert c["ana@example.com"].post(f"/api/projects/{pid}/targets", json={
            "hostname": "stg.corp.example", "networks": ["10.1.2.0/26"], "ports": [443],
            "reason": "staging regression tests", "days": 7}).status_code == 201
        c["dee@example.com"] = app.test_client()
        from test_auth import register
        register(c["dee@example.com"], email="dee@example.com")            # an outsider with her own project
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()
    return {"pid": pid, "wid": wid, "dee": uid(db, "dee@example.com"), "ana": uid(db, "ana@example.com"),
            "app": make_url(app_role_url).username, "worker": make_url(worker_role_url).username,
            "app_url": app_role_url}


def test_dump_restore_verify_drill(db, tmp_path, populated, tools):
    pg_dump, pg_restore = tools
    src = make_url(db.url)
    dump = tmp_path / "webcheck.dump"
    target = src.database + "_restore_test"
    r = subprocess.run([pg_dump, "--format=custom", "--file", str(dump)], env=_pg_env(db.url),
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    _recreate(db.url, target)
    try:
        env = _pg_env(db.url)
        env["PGDATABASE"] = target
        r = subprocess.run([pg_restore, "--exit-on-error", "--single-transaction", "--dbname", target, str(dump)],
                           env=env, capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, r.stderr
        restored = src.set(database=target).render_as_string(hide_password=False)

        before = _verify(db.url, populated["app"], populated["worker"])
        # straight after pg_restore: database-level privileges are not in a plain dump, so PUBLIC has
        # TEMP again (P1-R01); verify-db must say so, and runbook step 4 (migrate) fixes it
        fresh = _verify(restored, populated["app"], populated["worker"])
        assert fresh.returncode == 1 and "FAIL  application role" in fresh.stdout and "temporary" in fresh.stdout
        step4 = subprocess.run([sys.executable, "-m", "webcheck", "migrate"], cwd=ROOT, timeout=120,
                               env=dict(os.environ, WEBCHECK_DATABASE_URL=restored,
                                        WEBCHECK_APP_DB_ROLE=populated["app"], WEBCHECK_WORKER_DB_ROLE=populated["worker"]),
                               capture_output=True, text=True)
        assert step4.returncode == 0, step4.stderr
        after = _verify(restored, populated["app"], populated["worker"])
        assert after.returncode == 0, after.stdout + after.stderr
        assert "FAIL" not in after.stdout
        rows = lambda out: [ln for ln in out.splitlines() if ln.startswith("rows:")]   # noqa: E731
        assert rows(after.stdout) == rows(before.stdout) and "audit_events=0" not in after.stdout

        # the restored copy still isolates projects for the application role ...
        app_eng = create_engine(make_url(populated["app_url"]).set(drivername="postgresql+psycopg",
                                                                   database=target))
        try:
            with app_eng.begin() as c:
                c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(populated["dee"])})
                assert c.scalar(text("select count(*) from websites")) == 0
                assert c.scalar(text("select count(*) from internal_targets")) == 0
            with app_eng.begin() as c:
                c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(populated["ana"])})
                assert c.scalar(text("select count(*) from websites")) == 1
            # ... and its audit trail is still append-only
            with pytest.raises(DBAPIError):
                with app_eng.begin() as c:
                    c.execute(text("delete from audit_events"))
        finally:
            app_eng.dispose()

        # membership history survived (the two-person rule depends on it)
        eng = create_engine(src.set(database=target))
        try:
            with eng.connect() as c:
                events = c.execute(text("select event from project_membership_events order by id")).scalars().all()
        finally:
            eng.dispose()
        assert "role_change" in events and events.count("add") >= 3

        # a restore that loses the grants is caught
        bad = target.replace("_restore_test", "_noacl_restore_test")
        _recreate(db.url, bad)
        try:
            env["PGDATABASE"] = bad
            r = subprocess.run([pg_restore, "--exit-on-error", "--single-transaction", "--no-acl",
                                "--dbname", bad, str(dump)], env=env, capture_output=True, text=True, timeout=300)
            assert r.returncode == 0, r.stderr
            out = _verify(src.set(database=bad).render_as_string(hide_password=False),
                          populated["app"], populated["worker"])
            assert out.returncode == 1 and "FAIL  application role" in out.stdout, out.stdout
        finally:
            _drop(db.url, bad)
    finally:
        _drop(db.url, target)
