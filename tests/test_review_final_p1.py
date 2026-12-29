"""Regression tests for the final independent review of PR #4 (findings F3-01 to F3-05) and the fixes
its test challenge showed were untested (the FOR SHARE re-checks). Each fails without its fix.
"""
import threading
import time
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

import jobs
from test_history import Script
from test_queue_p1 import _status, apps  # noqa: F401  (fixture)
from test_rls_p1 import _app, _engine, _register


# ==== F3-01: the worker may update only the scheduler's two website columns ================================
def _site_row(db):
    with db.engine.begin() as c:
        u = c.scalar(text("insert into users (email, password_hash) values (:e, 'x') returning id"),
                     {"e": f"{uuid.uuid4().hex[:8]}@example.com"})
        p = c.scalar(text("insert into projects (name) values ('P') returning id"))
        other = c.scalar(text("insert into projects (name) values ('Q') returning id"))
        w = c.scalar(text("insert into websites (project_id, user_id, name, url, normalized_url) "
                          "values (:p, :u, 'S', 'https://e.com/', 'https://e.com/') returning id"), {"p": p, "u": u})
    return w, other


@pytest.mark.parametrize("sql", ["update websites set project_id = :other where id = :w",
                                 "update websites set url = 'https://attacker.example/' where id = :w",
                                 "update websites set monitoring_enabled = false where id = :w"])
def test_the_worker_cannot_move_or_change_a_website(db, worker_role_url, sql):
    w, other = _site_row(db)
    eng = _engine(worker_role_url)
    try:
        with pytest.raises(DBAPIError, match="permission denied"):
            with eng.begin() as c:
                c.execute(text(sql), {"w": w, "other": other})
        with eng.begin() as c:                        # what the scheduler needs still works, with its row lock
            c.execute(text("select id from websites where id = :w for no key update skip locked"), {"w": w})
            c.execute(text("update websites set next_scan_at = now(), last_scheduled_at = now() where id = :w"),
                      {"w": w})
    finally:
        eng.dispose()


# ==== F3-02: column-level grants are privileges too ========================================================
@pytest.mark.parametrize("who,grant,failed_check", [
    ("app", "INSERT (rolname) ON webcheck_system_roles", "cannot change membership history or system roles"),
    ("app", "UPDATE (action) ON audit_events", "may only add and read audit events"),
    ("worker", "UPDATE (role) ON project_members", "least-privilege"),
    ("worker", "UPDATE (is_platform_admin) ON users", "least-privilege"),
])
def test_verify_db_sees_column_level_grants(db, app_role_url, worker_role_url, who, grant, failed_check):
    from webcheck.db_verify import verify
    app_role, worker = make_url(app_role_url).username, make_url(worker_role_url).username
    role = app_role if who == "app" else worker
    with db.engine.begin() as c:
        c.execute(text(f'GRANT {grant} TO "{role}"'))
    try:
        with db.engine.connect() as c:
            failed = [ch.name for ch in verify(c, app_role=app_role, worker_role=worker)[0] if ch.ok is False]
        assert any(failed_check in n for n in failed), failed
    finally:
        with db.engine.begin() as c:
            c.execute(text(f'REVOKE {grant} FROM "{role}"'))


def test_start_up_checks_see_a_column_grant_on_the_system_roles(db, app_role_url):
    from webcheck.db_roles import rls_risk
    app_role = make_url(app_role_url).username
    with db.engine.begin() as c:
        c.execute(text(f'GRANT INSERT (rolname) ON webcheck_system_roles TO "{app_role}"'))
    eng = _engine(app_role_url)
    try:
        with eng.connect() as c:
            assert "webcheck_system_roles" in (rls_risk(c) or "")      # production refuses to start
    finally:
        eng.dispose()
        with db.engine.begin() as c:
            c.execute(text(f'REVOKE INSERT (rolname) ON webcheck_system_roles FROM "{app_role}"'))


def test_start_up_checks_see_a_column_update_on_the_audit_trail(db, app_role_url):
    from webcheck.db_roles import audit_tamper_risk
    app_role = make_url(app_role_url).username
    with db.engine.begin() as c:
        c.execute(text(f'GRANT UPDATE (details) ON audit_events TO "{app_role}"'))
    eng = _engine(app_role_url)
    try:
        with eng.connect() as c:
            assert audit_tamper_risk(c)
    finally:
        eng.dispose()
        with db.engine.begin() as c:
            c.execute(text(f'REVOKE UPDATE (details) ON audit_events FROM "{app_role}"'))


# ==== F3-03: a cluster-wide setting that switches the protective triggers off =============================
def test_a_cluster_wide_replication_role_setting_is_detected(db, app_role_url):
    from webcheck.db_roles import rls_risk
    from webcheck.db_verify import verify
    with db.engine.begin() as c:
        if not c.scalar(text("select rolsuper from pg_roles where rolname = current_user")):
            pytest.skip("setting session_replication_role needs a superuser (CI's owner is one)")
        c.execute(text("alter role all set session_replication_role = 'replica'"))
    eng = _engine(app_role_url)
    try:
        with db.engine.connect() as c:
            failed = [ch.name for ch in verify(c)[0] if ch.ok is False]
        assert "no database or role settings are preset for WebCheck" in failed
        with eng.connect() as c:                          # a new session of the web app's role
            assert "session_replication_role" in (rls_risk(c) or "")
    finally:
        eng.dispose()
        with db.engine.begin() as c:
            c.execute(text("alter role all reset session_replication_role"))


# ==== F3-04: the scan.start audit event is in the same transaction as the scan ============================
def test_no_scan_is_queued_when_its_audit_event_cannot_be_written(apps, db, site, monkeypatch):  # noqa: F811
    from test_auth import register
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    c = a.test_client()
    register(c)
    queue = a.extensions["webcheck_jobs"]

    def broken(*args, **kwargs):
        raise RuntimeError("audit store unavailable")
    monkeypatch.setattr(queue.audit, "record", broken)
    try:                                               # under TESTING Flask re-raises instead of answering 500
        r = c.post("/api/scan", json={"url": site + "/"})
        assert r.status_code >= 500
    except RuntimeError:
        pass
    with db.engine.connect() as conn:                    # rolled back with the failed audit write
        assert conn.scalar(text("select count(*) from scans")) == 0


# ==== F3-05: the server-wide cap holds for the restricted role (definer counts) ===========================
def test_the_server_wide_cap_counts_every_project_under_rls(db, app_role_url, tmp_path, monkeypatch, site):
    monkeypatch.setattr(jobs, "run_scan", Script())
    a = _app(app_role_url, tmp_path, "cap", WEBCHECK_EMBEDDED_WORKERS="0", WEBCHECK_MAX_ACTIVE_SCANS="1")
    try:
        ana, bob = _register(a, "ana@example.com"), _register(a, "bob@example.com")
        assert ana.post("/api/scan", json={"url": site + "/"}).status_code == 202
        # Bob cannot see Ana's scan, but the cap is server-wide: an RLS-scoped count would let him in
        assert bob.post("/api/scan", json={"url": site + "/"}).status_code == 503
    finally:
        a.extensions["webcheck_jobs"].shutdown(timeout=10)
        a.extensions["webcheck_db"].dispose()


# ==== the role re-checks lock the membership row (FOR SHARE), so a demotion in progress is waited for ====
# Deterministic (final hardening): no sleeps. The demotion's transaction stays open until PostgreSQL itself
# reports the request's backend as blocked by it (pg_blocking_pids), which is the synchronisation barrier.
# Without the row lock the request never blocks: it finishes on the old role and the test fails.
def _demote_in_progress(db, pid, user_id):
    """Start demoting a member to viewer and hold the transaction open; returns (connection, tx, backend pid)."""
    conn = db.engine.connect()
    tx = conn.begin()
    conn.execute(text("update project_members set role = 'viewer' where project_id = :p and user_id = :u"),
                 {"p": pid, "u": user_id})
    return conn, tx, conn.scalar(text("select pg_backend_pid()"))


def _in_thread(fn):
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("r", fn()))
    t.start()
    return t, out


def _wait_until_blocked_by(db, holder_pid, thread, timeout=20):
    """Barrier: True once a backend waits on ``holder_pid``'s locks; False if ``thread`` ends first."""
    monitor = db.engine.connect()
    try:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if monitor.scalar(text("select exists (select 1 from pg_stat_activity "
                                   "where :h = any(pg_blocking_pids(pid)))"), {"h": holder_pid}):
                return True
            monitor.rollback()                       # a fresh snapshot of pg_stat_activity each time
            if not thread.is_alive():
                return False
            time.sleep(0.01)
        raise AssertionError("the request neither blocked nor finished")
    finally:
        monitor.close()


def test_enqueue_waits_for_a_demotion_in_progress(apps, db, site):  # noqa: F811
    from test_review_round2 import team, uid
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    pid, wid, c = team(a, db, site, **{"tess@example.com": "tester"})
    conn, tx, holder = _demote_in_progress(db, pid, uid(db, "tess@example.com"))
    try:
        t, out = _in_thread(lambda: c["tess@example.com"].post(f"/api/websites/{wid}/scan"))
        waited = _wait_until_blocked_by(db, holder, t)
        tx.commit()
    finally:
        conn.close()
    t.join(20)
    assert waited, "the enqueue role re-check did not wait for the demotion in progress (no FOR SHARE)"
    assert out["r"].status_code == 403
    with db.engine.connect() as cc:
        assert cc.scalar(text("select count(*) from scans where website_id = :w"), {"w": wid}) == 0


def test_cancel_waits_for_a_demotion_in_progress(apps, db, site):  # noqa: F811
    from test_review_round2 import team, uid
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    pid, wid, c = team(a, db, site, **{"tess@example.com": "tester"})
    sid = c["ana@example.com"].post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    conn, tx, holder = _demote_in_progress(db, pid, uid(db, "tess@example.com"))
    try:
        t, out = _in_thread(lambda: c["tess@example.com"].post(f"/api/scan/{sid}/cancel"))
        waited = _wait_until_blocked_by(db, holder, t)
        tx.commit()
    finally:
        conn.close()
    t.join(20)
    assert waited, "the cancel role re-check did not wait for the demotion in progress (no FOR SHARE)"
    assert out["r"].status_code == 403
    assert _status(db, sid) == "queued"


