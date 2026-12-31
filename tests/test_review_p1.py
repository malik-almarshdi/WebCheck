"""Regression tests for the independent review of P1 (findings P1-R01 to P1-R03). Run as the real
application and worker roles; each test fails without its fix.
"""
import logging
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

import jobs
from test_history import Script
from test_review_round2 import PROD
from test_rls_p1 import _app, _engine, _register, rls_app  # noqa: F401  (fixture)


# ==== P1-R01: temporary tables cannot shadow what triggers and definer functions use ==================
@pytest.fixture()
def temp_allowed(db, app_role_url):
    """Grant TEMP back to the app role on purpose, to test the functions' own defence (search_path)."""
    role = make_url(app_role_url).username
    with db.engine.begin() as c:
        c.execute(text(f'GRANT TEMPORARY ON DATABASE "{make_url(db.url).database}" TO "{role}"'))
    yield role
    with db.engine.begin() as c:
        c.execute(text(f'REVOKE TEMPORARY ON DATABASE "{make_url(db.url).database}" FROM "{role}"'))


def _owner_project(db, email="owner@example.com"):
    with db.engine.begin() as c:
        u = c.scalar(text("insert into users (email, password_hash) values (:e, 'x') returning id"), {"e": email})
        p = c.scalar(text("insert into projects (name) values ('T') returning id"))
        c.execute(text("insert into project_members (project_id, user_id, role) values (:p, :u, 'owner')"),
                  {"p": p, "u": u})
        eve = c.scalar(text("insert into users (email, password_hash) values ('eve@example.com', 'x') returning id"))
    return u, p, eve


def test_the_app_role_cannot_create_temporary_tables(db, app_role_url):
    from webcheck.db_roles import apply_app_role_grants
    with db.engine.begin() as c:                  # start from PostgreSQL's default: PUBLIC may create TEMP tables
        c.execute(text(f'GRANT TEMPORARY ON DATABASE "{make_url(db.url).database}" TO PUBLIC'))
    apply_app_role_grants(db.engine, make_url(app_role_url).username)
    eng = _engine(app_role_url)
    try:
        with pytest.raises(DBAPIError, match="permission denied"):
            with eng.begin() as c:
                c.execute(text("create temporary table t (x int)"))
    finally:
        eng.dispose()


def test_a_temporary_pg_class_cannot_backdate_audit_events(db, app_role_url, temp_allowed):
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("create temporary table pg_class (oid oid, relowner oid)"))
            c.execute(text("insert into pg_class values ('public.audit_events'::regclass, "
                           "(select oid from pg_roles where rolname = current_user))"))
            c.execute(text("insert into audit_events (at, action) values ('2020-01-01', 'r01.backdate')"))
            at = c.scalar(text("select at from public.audit_events where action = 'r01.backdate'"))
    finally:
        eng.dispose()
    assert at.year >= 2026                                    # the database's time, not the forged one


def test_a_temporary_table_cannot_hide_membership_changes(db, app_role_url, temp_allowed):
    owner, pid, eve = _owner_project(db)
    owner_role = make_url(db.url).username
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(owner)})
            c.execute(text("create temporary table project_membership_events "
                           "(like public.project_membership_events including defaults)"))
            c.execute(text(f'grant all on pg_temp.project_membership_events to "{owner_role}"'))
            c.execute(text("insert into project_members (project_id, user_id, role) values (:p, :e, 'viewer')"),
                      {"p": pid, "e": eve})
            c.execute(text("delete from project_members where user_id = :e"), {"e": eve})
    finally:
        eng.dispose()
    with db.engine.connect() as c:
        events = c.execute(text("select event from project_membership_events where user_id = :e order by id"),
                           {"e": eve}).scalars().all()
    assert events == ["add", "remove"]                        # recorded in the real history


def test_a_temporary_table_cannot_make_the_app_role_a_system_role(db, app_role_url, temp_allowed):
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("create temporary table webcheck_system_roles (rolname varchar(63))"))
            c.execute(text("insert into webcheck_system_roles values (current_user)"))
            assert c.scalar(text("select webcheck_is_system()")) is False
    finally:
        eng.dispose()


def test_verify_db_checks_function_search_paths_and_temp(db, app_role_url, worker_role_url):
    from webcheck.db_verify import verify
    app_role, worker = make_url(app_role_url).username, make_url(worker_role_url).username
    with db.engine.connect() as c:
        checks, _ = verify(c, app_role=app_role, worker_role=worker)
    assert all(ch.ok for ch in checks), [(ch.name, ch.detail) for ch in checks if not ch.ok]
    with db.engine.begin() as c:
        c.execute(text("alter function webcheck_is_system() reset search_path"))
        c.execute(text(f'grant temporary on database "{make_url(db.url).database}" to "{app_role}"'))
    try:
        with db.engine.connect() as c:
            failed = {ch.name for ch in verify(c, app_role=app_role, worker_role=worker)[0] if not ch.ok}
        assert any("search_path" in n for n in failed) and any("temporary" in n for n in failed), failed
    finally:
        with db.engine.begin() as c:
            c.execute(text("alter function webcheck_is_system() set search_path = pg_catalog, public, pg_temp"))
            c.execute(text(f'revoke temporary on database "{make_url(db.url).database}" from "{app_role}"'))


# ==== P1-R02: embedded workers recover and schedule as the worker role ================================
def test_embedded_workers_recover_stale_scans_under_rls(rls_app, db):  # noqa: F811 (fixture)
    sid = uuid.uuid4().hex
    with db.engine.begin() as c:
        c.execute(text("insert into scans (id, url, status, heartbeat_at, lease_owner, attempts, owner_key) "
                       "values (:i, 'https://e.com/', 'running', now() - interval '10 minutes', 'gone:1:x', 1, "
                       "'r02')"), {"i": sid})
    pool = rls_app.extensions["webcheck_workers"]
    assert pool.queue.requeue_stale()["requeued"] == 1
    with db.engine.connect() as c:
        assert c.scalar(text("select status from scans where id = :i"), {"i": sid}) in ("queued", "running",
                                                                                         "completed", "failed")
        assert c.scalar(text("select attempts from scans where id = :i"), {"i": sid}) >= 1


def test_embedded_scheduler_queues_scheduled_scans_under_rls(rls_app, db, site):  # noqa: F811 (fixture)
    ana = _register(rls_app, "ana@example.com")
    wid = ana.post("/api/websites", json={"url": site + "/"}).get_json()["website"]["id"]
    with db.engine.begin() as c:
        c.execute(text("update websites set monitoring_enabled = true, monitoring_frequency = 'daily', "
                       "next_scan_at = now() - interval '1 minute' where id = :w"), {"w": wid})
    jobs.run_scan.queue.append(([], "available"))
    rls_app.extensions["webcheck_scheduler"].tick()
    with db.engine.connect() as c:
        n = c.scalar(text("select count(*) from scans where website_id = :w and trigger = 'scheduled'"), {"w": wid})
        nxt = c.scalar(text("select next_scan_at > now() from websites where id = :w"), {"w": wid})
    assert n == 1 and nxt


# ==== P1-R03: embedded workers that cannot see the queue are refused or reported =========================
def test_embedded_workers_on_the_app_role_are_reported(db, app_role_url, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(jobs, "run_scan", Script())
    with caplog.at_level(logging.WARNING):
        a = _app(app_role_url, tmp_path, "blind", WEBCHECK_EMBEDDED_WORKERS="2")
    try:
        assert any(getattr(r, "event", "") == "embedded_workers_blind" for r in caplog.records)
        from _monitor import AUTH
        body = a.test_client().get("/healthz/details", headers=AUTH).get_json()
        assert "cannot see the queue" in body.get("warning", "")
    finally:
        a.extensions["webcheck_jobs"].shutdown(timeout=10)
        a.extensions["webcheck_db"].dispose()


def test_production_refuses_embedded_workers_on_the_app_role(db, app_role_url):
    from app import create_app
    from config import load_settings
    from webcheck.db import DatabaseError
    with pytest.raises(DatabaseError, match="Embedded scan workers cannot work the queue"):
        create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_SECURE_COOKIES": "1",
                                  "WEBCHECK_EMBEDDED_WORKERS": "2"}), start_background=False)


# ==== P1-R05: website create, project rename and add-member take the same lock order ======================
def test_create_rename_and_add_member_do_not_deadlock(db, tmp_path, site, monkeypatch):
    import threading
    import time

    from test_auth import make_app
    from test_review_round2 import team
    monkeypatch.setattr(jobs, "run_scan", Script())
    app = make_app(db, tmp_path)
    try:
        pid, _, c = team(app, db, site)
        emails = [f"m{i}@example.com" for i in range(48)]
        with db.engine.begin() as conn:                  # sign-ups are rate limited; add the users directly
            for e in emails:
                conn.execute(text("insert into users (email, password_hash) values (:e, 'x')"), {"e": e})
        ana = c["ana@example.com"]

        def deadlocks():
            time.sleep(1.5)
            with db.engine.connect() as conn:
                conn.execute(text("select pg_stat_clear_snapshot()"))
                return conn.scalar(text("select deadlocks from pg_stat_database where datname = current_database()"))
        before = deadlocks()
        codes, lock = [], threading.Lock()

        def work(kind, i):
            cl = app.test_client()
            cl.set_cookie("session", ana.get_cookie("session").value)          # the same signed-in user
            if kind == "create":
                r = cl.post("/api/websites", json={"url": site + f"/w{i}", "project_id": pid})
            elif kind == "rename":
                r = cl.patch(f"/api/projects/{pid}", json={"name": f"Team {i}"})
            else:
                r = cl.post(f"/api/projects/{pid}/members", json={"email": emails[i], "role": "viewer"})
            with lock:
                codes.append((kind, r.status_code))
        for burst in range(4):                           # several bursts: a lock-order bug shows up in most runs
            threads = [threading.Thread(target=work, args=(k, burst * 12 + i))
                       for i in range(12) for k in ("create", "rename", "add")]
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
        assert not [x for x in codes if x[1] >= 500], codes
        assert deadlocks() == before
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


# ==== P1-R06: only a project's creator may become the first member of an empty project ===================
def test_an_orphaned_project_cannot_be_claimed_by_a_stranger(rls_app, db, app_role_url):  # noqa: F811 (fixture)
    ana = _register(rls_app, "ana@example.com")
    pid = ana.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]   # creating still works
    with db.engine.begin() as c:
        creator = c.scalar(text("select created_by from projects where id = :p"), {"p": pid})
        assert creator == c.scalar(text("select id from users where email = 'ana@example.com'"))
        c.execute(text("delete from project_members where project_id = :p"), {"p": pid})   # orphaned
        eve = c.scalar(text("insert into users (email, password_hash) values ('eve@example.com', 'x') returning id"))
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(eve)})
            assert c.scalar(text("select count(*) from projects where id = :p"), {"p": pid}) == 0
        with pytest.raises(DBAPIError, match="row-level security"):
            with eng.begin() as c:
                c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(eve)})
                c.execute(text("insert into project_members (project_id, user_id, role) values (:p, :e, 'owner')"),
                          {"p": pid, "e": eve})
    finally:
        eng.dispose()


# ==== re-review V5: created_by is the database's, not the client's ======================================
def test_created_by_cannot_be_chosen_or_changed_by_the_app_role(db, app_role_url):
    eve, ana = uuid.uuid4(), None
    with db.engine.begin() as c:
        ana = c.scalar(text("insert into users (email, password_hash) values ('ana@example.com', 'x') returning id"))
        c.execute(text("insert into users (id, email, password_hash) values (:i, 'eve@example.com', 'x')"), {"i": eve})
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(eve)})
            c.execute(text("insert into projects (name, created_by) values ('Bait', :a)"), {"a": ana})
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(ana)})
            assert c.scalar(text("select count(*) from projects where name = 'Bait'")) == 0   # not shown to Ana
    finally:
        eng.dispose()
    with db.engine.begin() as c:
        pid, by = c.execute(text("select id, created_by from projects where name = 'Bait'")).one()
        assert by == eve                                    # the database recorded who really created it
        c.execute(text("insert into project_members (project_id, user_id, role) values (:p, :e, 'owner')"),
                  {"p": pid, "e": eve})
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:                               # a member cannot rewrite it either
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(eve)})
            c.execute(text("update projects set created_by = :a, name = 'Renamed' where id = :p"), {"a": ana, "p": pid})
    finally:
        eng.dispose()
    with db.engine.connect() as c:
        assert c.execute(text("select name, created_by from projects where id = :p"), {"p": pid}).one() == ("Renamed", eve)


# ==== re-review V7: a scan of a website deleted meanwhile is "not found", not "unavailable" ==============
def test_scan_of_a_website_deleted_meanwhile_is_404(db, tmp_path, site, monkeypatch):
    from test_auth import make_app, register
    from webcheck.queue import ScanQueue
    monkeypatch.setattr(jobs, "run_scan", Script())
    app = make_app(db, tmp_path)
    try:
        c = app.test_client()
        register(c)
        wid = c.post("/api/websites", json={"url": site + "/"}).get_json()["website"]["id"]
        real = ScanQueue._counts

        def delete_first(s, *a, **k):                        # after the role check, before the INSERT
            with db.engine.begin() as conn:
                conn.execute(text("delete from websites where id = :w"), {"w": wid})
            return real(s, *a, **k)
        monkeypatch.setattr(ScanQueue, "_counts", staticmethod(delete_first))
        r = c.post(f"/api/websites/{wid}/scan")
        assert r.status_code == 404, r.get_json()
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


# ==== P1-4: a lease belongs to one claim, not to the whole worker process ================================
def _queued_scan(db, sid):
    with db.engine.begin() as c:
        c.execute(text("insert into scans (id, url, status, owner_key, heartbeat_at) "
                       "values (:i, 'https://e.com/', 'queued', :i, now())"), {"i": sid})


def test_a_reclaimed_scan_cannot_be_saved_by_the_earlier_claim_of_the_same_process(db):
    from types import SimpleNamespace

    from webcheck.queue import claim_next
    from webcheck.store import ScanStore
    store = ScanStore(db)
    sid = uuid.uuid4().hex
    _queued_scan(db, sid)

    def job(row, result):
        j = jobs.ScanJob(row.url, sid, SimpleNamespace(__dict__={}), meta={"lease": row.lease_owner})
        j.id, j.status, j.final_status, j.result = sid, "running", "completed", result
        return j
    first = claim_next(db, store.worker_id)
    with db.engine.begin() as c:                      # requeued (as requeue_stale does), then claimed again
        c.execute(text("update scans set status = 'queued', lease_owner = null where id = :i"), {"i": sid})
    second = claim_next(db, store.worker_id)          # same process, another thread
    assert first.lease_owner != second.lease_owner
    store._save(job(first, None))                     # the stale thread finishes late: must not save
    with db.engine.connect() as c:
        assert c.scalar(text("select status from scans where id = :i"), {"i": sid}) == "running"
    with db.engine.begin() as c:                      # review Q-05: an old claim must not renew the lease either
        c.execute(text("update scans set heartbeat_at = now() - interval '10 minutes' where id = :i"), {"i": sid})
    store.touch({sid: first.lease_owner})
    with db.engine.connect() as c:
        stale = c.scalar(text("select heartbeat_at < now() - interval '5 minutes' from scans where id = :i"), {"i": sid})
    assert stale, "the earlier claim renewed the newer claim's lease"
    store.touch({sid: second.lease_owner})
    with db.engine.connect() as c:
        assert c.scalar(text("select heartbeat_at > now() - interval '1 minute' from scans where id = :i"), {"i": sid})
    store._save(job(second, None))
    with db.engine.connect() as c:
        assert c.scalar(text("select status from scans where id = :i"), {"i": sid}) == "completed"


# ==== stopping a worker hands its unfinished scans straight back ==========================================
@pytest.mark.parametrize("cancel_requested", [False, True])
def test_stopping_a_worker_hands_back_unfinished_scans(db, monkeypatch, cancel_requested):
    import threading

    from webcheck.queue import ScanQueue
    from webcheck.store import ScanStore
    from webcheck.worker import WorkerPool
    entered = threading.Event()

    def slow(url, options, progress=None, cancel_event=None):
        entered.set()
        cancel_event.wait(30)                         # until told to stop
        return {"cancelled": True, "summary": {}, "findings": [], "pages": [], "checks": [],
                "availability": {"state": "available"}}
    monkeypatch.setattr(jobs, "run_scan", slow)
    store = ScanStore(db)
    queue = ScanQueue(db, store)
    pool = WorkerPool(db, store, queue, 1)
    sid = uuid.uuid4().hex
    _queued_scan(db, sid)
    pool.start()
    try:
        assert entered.wait(20)
        if cancel_requested:
            with db.engine.begin() as c:
                c.execute(text("update scans set cancel_requested_at = now() where id = :i"), {"i": sid})
        pool.stop(timeout=0.2)                        # before the heartbeat sees a cancel (about a second)
    finally:
        pool.stop(timeout=5)
    import time
    time.sleep(0.5)                                   # the stopped thread's own save must have been skipped
    with db.engine.connect() as c:
        status, lease, attempts = c.execute(text("select status, lease_owner, attempts from scans where id = :i"),
                                            {"i": sid}).one()
    assert lease is None
    assert (status, attempts) == (("cancelled", 0) if cancel_requested else ("queued", 0)), (status, attempts)


def test_created_by_cannot_be_chosen_by_the_worker_role_either(db, worker_role_url):
    victim = uuid.uuid4()
    with db.engine.begin() as c:
        c.execute(text("insert into users (id, email, password_hash) values (:i, 'v@example.com', 'x')"), {"i": victim})
    eng = _engine(worker_role_url)
    try:
        with pytest.raises(DBAPIError, match="permission denied"):   # review Q-04: workers create no projects
            with eng.begin() as c:
                c.execute(text("insert into projects (name, created_by) values ('W', :v)"), {"v": victim})
    finally:
        eng.dispose()


# ==== review Q-04: the worker role (untrusted content) cannot reach sessions or change accounts =========
@pytest.mark.parametrize("sql", [
    "select count(*) from user_sessions",
    "select password_hash from users limit 1",
    "select email from users limit 1",
    "update users set is_platform_admin = true",
    "update project_members set role = 'owner'",
    "update internal_targets set status = 'approved'",
    "delete from audit_events",
])
def test_the_worker_role_has_least_privilege(db, worker_role_url, sql):
    eng = _engine(worker_role_url)
    try:
        with pytest.raises(DBAPIError, match="permission denied"):
            with eng.begin() as c:
                c.execute(text(sql))
    finally:
        eng.dispose()



def test_stopping_a_worker_never_releases_a_scan_another_worker_now_holds(db, monkeypatch):
    import threading
    import time

    from webcheck.queue import ScanQueue
    from webcheck.store import ScanStore
    from webcheck.worker import WorkerPool
    entered, release = threading.Event(), threading.Event()

    def slow(url, options, progress=None, cancel_event=None):
        entered.set()
        release.wait(30)                              # ignores cancel: a stuck scan
        return {"cancelled": True, "summary": {}, "findings": [], "pages": [], "checks": [],
                "availability": {"state": "available"}}
    monkeypatch.setattr(jobs, "run_scan", slow)
    store = ScanStore(db)
    pool = WorkerPool(db, store, ScanQueue(db, store), 1)
    sid = uuid.uuid4().hex
    _queued_scan(db, sid)
    pool.start()
    try:
        assert entered.wait(20)
        with db.engine.begin() as c:                  # recovered and claimed by another worker meanwhile
            c.execute(text("update scans set lease_owner = 'other:1:x#abcd1234', heartbeat_at = now() "
                           "where id = :i"), {"i": sid})
        pool.stop(timeout=0.2)
    finally:
        release.set()
        pool.stop(timeout=5)
    time.sleep(0.3)
    with db.engine.connect() as c:
        assert c.execute(text("select status, lease_owner from scans where id = :i"), {"i": sid}).one() == \
            ("running", "other:1:x#abcd1234")


# ==== review Q-02: production checks the embedded workers' role even when RLS does not apply to it ========
def test_production_refuses_embedded_workers_connected_as_the_owner(db, app_role_url):
    from app import create_app
    from config import load_settings
    from webcheck.db import DatabaseError
    with pytest.raises(DatabaseError, match="Embedded scan workers cannot work the queue safely"):
        create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_SECURE_COOKIES": "1",
                                  "WEBCHECK_EMBEDDED_WORKERS": "1", "WEBCHECK_WORKER_DATABASE_URL": db.url}),
                   start_background=False)


def test_production_runs_embedded_workers_on_the_worker_role(db, app_role_url, worker_role_url):
    from app import create_app
    from config import load_settings
    a = create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_SECURE_COOKIES": "1",
                                  "WEBCHECK_EMBEDDED_WORKERS": "1", "WEBCHECK_WORKER_DATABASE_URL": worker_role_url}),
                   start_background=False)
    try:
        assert a.extensions["webcheck_workers"].blind is False
    finally:
        a.extensions["webcheck_jobs"].shutdown(timeout=10)
        a.extensions["webcheck_db"].dispose()
        a.extensions["webcheck_worker_store"].db.dispose()


# ==== review of P1 (suspicion): a member of a system role could SET ROLE to it ==============================
def test_a_member_of_a_system_role_is_not_a_safe_web_role(db, worker_role_url):
    from webcheck.db_roles import rls_risk
    worker = make_url(worker_role_url).username
    with db.engine.begin() as c:
        can = c.scalar(text("select rolsuper or (rolcreaterole and pg_has_role(current_user, :w, "
                            "'MEMBER WITH ADMIN OPTION')) from pg_roles where rolname = current_user"), {"w": worker})
        if not can:
            pytest.skip("needs a role that may create roles and grant the worker role (CI's owner is a superuser)")
        c.execute(text("drop role if exists webcheck_sysmember_test"))
        c.execute(text("create role webcheck_sysmember_test nologin noinherit"))
    from webcheck.db_roles import apply_app_role_grants          # a web role, with the app's own grants ...
    apply_app_role_grants(db.engine, "webcheck_sysmember_test")
    with db.engine.begin() as c:                                 # ... that was also made a member of the worker role
        c.execute(text(f'grant "{worker}" to webcheck_sysmember_test'))
    try:
        with db.engine.begin() as c:
            c.execute(text("set local role webcheck_sysmember_test"))
            assert "system" in (rls_risk(c) or "")
    finally:
        with db.engine.begin() as c:                             # revoke what was granted, then drop the role
            c.execute(text(f'revoke "{worker}" from webcheck_sysmember_test'))
            for what in ("ALL TABLES", "ALL SEQUENCES", "ALL FUNCTIONS"):
                c.execute(text(f"revoke all on {what} in schema public from webcheck_sysmember_test"))
            c.execute(text("revoke usage on schema public from webcheck_sysmember_test"))
            c.execute(text("drop role webcheck_sysmember_test"))


# ==== review Q-03: verify-db detects weakened policies and tampered function bodies =======================
@pytest.mark.parametrize("tamper,expected", [
    ("ALTER POLICY websites_member ON websites USING (true) WITH CHECK (true)", "policy expressions"),
    ("CREATE POLICY zz_open ON scans FOR ALL USING (true)", "policy set"),
    ("DROP POLICY projects_platform_admin_read ON projects", "policy set"),
    ("CREATE OR REPLACE FUNCTION audit_events_server_fields() RETURNS trigger LANGUAGE plpgsql "
     "SET search_path = pg_catalog, public, pg_temp AS $$ BEGIN RETURN NEW; END $$", "function bodies"),
    ("CREATE OR REPLACE FUNCTION webcheck_is_system() RETURNS boolean LANGUAGE sql STABLE "
     "SET search_path = pg_catalog, public, pg_temp AS $$ SELECT true $$", "function bodies"),
    # re-review: trigger tampering that keeps the trigger's name
    ("ALTER TABLE audit_events ENABLE REPLICA TRIGGER audit_events_no_update_delete", "triggers exactly"),
    ("CREATE FUNCTION zz_backdate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.at := '2001-01-01'; "
     "RETURN NEW; END $$; CREATE TRIGGER zz_backdate BEFORE INSERT ON audit_events FOR EACH ROW "
     "EXECUTE FUNCTION zz_backdate()", "triggers exactly"),
    ("CREATE FUNCTION zz_noop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$; "
     "DROP TRIGGER audit_events_server_fields ON audit_events; CREATE TRIGGER audit_events_server_fields "
     "BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION zz_noop()", "triggers exactly"),
    ("DROP TRIGGER project_members_history ON project_members; CREATE TRIGGER project_members_history "
     "AFTER TRUNCATE ON project_members FOR EACH STATEMENT EXECUTE FUNCTION project_membership_record()",
     "triggers exactly"),
    # final re-check: same name, function and type, but switched off another way
    ("DROP TRIGGER audit_events_server_fields ON audit_events; CREATE TRIGGER audit_events_server_fields "
     "BEFORE INSERT ON audit_events FOR EACH ROW WHEN (false) EXECUTE FUNCTION audit_events_server_fields()",
     "triggers exactly"),
    ("DROP TRIGGER audit_events_no_update_delete ON audit_events; CREATE TRIGGER audit_events_no_update_delete "
     "BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW WHEN (OLD.id < 0) "
     "EXECUTE FUNCTION audit_events_append_only()", "triggers exactly"),
    ("DROP TRIGGER project_members_history ON project_members; CREATE TRIGGER project_members_history "
     "AFTER INSERT OR UPDATE OF added_at OR DELETE ON project_members FOR EACH ROW "
     "EXECUTE FUNCTION project_membership_record()", "triggers exactly"),
    ("CREATE SCHEMA zz_evil; CREATE FUNCTION zz_evil.audit_events_server_fields() RETURNS trigger "
     "LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$; DROP TRIGGER audit_events_server_fields ON audit_events; "
     "CREATE TRIGGER audit_events_server_fields BEFORE INSERT ON audit_events FOR EACH ROW "
     "EXECUTE FUNCTION zz_evil.audit_events_server_fields()", "triggers exactly"),
    # final review: rules, inheritance, deferred constraint triggers
    ("CREATE RULE zz_drop AS ON INSERT TO audit_events DO INSTEAD NOTHING", "rewrite rules"),
    ("CREATE RULE zz_drop AS ON INSERT TO project_membership_events DO INSTEAD NOTHING", "rewrite rules"),
    ("CREATE RULE zz_noop AS ON UPDATE TO audit_events DO INSTEAD NOTHING", "rewrite rules"),
    ("CREATE TABLE zz_audit_child () INHERITS (audit_events)", "inherit"),
    ("DROP TRIGGER project_members_history ON project_members; CREATE CONSTRAINT TRIGGER project_members_history "
     "AFTER INSERT OR UPDATE OR DELETE ON project_members DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
     "EXECUTE FUNCTION project_membership_record()", "triggers exactly"),
])
def test_verify_db_detects_tampering(db, tamper, expected):
    from webcheck.db_verify import verify
    with db.engine.connect() as c:
        before = {ch.name for ch in verify(c)[0] if ch.ok is False}
        assert not before, before                       # a freshly migrated database matches the fingerprints
        c.rollback()                                    # end the read's implicit transaction
        tx = c.begin()
        try:
            c.execute(text(tamper))
            failed = [ch.name for ch in verify(c)[0] if ch.ok is False]
        finally:
            tx.rollback()                               # DDL is transactional: nothing stays changed
        assert any(expected in n for n in failed), failed



# ==== review Q-07: a hand-back and a re-claim in the same process give a new lease ======================
def test_a_handed_back_scan_gets_a_new_lease_when_claimed_again(db):
    from webcheck.queue import claim_next
    from webcheck.store import ScanStore
    store = ScanStore(db)
    sid = uuid.uuid4().hex
    _queued_scan(db, sid)
    first = claim_next(db, store.worker_id)
    with db.engine.begin() as c:                      # what WorkerPool._release_unfinished does
        c.execute(text("update scans set status = 'queued', lease_owner = null, "
                       "attempts = greatest(attempts - 1, 0) where id = :i"), {"i": sid})
    second = claim_next(db, store.worker_id)
    assert second.attempts == first.attempts and second.lease_owner != first.lease_owner


# ==== re-review: `alembic stamp` downwards and offline downgrades =========================================
def test_stamp_to_an_older_revision_still_works(database_url):
    from alembic import command
    from test_review_round2 import _cfg, _reset
    _reset(database_url)
    try:
        command.stamp(_cfg(database_url), "0013")      # a recovery command: no migration runs, no check
        command.stamp(_cfg(database_url), "head")
    finally:
        _reset(database_url)


def test_offline_downgrades_are_refused_with_a_clear_reason(database_url, capsys):
    from alembic import command
    from test_review_round2 import _cfg
    capsys.readouterr()
    with pytest.raises(Exception, match="Offline .--sql. downgrades .*not supported"):
        command.downgrade(_cfg(database_url), "0019:0013", sql=True)
    assert "DROP" not in capsys.readouterr().out          # refused before any SQL was written
    command.downgrade(_cfg(database_url), "0019:0017", sql=True)   # no data checks on the way: allowed
    assert "DROP TRIGGER projects_created_by" in capsys.readouterr().out


# ==== final review Q-14: a schema searched before public cannot shadow WebCheck's tables ===================
def test_a_shadow_schema_cannot_bypass_rls_for_webcheck_connections(db, app_role_url):
    from webcheck.db import Database
    from webcheck.db_verify import verify
    app_role = make_url(app_role_url).username
    owner, pid, eve = _owner_project(db)
    with db.engine.begin() as c:
        c.execute(text("insert into websites (project_id, user_id, name, url, normalized_url) "
                       "values (:p, :u, 'S', 'https://e.com/', 'https://e.com/')"), {"p": pid, "u": owner})
        # an owner-made schema named after the app role: first in the default search_path ("$user", public);
        # its view runs with the owner's rights, which bypass RLS
        c.execute(text(f'create schema "{app_role}"'))
        c.execute(text(f'create view "{app_role}".websites as select * from public.websites'))
        c.execute(text(f'grant usage on schema "{app_role}" to "{app_role}"'))
        c.execute(text(f'grant select on "{app_role}".websites to "{app_role}"'))
    app_db = Database(app_role_url, pool_size=1)
    try:
        with app_db.engine.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(eve)})
            assert c.scalar(text("select count(*) from websites")) == 0      # public.websites, under RLS
        with db.engine.connect() as c:
            failed = {ch.name for ch in verify(c)[0] if ch.ok is False}
        assert "no schemas besides public" in failed
    finally:
        app_db.dispose()
        with db.engine.begin() as c:
            c.execute(text(f'drop schema "{app_role}" cascade'))


def test_verify_db_fails_on_preset_role_settings(db):
    from webcheck.db_verify import verify
    name = make_url(db.url).database                  # scoped to this database: role settings are cluster-wide,
    with db.engine.begin() as c:                      # and parallel suites on other databases must not interfere
        c.execute(text(f'alter role current_user in database "{name}" set lock_timeout = \'1s\''))
    try:
        with db.engine.connect() as c:
            detail = [ch.detail for ch in verify(c)[0] if ch.name == "no database or role settings are preset for WebCheck"]
        assert detail and "lock_timeout" in detail[0] and "OID" not in detail[0]
    finally:
        with db.engine.begin() as c:
            c.execute(text(f'alter role current_user in database "{name}" reset lock_timeout'))


def test_verify_db_fails_on_a_database_search_path_setting(db):
    from webcheck.db_verify import verify
    name = make_url(db.url).database
    with db.engine.begin() as c:
        c.execute(text(f'alter database "{name}" set search_path = zz_shadow, public'))
    try:
        with db.engine.connect() as c:
            failed = {ch.name for ch in verify(c)[0] if ch.ok is False}
        assert "no database or role settings are preset for WebCheck" in failed
    finally:
        with db.engine.begin() as c:
            c.execute(text(f'alter database "{name}" reset search_path'))
