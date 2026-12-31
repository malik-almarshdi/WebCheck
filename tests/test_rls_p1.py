"""P1 (F-11, N-10): row-level security. Run as the real application role (subject to RLS) and the
real worker role (a registered system role). The owner role used by the rest of the suite bypasses
RLS, as PostgreSQL does for table owners.

The key test: with the application's own project filters deliberately removed (a simulated query
bug), the database still returns no other project's rows.
"""
from _monitor import MONITORING_TOKEN  # noqa: E402,I001
import re
import time

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError

import jobs
from config import load_settings
from test_auth import PASSWORD, SECRET
from test_history import LINK, Script
from webcheck.db import normalise_url


def _engine(url):
    return create_engine(normalise_url(url))


def _app(db_url, tmp_path, name, **env):
    from app import create_app
    a = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_MONITORING_TOKEN": MONITORING_TOKEN,
                                  "WEBCHECK_SECRET_KEY": SECRET, "WEBCHECK_DATABASE_URL": db_url, **env}),
                   start_background=False)
    a.config.update(TESTING=True, REPORTS_DIR=str(tmp_path / name))
    return a


def _register(app, email):
    c = app.test_client()
    tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/register").get_data(as_text=True)).group(1)
    assert c.post("/register", data={"csrf_token": tok, "email": email, "password": PASSWORD,
                                     "password_confirm": PASSWORD}).status_code == 302
    return c


@pytest.fixture()
def rls_app(db, app_role_url, worker_role_url, tmp_path, monkeypatch):
    """The web app as the RLS-restricted app role; its embedded worker as the worker role."""
    monkeypatch.setattr(jobs, "run_scan", Script())
    a = _app(app_role_url, tmp_path, "rls", WEBCHECK_WORKER_DATABASE_URL=worker_role_url,
             WEBCHECK_EMBEDDED_WORKERS="1")
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()
    a.extensions["webcheck_worker_store"].db.dispose()


def _scan(app, client, wid):
    jobs.run_scan.queue.append(([LINK], "available"))
    sid = client.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    end = time.time() + 30
    while time.time() < end and client.get(f"/api/scan/{sid}").get_json()["scan"]["status"] in ("queued", "running"):
        time.sleep(0.05)
    return sid


def _world(app, site):
    ana, bob = _register(app, "ana@example.com"), _register(app, "bob@example.com")
    pid = ana.post("/api/projects", json={"name": "Ana team"}).get_json()["project"]["id"]
    wid = ana.post("/api/websites", json={"url": site + "/", "project_id": pid}).get_json()["website"]["id"]
    sid = _scan(app, ana, wid)
    ana.post(f"/api/projects/{pid}/targets", json={"hostname": "stg.ana.example", "networks": ["10.9.8.0/26"],
                                                   "ports": [443], "reason": "staging regression tests", "days": 7})
    bob_wid = bob.post("/api/websites", json={"url": site + "/bob"}).get_json()["website"]["id"]
    return ana, bob, pid, wid, sid, bob_wid


def test_the_app_works_end_to_end_as_the_restricted_role(rls_app, site):
    ana, bob, pid, wid, sid, bob_wid = _world(rls_app, site)
    scan = ana.get(f"/api/scan/{sid}").get_json()["scan"]
    assert scan["status"] == "completed" and scan["result"]                 # run by the worker role
    assert ana.get("/api/notifications").get_json()["notifications"]       # alerts written by the worker role
    assert [w["id"] for w in ana.get("/api/websites").get_json()["websites"]] == [wid]
    assert [w["id"] for w in bob.get("/api/websites").get_json()["websites"]] == [bob_wid]


def test_database_still_isolates_projects_when_the_app_filters_are_removed(rls_app, site, monkeypatch):
    """Simulated query bug: every project filter in webcheck/policy.py returns all rows."""
    ana, bob, pid, wid, sid, bob_wid = _world(rls_app, site)
    import webcheck.policy as policy
    from webcheck.models import ProjectMember, Scan, Website
    monkeypatch.setattr(policy, "project_ids_where", lambda user_id, action: select(ProjectMember.project_id))
    monkeypatch.setattr(policy, "website_ids_where", lambda user_id, action: select(Website.id))
    monkeypatch.setattr(policy, "scan_visible_to", lambda user_id: Scan.id.is_not(None))
    import webcheck.dashboard as dash
    import webcheck.history as hist
    import webcheck.websites as webs
    monkeypatch.setattr(webs, "website_ids_where", policy.website_ids_where)
    monkeypatch.setattr(dash, "website_ids_where", policy.website_ids_where)
    monkeypatch.setattr(dash, "scan_visible_to", policy.scan_visible_to)
    monkeypatch.setattr(hist, "scan_visible_to", policy.scan_visible_to)
    assert [w["id"] for w in bob.get("/api/websites").get_json()["websites"]] == [bob_wid]
    assert bob.get(f"/api/scan/{sid}").status_code == 404
    assert sid not in str(bob.get("/api/scans").get_json())
    assert "Ana team" not in bob.get("/api/dashboard").get_data(as_text=True)
    assert bob.get(f"/api/websites/{wid}").status_code == 404
    assert bob.get(f"/api/websites/{wid}/scans").status_code == 404


def test_the_same_bug_would_leak_without_row_level_security(db, tmp_path, site, monkeypatch):
    """Baseline that makes the test above meaningful: as the owner role (RLS bypassed) the same
    simulated bug does show Ana's website to Bob."""
    monkeypatch.setattr(jobs, "run_scan", Script())
    app = _app(db.url, tmp_path, "owner")
    try:
        ana, bob, pid, wid, sid, bob_wid = _world(app, site)
        import webcheck.policy as policy
        import webcheck.websites as webs
        from webcheck.models import Website
        monkeypatch.setattr(webs, "website_ids_where", lambda user_id, action: select(Website.id))
        assert wid in [w["id"] for w in bob.get("/api/websites").get_json()["websites"]]
        assert policy
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


TABLES = ("projects", "project_members", "websites", "scans", "findings", "notifications", "alerted_issues",
          "internal_targets", "project_membership_events")


def test_raw_sql_as_the_app_role_sees_only_the_actor_s_rows(rls_app, db, app_role_url, site):
    ana, bob, pid, wid, sid, bob_wid = _world(rls_app, site)
    with db.session() as s:
        ids = {e: str(i) for e, i in s.execute(text("select email, id from users"))}
        everything = {t: s.scalar(text(f"select count(*) from {t}")) for t in TABLES}
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": ids["bob@example.com"]})
            bob_sees = {t: c.scalar(text(f"select count(*) from {t}")) for t in TABLES}
            assert c.scalar(text("select count(*) from websites where id = :w"), {"w": wid}) == 0
            assert c.execute(text("update websites set name = 'pwned' where id = :w"), {"w": wid}).rowcount == 0
            assert c.execute(text("delete from scans where id = :s"), {"s": sid}).rowcount == 0
        with pytest.raises(DBAPIError, match="row-level security"):
            with eng.begin() as c:
                c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": ids["bob@example.com"]})
                c.execute(text("insert into websites (project_id, user_id, name, url, normalized_url) "
                               "values (:p, :u, 'x', 'https://x.example/', 'https://x.example/')"),
                          {"p": pid, "u": ids["bob@example.com"]})
        with pytest.raises(DBAPIError, match="row-level security"):
            with eng.begin() as c:                       # adding yourself to someone else's project
                c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": ids["bob@example.com"]})
                c.execute(text("insert into project_members (project_id, user_id, role) values (:p, :u, 'owner')"),
                          {"p": pid, "u": ids["bob@example.com"]})
        with eng.begin() as c:                           # no actor: nothing at all
            nobody = {t: c.scalar(text(f"select count(*) from {t}")) for t in TABLES}
    finally:
        eng.dispose()
    assert all(v == 0 for v in nobody.values()), nobody
    for t in TABLES:
        assert bob_sees[t] < everything[t] or everything[t] == 0, (t, bob_sees[t], everything[t])
    assert bob_sees["internal_targets"] == 0 and bob_sees["findings"] == 0 and bob_sees["notifications"] == 0


def test_anonymous_sessions_are_isolated_under_rls(rls_app, site):
    a, b = rls_app.test_client(), rls_app.test_client()
    jobs.run_scan.queue.append(([LINK], "available"))
    sid = a.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    assert a.get(f"/api/scan/{sid}").status_code == 200
    b.get("/")
    assert b.get(f"/api/scan/{sid}").status_code == 404


def test_platform_admin_review_works_under_rls(rls_app, db, site, monkeypatch):
    ana, bob, pid, wid, sid, bob_wid = _world(rls_app, site)
    import webcheck.__main__ as cli
    sec = _register(rls_app, "sec@example.com")
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["grant-admin", "sec@example.com"]) == 0
    pending = sec.get("/api/admin/targets?status=pending").get_json()["targets"]
    assert len(pending) == 1
    r = sec.post(f"/api/admin/targets/{pending[0]['id']}/approve")
    assert r.status_code == 200 and r.get_json()["target"]["status"] == "approved"
    assert bob.get("/api/admin/targets").status_code == 403


# ---- roles -----------------------------------------------------------------------------------------
def test_the_app_role_cannot_make_itself_a_system_role_or_rewrite_history(db, app_role_url):
    eng = _engine(app_role_url)
    try:
        for sql in ("insert into webcheck_system_roles values ('webcheck_app')",
                    "update project_membership_events set event = 'add'",
                    "delete from project_membership_events"):
            with pytest.raises(DBAPIError):
                with eng.begin() as c:
                    c.execute(text(sql))
    finally:
        eng.dispose()


def test_production_refuses_a_web_role_that_bypasses_rls(db, app_role_url, tmp_path):
    from webcheck.db import DatabaseError
    with db.engine.begin() as c:
        c.execute(text("insert into webcheck_system_roles values ('webcheck_app') on conflict do nothing"))
    try:
        from app import create_app
        with pytest.raises(DatabaseError, match="Row-level security does not apply.*system"):
            create_app(load_settings({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": SECRET,
                                      "WEBCHECK_DATABASE_URL": app_role_url}), start_background=False)
    finally:
        with db.engine.begin() as c:
            c.execute(text("delete from webcheck_system_roles where rolname = 'webcheck_app'"))


def test_worker_role_checks(db, app_role_url, worker_role_url):
    from webcheck.db import Database
    from webcheck.worker import worker_role_problem
    import re
    # the owner role is refused for owning the tables, or for being a superuser (CI's owner is one)
    for url, expected in ((worker_role_url, None), (app_role_url, "not a system role"),
                          (db.url, "owner|superuser")):
        d = Database(url, pool_size=1)
        try:
            problem = worker_role_problem(d)
        finally:
            d.dispose()
        assert (problem is None) if expected is None else bool(re.search(expected, problem or "")), (url, problem)


# ---- N-10: membership history ---------------------------------------------------------------------
def test_membership_history_is_recorded_by_the_database(rls_app, db, site):
    ana = _register(rls_app, "ana@example.com")
    _register(rls_app, "bob@example.com")
    pid = ana.post("/api/projects", json={"name": "T"}).get_json()["project"]["id"]
    from test_auth import invite
    invite(rls_app, ana, pid, "bob@example.com", "viewer")
    with db.session() as s:
        bob = str(s.scalar(text("select id from users where email = 'bob@example.com'")))
        ana_id = str(s.scalar(text("select id from users where email = 'ana@example.com'")))
    ana.patch(f"/api/projects/{pid}/members/{bob}", json={"role": "tester"})
    ana.delete(f"/api/projects/{pid}/members/{bob}")
    with db.session() as s:
        rows = s.execute(text("select event, role, actor_id::text from project_membership_events "
                              "where project_id = :p and user_id = :u order by id"), {"p": pid, "u": bob}).all()
    # SEC-04: the member joins by accepting the invitation, so the database records them as the actor of the add
    # (the inviter is in the audit trail's member.invite event)
    assert [tuple(r) for r in rows] == [("add", "viewer", bob), ("role_change", "tester", ana_id),
                                        ("remove", "tester", ana_id)]


def test_approval_rule_survives_an_audit_retention_purge(db, tmp_path, site, monkeypatch):
    """N-10: the reviewer's P13. A former member stays ineligible even after the owner purges the
    membership events from audit_events (retention)."""
    from test_review_round2 import TARGET, _grant, client_for, team, uid
    monkeypatch.setattr(jobs, "run_scan", Script())
    from test_auth import make_app
    app = make_app(db, tmp_path)
    try:
        pid, _, c = team(app, db, site, **{"sec@example.com": "viewer"})
        _grant(db, monkeypatch, "sec@example.com")
        c["ana@example.com"].delete(f"/api/projects/{pid}/members/{uid(db, 'sec@example.com')}")
        tid = c["ana@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
        with db.engine.begin() as conn:                  # retention purge by the owner role
            n = conn.execute(text("delete from audit_events where action in "
                                  "('project.create', 'member.add', 'member.remove', 'member.role_change')")).rowcount
        assert n >= 2
        assert c["sec@example.com"].post(f"/api/admin/targets/{tid}/approve").status_code == 403
        assert client_for
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_platform_admin_can_lock_but_never_change_memberships(rls_app, db, app_role_url, site):
    ana, bob, pid, wid, sid, bob_wid = _world(rls_app, site)
    eng = _engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.platform_admin', 'on', true)"))
            assert c.execute(text("select role from project_members where project_id = :p for share"),
                             {"p": pid}).all()                   # can read/lock while deciding
        with pytest.raises(DBAPIError, match="row-level security"):
            with eng.begin() as c:
                c.execute(text("select set_config('webcheck.platform_admin', 'on', true)"))
                c.execute(text("update project_members set role = 'viewer' where project_id = :p"), {"p": pid})
    finally:
        eng.dispose()
