"""P0 (F-01, F-03): projects, roles, the policy function and the audit trail (PostgreSQL).

The role x action matrix below is generated from webcheck.policy.PERMISSIONS, so a
permission change that is not reflected in the routes fails here.
"""
import threading
import time

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

import jobs
from test_auth import invite, make_app, register
from test_history import LINK, Script, run
from webcheck import policy
from webcheck.models import PROJECT_ROLES, AuditEvent, Notification, ProjectMember


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


@pytest.fixture()
def script(monkeypatch):
    s = Script()
    monkeypatch.setattr(jobs, "run_scan", s)
    return s


def client_for(app, email):
    c = app.test_client()
    assert register(c, email=email).status_code == 302
    return c


def team(app, site, *roles):
    """Ana owns a team project with one website; one member per role in ``roles``. Returns (pid, wid, clients)."""
    ana = client_for(app, "ana@example.com")
    pid = ana.post("/api/projects", json={"name": "QA team"}).get_json()["project"]["id"]
    wid = ana.post("/api/websites", json={"url": site + "/", "project_id": pid}).get_json()["website"]["id"]
    clients = {"owner": ana}
    for role in roles:
        c = client_for(app, f"{role}@example.com")
        r = invite(app, ana, pid, f"{role}@example.com", role)
        assert r.status_code == 202, r.get_json()
        clients[role] = c
    return pid, wid, clients


# ---- the policy function --------------------------------------------------------------------------
def test_policy_denies_unknown_actions_and_roles():
    assert not policy.allows("owner", "does.not.exist")
    assert not policy.allows("superuser", "website.view")
    assert not policy.allows(None, "website.view")
    for action in policy.PLATFORM_ACTIONS:                 # no project role grants platform actions
        assert not any(policy.allows(r, action) for r in PROJECT_ROLES)


def test_roles_are_cumulative():
    for action in policy.PERMISSIONS:
        granted = [policy.allows(r, action) for r in PROJECT_ROLES]
        assert granted == sorted(granted), f"{action}: a higher role has fewer rights"
        assert granted[-1], f"{action}: not even an owner may do it"


def test_platform_admin_needs_the_flag_and_an_active_account():
    class U:
        is_active, is_platform_admin = True, True
    assert policy.platform_allows(U(), "target.approve")
    assert not policy.platform_allows(U(), "website.delete")          # project actions are not platform actions
    U.is_active = False
    assert not policy.platform_allows(U(), "target.approve")
    assert not policy.platform_allows(None, "target.approve")


# ---- generated role x action matrix --------------------------------------------------------------
def _calls(pid, wid, site):
    """action -> (method, path, json, success statuses)."""
    return {
        "website.view": ("get", f"/api/websites/{wid}", None, {200}),
        "scan.view": ("get", f"/api/websites/{wid}/scans", None, {200}),
        "project.members.view": ("get", f"/api/projects/{pid}/members", None, {200}),
        "project.view": ("get", f"/api/projects/{pid}", None, {200}),
        "website.update": ("patch", f"/api/websites/{wid}", {"name": "Renamed"}, {200}),
        "website.monitoring": ("patch", f"/api/websites/{wid}", {"monitoring": {"enabled": True}}, {200}),
        "website.create": ("post", "/api/websites", {"url": site + "/new-{role}", "project_id": pid}, {201}),
        "audit.view": ("get", f"/api/projects/{pid}/audit", None, {200}),
        "project.rename": ("patch", f"/api/projects/{pid}", {"name": "Renamed team"}, {200}),
        "project.members.manage": ("patch", f"/api/projects/{pid}/members/{{self}}", {"role": "{role}"}, {200, 400}),
    }


@pytest.mark.parametrize("role", PROJECT_ROLES)
def test_role_action_matrix(app, db, site, script, role):
    others = [r for r in PROJECT_ROLES if r != "owner"]
    pid, wid, clients = team(app, site, *others)
    c = clients[role]
    with db.session() as s:
        me = str(s.scalar(text("select id from users where email = :e"),
                          {"e": "ana@example.com" if role == "owner" else f"{role}@example.com"}))
    for action, (method, path, body, ok) in _calls(pid, wid, site).items():
        path = path.replace("{self}", me)
        if body:
            body = {k: (v.replace("{role}", role) if isinstance(v, str) else v) for k, v in body.items()}
        r = getattr(c, method)(path, **({"json": body} if body is not None else {}))
        expected = policy.allows(role, action)
        if expected:
            assert r.status_code in ok, f"{role} {action}: {r.status_code} {r.get_json()}"
        else:
            assert r.status_code == 403, f"{role} {action}: expected 403, got {r.status_code}"
    # scans: start (tester+) and delete (admin+) last, as they change state
    script.queue.append(([LINK], "available"))
    r = c.post(f"/api/websites/{wid}/scan")
    assert r.status_code == (202 if policy.allows(role, "scan.start") else 403), (role, r.status_code)
    if r.status_code == 202:
        sid = r.get_json()["scan"]["id"]
        end = time.time() + 20
        while time.time() < end and c.get(f"/api/scan/{sid}").get_json()["scan"]["status"] in ("queued", "running"):
            time.sleep(0.02)
    r = c.delete(f"/api/websites/{wid}")
    assert r.status_code == (200 if policy.allows(role, "website.delete") else 403), (role, r.status_code)


def test_non_members_get_404_for_every_project_route(app, db, site):
    pid, wid, _ = team(app, site)
    eve = client_for(app, "eve@example.com")
    for method, path, body in (("get", f"/api/projects/{pid}", None), ("patch", f"/api/projects/{pid}", {"name": "x"}),
                               ("get", f"/api/projects/{pid}/members", None),
                               ("post", f"/api/projects/{pid}/members", {"email": "eve@example.com", "role": "owner"}),
                               ("get", f"/api/projects/{pid}/audit", None),
                               ("post", "/api/websites", {"url": site + "/x", "project_id": pid}),
                               ("get", f"/api/websites/{wid}", None)):
        r = getattr(eve, method)(path, **({"json": body} if body else {}))
        assert r.status_code == 404, (method, path, r.status_code)
    assert eve.get("/api/websites").get_json()["websites"] == []


def test_viewer_sees_live_and_stored_results_but_cannot_cancel(app, db, site, monkeypatch):
    pid, wid, clients = team(app, site, "viewer", "tester")
    gate = threading.Event()

    def slow(url, options, progress=None, cancel_event=None):
        gate.wait(10)
        return _result(url, cancel_event)
    monkeypatch.setattr(jobs, "run_scan", slow)
    sid = clients["tester"].post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    assert clients["viewer"].get(f"/api/scan/{sid}").status_code == 200          # live, started by someone else
    assert any(s["id"] == sid for s in clients["viewer"].get("/api/scans").get_json()["scans"])
    assert clients["viewer"].post(f"/api/scan/{sid}/cancel").status_code == 403
    assert clients["tester"].post(f"/api/scan/{sid}/cancel").get_json()["ok"] is True
    gate.set()
    end = time.time() + 20
    while time.time() < end and clients["viewer"].get(f"/api/scan/{sid}").get_json()["scan"]["status"] == "running":
        time.sleep(0.02)
    app.extensions["webcheck_jobs"].shutdown(timeout=30)
    assert clients["viewer"].get(f"/api/scan/{sid}").status_code == 200          # stored


def _result(url, cancel_event):
    from test_history import CHECKS
    return {"target_url": url, "final_url": url, "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00", "cancelled": bool(cancel_event and cancel_event.is_set()),
            "availability": {"state": "available", "state_label": "available"},
            "summary": {"pages_scanned": 1, "total_issues": 0, "requests_made": 1, "severity_counts": {}},
            "checks": CHECKS, "findings": [], "pages": []}


# ---- membership rules ------------------------------------------------------------------------------
def test_every_account_has_a_personal_project_that_cannot_be_shared(app, db, site):
    ana = client_for(app, "ana@example.com")
    client_for(app, "bob@example.com")
    projects = ana.get("/api/projects").get_json()["projects"]
    assert [(p["name"], p["personal"], p["role"]) for p in projects] == [("Personal", True, "owner")]
    r = ana.post(f"/api/projects/{projects[0]['id']}/members", json={"email": "bob@example.com", "role": "viewer"})
    assert r.status_code == 400 and "personal project" in r.get_json()["error"]
    wid = ana.post("/api/websites", json={"url": site + "/"}).get_json()["website"]["id"]   # no project: personal
    assert ana.get(f"/api/websites/{wid}").get_json()["website"]["project_id"] == projects[0]["id"]


def test_last_owner_cannot_leave_or_be_demoted(app, db, site):
    pid, _, clients = team(app, site, "admin")
    with db.session() as s:
        ana_id = str(s.scalar(text("select id from users where email = 'ana@example.com'")))
        admin_id = str(s.scalar(text("select id from users where email = 'admin@example.com'")))
    ana = clients["owner"]
    assert ana.patch(f"/api/projects/{pid}/members/{ana_id}", json={"role": "admin"}).status_code == 400
    assert ana.delete(f"/api/projects/{pid}/members/{ana_id}").status_code == 400
    assert clients["admin"].delete(f"/api/projects/{pid}/members/{ana_id}").status_code == 403
    assert ana.patch(f"/api/projects/{pid}/members/{admin_id}", json={"role": "owner"}).status_code == 200
    assert ana.delete(f"/api/projects/{pid}/members/{ana_id}").status_code == 200      # now she may leave
    assert ana.get(f"/api/projects/{pid}").status_code == 404


def test_member_can_leave_and_loses_access(app, db, site):
    pid, wid, clients = team(app, site, "viewer")
    with db.session() as s:
        vid = str(s.scalar(text("select id from users where email = 'viewer@example.com'")))
    assert clients["viewer"].delete(f"/api/projects/{pid}/members/{vid}").status_code == 200
    assert clients["viewer"].get(f"/api/websites/{wid}").status_code == 404


def test_concurrent_demotions_never_leave_a_project_without_an_owner(app, db, site):
    pid, _, clients = team(app, site, "admin")
    with db.session() as s:
        ids = {e: str(i) for e, i in s.execute(text("select email, id from users"))}
    clients["owner"].patch(f"/api/projects/{pid}/members/{ids['admin@example.com']}", json={"role": "owner"})
    svc = app.extensions["webcheck_projects"]
    results = []

    def demote(actor, target):
        try:
            svc.change_role(actor, pid, target, "viewer")
            results.append("ok")
        except Exception as exc:
            results.append(type(exc).__name__)
    a, b = ids["ana@example.com"], ids["admin@example.com"]
    threads = [threading.Thread(target=demote, args=(a, b)), threading.Thread(target=demote, args=(b, a))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with db.session() as s:
        owners = s.scalar(select(func.count()).select_from(ProjectMember).where(
            ProjectMember.project_id == pid, ProjectMember.role == "owner"))
    assert owners >= 1, results


def test_alerts_go_to_every_project_member(app, db, site, script):
    pid, wid, clients = team(app, site, "viewer")
    run(clients["owner"], db, wid, script, [LINK])
    with db.session() as s:
        users = s.scalar(select(func.count(func.distinct(Notification.user_id))))
    assert users == 2
    assert clients["viewer"].get("/api/notifications").get_json()["notifications"]


# ---- audit trail ------------------------------------------------------------------------------------
def _actions(db):
    with db.session() as s:
        return [(a, o) for a, o in s.execute(select(AuditEvent.action, AuditEvent.outcome).order_by(AuditEvent.id))]


def test_security_events_are_audited(app, db, site, script):
    pid, wid, clients = team(app, site, "viewer")
    clients["viewer"].patch(f"/api/websites/{wid}", json={"name": "nope"})              # denied
    run(clients["owner"], db, wid, script, [LINK])
    clients["owner"].delete(f"/api/websites/{wid}")
    bad = app.test_client()
    from test_auth import login
    login(bad, email="ana@example.com", password="wrong-password-123")
    login(bad, email="nobody@example.com", password="wrong-password-123")
    acts = _actions(db)
    for expected in [("account.register", "success"), ("project.create", "success"), ("website.create", "success"),
                     ("member.invite", "success"), ("member.invite_accept", "success"), ("authz.denied", "denied"),
                     ("scan.start", "success"),
                     ("website.delete", "success"), ("auth.login", "failure")]:
        assert expected in acts, f"missing {expected} in {acts}"
    with db.session() as s:
        details = " ".join(str(d) for d in s.scalars(select(AuditEvent.details)))
        emails = list(s.scalars(select(AuditEvent.actor_email)))
    assert "wrong-password" not in details and "nobody@example.com" not in details + str(emails)


def test_audit_trail_is_append_only(app, db, site):
    """Nobody rewrites an event, not even the owner. Deleting is reserved for the owning (migration)
    role, for retention; the application's own role is covered in test_review_round2.py (R-06)."""
    client_for(app, "ana@example.com")
    with db.engine.connect() as c:
        with pytest.raises(DBAPIError, match="append-only"):
            with c.begin():
                c.execute(text("UPDATE audit_events SET action = 'x'"))
        with pytest.raises(DBAPIError, match="append-only"):
            with c.begin():
                c.execute(text("SET LOCAL webcheck.audit_purge = 'on'"))   # the old flag means nothing now
                c.execute(text("UPDATE audit_events SET action = 'x'"))
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(AuditEvent)) >= 1


def test_audit_details_never_hold_secrets():
    from webcheck.audit import _clean
    out = _clean({"password": "hunter2", "url": "https://u:p@example.com/a?token=abc", "nested": {"api_token": "x"},
                  "long": "y" * 2000})
    assert out["password"] == "[redacted]" and out["nested"]["api_token"] == "[redacted]"
    assert "u:p@" not in out["url"] and "abc" not in out["url"]
    assert len(out["long"]) == 500


def test_project_audit_visible_to_admins_only(app, db, site):
    pid, _, clients = team(app, site, "tester", "admin")
    events = clients["admin"].get(f"/api/projects/{pid}/audit").get_json()["events"]
    assert {e["action"] for e in events} >= {"project.create", "website.create", "member.invite"}
    assert clients["tester"].get(f"/api/projects/{pid}/audit").status_code == 403
    assert clients["owner"].get("/api/admin/audit").status_code == 403        # not a platform administrator


# ---- migration backfill ------------------------------------------------------------------------------
def test_upgrade_moves_existing_websites_into_personal_projects(database_url):
    """Upgrade from 0007 with M1 data: every user gets a personal project holding their websites."""
    from webcheck.db import Database, upgrade
    db = Database(database_url, pool_size=1)
    try:
        with db.engine.begin() as c:
            c.execute(text("DROP SCHEMA public CASCADE"))
            c.execute(text("CREATE SCHEMA public"))
        upgrade(database_url, "0007")
        with db.engine.begin() as c:
            for email in ("a@example.com", "b@example.com"):
                uid = c.scalar(text("insert into users (email, password_hash) values (:e, 'x') returning id"),
                               {"e": email})
                c.execute(text("insert into websites (user_id, name, url, normalized_url) "
                               "values (:u, 'Site', 'https://example.com/', 'https://example.com/')"), {"u": uid})
        upgrade(database_url, "head")
        with db.engine.connect() as c:
            rows = c.execute(text(
                "select u.email, p.name, m.role from websites w join projects p on p.id = w.project_id "
                "join project_members m on m.project_id = p.id join users u on u.id = m.user_id "
                "where p.personal_owner_id = w.user_id order by u.email")).all()
        assert [tuple(r) for r in rows] == [("a@example.com", "Personal", "owner"), ("b@example.com", "Personal", "owner")]
    finally:
        with db.engine.begin() as c:                      # leave the test database empty and at head
            c.execute(text("SET LOCAL webcheck.audit_purge = 'on'"))
            c.execute(text("TRUNCATE users, websites, projects, project_members, audit_events CASCADE"))
        db.dispose()


def test_permission_table_changes_are_deliberate():
    """A change to who may do what must update this table too (and be reviewed as a security change)."""
    assert policy.PERMISSIONS == {
        "project.view": "viewer", "project.members.view": "viewer", "website.view": "viewer",
        "scan.view": "viewer", "scan.start": "tester", "scan.cancel": "tester",
        "website.create": "admin", "website.update": "admin", "website.monitoring": "admin",
        "website.delete": "admin", "website.test_profile": "admin", "audit.view": "admin", "target.request": "admin",
        "project.rename": "owner", "project.members.manage": "owner",
        # Phase 2 and 4 (reviewed with them)
        "environment.view": "viewer", "environment.manage": "admin", "evidence.view": "viewer",
        "evidence.view_authenticated": "tester",
        "project.retention": "owner", "credential.view": "tester", "credential.manage": "admin", "finding.review": "tester",
        # production readiness (migration 0025, reviewed with it: NR-01..NR-10)
        "browser_auth.request": "owner", "browser_auth.view": "admin",
    }
    assert policy.PLATFORM_ACTIONS == {"target.approve", "target.revoke", "user.manage", "audit.view_all",
                                       "browser_auth.approve", "browser_auth.revoke"}


def test_platform_admin_is_granted_only_from_the_command_line_and_audited(app, db, monkeypatch, capsys):
    import webcheck.__main__ as cli
    ana = client_for(app, "ana@example.com")
    assert ana.get("/api/admin/audit").status_code == 403
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["grant-admin", "ANA@example.com"]) == 0
    assert ana.get("/api/admin/audit").status_code == 200
    assert cli.main(["grant-admin", "nobody@example.com"]) == 2
    assert cli.main(["revoke-admin", "ana@example.com"]) == 0
    assert ana.get("/api/admin/audit").status_code == 403
    assert ("admin.grant", "success") in _actions(db) and ("admin.revoke", "success") in _actions(db)
