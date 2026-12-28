"""P0 retest criteria generated from the URL map (F-01, F-03).

* Every state-changing route writes an audit event when it succeeds, unless it is listed in
  AUDIT_EXEMPT with a reason. A new POST/PATCH/DELETE route with no entry here fails the test.
* Every state-changing, project-scoped route refuses a viewer (a member who may see the data
  but not change it): a route that forgot its role check fails here, closed.
"""
import pytest
from sqlalchemy import func, select, text

import jobs
from test_auth import PASSWORD, make_app, register, token
from test_history import LINK, Script
from webcheck.models import AuditEvent

AUDIT_EXEMPT = {
    "notifications.api_read": "marks one of the user's own alerts as read; no security state",
    "notifications.api_read_all": "same, for all of the user's alerts",
    "notifications.read_page": "page form of notifications.api_read",
    "notifications.read_all_page": "page form of notifications.api_read_all",
}


def state_changing(app):
    return {(m, r.rule, r.endpoint) for r in app.url_map.iter_rules()
            for m in r.methods - {"GET", "HEAD", "OPTIONS"}}


@pytest.fixture()
def world(db, tmp_path, site, monkeypatch):
    script = Script()
    monkeypatch.setattr(jobs, "run_scan", script)
    app = make_app(db, tmp_path)
    owner, viewer, sec = app.test_client(), app.test_client(), app.test_client()
    register(owner)
    register(viewer, email="viewer@example.com")
    register(sec, email="sec@example.com")
    import webcheck.__main__ as cli
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    cli.main(["grant-admin", "sec@example.com"])
    pid = owner.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
    owner.post(f"/api/projects/{pid}/members", json={"email": "viewer@example.com", "role": "viewer"})
    wid = owner.post("/api/websites", json={"url": site + "/", "project_id": pid}).get_json()["website"]["id"]
    with db.session() as s:
        ids = {e: str(i) for e, i in s.execute(text("select email, id from users"))}
    yield {"app": app, "db": db, "site": site, "script": script, "owner": owner, "viewer": viewer, "sec": sec,
           "pid": pid, "wid": wid, "ids": ids}
    app.extensions["webcheck_jobs"].shutdown(timeout=30)
    app.extensions["webcheck_db"].dispose()


def _count(db):
    with db.session() as s:
        return s.scalar(select(func.count()).select_from(AuditEvent))


def _wait_idle(app):
    import time
    end = time.time() + 20
    while time.time() < end and app.extensions["webcheck_jobs"].active_count():
        time.sleep(0.02)


TARGET = {"hostname": "staging.team.example", "networks": ["10.1.2.0/26"], "ports": [443],
          "reason": "Staging regression tests", "days": 7}


def test_every_state_changing_route_is_audited(world):
    w = world
    app, db, o, sec, pid, wid, site = w["app"], w["db"], w["owner"], w["sec"], w["pid"], w["wid"], w["site"]
    state = {}

    def scan(client, path, **kw):
        w["script"].queue.append(([LINK], "available"))
        r = client.post(path, **kw)
        _wait_idle(app)
        return r

    def new_site(path="/x"):
        return o.post("/api/websites", json={"url": site + path, "project_id": pid}).get_json()["website"]["id"]

    def target():
        return o.post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]

    def long_scan():
        import threading
        gate = threading.Event()
        state["gate"] = gate
        jobs.run_scan = lambda url, opts, progress=None, cancel_event=None: (gate.wait(10) or True) and \
            Script.__call__(type("S", (), {"queue": [([], "available")]})(), url, opts)
        return o.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]

    calls = {
        "projects.api_create": lambda: o.post("/api/projects", json={"name": "Second"}),
        "projects.api_rename": lambda: o.patch(f"/api/projects/{pid}", json={"name": "Team 2"}),
        "projects.api_add_member": lambda: (register(app.test_client(), email="new@example.com"),
                                            o.post(f"/api/projects/{pid}/members",
                                                   json={"email": "new@example.com", "role": "tester"}))[1],
        "projects.api_change_role": lambda: o.patch(f"/api/projects/{pid}/members/{w['ids']['viewer@example.com']}",
                                                    json={"role": "tester"}),
        "projects.api_remove_member": lambda: o.delete(
            f"/api/projects/{pid}/members/{_uid(db, 'new@example.com')}"),
        "projects.api_request_target": lambda: o.post(f"/api/projects/{pid}/targets", json=TARGET),
        "projects.api_approve_target": lambda: sec.post(f"/api/admin/targets/{target()}/approve"),
        "projects.api_reject_target": lambda: sec.post(f"/api/admin/targets/{target()}/reject"),
        "projects.api_revoke_target": lambda: o.post(f"/api/targets/{target()}/revoke"),
        "websites.api_create": lambda: o.post("/api/websites", json={"url": site + "/api", "project_id": pid}),
        "websites.api_update": lambda: o.patch(f"/api/websites/{wid}", json={"name": "Renamed"}),
        "websites.api_delete": lambda: o.delete(f"/api/websites/{new_site('/del')}"),
        "websites.api_scan": lambda: scan(o, f"/api/websites/{wid}/scan"),
        "websites.create_page": lambda: o.post("/websites", data={"csrf_token": token(o, "/websites"),
                                                                  "url": site + "/page"}),
        "websites.edit_page": lambda: o.post(f"/websites/{wid}/edit", data={"csrf_token": token(o, "/websites"),
                                                                             "name": "Edited"}),
        "websites.monitoring_page": lambda: o.post(f"/websites/{wid}/monitoring",
                                                   data={"csrf_token": token(o, "/websites"), "enabled": "1"}),
        "websites.delete_page": lambda: o.post(f"/websites/{new_site('/pdel')}/delete",
                                               data={"csrf_token": token(o, "/websites")}),
        "websites.scan_page": lambda: scan(o, f"/websites/{wid}/scan", data={"csrf_token": token(o, "/websites")}),
        "start_scan": lambda: scan(o, "/api/scan", json={"url": site + "/"}),
        "cancel_scan": lambda: (lambda sid: (o.post(f"/api/scan/{sid}/cancel"), state["gate"].set(),
                                             _wait_idle(app))[0])(long_scan()),
        "auth.api_revoke_session": lambda: _revoke_own_session(app),
        "auth.register": lambda: register(app.test_client(), email="reg@example.com"),
        "auth.login": lambda: (lambda c: c.post("/login", data={"csrf_token": token(c), "email": "ana@example.com",
                                                                "password": PASSWORD}))(app.test_client()),
        "auth.logout": lambda: (lambda c: (c.post("/login", data={"csrf_token": token(c), "email": "ana@example.com",
                                                                  "password": PASSWORD}),
                                           c.post("/logout", data={"csrf_token": token(c, "/")}))[1])(app.test_client()),
    }
    all_endpoints = {e for _, _, e in state_changing(app)}
    missing = all_endpoints - set(calls) - set(AUDIT_EXEMPT)
    assert not missing, f"state-changing routes with no audit check: {sorted(missing)}"
    real_run = jobs.run_scan
    for endpoint, call in calls.items():
        before = _count(db)
        r = call()
        jobs.run_scan = real_run
        assert r.status_code < 400, f"{endpoint}: {r.status_code} {r.get_data(as_text=True)[:200]}"
        assert _count(db) > before, f"{endpoint} succeeded without writing an audit event"


def _revoke_own_session(app):
    c = app.test_client()
    register(c, email="ses@example.com")
    sid = c.get("/api/account/sessions").get_json()["sessions"][0]["id"]
    return c.post(f"/api/account/sessions/{sid}/revoke")


def _uid(db, email):
    with db.session() as s:
        return str(s.scalar(text("select id from users where email = :e"), {"e": email}))


def test_every_project_scoped_change_refuses_a_viewer(world):
    """A viewer can see the project, so a missing role check would show up as a 2xx here."""
    w = world
    app, v, pid, wid = w["app"], w["viewer"], w["pid"], w["wid"]
    tid = w["owner"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    values = {"project_id": pid, "website_id": wid, "target_id": tid, "member_id": w["ids"]["ana@example.com"]}
    checked = 0
    for method, rule, _endpoint in sorted(state_changing(app)):
        args = [a for a in values if f"<{a}>" in rule]
        if not args:
            continue
        path = rule
        for a in args:
            path = path.replace(f"<{a}>", values[a])
        if path.startswith("/api/"):
            r = getattr(v, method.lower())(path, json={"name": "x", "role": "owner", **TARGET,
                                                       "monitoring": {"enabled": True}})
        else:
            r = getattr(v, method.lower())(path, data={"csrf_token": token(v, "/websites"), "name": "x",
                                                       "enabled": "1"})
        assert r.status_code == 403, f"viewer {method} {rule}: {r.status_code}"
        checked += 1
    assert checked >= 15
    assert w["owner"].get(f"/api/websites/{wid}").get_json()["website"]["name"] != "x"
