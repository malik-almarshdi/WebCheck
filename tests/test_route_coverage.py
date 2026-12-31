"""P0 retest criteria generated from the URL map (F-01, F-03).

* Every state-changing route writes an audit event when it succeeds, unless it is listed in
  AUDIT_EXEMPT with a reason. A new POST/PATCH/DELETE route with no entry here fails the test.
* Every state-changing, project-scoped route refuses a viewer (a member who may see the data
  but not change it): a route that forgot its role check fails here, closed.
"""
import pytest
from sqlalchemy import func, select, text

import jobs
from test_auth import PASSWORD, invite, make_app, register, token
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
    from test_auth import invite
    invite(app, owner, pid, "viewer@example.com", "viewer")
    wid = owner.post("/api/websites", json={"url": site + "/", "project_id": pid}).get_json()["website"]["id"]
    with db.session() as s:
        ids = {e: str(i) for e, i in s.execute(text("select email, id from users"))}
    eid = owner.post(f"/api/projects/{pid}/environments", json={"name": "Staging"}).get_json()["environment"]["id"]
    cid = owner.post(f"/api/projects/{pid}/credentials", json=CRED).get_json()["credential"]["id"]
    yield {"app": app, "db": db, "site": site, "script": script, "owner": owner, "viewer": viewer, "sec": sec,
           "pid": pid, "wid": wid, "ids": ids, "eid": eid, "cid": cid}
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
CRED = {"name": "Team login", "kind": "form_login", "fields": {"origin": "https://team.example",
                                                               "username": "qa@team.example", "password": "pw-123456"}}
NEW_SECRET = {"fields": {"origin": "https://team.example", "username": "qa@team.example", "password": "pw-654321"}}


def bauth(wid):
    """A browser testing authorisation request for the world's website (127.0.0.1)."""
    return {"website_id": wid, "scope": ["127.0.0.1"], "owner_name": "Dana Lee", "owner_contact": "dana@team.example",
            "evidence_ref": "Signed letter SEC-1", "reason": "Browser checks", "days": 7}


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

    def auth():
        return o.post(f"/api/projects/{pid}/browser-authorizations", json=bauth(wid)).get_json()["authorization"]["id"]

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
                                            invite(app, o, pid, "new@example.com", "tester"))[1],
        "projects.api_change_role": lambda: o.patch(f"/api/projects/{pid}/members/{w['ids']['viewer@example.com']}",
                                                    json={"role": "tester"}),
        "projects.api_remove_member": lambda: o.delete(
            f"/api/projects/{pid}/members/{_uid(db, 'new@example.com')}"),
        "projects.api_request_target": lambda: o.post(f"/api/projects/{pid}/targets", json=TARGET),
        "projects.api_approve_target": lambda: sec.post(f"/api/admin/targets/{target()}/approve"),
        "projects.api_reject_target": lambda: sec.post(f"/api/admin/targets/{target()}/reject"),
        "projects.api_revoke_target": lambda: o.post(f"/api/targets/{target()}/revoke"),
        "projects.api_request_browser_auth": lambda: o.post(f"/api/projects/{pid}/browser-authorizations",
                                                            json=bauth(wid)),
        "projects.api_approve_browser_auth": lambda: sec.post(f"/api/admin/browser-authorizations/{auth()}/approve"),
        "projects.api_reject_browser_auth": lambda: sec.post(f"/api/admin/browser-authorizations/{auth()}/reject"),
        "projects.api_revoke_browser_auth": lambda: o.post(f"/api/browser-authorizations/{auth()}/revoke"),
        "websites.api_create": lambda: o.post("/api/websites", json={"url": site + "/api", "project_id": pid}),
        "websites.api_update": lambda: o.patch(f"/api/websites/{wid}", json={"name": "Renamed"}),
        "websites.api_set_test_profile": lambda: o.put(f"/api/websites/{wid}/test-profile",
                                                       json={"browser": True, "restricted_paths": ["/admin"]}),
        "websites.test_profile_page": lambda: o.post(f"/websites/{wid}/test-profile",
                                                     data={"csrf_token": token(o, "/websites"), "browser": "on"}),
        "websites.api_set_review": lambda: o.put(f"/api/websites/{wid}/reviews/{'a' * 64}", json={"status": "fixed"}),
        "websites.review_page": lambda: o.post(f"/websites/{wid}/reviews/{'b' * 64}",
                                               data={"csrf_token": token(o, "/websites"), "status": "confirmed"}),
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
        # Phase 2 and 4
        "platform.api_create_environment": lambda: o.post(f"/api/projects/{pid}/environments", json={"name": "Prod"}),
        "platform.api_update_environment": lambda: o.patch(f"/api/projects/{pid}/environments/{w['eid']}",
                                                           json={"kind": "staging"}),
        "platform.api_assign_environment": lambda: o.put(f"/api/projects/{pid}/websites/{wid}/environment",
                                                         json={"environment_id": w["eid"]}),
        "platform.api_delete_environment": lambda: o.delete(f"/api/projects/{pid}/environments/{_env(o, pid)}"),
        "platform.api_set_retention": lambda: o.put(f"/api/projects/{pid}/retention", json={"retention_days": 90}),
        "platform.api_create_credential": lambda: o.post(f"/api/projects/{pid}/credentials",
                                                         json={**CRED, "name": "Second login"}),
        "platform.api_rotate_credential": lambda: o.put(f"/api/projects/{pid}/credentials/{w['cid']}/secret",
                                                        json=NEW_SECRET),
        "platform.api_rename_credential": lambda: o.patch(f"/api/projects/{pid}/credentials/{w['cid']}",
                                                          json={"name": "Team login 2"}),
        "platform.api_delete_credential": lambda: o.delete(f"/api/projects/{pid}/credentials/{_cred(o, pid)}"),
        "platform.api_admin_deactivate": lambda: sec.post(f"/api/admin/users/{w['ids']['viewer@example.com']}/deactivate"),
        "platform.api_admin_activate": lambda: sec.post(f"/api/admin/users/{w['ids']['viewer@example.com']}/activate"),
        "platform.api_admin_unlock": lambda: sec.post(f"/api/admin/users/{w['ids']['viewer@example.com']}/unlock-signin"),
        # production readiness: identity
        "platform.api_admin_reset_link": lambda: sec.post(f"/api/admin/users/{w['ids']['viewer@example.com']}/reset-link"),
        "platform.api_admin_sign_out": lambda: sec.post(f"/api/admin/users/{w['ids']['viewer@example.com']}/sign-out"),
        "platform.api_admin_mfa_reset": lambda: sec.post(f"/api/admin/users/{w['ids']['viewer@example.com']}/mfa-reset"),
        "projects.api_revoke_invitation": lambda: o.delete(
            f"/api/projects/{pid}/invitations/{_invitation(o, pid, 'withdrawn@example.com')['id']}"),
        "auth.invitation": lambda: _accept_new(app, _invitation(o, pid, 'joiner@example.com')["link"]),
        "auth.forgot": lambda: (lambda c: c.post("/forgot", data={"csrf_token": token(c, "/forgot"),
                                                                   "email": "ana@example.com"}))(app.test_client()),
        "auth.reset": lambda: _reset(app, sec, db, "resetme@example.com"),
        "auth.password_change": lambda: _password_change(app, "pw@example.com"),
        "auth.mfa_enable": lambda: _mfa_enable(app, "mfa1@example.com")[0],
        "auth.login_mfa": lambda: _mfa_login(app, "mfa2@example.com"),
        "auth.mfa_disable": lambda: _mfa_disable(app, "mfa3@example.com"),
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


def _invitation(o, pid, email, role="viewer"):
    r = o.post(f"/api/projects/{pid}/members", json={"email": email, "role": role})
    assert r.status_code == 202, r.get_json()
    return r.get_json()["invitation"]


def _accept_new(app, link):
    from urllib.parse import urlsplit
    c, path = app.test_client(), urlsplit(link).path
    return c.post(path, data={"csrf_token": token(c, path), "password": PASSWORD, "password_confirm": PASSWORD})


def _account(app, email):
    """A signed-in client for a new account, created through the service (the routes' sign-up limit of
    10 per IP and hour would otherwise run out in this test)."""
    from test_auth import login
    app.extensions["webcheck_auth"].register(email, PASSWORD, client=f"test-{email}")
    c = app.test_client()
    assert login(c, email=email).status_code == 302
    return c


def _reset(app, sec, db, email):
    from urllib.parse import urlsplit
    _account(app, email)
    link = sec.post(f"/api/admin/users/{_uid(db, email)}/reset-link").get_json()["link"]
    c, path = app.test_client(), urlsplit(link).path
    new = PASSWORD + "-new"
    return c.post(path, data={"csrf_token": token(c, path), "password": new, "password_confirm": new})


def _password_change(app, email):
    c = _account(app, email)
    new = PASSWORD + "-changed"
    return c.post("/account/password", data={"csrf_token": token(c, "/account/password"), "password": PASSWORD,
                                             "new_password": new, "new_password_confirm": new})


def _mfa_enable(app, email):
    """Sign up, read the setup key from the security page, turn two-step sign-in on. (response, secret, client)"""
    import re
    import time

    from webcheck.identity import totp_at
    c = _account(app, email)
    page = c.get("/account/security").get_data(as_text=True)    # one visit: its setup key and its form token
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    secret = re.search(r'<code class="d-block[^"]*">([A-Z2-7]+)</code>', page).group(1)
    r = c.post("/account/mfa/enable", data={"csrf_token": csrf, "password": PASSWORD,
                                            "code": totp_at(secret, int(time.time() // 30))})
    return r, secret, c


def _mfa_login(app, email):
    import time

    from webcheck.identity import totp_at
    _r, secret, _c = _mfa_enable(app, email)
    c = app.test_client()
    first = c.post("/login", data={"csrf_token": token(c), "email": email, "password": PASSWORD})
    assert first.status_code == 302 and "/login/mfa" in first.headers["Location"]
    return c.post("/login/mfa", data={"csrf_token": token(c, "/login/mfa"),
                                      "code": totp_at(secret, int(time.time() // 30) + 1)})


def _mfa_disable(app, email):
    import re
    r, _secret, c = _mfa_enable(app, email)
    code = re.findall(r"\b[0-9a-f]{6}-[0-9a-f]{6}\b", r.get_data(as_text=True))[0]      # a recovery code
    return c.post("/account/mfa/disable", data={"csrf_token": token(c, "/"),
                                                "password": PASSWORD, "code": code})


def _env(o, pid):
    import uuid
    return o.post(f"/api/projects/{pid}/environments",
                  json={"name": f"Temp {uuid.uuid4().hex[:8]}"}).get_json()["environment"]["id"]


def _cred(o, pid):
    import uuid
    return o.post(f"/api/projects/{pid}/credentials",
                  json={**CRED, "name": f"Temp {uuid.uuid4().hex[:8]}"}).get_json()["credential"]["id"]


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
    values = {"project_id": pid, "website_id": wid, "target_id": tid, "member_id": w["ids"]["ana@example.com"],
              "environment_id": w["eid"], "credential_id": w["cid"]}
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
                                                       "monitoring": {"enabled": True}, "retention_days": 30,
                                                       "environment_id": w["eid"], "kind": "staging", **NEW_SECRET})
        else:
            r = getattr(v, method.lower())(path, data={"csrf_token": token(v, "/websites"), "name": "x",
                                                       "enabled": "1"})
        assert r.status_code == 403, f"viewer {method} {rule}: {r.status_code}"
        checked += 1
    assert checked >= 15
    assert w["owner"].get(f"/api/websites/{wid}").get_json()["website"]["name"] != "x"


# ---- every route, generated from the URL map: non-members see nothing (review: missing tests) --------
def _fill(rule, values):
    path = rule
    for a in values:
        path = path.replace(f"<{a}>", values[a])
    return path


def test_every_route_including_pages_refuses_a_non_member(world, db):
    """Every rule in the URL map, every method, HTML pages included, as a signed-in outsider.

    Routes with an id in the path must not succeed; routes without one (lists, dashboards, pages)
    may succeed but must not show any of the project's data.
    """
    w = world
    app, o, pid, wid = w["app"], w["owner"], w["pid"], w["wid"]
    w["script"].queue.append(([LINK], "available"))
    sid = o.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    _wait_idle(app)
    o.patch(f"/api/websites/{wid}", json={"name": "Secret Team Site"})
    tid = o.post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    nid = w["viewer"].get("/api/notifications").get_json()["notifications"][0]["id"]
    sess = o.get("/api/account/sessions").get_json()["sessions"][0]["id"]
    from webcheck.evidence import EvidenceWriter
    ev = EvidenceWriter(db).add(sid, "text", "team.txt", "Secret Team Site evidence")
    values = {"project_id": pid, "website_id": wid, "scan_id": sid, "target_id": tid, "nid": str(nid),
              "member_id": w["ids"]["ana@example.com"], "session_id": sess, "environment_id": w["eid"],
              "credential_id": w["cid"], "evidence_id": str(ev), "user_id": w["ids"]["viewer@example.com"]}
    eve = app.test_client()
    register(eve, email="eve@example.com")
    markers = ("Secret Team Site", "staging.team.example", sid, wid, tid, "Team 2", "viewer@example.com")
    checked = 0
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        if rule.endpoint == "static" or any(a not in values for a in rule.arguments):
            continue
        path = _fill(rule.rule, values)
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            if path in ("/logout",):
                continue                                          # ends eve's own session only
            kwargs = {}
            if method != "GET":
                kwargs = {"json": {"name": "x", "role": "owner", "email": "eve@example.com", **TARGET}} \
                    if path.startswith("/api/") else \
                    {"data": {"csrf_token": token(eve, "/websites"), "name": "x", "url": w["site"] + "/eve"}}
            r = getattr(eve, method.lower())(path, **kwargs)
            body = r.get_data(as_text=True)
            assert not any(m in body for m in markers), f"{method} {rule.rule} leaked project data"
            if rule.arguments:
                allowed = (403,) if rule.rule.startswith("/api/admin/") else (404, 409)
                assert r.status_code in allowed, f"{method} {rule.rule}: {r.status_code}"
            checked += 1
    assert checked >= 50
    assert o.get(f"/api/websites/{wid}").get_json()["website"]["name"] == "Secret Team Site"


# ---- tester / admin / owner boundaries for every project-scoped change ------------------------------
SCOPED_ACTIONS = {
    "websites.api_update": "website.update", "websites.edit_page": "website.update",
    "websites.api_set_test_profile": "website.test_profile", "websites.test_profile_page": "website.test_profile",
    "websites.api_set_review": "finding.review", "websites.review_page": "finding.review",
    "websites.monitoring_page": "website.monitoring",
    "websites.api_delete": "website.delete", "websites.delete_page": "website.delete",
    "websites.api_scan": "scan.start", "websites.scan_page": "scan.start",
    "websites.api_create": "website.create", "websites.create_page": "website.create",
    "projects.api_rename": "project.rename",
    "projects.api_add_member": "project.members.manage", "projects.api_change_role": "project.members.manage",
    "projects.api_remove_member": "project.members.manage",
    "projects.api_revoke_invitation": "project.members.manage",
    "projects.api_request_target": "target.request", "projects.api_revoke_target": "target.request",
    "projects.api_request_browser_auth": "browser_auth.request", "projects.api_revoke_browser_auth": "browser_auth.request",
    "cancel_scan": "scan.cancel",
    # Phase 2 and 4
    "platform.api_create_environment": "environment.manage", "platform.api_update_environment": "environment.manage",
    "platform.api_delete_environment": "environment.manage", "platform.api_assign_environment": "website.update",
    "platform.api_set_retention": "project.retention",
    "platform.api_create_credential": "credential.manage", "platform.api_rotate_credential": "credential.manage",
    "platform.api_rename_credential": "credential.manage", "platform.api_delete_credential": "credential.manage",
}
PLATFORM_ONLY = {"projects.api_approve_target", "projects.api_reject_target",
                 "projects.api_approve_browser_auth", "projects.api_reject_browser_auth"}


def test_scoped_action_table_covers_every_project_scoped_route(world):
    scoped = {e for m, r, e in state_changing(world["app"])
              if any(a in r for a in ("<project_id>", "<website_id>", "<target_id>", "<member_id>", "<scan_id>",
                                      "<auth_id>"))}
    scoped |= {"websites.api_create", "websites.create_page"}
    assert scoped - PLATFORM_ONLY == set(SCOPED_ACTIONS), sorted(scoped ^ set(SCOPED_ACTIONS))


@pytest.mark.parametrize("role", ["viewer", "tester", "admin", "owner"])
def test_role_boundaries_for_every_project_scoped_change(db, tmp_path, site, monkeypatch, role):
    from webcheck.policy import allows
    import threading as _t
    monkeypatch.setattr(jobs, "run_scan", Script())
    app = make_app(db, tmp_path)
    try:
        owner, me = app.test_client(), app.test_client()
        register(owner)
        register(me, email="me@example.com")
        register(app.test_client(), email="extra@example.com")
        pid = owner.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
        from test_auth import invite
        invite(app, owner, pid, "me@example.com", role)
        invite(app, owner, pid, "extra@example.com", "viewer")
        extra = _uid(db, "extra@example.com")

        def site_id(path):
            return owner.post("/api/websites", json={"url": site + path, "project_id": pid}).get_json()["website"]["id"]
        wid = site_id("/main")

        def form(path, **data):
            return me.post(path, data={"csrf_token": token(me, "/websites"), **data})

        def running_scan():
            gate = _t.Event()
            jobs.run_scan = lambda url, o, progress=None, cancel_event=None: (gate.wait(10), Script.__call__(
                type("S", (), {"queue": [([], "available")]})(), url, o))[1]
            sid = owner.post(f"/api/websites/{site_id('/cancel')}/scan").get_json()["scan"]["id"]
            return sid, gate

        def cancel():
            sid, gate = running_scan()
            r = me.post(f"/api/scan/{sid}/cancel")
            gate.set()
            _wait_idle(app)
            jobs.run_scan = Script()
            return r

        def scan(call):
            jobs.run_scan.queue.append(([LINK], "available"))
            r = call()
            _wait_idle(app)
            return r
        calls = {
            "websites.api_update": lambda: me.patch(f"/api/websites/{wid}", json={"name": "N"}),
            "websites.api_set_test_profile": lambda: me.put(f"/api/websites/{wid}/test-profile", json={}),
            "websites.test_profile_page": lambda: form(f"/websites/{wid}/test-profile"),
            "websites.api_set_review": lambda: me.put(f"/api/websites/{wid}/reviews/{'c' * 64}",
                                                      json={"status": "confirmed"}),
            "websites.review_page": lambda: form(f"/websites/{wid}/reviews/{'d' * 64}", status="confirmed"),
            "websites.edit_page": lambda: form(f"/websites/{wid}/edit", name="N2"),
            "websites.monitoring_page": lambda: form(f"/websites/{wid}/monitoring", enabled="1"),
            "websites.api_scan": lambda: scan(lambda: me.post(f"/api/websites/{wid}/scan")),
            "websites.scan_page": lambda: scan(lambda: form(f"/websites/{wid}/scan")),
            "websites.api_create": lambda: me.post("/api/websites", json={"url": site + "/c1", "project_id": pid}),
            "websites.create_page": lambda: form("/websites", url=site + "/c2", project_id=pid),
            "projects.api_rename": lambda: me.patch(f"/api/projects/{pid}", json={"name": "Team R"}),
            "projects.api_add_member": lambda: (register(app.test_client(), email="new@example.com"),
                                                me.post(f"/api/projects/{pid}/members",
                                                        json={"email": "new@example.com", "role": "viewer"}))[1],
            "projects.api_change_role": lambda: me.patch(f"/api/projects/{pid}/members/{extra}",
                                                         json={"role": "tester"}),
            "projects.api_request_target": lambda: me.post(f"/api/projects/{pid}/targets", json=TARGET),
            "projects.api_revoke_target": lambda: me.post(
                f"/api/targets/{owner.post(f'/api/projects/{pid}/targets', json=TARGET).get_json()['target']['id']}"
                "/revoke"),
            "projects.api_request_browser_auth": lambda: me.post(f"/api/projects/{pid}/browser-authorizations",
                                                                 json=bauth(wid)),
            "projects.api_revoke_browser_auth": lambda: me.post(
                f"/api/browser-authorizations/{owner.post(f'/api/projects/{pid}/browser-authorizations', json=bauth(wid)).get_json()['authorization']['id']}"
                "/revoke"),
            "cancel_scan": cancel,
            "projects.api_remove_member": lambda: me.delete(f"/api/projects/{pid}/members/{extra}"),
            "projects.api_revoke_invitation": lambda: me.delete(
                f"/api/projects/{pid}/invitations/{_invitation(owner, pid, f'w-{role}@example.com')['id']}"),
            "websites.api_delete": lambda: me.delete(f"/api/websites/{site_id('/d1')}"),
            "websites.delete_page": lambda: form(f"/websites/{site_id('/d2')}/delete"),
            "platform.api_create_environment": lambda: me.post(f"/api/projects/{pid}/environments", json={"name": "E1"}),
            "platform.api_update_environment": lambda: me.patch(f"/api/projects/{pid}/environments/{_env(owner, pid)}",
                                                                json={"kind": "test"}),
            "platform.api_delete_environment": lambda: me.delete(f"/api/projects/{pid}/environments/{_env(owner, pid)}"),
            "platform.api_assign_environment": lambda: me.put(f"/api/projects/{pid}/websites/{wid}/environment",
                                                              json={"environment_id": None}),
            "platform.api_set_retention": lambda: me.put(f"/api/projects/{pid}/retention", json={"retention_days": 60}),
            "platform.api_create_credential": lambda: me.post(f"/api/projects/{pid}/credentials",
                                                              json={**CRED, "name": f"C-{role}"}),
            "platform.api_rotate_credential": lambda: me.put(f"/api/projects/{pid}/credentials/{_cred(owner, pid)}/secret",
                                                             json=NEW_SECRET),
            "platform.api_rename_credential": lambda: me.patch(f"/api/projects/{pid}/credentials/{_cred(owner, pid)}",
                                                               json={"name": f"R-{role}"}),
            "platform.api_delete_credential": lambda: me.delete(f"/api/projects/{pid}/credentials/{_cred(owner, pid)}"),
        }
        assert set(calls) == set(SCOPED_ACTIONS)
        for endpoint, call in calls.items():
            r = call()
            expected = allows(role, SCOPED_ACTIONS[endpoint])
            if expected:
                assert r.status_code in (200, 201, 202, 302), f"{role} {endpoint}: {r.status_code}"
            else:
                assert r.status_code == 403, f"{role} {endpoint}: expected 403, got {r.status_code}"
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()
