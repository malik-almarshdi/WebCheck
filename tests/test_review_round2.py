"""Regression tests for the independent review of PR #2 (findings R-01 to R-07, R-12) and the
missing tests it listed: database outage, scan lifecycle and worker shutdown edge cases.

Each R-xx test fails on the reviewed head (6d863f8) and passes with the fix.
"""
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import sessionmaker

import jobs
from scanner import ScanOptions, url_safety
from test_auth import PASSWORD, SECRET, login, logout, make_app, register, signed_in
from test_history import LINK, Script
from webcheck.models import AuditEvent, ProjectMember, Scan, Website

NOW = datetime.now(timezone.utc)


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def client_for(app, email):
    c = app.test_client()
    assert register(c, email=email).status_code == 302
    return c


def uid(db, email):
    with db.session() as s:
        return s.scalar(text("select id from users where email = :e"), {"e": email})


def team(app, db, site, **roles):
    """Ana owns project "Team" with one website; roles: email -> role. Returns (pid, wid, clients)."""
    clients = {"ana@example.com": client_for(app, "ana@example.com")}
    ana = clients["ana@example.com"]
    pid = ana.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
    wid = ana.post("/api/websites", json={"url": site + "/", "project_id": pid}).get_json()["website"]["id"]
    for email, role in roles.items():
        clients[email] = client_for(app, email)
        assert ana.post(f"/api/projects/{pid}/members", json={"email": email, "role": role}).status_code == 201
    return pid, wid, clients


# ==== R-01: one shared never-allowed policy, including Google Cloud's IPv6 metadata address ==========
def test_egress_and_scanner_use_the_same_never_allowed_list():
    from webcheck import egress
    assert egress.NEVER_ALLOWED is url_safety.NEVER_ALLOWED_NETWORKS
    assert egress.never_allowed is url_safety.never_allowed
    assert egress.is_metadata_host is url_safety.is_metadata_host


@pytest.mark.parametrize("addr", ["fd20:ce::254", "169.254.169.254", "fd00:ec2::254", "100.100.100.200",
                                  "192.0.0.192", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"])
def test_metadata_addresses_are_refused_by_both_layers(addr):
    from webcheck.egress import decide
    assert url_safety.never_allowed(addr) and not url_safety.is_public_ip(addr)
    approved = SimpleNamespace(id="t", status="approved", hostname="stg.corp.example", ports=[80],
                               networks=["fd20:ce::/64", "169.254.169.0/24", "fd00:ec2::/64", "100.100.100.0/24",
                                         "192.0.0.0/24", "::/0", "0.0.0.0/0"],
                               expires_at=NOW + timedelta(days=1))
    d = decide("http://stg.corp.example/computeMetadata/v1/", [addr], [approved], now=NOW)
    assert not d.allowed, (addr, d)


def test_gcp_ipv6_metadata_network_cannot_be_requested():
    from webcheck.egress import TargetError, validate_request
    for nets in (["fd20:ce::/64"], ["fd20:ce::254/128"]):
        with pytest.raises(TargetError, match="never allowed"):
            validate_request("stg.corp.example", nets, [443], "staging regression tests", 7)
    with pytest.raises(TargetError, match="never"):
        validate_request("x.metadata.google.internal", ["10.1.2.0/26"], [443], "staging regression tests", 7)


def test_scanner_refuses_gcp_ipv6_metadata(monkeypatch):
    with pytest.raises(url_safety.UnsafeURLError):
        url_safety.validate_url("http://[fd20:ce::254]/computeMetadata/v1/")
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd20:ce::254", p, 0, 0))] if h == "meta.example.com"
        else real(h, p, *a, **k))
    with pytest.raises(url_safety.UnsafeURLError):
        url_safety.validate_url("http://meta.example.com/")


def test_gcp_ipv6_metadata_target_is_refused_through_the_api(app, db, site):
    pid, _, c = team(app, db, site)
    r = c["ana@example.com"].post(f"/api/projects/{pid}/targets", json={
        "hostname": "stg.corp.example", "networks": ["fd20:ce::/64"], "ports": [80],
        "reason": "staging regression tests", "days": 7})
    assert r.status_code == 400 and "never allowed" in r.get_json()["error"]


# ==== R-02: authorisation re-checked inside the locked transaction ===================================
def _delay_after(monkeypatch, obj, name, entered, release):
    """Wrap obj.name so it signals ``entered`` and waits for ``release`` after the (early) role check."""
    real = getattr(obj, name)

    def slow(*a, **kw):
        out = real(*a, **kw)
        entered.set()
        release.wait(10)
        return out
    monkeypatch.setattr(obj, name, slow)


def _run(fn):
    out = {}

    def go():
        try:
            out["result"] = fn()
        except Exception as exc:
            out["error"] = exc
    t = threading.Thread(target=go)
    t.start()
    return t, out


def test_removed_owner_cannot_finish_adding_an_owner(app, db, site, monkeypatch):
    """The reviewer's P8: owner B starts adding Mallory as owner; owner A removes B meanwhile."""
    pid, _, c = team(app, db, site, **{"bob@example.com": "owner"})
    client_for(app, "mallory@example.com")
    svc = app.extensions["webcheck_projects"]
    entered, release = threading.Event(), threading.Event()
    _delay_after(monkeypatch, svc, "get", entered, release)
    bob = uid(db, "bob@example.com")
    t, out = _run(lambda: svc.add_member(bob, pid, "mallory@example.com", "owner"))
    assert entered.wait(10)
    monkeypatch.undo()                                   # Ana's removal runs at full speed
    svc.remove_member(uid(db, "ana@example.com"), pid, bob)
    release.set()
    t.join(20)
    assert isinstance(out.get("error"), LookupError), out
    with db.session() as s:
        roles = {e: r for e, r in s.execute(text(
            "select u.email, m.role from project_members m join users u on u.id = m.user_id "
            "where m.project_id = :p"), {"p": pid})}
    assert roles == {"ana@example.com": "owner"}, roles


def test_demoted_owner_cannot_finish_a_role_change(app, db, site, monkeypatch):
    pid, _, c = team(app, db, site, **{"bob@example.com": "owner", "tess@example.com": "tester"})
    svc = app.extensions["webcheck_projects"]
    entered, release = threading.Event(), threading.Event()
    _delay_after(monkeypatch, svc, "get", entered, release)
    bob, tess = uid(db, "bob@example.com"), uid(db, "tess@example.com")
    t, out = _run(lambda: svc.change_role(bob, pid, tess, "owner"))
    assert entered.wait(10)
    monkeypatch.undo()
    svc.change_role(uid(db, "ana@example.com"), pid, bob, "viewer")
    release.set()
    t.join(20)
    from webcheck.policy import Forbidden
    assert isinstance(out.get("error"), Forbidden), out
    with db.session() as s:
        assert s.scalar(select(ProjectMember.role).where(ProjectMember.user_id == tess,
                                                         ProjectMember.project_id == pid)) == "tester"


@pytest.mark.parametrize("call", ["update", "set_monitoring", "delete"])
def test_website_writes_recheck_the_role_after_a_concurrent_removal(app, db, site, monkeypatch, call):
    pid, wid, c = team(app, db, site, **{"adam@example.com": "admin"})
    svc = app.extensions["webcheck_websites"]
    entered, release = threading.Event(), threading.Event()
    _delay_after(monkeypatch, svc, "authorize", entered, release)
    adam = uid(db, "adam@example.com")
    fn = {"update": lambda: svc.update(adam, wid, name="Hijacked"),
          "set_monitoring": lambda: svc.set_monitoring(adam, wid, True),
          "delete": lambda: svc.delete(adam, wid)}[call]
    t, out = _run(fn)
    assert entered.wait(10)
    monkeypatch.undo()
    app.extensions["webcheck_projects"].remove_member(uid(db, "ana@example.com"), pid, adam)
    release.set()
    t.join(20)
    assert isinstance(out.get("error"), LookupError) or out.get("result") is False, out
    with db.session() as s:
        w = s.get(Website, wid)
    assert w is not None and w.name != "Hijacked" and not w.monitoring_enabled


def test_scan_start_rechecks_the_role_in_the_insert(app, db, site, monkeypatch):
    monkeypatch.setattr(jobs, "run_scan", Script())
    pid, wid, c = team(app, db, site, **{"tess@example.com": "tester"})
    svc = app.extensions["webcheck_websites"]
    entered, release = threading.Event(), threading.Event()
    _delay_after(monkeypatch, svc, "authorize", entered, release)
    t, out = _run(lambda: c["tess@example.com"].post(f"/api/websites/{wid}/scan"))
    assert entered.wait(10)
    monkeypatch.undo()
    app.extensions["webcheck_projects"].change_role(uid(db, "ana@example.com"), pid, uid(db, "tess@example.com"),
                                                    "viewer")
    release.set()
    t.join(20)
    assert out["result"].status_code == 403, out["result"].get_data(as_text=True)
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 0
    assert app.extensions["webcheck_jobs"].active_count() == 0      # reservation released


def test_a_removal_waits_for_an_in_flight_website_update(app, db, site):
    """FOR SHARE on the membership row: the removal cannot commit between the check and the write."""
    pid, wid, c = team(app, db, site, **{"adam@example.com": "admin"})
    adam = uid(db, "adam@example.com")
    with db.session() as s:                              # an update holding the membership lock...
        app.extensions["webcheck_websites"]._lock_site(s, adam, wid, "website.update")
        t, out = _run(lambda: app.extensions["webcheck_projects"].remove_member(
            uid(db, "ana@example.com"), pid, adam))
        time.sleep(0.5)
        assert t.is_alive(), "the removal did not wait for the in-flight update"
    t.join(20)                                           # ...and the removal goes through after it
    assert "error" not in out, out


# ==== R-03: rollback refuses instead of deleting data =================================================
def _cfg(url):
    from webcheck.db import alembic_config
    return alembic_config(url)


def _reset(database_url):
    from alembic import command
    from webcheck.db import Database
    command.upgrade(_cfg(database_url), "head")
    db = Database(database_url, pool_size=1)
    try:
        tables = ", ".join(t for t in ("users", "projects", "project_members", "websites", "scans", "audit_events",
                                       "internal_targets", "user_sessions", "project_membership_events"))
        with db.engine.begin() as c:
            c.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    finally:
        db.dispose()


def _seed(database_url, *, orphan=False, dup=False, audit=False, target=False):
    from webcheck.db import Database
    db = Database(database_url, pool_size=1)
    try:
        with db.engine.begin() as c:
            u = c.scalar(text("insert into users (email, password_hash) values ('a@example.com', 'x') returning id"))
            personal = c.scalar(text("insert into projects (name, personal_owner_id) values ('Personal', :u) "
                                     "returning id"), {"u": u})
            c.execute(text("insert into project_members values (:p, :u, 'owner', now())"), {"p": personal, "u": u})
            w = c.scalar(text("insert into websites (project_id, user_id, name, url, normalized_url) values "
                              "(:p, :u, 'S', 'https://e.com/', 'https://e.com/') returning id"),
                         {"p": personal, "u": None if orphan else u})
            c.execute(text("insert into scans (id, user_id, website_id, url, status) values "
                           "(:i, :u, :w, 'https://e.com/', 'completed')"), {"i": "a" * 32, "u": u, "w": w})
            if dup:
                tp = c.scalar(text("insert into projects (name) values ('Team') returning id"))
                c.execute(text("insert into websites (project_id, user_id, name, url, normalized_url) values "
                               "(:p, :u, 'S', 'https://e.com/', 'https://e.com/')"), {"p": tp, "u": u})
            if audit:
                c.execute(text("insert into audit_events (action) values ('auth.login')"))
            if target:
                c.execute(text("insert into internal_targets (project_id, hostname, networks, ports, reason, "
                               "requested_days) values (:p, 'h.example', '[]', '[443]', 'reason here', 1)"),
                          {"p": personal})
    finally:
        db.dispose()


def _counts(database_url):
    from webcheck.db import Database
    db = Database(database_url, pool_size=1)
    try:
        with db.engine.connect() as c:
            return {t: c.scalar(text(f"select count(*) from {t}")) for t in ("websites", "scans")}
    finally:
        db.dispose()


@pytest.mark.parametrize("seed,target_rev,message", [
    ({"orphan": True}, "0007", "creator no longer exists"),
    ({"dup": True}, "0007", "team project"),
    ({"audit": True}, "0008", "audit_events holds 1"),
    ({"target": True}, "0009", "internal_targets holds 1"),
])
def test_downgrade_refuses_instead_of_deleting(database_url, seed, target_rev, message):
    from alembic import command
    _reset(database_url)
    try:
        _seed(database_url, **seed)
        before = _counts(database_url)
        with pytest.raises(Exception, match=message):
            command.downgrade(_cfg(database_url), target_rev)
        after = _counts(database_url) if seed.get("orphan") or seed.get("dup") else before
        assert after == before == {"websites": 2 if seed.get("dup") else 1, "scans": 1}
    finally:
        _reset(database_url)


def test_downgrade_of_an_empty_database_still_works(database_url):
    from alembic import command
    _reset(database_url)
    try:
        command.downgrade(_cfg(database_url), "0007")
    finally:
        _reset(database_url)


# ==== R-04 / R-05: two-person approval independent of the project =====================================
TARGET = {"hostname": "staging.team.example", "networks": ["10.1.2.0/26"], "ports": [443],
          "reason": "Staging regression tests", "days": 7}


def _grant(db, monkeypatch, *emails):
    import webcheck.__main__ as cli
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    for e in emails:
        assert cli.main(["grant-admin", e]) == 0


def test_one_person_with_two_accounts_cannot_approve_their_own_target(app, db, site, monkeypatch):
    """The reviewer's P3: Ana (owner, platform admin) requests from a second account and approves."""
    pid, _, c = team(app, db, site, **{"ana.alt@example.com": "admin"})
    _grant(db, monkeypatch, "ana@example.com")
    tid = c["ana.alt@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    r = c["ana@example.com"].post(f"/api/admin/targets/{tid}/approve")
    assert r.status_code == 403 and "Members of this project" in r.get_json()["error"]


@pytest.mark.parametrize("role", ["viewer", "tester", "admin", "owner"])
def test_no_project_member_may_decide_on_its_targets(app, db, site, monkeypatch, role):
    pid, _, c = team(app, db, site, **{"sec@example.com": role})
    _grant(db, monkeypatch, "sec@example.com")
    tid = c["ana@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    for action in ("approve", "reject"):
        r = c["sec@example.com"].post(f"/api/admin/targets/{tid}/{action}")
        assert r.status_code == 403, (role, action, r.status_code)


def test_an_independent_platform_admin_can_approve(app, db, site, monkeypatch):
    pid, _, c = team(app, db, site)
    sec = client_for(app, "sec@example.com")
    _grant(db, monkeypatch, "sec@example.com")
    tid = c["ana@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    assert sec.post(f"/api/admin/targets/{tid}/approve").get_json()["target"]["status"] == "approved"


@pytest.mark.parametrize("change", ["removed", "demoted"])
def test_approval_requires_the_requester_to_still_be_a_project_admin(app, db, site, monkeypatch, change):
    pid, _, c = team(app, db, site, **{"adam@example.com": "admin"})
    sec = client_for(app, "sec@example.com")
    _grant(db, monkeypatch, "sec@example.com")
    tid = c["adam@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    ana = c["ana@example.com"]
    adam = str(uid(db, "adam@example.com"))
    if change == "removed":
        ana.delete(f"/api/projects/{pid}/members/{adam}")
    else:
        ana.patch(f"/api/projects/{pid}/members/{adam}", json={"role": "tester"})
    r = sec.post(f"/api/admin/targets/{tid}/approve")
    assert r.status_code == 409 and "no longer an admin" in r.get_json()["error"]
    assert sec.post(f"/api/admin/targets/{tid}/reject").status_code == 200        # it can still be rejected


def test_concurrent_approvals_decide_once(app, db, site, monkeypatch):
    pid, _, c = team(app, db, site)
    secs = [client_for(app, f"sec{i}@example.com") for i in range(2)]
    _grant(db, monkeypatch, "sec0@example.com", "sec1@example.com")
    tid = c["ana@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    results = []
    threads = [threading.Thread(target=lambda s=s: results.append(s.post(f"/api/admin/targets/{tid}/approve")
                                                                   .status_code)) for s in secs]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert sorted(results) == [200, 409], results


# ==== R-06: the application role cannot disable the append-only audit trail ===========================
def _app_engine(app_role_url):
    from webcheck.db import normalise_url
    return create_engine(normalise_url(app_role_url))


def test_app_role_can_add_and_read_audit_events_only(db, app_role_url):
    eng = _app_engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("insert into audit_events (action) values ('auth.login')"))
            assert c.scalar(text("select count(*) from audit_events")) >= 1
        for sql in ("UPDATE audit_events SET action = 'x'", "DELETE FROM audit_events", "TRUNCATE audit_events",
                    "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete",
                    "DROP TRIGGER audit_events_no_update_delete ON audit_events",
                    "CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql "
                    "AS $$ BEGIN RETURN OLD; END $$"):
            with pytest.raises((ProgrammingError, DBAPIError)):
                with eng.begin() as c:
                    c.execute(text(sql))
        with pytest.raises(DBAPIError):                 # the old bypass flag no longer does anything
            with eng.begin() as c:
                c.execute(text("SET LOCAL webcheck.audit_purge = 'on'"))
                c.execute(text("DELETE FROM audit_events"))
    finally:
        eng.dispose()
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(AuditEvent)) >= 1


def test_purge_flag_no_longer_lets_a_non_owner_delete(db, app_role_url):
    """Even with DELETE granted by mistake, the trigger refuses anyone but the table owner."""
    with db.engine.begin() as c:
        c.execute(text("insert into audit_events (action) values ('x')"))
        c.execute(text('GRANT DELETE ON audit_events TO "webcheck_app"'))
    eng = _app_engine(app_role_url)
    try:
        with pytest.raises(DBAPIError, match="append-only"):
            with eng.begin() as c:
                c.execute(text("SET LOCAL webcheck.audit_purge = 'on'"))
                c.execute(text("DELETE FROM audit_events"))
    finally:
        eng.dispose()
        with db.engine.begin() as c:
            c.execute(text('REVOKE DELETE ON audit_events FROM "webcheck_app"'))


def test_owner_may_purge_for_retention(db):
    with db.engine.begin() as c:
        c.execute(text("insert into audit_events (action) values ('x')"))
        c.execute(text("DELETE FROM audit_events WHERE action = 'x'"))
        c.execute(text("insert into audit_events (action) values ('kept')"))   # a row for UPDATE to hit
        with pytest.raises(DBAPIError, match="append-only"):
            with c.begin_nested():
                c.execute(text("UPDATE audit_events SET action = 'y'"))


PROD = {"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": SECRET}


def test_production_refuses_to_start_when_the_app_can_alter_the_audit_trail(db, tmp_path):
    from app import create_app
    from config import load_settings
    from webcheck.db import DatabaseError
    with pytest.raises(DatabaseError, match="Audit trail not protected.*(owner of audit_events|superuser)"):
        create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": db.url}), start_background=False)


def test_production_runs_with_the_separate_app_role(db, app_role_url, tmp_path):
    from app import create_app
    from config import load_settings
    app = create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_REGISTRATION": "open",
                                    "WEBCHECK_SECURE_COOKIES": "1"}), start_background=False)
    app.config["TESTING"] = True
    try:
        c = app.test_client()
        base = "https://webcheck.example"
        import re
        html = c.get("/register", base_url=base).get_data(as_text=True)
        tok = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
        r = c.post("/register", base_url=base, data={"csrf_token": tok, "email": "ana@example.com",
                                                     "password": PASSWORD, "password_confirm": PASSWORD})
        assert r.status_code == 302
        assert c.post("/api/websites", base_url=base, json={"url": "https://example.com/"}).status_code in (201, 400)
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=10)
        app.extensions["webcheck_db"].dispose()
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(AuditEvent).where(
            AuditEvent.action == "account.register")) == 1


def test_grant_app_role_command(db, monkeypatch, capsys):
    import webcheck.__main__ as cli
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["grant-app-role", "no_such_role_xyz"]) == 2
    assert cli.main(["grant-app-role", "Robert'); DROP TABLE users;--"]) == 2
    assert cli.main(["grant-app-role", "webcheck_app"]) == 0


# ==== R-07: whole-word redaction ======================================================================
def test_audit_redaction_matches_whole_words():
    from webcheck.audit import _clean
    out = _clean({"sessions_revoked": 3, "session_id": "s", "api_token": "t", "apiKey": "k", "password": "p",
                  "reason": "keyboard"})
    assert out == {"sessions_revoked": 3, "session_id": "[redacted]", "api_token": "[redacted]",
                   "apiKey": "[redacted]", "password": "[redacted]", "reason": "keyboard"}


# ==== database outage: fail closed ===================================================================
def _break(app):
    """Point the app's database at a port where nothing listens (a real connection failure)."""
    db = app.extensions["webcheck_db"]
    saved = (db.engine, db._sessions)
    dead = create_engine("postgresql+psycopg://nobody:x@127.0.0.1:1/none", connect_args={"connect_timeout": 1})
    db.engine, db._sessions = dead, sessionmaker(dead, expire_on_commit=False)
    return lambda: (dead.dispose(), setattr(db, "engine", saved[0]), setattr(db, "_sessions", saved[1]))


def test_database_outage_fails_closed(app, db, site):
    ana = client_for(app, "ana@example.com")
    thief = app.test_client()
    thief.set_cookie("session", ana.get_cookie("session").value)
    restore = _break(app)
    try:
        for c in (ana, thief):
            r = c.get("/api/websites")
            assert r.status_code == 503 and r.headers["Retry-After"] == "30", r.status_code
            assert "websites" not in (r.get_json() or {})
        assert ana.get("/websites").status_code == 503
        assert app.test_client().get("/").status_code == 200              # the anonymous scanner page needs no DB
        assert app.test_client().get("/healthz").status_code == 503
        fresh = app.test_client()
        fresh.get("/")
        r = login(fresh)
        assert r.status_code == 503
        with fresh.session_transaction() as s:
            assert "uid" not in s and "st" not in s
        with ana.session_transaction() as s:
            tok = s["csrf"] if "csrf" in s else None
        r = ana.post("/logout", data={"csrf_token": tok or ""})
        assert r.status_code == 503                      # sign-out fails visibly; it is not faked
    finally:
        restore()
    assert signed_in(ana)                       # the sign-out could not reach the server: the session is intact
    logout(ana)
    assert not signed_in(ana) and thief.get("/api/websites").status_code == 401   # and revocation works after


# ==== scan lifecycle ==================================================================================
def test_a_failed_start_update_does_not_cancel_the_scan(app, db, site, monkeypatch):
    """R-12: job_started is best-effort; if it fails, the first progress heartbeat marks the scan running."""
    import webcheck.store as store_mod
    monkeypatch.setattr(store_mod, "HEARTBEAT_SECONDS", 0)
    store = app.extensions["webcheck_store"]

    def boom(job):
        raise RuntimeError("database blip")
    monkeypatch.setattr(store, "job_started", boom)

    def scan(url, options, progress=None, cancel_event=None):
        for _ in range(3):
            progress(stage="crawling", percent=50)
            time.sleep(0.02)
        assert not cancel_event.is_set(), "the scan was cancelled as if its lease were lost"
        return Script.__call__(SimpleNamespace(queue=[([LINK], "available")]), url, options)
    monkeypatch.setattr(jobs, "run_scan", scan)
    ana = client_for(app, "ana@example.com")
    sid = ana.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    end = time.time() + 20
    while time.time() < end and ana.get(f"/api/scan/{sid}").get_json()["scan"]["status"] in ("queued", "running"):
        time.sleep(0.05)
    with db.session() as s:
        row = s.get(Scan, sid)
    assert row.status == "completed" and row.started_at is not None


def test_shutdown_while_an_insert_is_in_flight(monkeypatch):
    """A start whose INSERT is still running when shutdown() is called is published, runs, and the
    pool never exceeds its size."""
    monkeypatch.setattr(jobs, "run_scan", lambda url, o, progress=None, cancel_event=None: {
        "summary": {"pages_scanned": 0, "total_issues": 0, "requests_made": 0},
        "availability": {"state": "available"}, "finished_at": "x", "cancelled": False})
    inserting, release = threading.Event(), threading.Event()

    class SlowInsert:
        def job_queued(self, job):
            inserting.set()
            release.wait(10)

        def job_started(self, job): pass
        def job_progress(self, job): pass
        def job_finished(self, job): pass
    m = jobs.JobManager(max_workers=2, listener=SlowInsert())
    first = m.start("https://example.com/1", "a", ScanOptions(), "c")         # pool started
    end = time.time() + 10
    while time.time() < end and first.status != "completed":
        time.sleep(0.01)
    inserting.clear()
    t, out = _run(lambda: m.start("https://example.com/2", "b", ScanOptions(), "c"))
    assert inserting.wait(10)
    m.shutdown(timeout=5)                                # workers asked to stop while the INSERT runs
    assert m.active_count() == 1                         # the reservation still counts
    release.set()
    t.join(10)
    job = out["result"]
    end = time.time() + 10
    while time.time() < end and job.status != "completed":
        time.sleep(0.01)
    assert job.status == "completed" and m.worker_count() <= 2
    m.shutdown(timeout=5)


# ==== re-review findings N-01, N-02, N-06 ============================================================
def test_rename_and_add_member_at_once_do_not_deadlock(app, db, site, monkeypatch):
    """N-01: rename held the project FOR UPDATE and then wanted a member row, while add_member held the
    member rows and its foreign-key check wanted KEY SHARE on the project: a deadlock."""
    pid, _, c = team(app, db, site, **{"bob@example.com": "owner"})
    client_for(app, "new@example.com")
    svc = app.extensions["webcheck_projects"]
    real = type(svc)._require_locked
    in_rename = threading.Event()

    def slow(s, project_id, actor_id, action, members=None):
        if action == "project.rename":
            in_rename.set()
            time.sleep(1.0)                              # holding the project row lock
        return real(s, project_id, actor_id, action, members)
    monkeypatch.setattr(type(svc), "_require_locked", staticmethod(slow))
    t, out = _run(lambda: svc.rename(uid(db, "ana@example.com"), pid, "Renamed"))
    assert in_rename.wait(10)
    added = svc.add_member(uid(db, "bob@example.com"), pid, "new@example.com", "viewer")
    t.join(20)
    assert "error" not in out, out
    assert added["role"] == "viewer" and out["result"].name == "Renamed"


def test_leave_approve_rejoin_is_refused(app, db, site, monkeypatch):
    """N-02 (the reviewer's P3c): an owner who is a platform admin leaves, approves, and is re-added."""
    pid, _, c = team(app, db, site, **{"bob@example.com": "owner"})
    _grant(db, monkeypatch, "ana@example.com")
    tid = c["bob@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    ana = c["ana@example.com"]
    assert ana.delete(f"/api/projects/{pid}/members/{uid(db, 'ana@example.com')}").status_code == 200
    r = ana.post(f"/api/admin/targets/{tid}/approve")
    assert r.status_code == 403 and "have been a member" in r.get_json()["error"]
    assert ana.post(f"/api/admin/targets/{tid}/reject").status_code == 403


def test_a_former_member_of_any_role_cannot_decide(app, db, site, monkeypatch):
    pid, _, c = team(app, db, site, **{"sec@example.com": "viewer"})
    _grant(db, monkeypatch, "sec@example.com")
    c["ana@example.com"].delete(f"/api/projects/{pid}/members/{uid(db, 'sec@example.com')}")
    tid = c["ana@example.com"].post(f"/api/projects/{pid}/targets", json=TARGET).get_json()["target"]["id"]
    assert c["sec@example.com"].post(f"/api/admin/targets/{tid}/approve").status_code == 403


@pytest.mark.parametrize("call", ["update", "set_monitoring", "delete"])
def test_website_writes_recheck_the_role_after_a_concurrent_demotion(app, db, site, monkeypatch, call):
    """N-06: demoted (not removed) to viewer between the early check and the write: refused."""
    from webcheck.policy import Forbidden
    pid, wid, c = team(app, db, site, **{"adam@example.com": "admin"})
    svc = app.extensions["webcheck_websites"]
    entered, release = threading.Event(), threading.Event()
    _delay_after(monkeypatch, svc, "authorize", entered, release)
    adam = uid(db, "adam@example.com")
    fn = {"update": lambda: svc.update(adam, wid, name="Hijacked"),
          "set_monitoring": lambda: svc.set_monitoring(adam, wid, True),
          "delete": lambda: svc.delete(adam, wid)}[call]
    t, out = _run(fn)
    assert entered.wait(10)
    monkeypatch.undo()
    app.extensions["webcheck_projects"].change_role(uid(db, "ana@example.com"), pid, adam, "viewer")
    release.set()
    t.join(20)
    assert isinstance(out.get("error"), Forbidden), out
    with db.session() as s:
        w = s.get(Website, wid)
    assert w is not None and w.name != "Hijacked" and not w.monitoring_enabled


def test_membership_in_the_owner_role_is_refused_in_production(db, app_role_url, tmp_path):
    """N-03: a NOINHERIT member of the owner role has no table privileges of its own, but can SET ROLE
    to the owner and purge. Production must refuse it like the owner itself."""
    from sqlalchemy.engine import make_url

    from app import create_app
    from config import load_settings
    from webcheck.db import DatabaseError
    owner = make_url(db.url).username
    role, password = "webcheck_noinherit", "webcheck-noinherit-dev"
    with db.engine.begin() as c:
        exists = c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role})
        if not exists and c.scalar(text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user")):
            c.execute(text(f"CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'"))
            c.execute(text(f'GRANT "{owner}" TO {role}'))
            exists = True
    if not exists:
        pytest.skip("needs a role that may create roles (CI) or a pre-created webcheck_noinherit role")
    from webcheck.db_roles import apply_app_role_grants
    apply_app_role_grants(db.engine, role)            # the normal app grants, plus the owner membership
    url = make_url(app_role_url).set(username=role, password=password).render_as_string(hide_password=False)
    with pytest.raises(DatabaseError, match="Audit trail not protected.*member of it"):
        create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": url}), start_background=False)
