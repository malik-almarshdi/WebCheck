"""P1 work package E: the Low/Info findings tracked in issue #3 (R-08, R-09, R-10, R-14, N-04, N-05,
N-08) and the missing TRIGGER-privilege test. Each test fails without its fix (mutation-checked).
"""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from scanner import url_safety
from test_auth import make_app
from test_review_round2 import PROD, _app_engine, _cfg, _reset, _seed, team, uid

ANA, BOB = "ana@example.com", "bob@example.com"


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


# ==== R-08: a removed member no longer sees the project's alerts =======================================
def _alert(db, user_id, website_id, title="Site down"):
    with db.engine.begin() as c:
        c.execute(text("insert into notifications (user_id, website_id, kind, severity, title, body, dedupe_key) "
                       "values (:u, :w, 'site_down', 'high', :t, 'b', :k)"),
                  {"u": user_id, "w": website_id, "t": title, "k": uuid.uuid4().hex})


def test_removed_member_no_longer_sees_or_counts_project_alerts(app, db, site):
    pid, wid, c = team(app, db, site, **{BOB: "viewer"})
    bob = c[BOB]
    _alert(db, uid(db, BOB), wid)
    _alert(db, uid(db, BOB), None, title="Account notice")          # not about a website: always shown
    r = bob.get("/api/notifications").get_json()
    assert r["unread"] == 2 and len(r["notifications"]) == 2
    assert c[ANA].delete(f"/api/projects/{pid}/members/{uid(db, BOB)}").status_code == 200
    r = bob.get("/api/notifications").get_json()
    assert [n["title"] for n in r["notifications"]] == ["Account notice"] and r["unread"] == 1
    with db.engine.connect() as conn:
        nid = conn.scalar(text("select id from notifications where website_id = :w"), {"w": wid})
    assert bob.post(f"/api/notifications/{nid}/read", json={}).status_code == 404
    bob.post("/api/notifications/read-all", json={})
    with db.engine.connect() as conn:                   # the record stays, untouched
        assert conn.scalar(text("select read_at from notifications where id = :i"), {"i": nid}) is None


# ==== R-09: the JSON API refuses form-type bodies (cross-site forms, no-cors fetch) =====================
@pytest.mark.parametrize("kind", ["form", "multipart", "text"])
def test_state_changing_api_refuses_form_content_types(app, db, site, kind):
    pid, wid, c = team(app, db, site)
    ana = c[ANA]
    send = {"form": dict(data={"name": "X"}),
            "multipart": dict(data={"name": "X"}, content_type="multipart/form-data"),
            "text": dict(data='{"name": "X"}', content_type="text/plain")}[kind]
    r = ana.post("/api/projects", **send)                 # no Origin header: the old check let this through
    assert r.status_code == 415
    assert ana.post(f"/api/scan/{'a' * 32}/cancel", **send).status_code == 415
    with db.engine.connect() as conn:
        assert conn.scalar(text("select count(*) from projects where name = 'X'")) == 0
    assert ana.post("/api/projects", json={"name": "X"}).status_code == 201     # the real client still works
    assert ana.post(f"/api/scan/{'a' * 32}/cancel").status_code != 415           # bodiless POST is fine


# ==== R-10: host names must be LDH labels (IDN as punycode); web ports only ===============================
@pytest.mark.parametrize("host", ["exa mple.corp.example", "-bad.corp.example", "bad-.corp.example",
                                  "a..corp.example", "under_score.corp.example", "x" * 64 + ".example",
                                  "host\u200b.corp.example", "stg.corp.example%2f"])
def test_target_host_names_must_be_valid(host):
    from webcheck.egress import TargetError, validate_request
    with pytest.raises(TargetError, match="host name"):
        validate_request(host, ["10.1.2.0/26"], [443], "staging regression tests", 7)


def test_idn_host_is_stored_as_punycode():
    from webcheck.egress import validate_request
    host, *_ = validate_request("bücher.corp.example", ["10.1.2.0/26"], [443], "staging regression tests", 7)
    assert host == "xn--bcher-kva.corp.example"


@pytest.mark.parametrize("ports", [[22], [443, 5432], [6379]])
def test_only_web_ports_can_be_requested(ports):
    from webcheck.egress import TargetError, validate_request
    with pytest.raises(TargetError, match="web ports"):
        validate_request("stg.corp.example", ["10.1.2.0/26"], ports, "staging regression tests", 7)
    assert validate_request("stg.corp.example", ["10.1.2.0/26"], [80, 443, 8080, 8443],
                            "staging regression tests", 7)[2] == [80, 443, 8080, 8443]


# ==== R-14: target networks and reasons are for project admins only ======================================
@pytest.mark.parametrize("role", ["viewer", "tester"])
def test_non_admins_cannot_list_internal_targets(app, db, site, role):
    pid, _, c = team(app, db, site, **{BOB: role})
    assert c[ANA].post(f"/api/projects/{pid}/targets", json={
        "hostname": "stg.corp.example", "networks": ["10.1.2.0/26"], "ports": [443],
        "reason": "staging regression tests", "days": 7}).status_code == 201
    r = c[BOB].get(f"/api/projects/{pid}/targets")
    assert r.status_code == 403 and "10.1.2" not in r.get_data(as_text=True)
    assert len(c[ANA].get(f"/api/projects/{pid}/targets").get_json()["targets"]) == 1


# ==== N-08: Azure WireServer is never allowed ==========================================================
def test_azure_wireserver_is_never_allowed():
    assert url_safety.never_allowed("168.63.129.16") and not url_safety.is_public_ip("168.63.129.16")
    with pytest.raises(url_safety.UnsafeURLError):
        url_safety.validate_url("http://168.63.129.16/machine?comp=goalstate")
    assert url_safety.is_public_ip("168.63.129.17")                   # only the one address


# ==== N-04: the database sets the time and records who really wrote each audit event ====================
def test_app_role_cannot_backdate_audit_events_and_its_writes_are_attributed(db, app_role_url):
    forged = uuid.uuid4()
    eng = _app_engine(app_role_url)
    try:
        with eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(uuid.uuid4())})
            real = c.scalar(text("select current_setting('webcheck.user_id')"))
            c.execute(text("insert into audit_events (at, actor_id, action) values "
                           "('2001-01-01', :a, 'n04.forged')"), {"a": forged})
    finally:
        eng.dispose()
    with db.engine.connect() as c:
        at, actor, role, ctx = c.execute(text("select at, actor_id, db_role, context_user_id from audit_events "
                                              "where action = 'n04.forged'")).one()
    assert abs(datetime.now(timezone.utc) - at) < timedelta(minutes=5)
    assert role == "webcheck_app" and str(ctx) == real and actor == forged     # the forgery is now visible


def test_owner_may_import_events_with_their_original_time(db):
    with db.engine.begin() as c:
        c.execute(text("insert into audit_events (at, action) values ('2001-01-01T00:00:00Z', 'n04.import')"))
        at = c.scalar(text("select at from audit_events where action = 'n04.import'"))
    assert at.year == 2001


# ==== N-05: a refused downgrade changes nothing, and names every reason at once ===========================
def test_refused_downgrade_stays_at_head_and_lists_every_reason(database_url):
    from alembic import command
    from webcheck.db import Database
    _reset(database_url)
    try:
        _seed(database_url, audit=True, target=True)
        with pytest.raises(Exception) as e:
            command.downgrade(_cfg(database_url), "base")
        assert "nothing has been changed" in str(e.value)
        assert "0010" in str(e.value) and "0009" in str(e.value) and "0016" in str(e.value)
        d = Database(database_url, pool_size=1)
        try:
            with d.engine.connect() as c:           # review Q-01: truly nothing changed, from head
                from webcheck.db_verify import _head
                assert c.scalar(text("select version_num from alembic_version")) == _head()
                assert c.scalar(text("select relrowsecurity from pg_class where relname = 'websites'"))
                assert c.scalar(text("select proconfig from pg_proc where proname = 'webcheck_is_system'"))
                assert c.scalar(text("select count(*) from information_schema.columns "
                                     "where table_name = 'projects' and column_name = 'created_by'")) == 1
        finally:
            d.dispose()
    finally:
        _reset(database_url)


def test_relative_downgrade_checks_only_the_steps_it_takes(database_url):
    from alembic import command
    _reset(database_url)
    try:
        _seed(database_url, target=True)                # blocks 0010's step, which these never reach
        command.downgrade(_cfg(database_url), "-1")     # head -> one below goes ahead
        command.upgrade(_cfg(database_url), "head")
        command.downgrade(_cfg(database_url), "0011")   # through 0016..0012: none of their checks object
        command.upgrade(_cfg(database_url), "head")
    finally:
        _reset(database_url)


# ==== Test gap: the TRIGGER part of the production audit-role check ======================================
def test_production_refuses_an_app_role_that_can_create_audit_triggers(db, app_role_url):
    from app import create_app
    from config import load_settings
    from webcheck.db import DatabaseError
    with db.engine.begin() as c:
        c.execute(text('GRANT TRIGGER ON audit_events TO "webcheck_app"'))
    try:
        with pytest.raises(DatabaseError, match="TRIGGER on audit_events"):
            create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url,
                                      "WEBCHECK_SECURE_COOKIES": "1"}), start_background=False)
    finally:
        with db.engine.begin() as c:
            c.execute(text('REVOKE TRIGGER ON audit_events FROM "webcheck_app"'))
