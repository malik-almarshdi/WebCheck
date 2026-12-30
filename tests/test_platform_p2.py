"""Phase 2: environments, retention, evidence storage and account administration.

Server-side authorisation (404 for non-members, 403 for too-low roles), database constraints, row-level
security for the application role, redaction before storage, and retention as the worker role.
"""
import base64
import hashlib
import uuid
from urllib.parse import quote

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError

from test_auth import make_app
from test_review_round2 import client_for, team, uid
from webcheck.evidence import EvidenceError, EvidenceWriter, prepare, redact_text

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def _scan(db, website_id=None, user_id=None, status="completed", finished_days_ago=0):
    sid = uuid.uuid4().hex
    with db.engine.begin() as c:
        c.execute(text("INSERT INTO scans (id, url, status, website_id, user_id, finished_at, created_at) "
                       "VALUES (:i, 'http://127.0.0.1/', CAST(:st AS varchar), :w, :u, "
                       "CASE WHEN CAST(:st AS varchar) IN ('completed','failed','cancelled') "
                       "THEN now() - make_interval(days => :d) END, now() - make_interval(days => :d))"),
                  {"i": sid, "st": status, "w": website_id, "u": user_id, "d": finished_days_ago})
        c.execute(text("INSERT INTO findings (scan_id, position, fingerprint, check_id, issue_type, category, "
                       "severity, url, description, solution) VALUES (:i, 0, 'f', 'c', 't', 'k', 'low', 'u', 'd', 's')"),
                  {"i": sid})
    return sid


# ==== environments ======================================================================================
def test_environment_lifecycle_with_server_side_roles(app, db, site):
    pid, wid, c = team(app, db, site, **{"val@example.com": "viewer", "ted@example.com": "tester",
                                         "adam@example.com": "admin"})
    outsider = client_for(app, "eve@example.com")
    base = f"/api/projects/{pid}/environments"
    assert outsider.get(base).status_code == 404                         # existence not revealed
    assert c["ted@example.com"].post(base, json={"name": "Staging", "kind": "staging"}).status_code == 403
    r = c["adam@example.com"].post(base, json={"name": "  Staging  ", "kind": "staging", "description": "pre-prod"})
    assert r.status_code == 201
    env = r.get_json()["environment"]
    assert env["name"] == "Staging" and env["kind"] == "staging"
    assert c["adam@example.com"].post(base, json={"name": "staging"}).status_code in (201, 400)   # case kept distinct
    assert c["adam@example.com"].post(base, json={"name": "Staging"}).status_code == 400       # duplicate
    assert c["adam@example.com"].post(base, json={"name": "X", "kind": "bogus"}).status_code == 400
    assert c["adam@example.com"].post(base, json={"name": ""}).status_code == 400
    listed = c["val@example.com"].get(base).get_json()["environments"]                         # viewers see them
    assert {e["name"] for e in listed} >= {"Staging"}
    eid = env["id"]
    assert c["val@example.com"].patch(f"{base}/{eid}", json={"name": "Pre"}).status_code == 403
    r = c["adam@example.com"].patch(f"{base}/{eid}", json={"name": "Pre-production", "kind": "production"})
    assert r.status_code == 200 and r.get_json()["environment"]["kind"] == "production"
    # assign the website, then delete the environment: the website stays, its assignment clears
    assign = f"/api/projects/{pid}/websites/{wid}/environment"
    assert c["ted@example.com"].put(assign, json={"environment_id": eid}).status_code == 403
    assert c["adam@example.com"].put(assign, json={"environment_id": eid}).get_json()["environment_id"] == eid
    assert outsider.delete(f"{base}/{eid}").status_code == 404
    assert c["adam@example.com"].delete(f"{base}/{eid}").status_code == 200
    with db.session() as s:
        assert s.scalar(text("select environment_id from websites where id = :w"), {"w": wid}) is None
        actions = list(s.scalars(text("select action from audit_events where project_id = :p order by id"),
                                 {"p": pid}))
    assert {"environment.create", "environment.update", "website.environment", "environment.delete"} <= set(actions)


def test_a_website_cannot_use_another_project_s_environment(app, db, site):
    pid, wid, c = team(app, db, site)
    ana = c["ana@example.com"]
    other = ana.post("/api/projects", json={"name": "Other"}).get_json()["project"]["id"]
    foreign = ana.post(f"/api/projects/{other}/environments", json={"name": "Prod"}).get_json()["environment"]["id"]
    r = ana.put(f"/api/projects/{pid}/websites/{wid}/environment", json={"environment_id": foreign})
    assert r.status_code == 404
    with pytest.raises(IntegrityError):                                   # and the database refuses it too
        with db.engine.begin() as conn:
            conn.execute(text("update websites set environment_id = :e where id = :w"), {"e": foreign, "w": wid})


def test_the_app_role_sees_only_its_projects_environments(app, db, site, app_role_url):
    pid, _, c = team(app, db, site)
    c["ana@example.com"].post(f"/api/projects/{pid}/environments", json={"name": "Dev"})
    eve = client_for(app, "eve@example.com")
    epid = eve.post("/api/projects", json={"name": "Eve's"}).get_json()["project"]["id"]
    eve.post(f"/api/projects/{epid}/environments", json={"name": "Hidden"})
    eng = create_engine(make_url(app_role_url).set(drivername="postgresql+psycopg"))
    try:
        with eng.begin() as conn:
            conn.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(uid(db, "ana@example.com"))})
            names = set(conn.scalars(text("select name from environments")))
        assert names == {"Dev"}
        with eng.begin() as conn:                                         # no actor: nothing
            assert conn.scalar(text("select count(*) from environments")) == 0
    finally:
        eng.dispose()


# ==== retention =========================================================================================
def test_only_the_owner_sets_retention_within_bounds(app, db, site):
    pid, _, c = team(app, db, site, **{"adam@example.com": "admin"})
    url = f"/api/projects/{pid}/retention"
    assert c["adam@example.com"].get(url).get_json()["retention_days"] == 365
    assert c["adam@example.com"].put(url, json={"retention_days": 30}).status_code == 403
    for bad in (6, 3651, "30", 30.5, True, None):
        assert c["ana@example.com"].put(url, json={"retention_days": bad}).status_code == 400, bad
    assert c["ana@example.com"].put(url, json={"retention_days": 30}).get_json()["retention_days"] == 30
    assert client_for(app, "eve@example.com").get(url).status_code == 404


def test_retention_deletes_only_expired_finished_scans_with_their_findings_and_evidence(app, db, site,
                                                                                        worker_role_url):
    from webcheck.audit import AuditLog
    from webcheck.db import Database
    from webcheck.retention import purge_expired_scans
    pid, wid, c = team(app, db, site)
    c["ana@example.com"].put(f"/api/projects/{pid}/retention", json={"retention_days": 30})
    other = c["ana@example.com"].post("/api/projects", json={"name": "Keep"}).get_json()["project"]["id"]
    owid = c["ana@example.com"].post("/api/websites", json={"url": site + "/other", "project_id": other}) \
        .get_json()["website"]["id"]
    old = _scan(db, wid, finished_days_ago=40)
    fresh = _scan(db, wid, finished_days_ago=10)
    running = _scan(db, wid, status="running", finished_days_ago=40)
    other_old = _scan(db, owid, finished_days_ago=40)                    # that project keeps 365 days
    adhoc_old = _scan(db, None, uid(db, "ana@example.com"), finished_days_ago=400)
    EvidenceWriter(db).add(old, "text", "page.txt", "hello")
    worker_db = Database(worker_role_url)
    try:
        assert purge_expired_scans(worker_db, AuditLog(worker_db)) == 2
    finally:
        worker_db.dispose()
    with db.session() as s:
        left = set(s.scalars(text("select id from scans")))
        assert s.scalar(text("select count(*) from findings where scan_id = :i"), {"i": old}) == 0
        assert s.scalar(text("select count(*) from evidence")) == 0
        event = s.execute(text("select details, db_role from audit_events where action = 'retention.purge'")).one()
    assert left == {fresh, running, other_old}
    assert old not in left and adhoc_old not in left
    assert event.details == {"scans": 2, "evidence": 1} and event.db_role == "webcheck_worker"


# ==== evidence ==========================================================================================
def test_redaction_removes_registered_secrets_in_every_encoding_and_auth_values():
    secret = "S3cr3t+Pass/word"
    text_in = (f"user typed {secret}; url ?p={quote(secret, safe='')}; b64 {base64.b64encode(secret.encode()).decode()}"
               f"; Authorization: Bearer abcdef123456; password=hunter22; token: 'xyz-987'")
    out = redact_text(text_in, [secret, "ab"])                            # too-short values are ignored
    assert secret not in out and quote(secret, safe="") not in out and base64.b64encode(secret.encode()).decode() not in out
    assert "abcdef123456" not in out and "hunter22" not in out and "xyz-987" not in out
    assert "user typed" in out


def test_structured_logs_lose_credential_headers_and_secrets():
    log = {"requests": [{"url": "https://app.test/api?x=1", "headers": {"Authorization": "Basic Zm9vOmJhcg==",
                                                                         "Cookie": "sid=abc", "Accept": "*/*"},
                         "body": "user=ana&password=pw-secret-1"},
                        {"headers": [{"name": "Set-Cookie", "value": "sid=xyz; HttpOnly"},
                                     {"name": "Content-Type", "value": "text/html"}]}]}
    body = prepare("network", log, ["pw-secret-1"]).decode()
    assert "Zm9vOmJhcg" not in body and "sid=abc" not in body and "sid=xyz" not in body and "pw-secret-1" not in body
    assert "*/*" in body and "text/html" in body


def test_evidence_input_is_validated():
    with pytest.raises(EvidenceError):
        prepare("screenshot", b"GIF89a....")
    with pytest.raises(EvidenceError):
        prepare("network", "not json")
    with pytest.raises(EvidenceError):
        prepare("binary", b"x")
    with pytest.raises(EvidenceError):
        prepare("text", "x" * (10 * 1024 * 1024 + 1))
    assert prepare("screenshot", PNG) == PNG


def test_evidence_is_visible_only_to_members_and_served_safely(app, db, site):
    pid, wid, c = team(app, db, site, **{"val@example.com": "viewer"})
    sid = _scan(db, wid)
    w = EvidenceWriter(db)
    html_id = w.add(sid, "html", "page<script>.html", "<script>alert(1)</script> token=abc123")
    png_id = w.add(sid, "screenshot", "shot.png", PNG)
    items = c["val@example.com"].get(f"/api/scan/{sid}/evidence").get_json()["evidence"]
    assert [i["id"] for i in items] == [html_id, png_id] and items[0]["name"] == "page_script_.html"
    assert items[0]["sha256"] == hashlib.sha256(b"<script>alert(1)</script> token=[redacted]").hexdigest()
    eve = client_for(app, "eve@example.com")
    assert eve.get(f"/api/scan/{sid}/evidence").status_code == 404
    assert eve.get(f"/api/evidence/{html_id}/download").status_code == 404
    assert eve.get("/api/evidence/not-a-number/download").status_code == 404
    r = c["val@example.com"].get(f"/api/evidence/{html_id}/download")
    assert r.status_code == 200 and r.mimetype == "text/plain"
    assert r.headers["Content-Disposition"].startswith("attachment;")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and "sandbox" in r.headers["Content-Security-Policy"]
    assert b"token=[redacted]" in r.data
    r = c["val@example.com"].get(f"/api/evidence/{png_id}/download?inline=1")
    assert r.mimetype == "image/png" and r.headers["Content-Disposition"].startswith("inline;")


def test_the_app_role_cannot_write_evidence_and_rls_scopes_reads(app, db, site, app_role_url):
    pid, wid, c = team(app, db, site)
    sid = _scan(db, wid)
    EvidenceWriter(db).add(sid, "text", "a.txt", "visible")
    eve = client_for(app, "eve@example.com")
    ewid = eve.post("/api/websites", json={"url": site + "/eve"}).get_json()["website"]["id"]
    EvidenceWriter(db).add(_scan(db, ewid), "text", "b.txt", "hidden")
    eng = create_engine(make_url(app_role_url).set(drivername="postgresql+psycopg"))
    try:
        with eng.begin() as conn:
            conn.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(uid(db, "ana@example.com"))})
            assert list(conn.scalars(text("select name from evidence"))) == ["a.txt"]
        for stmt in ("insert into evidence (scan_id, kind, name, content_type, sha256, size_bytes, data) "
                     f"values ('{sid}', 'text', 'x', 'text/plain', '{'0' * 64}', 1, 'x')",
                     "update evidence set name = 'forged'", "delete from evidence"):
            with pytest.raises(DBAPIError):
                with eng.begin() as conn:
                    conn.execute(text(stmt))
    finally:
        eng.dispose()


def test_evidence_size_and_hash_are_enforced_by_the_database(db, site):
    sid = _scan(db)
    with pytest.raises(IntegrityError):
        with db.engine.begin() as conn:
            conn.execute(text("insert into evidence (scan_id, kind, name, content_type, sha256, size_bytes, data) "
                              f"values ('{sid}', 'text', 'x', 'text/plain', '{'0' * 64}', 5, 'x')"))   # size lies
    with pytest.raises(IntegrityError):
        with db.engine.begin() as conn:
            conn.execute(text("insert into evidence (scan_id, kind, name, content_type, sha256, size_bytes, data) "
                              f"values ('{sid}', 'text', 'x', 'text/plain', 'nothex', 1, 'x')"))


# ==== account administration =========================================================================
def _make_admin(db, email):
    with db.engine.begin() as conn:
        conn.execute(text("update users set is_platform_admin = true where email = :e"), {"e": email})


def test_account_administration_is_for_platform_admins_only_and_audited(app, db):
    admin = client_for(app, "root@example.com")
    _make_admin(db, "root@example.com")
    bob = client_for(app, "bob@example.com")
    assert bob.get("/api/admin/users").status_code == 403
    bob_id = str(uid(db, "bob@example.com"))
    assert bob.post(f"/api/admin/users/{bob_id}/deactivate").status_code == 403
    listed = admin.get("/api/admin/users?q=BOB").get_json()
    assert listed["total"] == 1 and listed["users"][0]["email"] == "bob@example.com"
    assert "password_hash" not in listed["users"][0]
    r = admin.post(f"/api/admin/users/{bob_id}/deactivate")
    assert r.status_code == 200 and r.get_json()["user"]["active"] is False and r.get_json()["sessions_revoked"] >= 1
    assert bob.get("/api/projects").status_code in (302, 401)            # his session ended at once
    assert admin.post(f"/api/admin/users/{uid(db, 'root@example.com')}/deactivate").status_code == 400  # not oneself
    assert admin.post(f"/api/admin/users/{uuid.uuid4()}/activate").status_code == 404
    assert admin.post(f"/api/admin/users/{bob_id}/activate").get_json()["user"]["active"] is True
    with db.session() as s:
        actions = list(s.scalars(text("select action from audit_events where target_id = :t order by id"),
                                 {"t": bob_id}))
    assert actions[-2:] == ["account.deactivate", "account.activate"]


def test_an_admin_can_clear_a_sign_in_lockout_and_it_is_audited(app, db):
    from webcheck import auth as auth_mod
    admin = client_for(app, "root@example.com")
    _make_admin(db, "root@example.com")
    client_for(app, "bob@example.com")
    svc = app.extensions["webcheck_auth"]
    for _ in range(auth_mod.MAX_FAILED):
        svc.failures.fail(svc.failures.reserve("bob@example.com"))
    bob_id = str(uid(db, "bob@example.com"))
    assert admin.get("/api/admin/users?q=bob").get_json()["users"][0]["sign_in_locked"] is True
    r = admin.post(f"/api/admin/users/{bob_id}/unlock-signin")
    assert r.status_code == 200 and r.get_json()["cleared"] == auth_mod.MAX_FAILED
    assert not svc.failures.locked("bob@example.com")
    with db.session() as s:
        details = s.scalar(text("select details from audit_events where action = 'auth.unlock'"))
    assert details["via"] == "web" and "bob@example.com" not in str(details)
