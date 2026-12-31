"""M1 production-readiness review: regression tests for each confirmed issue (PostgreSQL unless noted)."""
import re
import threading

import pytest
from sqlalchemy import func, select, text

from test_auth import make_app, register
from webcheck.models import Website


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def _parallel(n, fn):
    barrier = threading.Barrier(n)
    out, lock = [], threading.Lock()

    def run(i):
        barrier.wait()
        r = fn(i)
        with lock:
            out.append(r)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    return out


# ---- 1. website limit under concurrency ---------------------------------------------------------
def test_website_limit_holds_under_concurrent_requests(app, db, site, monkeypatch):
    import webcheck.websites as w
    monkeypatch.setattr(w, "MAX_WEBSITES_PER_PROJECT", 5)
    c = app.test_client()
    register(c)
    svc = app.extensions["webcheck_websites"]
    with db.session() as s:
        uid = s.scalar(text("select id from users"))

    def create(i):
        try:
            svc.create(uid, None, f"{site}/p{i}")
            return "ok"
        except w.WebsiteError as exc:
            return str(exc)

    results = _parallel(30, create)
    with db.session() as s:
        count = s.scalar(select(func.count()).select_from(Website).where(Website.user_id == uid))
    assert count == 5, f"{count} websites stored for a limit of 5"
    assert results.count("ok") == 5
    assert all("up to 5 websites" in r for r in results if r != "ok")


def test_website_limit_is_per_user_under_concurrency(app, db, site, monkeypatch):
    import webcheck.websites as w
    monkeypatch.setattr(w, "MAX_WEBSITES_PER_PROJECT", 3)
    for email in ("a@example.com", "b@example.com"):
        register(app.test_client(), email=email)
    with db.session() as s:
        uids = list(s.scalars(text("select id from users order by email")))
    svc = app.extensions["webcheck_websites"]

    def create(i):
        try:
            svc.create(uids[i % 2], None, f"{site}/u{i}")
            return "ok"
        except w.WebsiteError:
            return "limit"

    _parallel(20, create)
    with db.session() as s:
        per_user = dict(s.execute(select(Website.user_id, func.count()).group_by(Website.user_id)).all())
    assert sorted(per_user.values()) == [3, 3]


# ---- 2. sign-in rate limiting across processes, and no enumeration through lockout ---------------
from test_auth import login  # noqa: E402


def _two_processes(db, tmp_path):
    return make_app(db, tmp_path), make_app(db, tmp_path)


def test_login_attempt_limit_is_shared_between_processes(db, tmp_path):
    a1, a2 = _two_processes(db, tmp_path)
    try:
        for a in (a1, a2):
            a.extensions["webcheck_auth"].limiter.limit = 3
        for i in range(3):                                             # spread over both "processes"
            login((a1 if i % 2 else a2).test_client(), email="x@example.com", password="wrong-password-1")
        r = login(a1.test_client(), email="x@example.com", password="wrong-password-1")
        assert "Too many sign-in attempts" in r.get_data(as_text=True)
        r = login(a2.test_client(), email="x@example.com", password="wrong-password-1")
        assert "Too many sign-in attempts" in r.get_data(as_text=True)
    finally:
        for a in (a1, a2):
            a.extensions["webcheck_db"].dispose()


def test_lockout_does_not_reveal_whether_an_account_exists(app):
    register(app.test_client(), email="real@example.com")
    import webcheck.auth as auth_mod
    app.extensions["webcheck_auth"].failures.clock = lambda: 1_800_000_100.0     # issue #5: no wall clock
    answers = {}
    for email in ("real@example.com", "ghost@example.com"):
        for _ in range(auth_mod.MAX_FAILED):
            login(app.test_client(), email=email, password="wrong-password-1")
        r = login(app.test_client(), email=email, password="wrong-password-1")
        page = re.sub(r'name="csrf_token" value="[^"]+"', 'name="csrf_token" value="X"', r.get_data(as_text=True))
        answers[email] = (r.status_code, page.replace(email, "EMAIL"))                # tokens are random
    assert answers["real@example.com"] == answers["ghost@example.com"]


def test_registration_is_rate_limited_per_client(app):
    import webcheck.auth as auth_mod
    limit = getattr(auth_mod, "REGISTRATIONS_PER_HOUR", None)
    assert limit is not None, "registration has no rate limit"
    codes = [register(app.test_client(), email=f"u{i}@example.com").status_code for i in range(limit + 1)]
    assert codes[:limit] == [302] * limit and codes[limit] == 429


def test_shared_limiter_counts_every_concurrent_hit(db):
    from webcheck.ratelimit import SharedRateLimiter
    lim = SharedRateLimiter(db, "secret", "t", limit=20, window=600)
    now = 1_000_000_000.0 + 1                                        # start of a window: no carry-over
    allowed = _parallel(40, lambda i: lim.hit("10.0.0.1", now=now))
    assert allowed.count(True) == 20 and allowed.count(False) == 20


def test_shared_limiter_slides_between_windows(db):
    from webcheck.ratelimit import SharedRateLimiter
    lim = SharedRateLimiter(db, "secret", "t", limit=10, window=100)
    base = 1_000_000_000.0                                           # a window boundary
    for _ in range(10):
        assert lim.hit("k", now=base + 99)                           # fill the end of window A
    assert not lim.hit("k", now=base + 101)                          # window B start: A still counts ~fully
    # refused attempts count too (hammering keeps you blocked): 1 in B + 10 in A x half-way
    assert lim.count("k", now=base + 150) == pytest.approx(1 + 10 * 0.5)
    assert lim.hit("k", now=base + 195)                              # A has almost slid out
    assert lim.count("k", now=base + 350) == 0                       # two windows later: nothing left


def test_shared_limiter_stores_no_raw_addresses_and_resets(db):
    from webcheck.ratelimit import SharedRateLimiter, purge_old
    lim = SharedRateLimiter(db, "secret", "login-fail", limit=3, window=600)
    lim.hit("Victim@Example.com")
    lim.hit("203.0.113.7")
    with db.session() as s:
        buckets = list(s.scalars(text("select bucket from rate_limits")))
    assert buckets and not any("example" in b.lower() or "203.0.113" in b for b in buckets)
    assert lim.bucket("victim@example.com") == lim.bucket(" VICTIM@example.com ")      # normalised
    lim.reset("victim@example.com")
    assert lim.count("victim@example.com") == 0 and lim.count("203.0.113.7") == 1
    with db.session() as s:
        s.execute(text("update rate_limits set window_start = 0"))
    assert purge_old(db) == 1


# ---- 3. authentication and data isolation --------------------------------------------------------
def _scripted(monkeypatch, findings):
    import jobs
    from test_history import Script
    s = Script()
    monkeypatch.setattr(jobs, "run_scan", s)
    return s


def test_every_route_with_an_id_refuses_other_users_and_anonymous(app, db, site, monkeypatch):
    """Access matrix built from the URL map: a new route without an ownership check fails here."""
    from test_history import LINK, new_site, run
    script = _scripted(monkeypatch, [LINK])
    ana = app.test_client()
    register(ana)
    wid = new_site(ana, site + "/secret-path", )
    sid = run(ana, db, wid, script, [LINK])
    ana.patch(f"/api/websites/{wid}", json={"name": "Ana private site"})
    nid = ana.get("/api/notifications").get_json()["notifications"][0]["id"]
    bob = app.test_client()
    register(bob, email="bob@example.com")
    anon = app.test_client()
    anon.get("/")
    project = ana.get("/api/projects").get_json()["projects"][0]
    with db.session() as s:
        ana_id = str(s.scalar(text("select id from users where email = 'ana@example.com'")))
    tid = ana.post(f"/api/projects/{project['id']}/targets", json={
        "hostname": "staging.secret-path.example", "networks": ["10.20.30.0/26"], "ports": [443],
        "reason": "Ana private site staging tests", "days": 7}).get_json()["target"]["id"]
    env_id = ana.post(f"/api/projects/{project['id']}/environments", json={"name": "Ana private site env"}) \
        .get_json()["environment"]["id"]
    cred_id = ana.post(f"/api/projects/{project['id']}/credentials", json={
        "name": "Ana private site login", "kind": "bearer_token", "fields": {"origin": "https://staging.secret-path.example",
                                                          "token": "secret-path-token"}}) \
        .get_json()["credential"]["id"]
    auth_id = ana.post(f"/api/projects/{project['id']}/browser-authorizations", json={      # migration 0025
        "website_id": wid, "scope": ["127.0.0.1"], "owner_name": "Ana", "owner_contact": "ana@example.com",
        "evidence_ref": "secret-path letter", "reason": "r", "days": 1}).get_json()["authorization"]["id"]
    from webcheck.evidence import EvidenceWriter
    ev_id = EvidenceWriter(db).add(sid, "text", "secret-path.txt", "Ana private site evidence")
    values = {"website_id": wid, "scan_id": sid, "nid": str(nid), "project_id": project["id"],
              "member_id": ana_id, "target_id": tid, "auth_id": auth_id, "environment_id": env_id, "credential_id": cred_id,
              "evidence_id": str(ev_id), "user_id": ana_id, "fingerprint": "0" * 64,
              "token": "not-a-real-token-" + "x" * 26, "invitation_id": "00000000-0000-4000-8000-000000000001",
              "session_id": ana.get("/api/account/sessions").get_json()["sessions"][0]["id"]}
    checked = 0
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static" or not rule.arguments:
            continue
        path = rule.rule
        for arg in rule.arguments:
            path = path.replace(f"<{arg}>", values[arg])
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            for who, client in (("bob", bob), ("anonymous", anon)):
                kwargs = {}
                if method in ("POST", "PATCH", "PUT", "DELETE"):
                    from test_auth import token
                    page = "/websites" if who == "bob" else "/login"          # a page with a CSRF token
                    kwargs = {"json": {"name": "x"}} if path.startswith("/api/") else \
                        {"data": {"csrf_token": token(client, page), "name": "x", "url": site}}
                r = getattr(client, method.lower())(path, **kwargs)
                body = r.get_data(as_text=True)
                allowed = (302, 401, 404, 409)
                if rule.rule.startswith("/api/admin/"):        # platform-admin routes: 403 to everyone else
                    allowed += (403,)
                assert r.status_code in allowed, f"{who} {method} {rule.rule}: {r.status_code}"
                assert "Ana private site" not in body and "secret-path" not in body and sid not in body, \
                    f"{who} {method} {rule.rule} leaked data"
                checked += 1
    assert checked >= 30
    # and nothing was changed or deleted by those calls
    w = ana.get(f"/api/websites/{wid}").get_json()["website"]
    assert w["name"] == "Ana private site" and ana.get(f"/api/scan/{sid}").status_code == 200
    assert ana.get("/api/notifications").get_json()["notifications"][0]["read"] is False
    assert len(ana.get("/api/account/sessions").get_json()["sessions"]) == 1          # nobody ended Ana's session


@pytest.mark.parametrize("target", ["/\t/evil.example", "/\n/evil.example", "/\r\n/evil.example",
                                    "/ /evil.example", "/\x00/evil.example", "javascript:alert(1)",
                                    "/\u3000/evil.example", "/\u200b/evil.example", "\t//evil.example"])
def test_no_open_redirect_through_control_characters(app, target):
    """Regression: "/\t/evil.example" was answered with Location: //evil.example (browsers strip tabs)."""
    register(app.test_client())
    r = login(app.test_client(), next=target)
    assert r.headers["Location"] == "/overview", f"{target!r} -> {r.headers['Location']!r}"


def test_percent_encoded_paths_stay_on_this_site(app):
    from urllib.parse import urlsplit
    register(app.test_client())
    loc = login(app.test_client(), next="/%09/evil.example").headers["Location"]
    assert loc.startswith("/") and not loc.startswith("//") and not urlsplit(loc).netloc


def test_sessions_have_an_absolute_lifetime(app, db, monkeypatch):
    c = app.test_client()
    register(c)
    assert "Sign out" in c.get("/websites").get_data(as_text=True)
    with db.session() as s:                                            # signed in 7 days ago, used since
        s.execute(text("update user_sessions set created_at = now() - interval '7 days 1 minute', "
                       "expires_at = now() - interval '1 minute'"))
    r = c.get("/websites")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_cross_site_requests_without_origin_are_blocked(app, site):
    c = app.test_client()
    register(c)
    wid = c.post("/api/websites", json={"url": site}).get_json()["website"]["id"]
    r = c.delete(f"/api/websites/{wid}", headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    assert c.get(f"/api/websites/{wid}").status_code == 200
    assert c.delete(f"/api/websites/{wid}", headers={"Sec-Fetch-Site": "same-origin"}).status_code == 200


def test_settings_never_print_secrets():
    from config import load_settings
    s = load_settings({"WEBCHECK_SECRET_KEY": "k" * 40 + "TOPSECRET",
                       "WEBCHECK_DATABASE_URL": "postgresql://u:DBSECRET@h/db"})
    assert "TOPSECRET" not in repr(s) and "DBSECRET" not in repr(s)


# ---- 4. scheduler, lifecycle and process model -------------------------------------------------
FORK_SCRIPT = r'''
import os, sys, json, time
sys.path.insert(0, os.getcwd())
from config import load_settings
from app import create_app
app = create_app(load_settings({"WEBCHECK_DATABASE_URL": os.environ["URL"], "WEBCHECK_LOG_LEVEL": "ERROR"}))
app.extensions["webcheck_db"].ping()               # the parent holds a pooled connection, like gunicorn --preload
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r)
    out = {}
    try:
        db = app.extensions["webcheck_db"]
        out["inherited_pool_connections"] = db.engine.pool.checkedin()
        c = app.test_client()
        out["health"] = c.get("/healthz").status_code
        mt = app.extensions["webcheck_maintenance"]
        out["maintenance_running"] = bool(mt._thread and mt._thread.is_alive())
    except Exception as exc:
        out["error"] = repr(exc)
    os.write(w, json.dumps(out).encode())
    os._exit(0)
os.close(w)
os.waitpid(pid, 0)
print(os.read(r, 10000).decode())
'''


def test_forked_worker_processes_get_their_own_connections_and_maintenance(database_url, tmp_path):
    """gunicorn --preload creates the app once and forks it: threads do not survive, pooled sockets must not be shared."""
    import json
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {k: v for k, v in os.environ.items() if not k.startswith("WEBCHECK_")}
    env["URL"] = database_url
    r = subprocess.run([sys.executable, "-W", "ignore", "-c", FORK_SCRIPT], cwd=root, env=env,
                       capture_output=True, text=True, timeout=60)
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert "error" not in out, out
    assert out["inherited_pool_connections"] == 0, "the child reuses the parent's database socket"
    assert out["health"] == 200
    assert out["maintenance_running"], "no maintenance thread (heartbeats, recovery, scheduler) in the worker"


def test_a_result_that_could_not_be_saved_is_retried_not_lost(app, db, site, monkeypatch):
    from sqlalchemy.exc import OperationalError
    from test_history import LINK, new_site
    from webcheck.models import Scan
    script = _scripted(monkeypatch, [LINK])
    c = app.test_client()
    register(c)
    wid = new_site(c, site)
    store = app.extensions["webcheck_store"]
    real_rows = store._finding_rows
    calls = {"n": 0}

    def failing_once(scan_id, findings):              # the final save's transaction fails once
        calls["n"] += 1
        if calls["n"] == 1:
            raise OperationalError("INSERT", {}, Exception("server closed the connection"))
        return real_rows(scan_id, findings)

    monkeypatch.setattr(store, "_finding_rows", failing_once)
    script.queue.append(([LINK], "available"))
    sid = c.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    end = __import__("time").time() + 20
    while __import__("time").time() < end and sid not in store.unsaved_ids():
        __import__("time").sleep(0.02)
    with db.session() as s:
        assert s.get(Scan, sid).status in ("queued", "running")      # the save failed
        s.execute(text("update scans set heartbeat_at = now() - interval '1 hour' where id = :i"), {"i": sid})
    app.extensions["webcheck_workers"].housekeeping()                 # P1: worker housekeeping retries saves
    with db.session() as s:
        row = s.get(Scan, sid)
    assert row.status == "completed" and row.result is not None, f"result lost: {row.status}"
    assert calls["n"] == 2                                            # saved on the retry


def test_a_scan_of_a_deleted_website_finishes_quietly(app, db, site, monkeypatch, caplog):
    import threading as th

    import jobs
    from test_history import Script
    release = th.Event()
    s = Script()

    def slow(url, options, progress=None, cancel_event=None):
        release.wait(10)
        return s(url, options)

    from test_history import LINK
    s.queue.append(([LINK], "available"))                            # findings must be inserted
    monkeypatch.setattr(jobs, "run_scan", slow)
    c = app.test_client()
    register(c)
    wid = c.post("/api/websites", json={"url": site}).get_json()["website"]["id"]
    sid = c.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    assert c.delete(f"/api/websites/{wid}").status_code == 200       # deleted while scanning
    caplog.clear()
    release.set()
    m, pool = app.extensions["webcheck_jobs"], app.extensions["webcheck_workers"]
    end = __import__("time").time() + 10
    while __import__("time").time() < end and pool.running_ids():
        __import__("time").sleep(0.02)
    assert not pool.running_ids() and m.peek(sid) is None      # P1: the scan went with its website
    errors = [r for r in caplog.records if r.levelname in ("ERROR", "CRITICAL")]
    assert errors == [], [r.getMessage() for r in errors]


def test_database_sessions_have_a_statement_timeout(db):
    with db.engine.connect() as conn:
        assert conn.execute(text("show statement_timeout")).scalar() not in ("0", "0ms")
        assert conn.execute(text("show lock_timeout")).scalar() == "10s"


def test_a_crashed_scan_does_not_block_monitoring_after_recovery(app, db, site, monkeypatch):
    from datetime import timedelta

    from sqlalchemy import update

    from test_history import new_site
    from webcheck.models import Scan
    from webcheck.models import Website as W
    _scripted(monkeypatch, [])
    import jobs
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: __import__("threading").Event().wait(5) and None)
    c = app.test_client()
    register(c)
    wid = new_site(c, site)
    c.patch(f"/api/websites/{wid}", json={"monitoring": {"enabled": True}})
    with db.session() as s:
        w = s.get(W, __import__("uuid").UUID(wid))
        s.add(Scan(id="d" * 32, url=w.url, status="running", user_id=w.user_id, website_id=w.id,
                   heartbeat_at=func.now() - timedelta(minutes=30),          # its worker died...
                   attempts=__import__("webcheck.queue", fromlist=["x"]).MAX_ATTEMPTS))  # ...on its last attempt
        s.execute(update(W).values(next_scan_at=func.now() - timedelta(minutes=1)))
    assert app.extensions["webcheck_scheduler"].tick()["already_running"] == 1   # blocked by the dead row
    with db.session() as s:
        s.execute(update(W).values(next_scan_at=func.now() - timedelta(minutes=1)))
    app.extensions["webcheck_workers"].housekeeping()                          # P1: recovery by the workers
    app.extensions["webcheck_maintenance"].tick()                              # then schedule
    with db.session() as s:
        statuses = dict(s.execute(select(Scan.id, Scan.status)).all())
    assert statuses.pop("d" * 32) == "failed"
    assert list(statuses.values()) == ["queued"] or list(statuses.values()) == ["running"]


# ---- 5. production configuration ----------------------------------------------------------------
PROD = {"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "k" * 48}


def test_registration_is_closed_by_default_in_production(database_url):
    from config import load_settings
    assert load_settings({**PROD, "WEBCHECK_DATABASE_URL": database_url}).registration_open is False
    assert load_settings({**PROD, "WEBCHECK_DATABASE_URL": database_url,
                          "WEBCHECK_REGISTRATION": "open"}).registration_open is True
    assert load_settings({"WEBCHECK_DATABASE_URL": database_url}).registration_open is True    # development


def test_create_user_command_makes_closed_registration_usable(db, monkeypatch, capsys):
    import webcheck.__main__ as cli
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    monkeypatch.setenv("WEBCHECK_NEW_USER_PASSWORD", "a-long-admin-password")
    assert cli.main(["create-user", "admin@example.com"]) == 0
    assert "a-long-admin-password" not in capsys.readouterr().out
    monkeypatch.setenv("WEBCHECK_NEW_USER_PASSWORD", "short")
    assert cli.main(["create-user", "weak@example.com"]) == 2                     # policy applies
    monkeypatch.setenv("WEBCHECK_NEW_USER_PASSWORD", "another-long-password")
    assert cli.main(["create-user", "ADMIN@example.com"]) == 2                    # duplicate
    from webcheck.auth import AuthService
    assert AuthService(db, "x").authenticate("admin@example.com", "a-long-admin-password", "cli-test")


def test_production_cookie_is_host_prefixed_and_locked_down(app_role_url, tmp_path):
    from app import create_app
    from config import load_settings
    a = create_app(load_settings({**PROD, "WEBCHECK_DATABASE_URL": app_role_url, "WEBCHECK_REGISTRATION": "open"}),
                   start_background=False)
    try:
        c = a.test_client()
        r = c.get("/login", base_url="https://webcheck.example")
        cookie = r.headers.get("Set-Cookie", "")
        assert cookie.startswith("__Host-session="), cookie
        for attr in ("Secure", "HttpOnly", "Path=/", "SameSite=Lax"):
            assert attr in cookie
        assert "Domain=" not in cookie
    finally:
        a.extensions["webcheck_jobs"].shutdown(timeout=10)
        a.extensions["webcheck_db"].dispose()


def test_production_warnings_for_risky_but_valid_settings(database_url):
    from config import load_settings
    remote = "postgresql://u:p@db.internal.example:5432/webcheck_test"
    w = " ".join(load_settings({**PROD, "WEBCHECK_DATABASE_URL": remote, "WEBCHECK_REGISTRATION": "open",
                                "WEBCHECK_REQUIRE_LOGIN": "0"}).warnings)
    assert "sslmode" in w and "WEBCHECK_REGISTRATION=open" in w and "WEBCHECK_REQUIRE_LOGIN=0" in w
    ok = load_settings({**PROD, "WEBCHECK_DATABASE_URL": remote + "?sslmode=require",     # P0: sign-in by default
                        "WEBCHECK_EMBEDDED_WORKERS": "3"})                            # P1: else a worker warning
    assert ok.warnings == () and ok.require_login is True
    assert load_settings(PROD).warnings == ()                                     # v1.1 production unchanged


def test_forwarded_headers_without_trusted_proxy_are_reported_once(app, caplog):
    import logging
    c = app.test_client()
    with caplog.at_level(logging.WARNING, logger="webcheck.app"):
        for _ in range(3):
            c.get("/healthz", headers={"X-Forwarded-For": "198.51.100.7"})
    hits = [r for r in caplog.records if getattr(r, "event", "") == "proxy_not_trusted"]
    assert len(hits) == 1 and "WEBCHECK_TRUST_PROXY" in hits[0].getMessage()


def test_a_fork_while_another_thread_holds_the_mapper_lock_cannot_hang_the_child():
    """Deterministic version of the forked-worker hang: SQLAlchemy configures mappers lazily under a
    module-wide lock. A thread holds that lock (as the maintenance thread could, configuring them) when
    the process forks; the child's first query must not need it, because the models configured them at
    import."""
    import os
    import subprocess
    import sys
    script = r"""
import os, signal, sys, threading
sys.path.insert(0, os.getcwd())
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
import webcheck.models as models
m = sys.modules["sqlalchemy.orm.mapper"]                # the module (orm.mapper is also a name)
held, release = threading.Event(), threading.Event()
def hold():
    with m._CONFIGURE_MUTEX:
        held.set(); release.wait(30)
threading.Thread(target=hold, daemon=True).start()
assert held.wait(10), "could not hold the mapper lock"
pid = os.fork()
if pid == 0:
    signal.alarm(10)                                     # a hang ends here, with SIGALRM
    str(select(models.User.id).join(models.ProjectMember, models.ProjectMember.user_id == models.User.id)
        .compile(dialect=postgresql.dialect()))
    os._exit(0)
_, status = os.waitpid(pid, 0)
release.set()
print("child", "ok" if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 else "hung")
"""
    r = subprocess.run([sys.executable, "-c", script], cwd=os.path.dirname(os.path.dirname(__file__)),
                       capture_output=True, text=True, timeout=60)
    assert r.stdout.strip() == "child ok", r.stdout + r.stderr
