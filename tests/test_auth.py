"""M1.3: registration, sign-in, sessions, CSRF and user data isolation (PostgreSQL)."""
from _monitor import MONITORING_TOKEN  # noqa: E402,I001
import io
import re
import threading
import time

import pytest
from sqlalchemy import select, text, update

import jobs
from config import ConfigError, load_settings
from webcheck import auth as auth_mod
from webcheck.models import Scan, User

PASSWORD = "correct-horse-battery"
SECRET = "s" * 48


def make_app(db, tmp_path, **env):
    from app import create_app
    if "WEBCHECK_VAULT_KEY_DIR" not in env:              # a development vault key (Phase 4), unless opted out
        keys = tmp_path / "vault-keys"
        if not keys.exists():
            from webcheck.vault import generate_key
            generate_key(str(keys), key_id="dev-test", dev=True)
        env["WEBCHECK_VAULT_KEY_DIR"] = str(keys)
    a = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_MONITORING_TOKEN": MONITORING_TOKEN,
                                  "WEBCHECK_SECRET_KEY": SECRET, "WEBCHECK_DATABASE_URL": db.url, **env}),
                   start_background=False)
    a.config.update(TESTING=True, REPORTS_DIR=str(tmp_path / "reports"))
    return a


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, f"no CSRF token on {path}"
    return m.group(1)


def register(client, email="ana@example.com", password=PASSWORD, confirm=None):
    return client.post("/register", data={"csrf_token": token(client, "/register"), "email": email,
                                          "password": password, "password_confirm": confirm or password})


def login(client, email="ana@example.com", password=PASSWORD, **extra):
    return client.post("/login", data={"csrf_token": token(client), "email": email, "password": password, **extra})


def invite(app, manager, pid, email, role):
    """Add a member the production way (SEC-04): the manager invites, the person (an existing account with the
    test password) signs in in a fresh client and accepts. Returns the invitation response."""
    from urllib.parse import urlsplit
    r = manager.post(f"/api/projects/{pid}/members", json={"email": email, "role": role})
    if r.status_code != 202:
        return r
    path = urlsplit(r.get_json()["invitation"]["link"]).path
    c = app.test_client()
    assert login(c, email=email).status_code == 302
    accepted = c.post(path, data={"csrf_token": token(c, path)})
    assert accepted.status_code == 302, accepted.get_data(as_text=True)[:500]
    return r


def logout(client, **extra):
    return client.post("/logout", data={"csrf_token": token(client, "/"), **extra})


def signed_in(client) -> bool:
    return "Sign out" in client.get("/").get_data(as_text=True)


def user_row(db, email):
    with db.session() as s:
        return s.scalar(select(User).where(User.email == email))


# ---- configuration ---------------------------------------------------------------------------
def test_require_login_needs_a_database():
    with pytest.raises(ConfigError, match="which need WEBCHECK_DATABASE_URL"):
        load_settings({"WEBCHECK_REQUIRE_LOGIN": "1"})


def test_registration_setting_is_validated():
    with pytest.raises(ConfigError, match="WEBCHECK_REGISTRATION"):
        load_settings({"WEBCHECK_REGISTRATION": "maybe"})


def test_without_a_database_there_are_no_account_pages(client):
    assert client.get("/login").status_code == 404
    assert client.get("/register").status_code == 404
    assert "Sign in" not in client.get("/").get_data(as_text=True)


# ---- registration ----------------------------------------------------------------------------
def test_register_signs_in_and_stores_only_a_scrypt_hash(app, db):
    c = app.test_client()
    r = register(c)
    assert r.status_code == 302 and r.headers["Location"] == "/overview"
    assert signed_in(c)
    u = user_row(db, "ana@example.com")
    assert u.password_hash.startswith("scrypt:") and PASSWORD not in u.password_hash


def test_email_is_unique_regardless_of_case(app):
    register(app.test_client())
    r = register(app.test_client(), email="ANA@Example.com")
    assert r.status_code == 400 and "already exists" in r.get_data(as_text=True)


@pytest.mark.parametrize("password, confirm, message", [
    ("short1", None, "at least 10 characters"),
    ("password123", None, "too easy to guess"),
    ("aaaaaaaaaaaa", None, "too easy to guess"),
    ("ana@example.com", None, "must not be your e-mail"),
    ("x" * 129, None, "at most 128"),
    (PASSWORD, PASSWORD + "x", "do not match"),
])
def test_password_policy(app, db, password, confirm, message):
    r = register(app.test_client(), password=password, confirm=confirm)
    assert r.status_code == 400 and message in r.get_data(as_text=True)
    assert user_row(db, "ana@example.com") is None


@pytest.mark.parametrize("email", ["", "no-at-sign", "a@b", "a@-b.com", "a b@c.com", ("x" * 250) + "@e.com"])
def test_invalid_emails_are_rejected(app, email):
    assert register(app.test_client(), email=email).status_code == 400


def test_registration_can_be_closed(db, tmp_path):
    a = make_app(db, tmp_path, WEBCHECK_REGISTRATION="closed")
    try:
        c = a.test_client()
        assert c.get("/register").status_code == 404
        assert "Create account" not in c.get("/login").get_data(as_text=True)
    finally:
        a.extensions["webcheck_db"].dispose()


# ---- sign-in -----------------------------------------------------------------------------------
def test_login_and_logout(app):
    register(app.test_client())
    c = app.test_client()
    assert not signed_in(c)
    r = login(c)
    assert r.status_code == 302 and signed_in(c)
    assert logout(c).status_code == 302
    assert not signed_in(c)


def test_wrong_password_and_unknown_email_look_the_same(app):
    register(app.test_client())
    a = login(app.test_client(), password="wrong-password-123")
    b = login(app.test_client(), email="nobody@example.com")
    assert a.status_code == b.status_code == 401
    assert auth_mod.GENERIC_LOGIN_ERROR in a.get_data(as_text=True)
    assert auth_mod.GENERIC_LOGIN_ERROR in b.get_data(as_text=True)


def test_login_is_case_insensitive_for_email(app):
    register(app.test_client())
    c = app.test_client()
    login(c, email="  Ana@EXAMPLE.com ")
    assert signed_in(c)


def test_account_locks_after_repeated_failures(app, db):
    register(app.test_client())
    for _ in range(auth_mod.MAX_FAILED):
        login(app.test_client(), password="wrong-password-123")
    r = login(app.test_client())                                   # even the right password
    assert r.status_code == 429 and "Too many failed sign-ins" in r.get_data(as_text=True)
    with db.session() as s:                                        # lock expires
        s.execute(text("DELETE FROM rate_limits"))
    c = app.test_client()
    login(c)
    assert signed_in(c)


def test_concurrent_wrong_passwords_are_all_counted(app, db):
    register(app.test_client())
    service = app.extensions["webcheck_auth"]
    barrier = threading.Barrier(8)

    def attempt():
        barrier.wait()
        try:
            service.authenticate("ana@example.com", "wrong-password-123", "10.0.0.9")
        except auth_mod.AuthError:
            pass

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert user_row(db, "ana@example.com").failed_logins == 8


def test_successful_login_resets_the_failure_count(app, db):
    register(app.test_client())
    for _ in range(auth_mod.MAX_FAILED - 1):
        login(app.test_client(), password="wrong-password-123")
    login(app.test_client())
    assert user_row(db, "ana@example.com").failed_logins == 0


def test_attempts_per_client_are_limited(app, monkeypatch):
    monkeypatch.setattr(app.extensions["webcheck_auth"].limiter, "limit", 3)
    for _ in range(3):
        login(app.test_client(), email="x@example.com")
    r = login(app.test_client(), email="x@example.com")
    assert r.status_code == 429 and "Too many sign-in attempts" in r.get_data(as_text=True)


def test_sign_in_starts_a_fresh_session(app):
    register(app.test_client())
    c = app.test_client()
    c.get("/")
    c.get("/login")                                                # anonymous session with a CSRF token
    with c.session_transaction() as s:
        before = dict(s)
    assert before.get("csrf")
    login(c)
    with c.session_transaction() as s:
        after = dict(s)
    assert after["sid"] != before["sid"] and "csrf" not in after          # old token no longer valid
    assert after["uid"] and len(after["st"]) >= 40                      # server-side session token


@pytest.mark.parametrize("target, expected", [
    ("/api/scans", "/api/scans"), ("//evil.example/x", "/overview"), ("https://evil.example/", "/overview"),
    ("/\\evil.example", "/overview"), ("", "/overview"),
])
def test_only_local_redirects_after_login(app, target, expected):
    register(app.test_client())
    r = login(app.test_client(), next=target)
    assert r.headers["Location"] == expected


# ---- CSRF and methods ------------------------------------------------------------------------
def test_forms_require_a_valid_csrf_token(app):
    register(app.test_client())
    c = app.test_client()
    assert c.post("/login", data={"email": "ana@example.com", "password": PASSWORD}).status_code == 400
    assert c.post("/login", data={"csrf_token": "forged", "email": "ana@example.com",
                                  "password": PASSWORD}).status_code == 400
    assert not signed_in(c)
    login(c)
    assert c.post("/logout", data={}).status_code == 400 and signed_in(c)


def test_cross_site_form_posts_are_blocked(app):
    register(app.test_client())
    c = app.test_client()
    r = c.post("/login", data={"csrf_token": token(c), "email": "ana@example.com", "password": PASSWORD},
               headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and not signed_in(c)


def test_logout_is_post_only(app):
    register(c := app.test_client())
    assert c.get("/logout").status_code == 405 and signed_in(c)


# ---- session invalidation --------------------------------------------------------------------
def test_sign_out_everywhere_ends_other_sessions(app):
    register(app.test_client())
    laptop, phone = app.test_client(), app.test_client()
    login(laptop)
    login(phone)
    logout(laptop, everywhere="1")
    assert not signed_in(phone)


def test_deactivated_or_deleted_users_lose_their_session(app, db):
    register(c := app.test_client())
    with db.session() as s:
        s.execute(update(User).values(is_active=False))
    assert not signed_in(c)
    assert login(app.test_client()).status_code == 401


def test_tampered_session_cookie_is_ignored(app):
    register(c := app.test_client())
    cookie = c.get_cookie("session").value
    other = app.test_client()
    other.set_cookie("session", cookie[:-3] + ("AAA" if not cookie.endswith("AAA") else "BBB"))
    assert not signed_in(other)


# ---- require login -----------------------------------------------------------------------------
def test_require_login_protects_the_scanner(db, tmp_path, site):
    a = make_app(db, tmp_path, WEBCHECK_REQUIRE_LOGIN="1")
    try:
        c = a.test_client()
        r = c.get("/")
        assert r.status_code == 302 and "/login" in r.headers["Location"]
        assert c.post("/api/scan", json={"url": site + "/"}).status_code == 401
        assert c.get("/api/scans").status_code == 401
        assert c.get("/healthz").status_code == 200
        register(c)
        assert c.get("/").status_code == 200
    finally:
        a.extensions["webcheck_jobs"].shutdown(timeout=30)
        a.extensions["webcheck_db"].dispose()


# ---- scans belong to users ---------------------------------------------------------------------
OPTS = {"max_pages": 2, "max_depth": 0}


def wait_done(client, sid, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        s = client.get(f"/api/scan/{sid}").get_json()["scan"]
        if s["status"] not in ("queued", "running"):
            return s
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def scan(client, site):
    r = client.post("/api/scan", json={"url": site + "/", "options": OPTS})
    assert r.status_code == 202, r.get_json()
    return wait_done(client, r.get_json()["scan"]["id"])


def test_users_never_see_each_others_scans(app, db, site):
    register(ana := app.test_client())
    register(bob := app.test_client(), email="bob@example.com")
    anon = app.test_client()
    sid = scan(ana, site)["id"]
    with db.session() as s:
        assert s.get(Scan, sid).user_id == user_row(db, "ana@example.com").id
    for other in (bob, anon):
        assert other.get(f"/api/scan/{sid}").status_code == 404
        assert other.get(f"/api/scan/{sid}/report.pdf").status_code == 404
        assert other.post(f"/api/scan/{sid}/cancel").status_code == 409
        assert sid not in [s["id"] for s in other.get("/api/scans").get_json()["scans"]]
    for other in (bob, anon):                                  # P1: the database is the only copy
        assert other.get(f"/api/scan/{sid}").status_code == 404
    assert ana.get(f"/api/scan/{sid}").status_code == 200


def test_a_user_sees_their_scans_from_every_session(app, site):
    register(app.test_client())
    laptop, phone = app.test_client(), app.test_client()
    login(laptop)
    login(phone)
    sid = scan(laptop, site)["id"]
    assert phone.get(f"/api/scan/{sid}").status_code == 200
    assert [s["id"] for s in phone.get("/api/scans").get_json()["scans"]] == [sid]


def test_signed_in_users_do_not_see_anonymous_scans_of_others(app, site):
    anon = app.test_client()
    sid = scan(anon, site)["id"]
    register(ana := app.test_client())
    assert ana.get(f"/api/scan/{sid}").status_code == 404


def test_anonymous_scans_move_to_the_account_on_sign_in(app, db, site):
    register(app.test_client())
    c = app.test_client()
    sid = scan(c, site)["id"]
    login(c)
    assert c.get(f"/api/scan/{sid}").status_code == 200
    with db.session() as s:
        assert s.get(Scan, sid).user_id == user_row(db, "ana@example.com").id


def test_one_active_scan_per_user_across_sessions(app, site, monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: release.wait(10) and None)
    register(app.test_client())
    laptop, phone = app.test_client(), app.test_client()
    login(laptop)
    login(phone)
    try:
        assert laptop.post("/api/scan", json={"url": site + "/"}).status_code == 202
        r = phone.post("/api/scan", json={"url": site + "/"})
        assert r.status_code == 429
    finally:
        release.set()


# ---- secrets never reach the logs -----------------------------------------------------------
def test_passwords_never_reach_the_logs(app, monkeypatch):
    import app as app_module
    from logging_config import configure_logging
    buf = io.StringIO()
    configure_logging("DEBUG", "json", stream=buf)
    try:
        register(c := app.test_client())
        logout(c)
        login(app.test_client(), password="Wr0ng-but-secret-pw")
        login(app.test_client())
    finally:
        configure_logging("INFO", "text")
    out = buf.getvalue()
    assert "user_registered" in out and "login_failed" in out and '"event": "login"' in out
    assert PASSWORD not in out and "Wr0ng-but-secret-pw" not in out
    assert app_module is not None
