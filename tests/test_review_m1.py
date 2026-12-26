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
    monkeypatch.setattr(w, "MAX_WEBSITES_PER_USER", 5)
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
    monkeypatch.setattr(w, "MAX_WEBSITES_PER_USER", 3)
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
    values = {"website_id": wid, "scan_id": sid, "nid": str(nid)}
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
                assert r.status_code in (302, 401, 404, 409), f"{who} {method} {rule.rule}: {r.status_code}"
                assert "Ana private site" not in body and "secret-path" not in body and sid not in body, \
                    f"{who} {method} {rule.rule} leaked data"
                checked += 1
    assert checked >= 30
    # and nothing was changed or deleted by those calls
    w = ana.get(f"/api/websites/{wid}").get_json()["website"]
    assert w["name"] == "Ana private site" and ana.get(f"/api/scan/{sid}").status_code == 200
    assert ana.get("/api/notifications").get_json()["notifications"][0]["read"] is False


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


def test_sessions_have_an_absolute_lifetime(app, monkeypatch):
    import webcheck.auth as auth_mod
    c = app.test_client()
    register(c)
    assert "Sign out" in c.get("/websites").get_data(as_text=True)
    with c.session_transaction() as s:
        assert "auth_t" in s, "sign-in time not recorded"
        s["auth_t"] -= auth_mod.SESSION_MAX_AGE + 60                    # signed in 7 days ago, used since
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
