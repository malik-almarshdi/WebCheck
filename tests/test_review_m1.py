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
