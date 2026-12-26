"""M1 production-readiness review: regression tests for each confirmed issue (PostgreSQL unless noted)."""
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
