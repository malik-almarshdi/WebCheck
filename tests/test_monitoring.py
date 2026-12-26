"""M1.5: scheduled monitoring: due scans, no overlaps, capacity, multiple processes (PostgreSQL)."""
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select, update

import jobs
from test_auth import make_app, register, token
from webcheck.models import Scan, Website
from webcheck.scheduler import FIRST_SCAN_JITTER_SECONDS, INTERACTIVE_RESERVE, INTERVALS, Scheduler


def _result(url="https://x/"):
    return {"summary": {"pages_scanned": 1, "total_issues": 0, "requests_made": 1, "severity_counts": {}},
            "availability": {"state": "available"}, "findings": [], "final_url": url,
            "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:01+00:00",
            "cancelled": False}


@pytest.fixture()
def gate(monkeypatch):
    release = threading.Event()

    def fake(url, options, progress=None, cancel_event=None):
        release.wait(10)
        return _result(url)

    monkeypatch.setattr(jobs, "run_scan", fake)
    yield release
    release.set()


@pytest.fixture()
def apps(db, tmp_path):
    made = []

    def make(**env):
        a = make_app(db, tmp_path, **env)
        made.append(a)
        return a

    yield make
    for a in made:
        a.extensions["webcheck_jobs"].shutdown(timeout=30)
        a.extensions["webcheck_db"].dispose()


@pytest.fixture()
def app(apps):
    return apps()


@pytest.fixture()
def ana(app):
    c = app.test_client()
    register(c)
    return c


def add_sites(client, site, n, monitor=True, frequency="daily"):
    ids = []
    for i in range(n):
        wid = client.post("/api/websites", json={"url": f"{site}/s{i}"}).get_json()["website"]["id"]
        if monitor:
            r = client.patch(f"/api/websites/{wid}", json={"monitoring": {"enabled": True, "frequency": frequency}})
            assert r.status_code == 200
        ids.append(wid)
    return ids


def make_due(db, ids=None, ago=timedelta(minutes=1)):
    with db.session() as s:
        q = update(Website).values(next_scan_at=func.now() - ago)
        if ids is not None:
            q = q.where(Website.id.in_([uuid.UUID(i) for i in ids]))
        s.execute(q)


def site_row(db, wid):
    with db.session() as s:
        return s.get(Website, uuid.UUID(wid))


def scans_of(db, wid=None):
    with db.session() as s:
        q = select(Scan)
        if wid:
            q = q.where(Scan.website_id == uuid.UUID(wid))
        return list(s.scalars(q))


def tick(app):
    return app.extensions["webcheck_scheduler"].tick()


# ---- settings --------------------------------------------------------------------------------
def test_enable_schedules_the_first_scan_soon_and_disable_clears_it(ana, db, site):
    wid = add_sites(ana, site, 1, monitor=False)[0]
    before = datetime.now(timezone.utc)
    r = ana.patch(f"/api/websites/{wid}", json={"monitoring": {"enabled": True, "frequency": "weekly"}})
    mon = r.get_json()["website"]["monitoring"]
    assert mon["enabled"] is True and mon["frequency"] == "weekly"
    nxt = datetime.fromisoformat(mon["next_scan_at"])
    assert before <= nxt <= before + timedelta(seconds=FIRST_SCAN_JITTER_SECONDS + 5)
    r = ana.patch(f"/api/websites/{wid}", json={"monitoring": {"enabled": False}})
    assert r.get_json()["website"]["monitoring"] == {"enabled": False, "frequency": "weekly", "next_scan_at": None}


@pytest.mark.parametrize("body, msg", [
    ({"monitoring": {"enabled": True, "frequency": "hourly"}}, "daily' or 'weekly"),
    ({"monitoring": {"enabled": "yes"}}, "true or false"),
    ({"monitoring": "on"}, "must be an object"),
])
def test_invalid_monitoring_settings_are_rejected(ana, site, body, msg):
    wid = add_sites(ana, site, 1, monitor=False)[0]
    r = ana.patch(f"/api/websites/{wid}", json=body)
    assert r.status_code == 400 and msg in r.get_json()["error"]


def test_other_users_cannot_change_monitoring(app, ana, site):
    wid = add_sites(ana, site, 1, monitor=False)[0]
    bob = app.test_client()
    register(bob, email="bob@example.com")
    assert bob.patch(f"/api/websites/{wid}", json={"monitoring": {"enabled": True}}).status_code == 404
    tok = token(bob, "/websites")
    assert bob.post(f"/websites/{wid}/monitoring", data={"csrf_token": tok, "enabled": "1"}).status_code == 404


def test_monitoring_form(ana, db, site):
    wid = add_sites(ana, site, 1, monitor=False)[0]
    tok = token(ana, f"/websites/{wid}")
    ana.post(f"/websites/{wid}/monitoring", data={"csrf_token": tok, "enabled": "1", "frequency": "weekly"})
    row = site_row(db, wid)
    assert row.monitoring_enabled and row.monitoring_frequency == "weekly" and row.next_scan_at
    assert "Next scan:" in ana.get(f"/websites/{wid}").get_data(as_text=True)
    assert "Weekly" in ana.get("/websites").get_data(as_text=True)
    ana.post(f"/websites/{wid}/monitoring", data={"csrf_token": tok, "frequency": "weekly"})    # unchecked
    assert not site_row(db, wid).monitoring_enabled


# ---- scheduling ----------------------------------------------------------------------------------
def test_a_due_website_is_scanned_and_rescheduled(app, ana, db, site, gate):
    wid = add_sites(ana, site, 1)[0]
    assert tick(app)["started"] == 0                         # first scan is a little in the future
    make_due(db)
    t0 = datetime.now(timezone.utc)
    stats = tick(app)
    assert stats["started"] == 1
    rows = scans_of(db, wid)
    assert len(rows) == 1 and rows[0].trigger == "scheduled" and rows[0].owner_session is None
    row = site_row(db, wid)
    assert t0 + INTERVALS["daily"] - timedelta(seconds=5) <= row.next_scan_at <= t0 + INTERVALS["daily"] + timedelta(seconds=5)
    assert row.last_scheduled_at is not None
    assert tick(app)["started"] == 0                         # not due again
    gate.set()
    end = time.time() + 10
    while time.time() < end and scans_of(db, wid)[0].status != "completed":
        time.sleep(0.05)
    assert scans_of(db, wid)[0].status == "completed"
    hist = ana.get(f"/api/websites/{wid}/scans").get_json()["scans"]
    assert [h["id"] for h in hist] == [rows[0].id]           # the owner sees the scheduled scan


def test_tick_with_a_real_insert_does_not_deadlock(app, ana, db, site, gate):
    """Regression: a FOR UPDATE lock on the website would block the scan row's FK check forever."""
    add_sites(ana, site, 3)
    make_due(db)
    out = {}
    t = threading.Thread(target=lambda: out.update(tick(app)))
    t.start()
    t.join(15)
    assert not t.is_alive(), "scheduler tick hung (lock conflict)"
    assert out["started"] == 3


def test_weekly_sites_are_rescheduled_a_week_later(app, ana, db, site, gate):
    wid = add_sites(ana, site, 1, frequency="weekly")[0]
    make_due(db)
    tick(app)
    assert site_row(db, wid).next_scan_at > datetime.now(timezone.utc) + timedelta(days=6, hours=23)


def test_disabled_and_not_due_sites_are_not_scanned(app, ana, db, site, gate):
    on, off = add_sites(ana, site, 2)
    ana.patch(f"/api/websites/{off}", json={"monitoring": {"enabled": False}})
    make_due(db, [on], ago=timedelta(seconds=-3600))          # due in an hour
    assert tick(app)["started"] == 0 and scans_of(db) == []


def test_missed_periods_give_one_scan_not_a_burst(app, ana, db, site, gate):
    wid = add_sites(ana, site, 1)[0]
    make_due(db, ago=timedelta(days=10))
    assert tick(app)["started"] == 1
    assert tick(app)["started"] == 0
    assert len(scans_of(db, wid)) == 1
    assert site_row(db, wid).next_scan_at > datetime.now(timezone.utc) + timedelta(hours=23)


def test_a_running_manual_scan_counts_for_the_period(app, ana, db, site, gate):
    wid = add_sites(ana, site, 1)[0]
    assert ana.post(f"/api/websites/{wid}/scan").status_code == 202
    make_due(db)
    stats = tick(app)
    assert stats == {"started": 0, "already_running": 1, "blocked": 0, "deferred": 0}
    assert len(scans_of(db, wid)) == 1
    assert site_row(db, wid).next_scan_at > datetime.now(timezone.utc) + timedelta(hours=23)


def test_scheduled_scans_leave_room_for_people(app, ana, db, site, gate):
    m = app.extensions["webcheck_jobs"]
    ids = add_sites(ana, site, m.max_active)
    make_due(db)
    stats = tick(app)
    assert stats["started"] == m.max_active - INTERACTIVE_RESERVE
    assert m.max_active - m.active_count() == INTERACTIVE_RESERVE           # reserve kept free
    with db.session() as s:
        still_due = s.scalar(select(func.count()).select_from(Website)
                             .where(Website.next_scan_at <= func.now()))
    assert still_due == INTERACTIVE_RESERVE                                  # not skipped: still due
    assert tick(app)["started"] == 0
    gate.set()
    end = time.time() + 15
    while time.time() < end and m.active_count():
        time.sleep(0.05)
    assert tick(app)["started"] == INTERACTIVE_RESERVE
    assert len({s.website_id for s in scans_of(db)}) == len(ids)


def test_server_busy_defers_without_skipping(app, ana, db, site, gate, monkeypatch):
    wid = add_sites(ana, site, 1)[0]
    make_due(db)
    sched: Scheduler = app.extensions["webcheck_scheduler"]
    monkeypatch.setattr(sched, "spare_capacity", lambda: 5)                  # pretend there is room...
    m = app.extensions["webcheck_jobs"]
    monkeypatch.setattr(m, "max_queued", 0)
    monkeypatch.setattr(m, "max_workers", 0)                                # ...but the queue refuses
    assert sched.tick()["deferred"] == 1
    assert site_row(db, wid).next_scan_at <= datetime.now(timezone.utc)    # still due


def test_scheduled_scans_do_not_use_the_rate_limit(app, ana, db, site, gate, monkeypatch):
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (1, 600))
    monkeypatch.setattr(app.extensions["webcheck_scheduler"], "reserve", 0)
    add_sites(ana, site, 4)
    make_due(db)
    assert tick(app)["started"] == 4


def test_a_site_that_now_resolves_inside_is_skipped(app, ana, db, site, gate, monkeypatch):
    wid = add_sites(ana, site, 1)[0]
    make_due(db)
    import webcheck.websites as w
    from scanner import UnsafeURLError

    def blocked(url):
        raise UnsafeURLError("The address resolves to a private or internal network address.")

    monkeypatch.setattr(w, "prepare_url", blocked)
    assert tick(app)["blocked"] == 1
    assert scans_of(db, wid) == []
    assert site_row(db, wid).next_scan_at > datetime.now(timezone.utc)


def test_two_processes_never_scan_a_website_twice(apps, db, site, gate):
    a1, a2 = apps(), apps()
    c = a1.test_client()
    register(c)
    for a in (a1, a2):
        a.extensions["webcheck_scheduler"].reserve = 0
    ids = add_sites(c, site, 12)
    make_due(db)
    barrier = threading.Barrier(2)
    results = []

    def run(a):
        barrier.wait()
        results.append(a.extensions["webcheck_scheduler"].tick())

    threads = [threading.Thread(target=run, args=(a,)) for a in (a1, a2)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    per_site = {}
    for s in scans_of(db):
        per_site[str(s.website_id)] = per_site.get(str(s.website_id), 0) + 1
    assert all(v == 1 for v in per_site.values()), per_site
    assert sum(r["started"] for r in results) == len(per_site) == len(ids)


def test_the_scheduler_runs_as_part_of_maintenance(app, ana, db, site, gate):
    add_sites(ana, site, 1)
    make_due(db)
    app.extensions["webcheck_maintenance"].tick()
    assert len(scans_of(db)) == 1
