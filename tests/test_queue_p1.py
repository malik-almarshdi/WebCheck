"""P1: durable queue and separate scan workers (F-09, F-19), limits across processes, cancel from
any process (N-07), the scan.start audit in the enqueue transaction (R-11) and the website delete
vs scan save deadlock (N-09). PostgreSQL required.

"Processes" are separate app instances on one database (each with its own lease identity) and,
for the worker command, real child processes started with ``python -m webcheck worker``.
"""
from _monitor import MONITORING_TOKEN  # noqa: E402,I001
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import func, select, text

import jobs
from config import load_settings
from test_auth import SECRET, register
from test_history import LINK, Script
from webcheck.models import AuditEvent, Scan, ScanWorker

ROOT = Path(__file__).resolve().parents[1]
SMALL = {"max_pages": 2, "max_depth": 1}


def _app(db, tmp_path, name, **env):
    from app import create_app
    a = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_MONITORING_TOKEN": MONITORING_TOKEN,
                                  "WEBCHECK_SECRET_KEY": SECRET, "WEBCHECK_DATABASE_URL": db.url, **env}),
                   start_background=False)
    a.config.update(TESTING=True, REPORTS_DIR=str(tmp_path / name))
    return a                                    # each app instance has its own random lease identity


@pytest.fixture()
def apps(db, tmp_path):
    made = []

    def make(name, **env):
        a = _app(db, tmp_path, name, **env)
        made.append(a)
        return a
    yield make
    for a in made:
        a.extensions["webcheck_jobs"].shutdown(timeout=30)
        a.extensions["webcheck_db"].dispose()


def _status(db, sid):
    with db.session() as s:
        return s.scalar(select(Scan.status).where(Scan.id == sid))


def _wait(pred, timeout=30, step=0.05):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    return False


class Slow:
    """A scan that reports progress until cancelled or released."""

    def __init__(self):
        self.release, self.running = threading.Event(), threading.Event()

    def __call__(self, url, options, progress=None, cancel_event=None):
        self.running.set()
        while not self.release.is_set() and not cancel_event.is_set():
            progress(stage="crawling", percent=20)
            time.sleep(0.05)
        return Script.__call__(type("S", (), {"queue": [([], "available")]})(), url, options) | \
            {"cancelled": cancel_event.is_set()}


# ---- a scan enqueued in one process runs in another ---------------------------------------------
def test_a_web_process_without_workers_only_enqueues_and_another_process_runs_it(apps, db, site):
    web = apps("web", WEBCHECK_EMBEDDED_WORKERS="0")
    c = web.test_client()
    sid = c.post("/api/scan", json={"url": site + "/", "options": SMALL}).get_json()["scan"]["id"]
    time.sleep(0.5)
    assert _status(db, sid) == "queued"                       # nobody in this process works the queue
    worker = apps("worker", WEBCHECK_EMBEDDED_WORKERS="2")
    assert _wait(lambda: _status(db, sid) == "completed")
    with db.session() as s:
        row = s.get(Scan, sid)
    assert row.lease_owner is None and row.attempts == 1 and row.result["summary"]["pages_scanned"] >= 1
    got = c.get(f"/api/scan/{sid}").get_json()["scan"]        # the web process shows it from the database
    assert got["status"] == "completed" and got["result"]["summary"] == row.result["summary"]
    assert worker.extensions["webcheck_workers"].thread_count() == 2


def test_two_workers_never_claim_the_same_scan(apps, db, site, monkeypatch):
    claims = []
    import webcheck.worker as w
    real = w.claim_next

    def counting(dbx, worker_id):
        row = real(dbx, worker_id)
        if row is not None:
            claims.append((row.id, worker_id))
        return row
    monkeypatch.setattr(w, "claim_next", counting)
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (1000, 600))       # 30 starts from one test client
    # Barrier (final hardening): every scan waits until all 12 worker threads have claimed one, so the three
    # pools are provably claiming at the same time; without it the first pool could drain all 30 instant
    # scans before the second pool started (a race in the test, not in the queue).
    gate = threading.Event()

    def held(url, o, progress=None, cancel_event=None):
        assert gate.wait(60)
        return Script.__call__(type("S", (), {"queue": [([], "available")]})(), url, o)
    monkeypatch.setattr(jobs, "run_scan", held)
    web = apps("web", WEBCHECK_EMBEDDED_WORKERS="0", WEBCHECK_MAX_ACTIVE_SCANS="100")
    sids = []
    for i in range(30):
        c = web.test_client()
        sids.append(c.post("/api/scan", json={"url": site + f"/p{i}"}).get_json()["scan"]["id"])
    for name in ("w1", "w2", "w3"):
        apps(name, WEBCHECK_EMBEDDED_WORKERS="4")
    assert _wait(lambda: len(claims) >= 12, timeout=60), claims   # all 12 threads hold a scan at once
    assert len({wid for _, wid in claims}) == 3                   # every pool is claiming
    gate.set()
    assert _wait(lambda: all(_status(db, s) == "completed" for s in sids), timeout=60)
    ids = [c[0] for c in claims]
    assert sorted(ids) == sorted(sids), "a scan was claimed twice or not at all"
    assert len({wid for _, wid in claims}) >= 2               # the work was shared


def _worker_process(db, threads=1, **env):
    e = {**os.environ, "WEBCHECK_DATABASE_URL": db.url, "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_MONITORING_TOKEN": MONITORING_TOKEN,
         "WEBCHECK_SECRET_KEY": SECRET, "WEBCHECK_LOG_LEVEL": "INFO", **env}
    return subprocess.Popen([sys.executable, "-m", "webcheck", "worker", "--threads", str(threads)], cwd=ROOT, env=e,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def test_the_worker_command_runs_scans_and_stops_cleanly(apps, db, site):
    web = apps("web", WEBCHECK_EMBEDDED_WORKERS="0")
    c = web.test_client()
    sid = c.post("/api/scan", json={"url": site + "/", "options": SMALL}).get_json()["scan"]["id"]
    proc = _worker_process(db, threads=2)
    try:
        assert _wait(lambda: _status(db, sid) == "completed", timeout=60), proc.stdout.read() if proc.poll() else ""
        with db.session() as s:
            assert s.scalar(select(func.count()).select_from(ScanWorker)) == 1
        from _monitor import AUTH
        assert web.test_client().get("/healthz/details", headers=AUTH).get_json()["workers"] == 2
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(ScanWorker)) == 0        # unregistered on exit


def test_a_killed_worker_s_scan_is_retried_by_another_worker(apps, db, site):
    """kill -9 mid-scan: the row stays 'running' with a stale lease; recovery requeues it; another
    worker claims it (attempt 2) and finishes it."""
    web = apps("web", WEBCHECK_EMBEDDED_WORKERS="0")
    c = web.test_client()
    sid = c.post("/api/scan", json={"url": site + "/host/render-forever", "options": SMALL}).get_json()["scan"]["id"]
    proc = _worker_process(db, threads=1)
    try:
        assert _wait(lambda: _status(db, sid) == "running", timeout=60)
        proc.kill()                                           # SIGKILL: no clean-up at all
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
    with db.session() as s:
        row = s.get(Scan, sid)
        assert row.status == "running" and row.attempts == 1 and row.lease_owner is not None
        s.execute(text("update scans set heartbeat_at = now() - interval '10 minutes', url = :u where id = :i"),
                  {"u": site + "/", "i": sid})                # its lease went stale; let attempt 2 be quick
    assert web.extensions["webcheck_jobs"].requeue_stale() == {"requeued": 1, "failed": 0}
    with db.session() as s:
        s.execute(text("update scans set available_at = now() where id = :i"), {"i": sid})   # skip the back-off
    apps("rescuer", WEBCHECK_EMBEDDED_WORKERS="1")
    assert _wait(lambda: _status(db, sid) == "completed", timeout=60)
    with db.session() as s:
        row = s.get(Scan, sid)
    assert row.attempts == 2 and row.lease_owner is None


# ---- limits hold across processes -----------------------------------------------------------------
def test_one_active_scan_per_owner_across_processes(apps, db, site):
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    b = apps("b", WEBCHECK_EMBEDDED_WORKERS="0")
    ana = a.test_client()
    register(ana)
    anab = b.test_client()
    from test_auth import login
    login(anab)
    barrier, codes = threading.Barrier(10), []

    def go(client):
        barrier.wait()
        codes.append(client.post("/api/scan", json={"url": site + "/"}).status_code)
    clients = [ana, anab] * 5
    threads = [threading.Thread(target=go, args=(cl,)) for cl in clients]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert sorted(codes) == [202] + [429] * 9, codes
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 1


def test_server_wide_cap_holds_across_processes(apps, db, site):
    procs = [apps(n, WEBCHECK_EMBEDDED_WORKERS="0", WEBCHECK_MAX_ACTIVE_SCANS="4") for n in ("a", "b", "c")]
    barrier, codes = threading.Barrier(24), []

    def go(i):
        c = procs[i % 3].test_client()
        barrier.wait()
        codes.append(c.post("/api/scan", json={"url": site + f"/x{i}"}).status_code)
    threads = [threading.Thread(target=go, args=(i,)) for i in range(24)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert codes.count(202) == 4 and codes.count(503) == 20, codes
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(Scan).where(Scan.status == "queued")) == 4


def test_manual_scans_run_before_scheduled_ones(apps, db, site):
    web = apps("web", WEBCHECK_EMBEDDED_WORKERS="0")
    q = web.extensions["webcheck_jobs"]
    from scanner import ScanOptions
    sched = q.start(site + "/s", "site:x", ScanOptions(), "scheduler", meta={"trigger": "scheduled"},
                    rate_limited=False)
    manual = q.start(site + "/m", "owner-m", ScanOptions(), "c", meta={"trigger": "manual"})
    from webcheck.queue import claim_next
    first = claim_next(web.extensions["webcheck_db"], "test-worker")
    assert first.id == manual.id and sched.id != manual.id


# ---- cancel from any process (and N-07) ---------------------------------------------------------
def test_a_running_scan_is_cancelled_through_another_process_within_seconds(apps, db, site, monkeypatch):
    slow = Slow()
    monkeypatch.setattr(jobs, "run_scan", slow)
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    b = apps("b", WEBCHECK_EMBEDDED_WORKERS="1")             # b holds the scan
    ana = a.test_client()
    register(ana)
    sid = ana.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    assert slow.running.wait(20)
    started = time.monotonic()
    r = ana.post(f"/api/scan/{sid}/cancel")                   # through a, which holds nothing
    assert r.get_json() == {"ok": True, "pending": True}
    assert _wait(lambda: _status(db, sid) == "cancelled", timeout=10)
    assert time.monotonic() - started < 5
    # the worker saves the final status first, then frees its slot (worker.py): wait for the second step
    # instead of racing it (seen once under load, Python 3.11)
    assert _wait(lambda: b.extensions["webcheck_workers"].running_ids() == [], timeout=5)


def test_a_queued_scan_is_cancelled_at_once(apps, db, site):
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    c = a.test_client()
    sid = c.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    assert c.post(f"/api/scan/{sid}/cancel").get_json() == {"ok": True, "pending": False}
    assert _status(db, sid) == "cancelled"
    assert c.post(f"/api/scan/{sid}/cancel").status_code == 409


def test_cancel_rechecks_the_role_inside_its_transaction(apps, db, site, monkeypatch):
    """N-07: the tester passes the visibility check, is demoted meanwhile, and the cancel is refused."""
    from test_review_round2 import _delay_after, _run, team, uid
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    pid, wid, c = team(a, db, site, **{"tess@example.com": "tester"})
    sid = c["ana@example.com"].post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    store = a.extensions["webcheck_store"]
    entered, release = threading.Event(), threading.Event()
    _delay_after(monkeypatch, store, "get_visible", entered, release)
    t, out = _run(lambda: c["tess@example.com"].post(f"/api/scan/{sid}/cancel"))
    assert entered.wait(10)
    monkeypatch.undo()
    a.extensions["webcheck_projects"].change_role(uid(db, "ana@example.com"), pid, uid(db, "tess@example.com"),
                                                  "viewer")
    release.set()
    t.join(20)
    assert out["result"].status_code == 403
    assert _status(db, sid) == "queued"


# ---- R-11: the start audit is part of the enqueue transaction ------------------------------------
def test_scan_start_and_its_audit_event_commit_together(apps, db, site):
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="0")
    c = a.test_client()
    register(c)
    sid = c.post("/api/scan", json={"url": site + "/?token=secret123"}).get_json()["scan"]["id"]
    with db.session() as s:
        ev = s.scalar(select(AuditEvent).where(AuditEvent.action == "scan.start", AuditEvent.target_id == sid))
    assert ev is not None and "secret123" not in str(ev.details)


# ---- N-09: deleting a website while its scan is being saved --------------------------------------
def test_deleting_a_website_while_its_scan_is_saved_does_not_deadlock(apps, db, site, monkeypatch, caplog):
    """The save locks the website first (FOR KEY SHARE), like the delete (website, then scans by cascade),
    so the two take turns. Without that order: DeadlockDetected (one side lost, 503 or lost alerts)."""
    monkeypatch.setattr(jobs, "run_scan", Script())
    a = apps("a", WEBCHECK_EMBEDDED_WORKERS="1")
    c = a.test_client()
    register(c)
    store = a.extensions["webcheck_store"]
    in_save, saved = threading.Event(), threading.Event()
    real_after = store.after_finish

    def slow_after(session, scan_id):                         # inside the save, holding its locks
        in_save.set()
        time.sleep(1.0)
        real_after(session, scan_id)
        saved.set()
    monkeypatch.setattr(store, "after_finish", slow_after)
    def deadlocks():                                          # PostgreSQL's own count for this database
        time.sleep(1.5)                                       # statistics are flushed within about a second
        with db.engine.connect() as conn:
            conn.execute(text("select pg_stat_clear_snapshot()"))
            return conn.scalar(text("select deadlocks from pg_stat_database where datname = current_database()"))
    before = deadlocks()
    deletes = []
    for i in range(3):
        wid = c.post("/api/websites", json={"url": site + f"/d{i}"}).get_json()["website"]["id"]
        jobs.run_scan.queue.append(([LINK], "available"))
        in_save.clear()
        saved.clear()
        c.post(f"/api/websites/{wid}/scan")
        assert in_save.wait(20)
        deletes.append(c.delete(f"/api/websites/{wid}").status_code)
        assert saved.wait(20)
    assert deletes == [200, 200, 200]
    # Review P1-R04: the losing side may be the alerts, logged as notify_failed with the error attached,
    # so look at the event, the exception and the database's counter, not only the message.
    lost = [r for r in caplog.records if getattr(r, "event", "") == "notify_failed"
            or "deadlock" in (r.getMessage() + str(r.exc_info or "") + (r.exc_text or "")).lower()]
    assert not lost, [r.getMessage() for r in lost]
    assert deadlocks() == before


# ---- health -------------------------------------------------------------------------------------
def test_health_reports_workers_and_a_stuck_queue(apps, db, site):
    web = apps("web", WEBCHECK_EMBEDDED_WORKERS="0")
    c = web.test_client()
    c.post("/api/scan", json={"url": site + "/"})
    from _monitor import AUTH
    body = c.get("/healthz/details", headers=AUTH).get_json()
    assert body["workers"] == 0 and body["queued"] == 1 and "no scan worker" in body["warning"]


def test_production_defaults_to_no_embedded_workers():
    s = load_settings({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "k" * 48,
                       "WEBCHECK_DATABASE_URL": "postgresql://u:p@127.0.0.1/db"})
    assert s.embedded_workers == 0 and any("python -m webcheck worker" in w for w in s.warnings)
    assert load_settings({}).embedded_workers == 3
