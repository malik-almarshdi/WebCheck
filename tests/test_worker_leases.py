"""P0 (F-19, F-09 groundwork): scan leases and cancellation across processes (PostgreSQL).

Two app instances on one database stand in for two server processes; each store gets its
own lease identity (in production the identity comes from host and pid, and changes on fork).
"""
import threading
import time

import pytest
from sqlalchemy import select, text, update

import jobs
import webcheck.store as store_mod
from scanner import ScanOptions
from test_auth import login, make_app, register
from test_history import CHECKS
from webcheck.models import Scan
from webcheck.store import INTERRUPTED_ERROR, ScanStore


def _result(url, cancelled):
    return {"target_url": url, "final_url": url, "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00", "cancelled": cancelled,
            "availability": {"state": "available", "state_label": "available"},
            "summary": {"pages_scanned": 1, "total_issues": 0, "requests_made": 1, "severity_counts": {}},
            "checks": CHECKS, "findings": [], "pages": []}


class LongScan:
    """Keeps reporting progress until cancelled (or ``timeout``)."""

    def __init__(self, timeout=20):
        self.timeout = timeout
        self.running = threading.Event()

    def __call__(self, url, options, progress=None, cancel_event=None):
        self.running.set()
        end = time.time() + self.timeout
        while time.time() < end and not cancel_event.is_set():
            if progress:
                progress(stage="crawling", percent=10)
            time.sleep(0.05)
        return _result(url, cancel_event.is_set())


@pytest.fixture()
def fast_heartbeat(monkeypatch):
    monkeypatch.setattr(store_mod, "HEARTBEAT_SECONDS", 0)


def _wait(pred, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_a_stalled_process_cannot_resume_or_overwrite_a_recovered_scan(db, monkeypatch, fast_heartbeat):
    scan = LongScan()
    monkeypatch.setattr(jobs, "run_scan", scan)
    import os
    a, b = ScanStore(db), ScanStore(db)
    a._worker, b._worker = (os.getpid(), "process-a"), (os.getpid(), "process-b")
    manager = jobs.JobManager(listener=a)
    job = manager.start("https://example.com/", "o", ScanOptions(), "c")
    assert scan.running.wait(10)
    # process A stalls: its heartbeat is 10 minutes old, so process B recovers the scan
    real_progress = a.job_progress
    stalled = threading.Event()
    monkeypatch.setattr(a, "job_progress", lambda j: stalled.set())         # stalled: no heartbeats
    # The scan's progress loop is single-threaded: once the stub has run, no real heartbeat that started
    # before the patch can still land after the row is aged below (that race made this test flaky).
    assert stalled.wait(10)
    with db.session() as s:
        s.execute(update(Scan).values(heartbeat_at=text("now() - interval '10 minutes'")))
    assert b.recover_stale() == 1
    # A wakes up: its next heartbeat finds the lease gone and stops the scan
    monkeypatch.setattr(a, "job_progress", real_progress)
    assert _wait(lambda: job.status in jobs.FINISHED_STATES), job.status
    assert job.meta.get("lease_lost") is True
    with db.session() as s:
        row = s.get(Scan, job.id)
    assert row.status == "failed" and row.error == INTERRUPTED_ERROR, "the recovered row was overwritten"
    manager.shutdown(timeout=10)


def test_maintenance_stops_a_queued_scan_another_process_recovered(db, monkeypatch):
    import os
    gate = threading.Event()
    monkeypatch.setattr(jobs, "run_scan", lambda url, o, progress=None, cancel_event=None: (gate.wait(10),
                                                                                         _result(url, False))[1])
    a, b = ScanStore(db), ScanStore(db)
    a._worker, b._worker = (os.getpid(), "process-a"), (os.getpid(), "process-b")
    manager = jobs.JobManager(max_workers=1, listener=a)
    manager.start("https://example.com/1", "o1", ScanOptions(), "c")            # occupies the only worker
    waiting = manager.start("https://example.com/2", "o2", ScanOptions(), "c")
    with db.session() as s:
        s.execute(update(Scan).where(Scan.id == waiting.id).values(heartbeat_at=text("now() - interval '10 minutes'")))
    assert b.recover_stale() == 1
    from webcheck.maintenance import Maintenance
    Maintenance(a, manager)._heartbeat()
    assert waiting.status == "cancelled" and waiting.meta.get("lease_lost")
    gate.set()
    manager.shutdown(timeout=10)
    with db.session() as s:
        assert s.get(Scan, waiting.id).status == "failed"                      # not overwritten by "cancelled"


def test_leases_are_per_process_and_change_after_fork(db):
    st = ScanStore(db)
    wid = st.worker_id
    assert wid == st.worker_id
    import os
    st._worker = (os.getpid() + 1, wid)                    # as seen from a forked child: a new identity
    assert st.worker_id != wid


# ---- cancel from any process ---------------------------------------------------------------------
@pytest.fixture()
def two_apps(db, tmp_path, monkeypatch, fast_heartbeat):
    a = make_app(db, tmp_path / "a")                                    # runs the scans (embedded workers)
    b = make_app(db, tmp_path / "b", WEBCHECK_EMBEDDED_WORKERS="0")    # holds nothing (P1 durable queue)
    yield a, b
    for app in (a, b):
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_a_scan_can_be_cancelled_through_another_process(two_apps, site, monkeypatch):
    app_a, app_b = two_apps
    scan = LongScan()
    monkeypatch.setattr(jobs, "run_scan", scan)
    on_a = app_a.test_client()
    register(on_a)
    wid = on_a.post("/api/websites", json={"url": site + "/"}).get_json()["website"]["id"]
    sid = on_a.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    assert scan.running.wait(10)
    on_b = app_b.test_client()
    login(on_b)
    r = on_b.post(f"/api/scan/{sid}/cancel")                      # process B does not hold the scan
    assert r.status_code == 200 and r.get_json() == {"ok": True, "pending": True}
    q = app_a.extensions["webcheck_jobs"]
    assert _wait(lambda: q.peek(sid).status == "cancelled"), q.peek(sid).status   # A saw it on its next heartbeat
    assert _wait(lambda: on_b.get(f"/api/scan/{sid}").get_json()["scan"]["status"] == "cancelled")


def test_cross_process_cancel_checks_the_role(two_apps, site, monkeypatch):
    app_a, app_b = two_apps
    scan = LongScan(timeout=5)
    monkeypatch.setattr(jobs, "run_scan", scan)
    owner = app_a.test_client()
    register(owner)
    pid = owner.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
    wid = owner.post("/api/websites", json={"url": site + "/", "project_id": pid}).get_json()["website"]["id"]
    register(app_a.test_client(), email="viewer@example.com")
    owner.post(f"/api/projects/{pid}/members", json={"email": "viewer@example.com", "role": "viewer"})
    sid = owner.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    assert scan.running.wait(10)
    viewer_b = app_b.test_client()
    login(viewer_b, email="viewer@example.com")
    assert viewer_b.post(f"/api/scan/{sid}/cancel").status_code == 403
    stranger_b = app_b.test_client()
    register(stranger_b, email="eve@example.com")
    assert stranger_b.post(f"/api/scan/{sid}/cancel").status_code == 409          # cannot see it at all
    with app_a.extensions["webcheck_db"].session() as s:
        assert s.scalar(select(Scan.cancel_requested_at).where(Scan.id == sid)) is None
