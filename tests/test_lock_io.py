"""P0 (F-08): no database I/O while the job manager's lock is held.

Reproduced in the readiness review: with a 3-second insert, another user's GET /api/scans
waited 3.02 s, because JobManager.start() called the listener's job_queued (the INSERT)
inside its critical section, and every read of the job table takes the same lock.
"""
import threading
import time

import pytest

import jobs
from jobs import JobLimitError, JobManager, ServerBusyError
from scanner import ScanOptions

SLOW = 2.0


class SlowListener:
    def __init__(self, delay=SLOW, fail=None):
        self.delay, self.fail = delay, fail
        self.inserting = threading.Event()
        self.inserted = []

    def job_queued(self, job):
        self.inserting.set()
        time.sleep(self.delay)
        if self.fail:
            raise self.fail
        self.inserted.append(job.id)

    def job_started(self, job): pass
    def job_progress(self, job): pass
    def job_finished(self, job): pass


@pytest.fixture()
def fast_scan(monkeypatch):
    monkeypatch.setattr(jobs, "run_scan", lambda url, options, progress=None, cancel_event=None: {
        "summary": {"pages_scanned": 0, "total_issues": 0, "requests_made": 0}, "availability": {"state": "available"},
        "finished_at": "x", "cancelled": False})


def _start_in_thread(m, owner="a", client="c1"):
    out = {}

    def go():
        try:
            out["job"] = m.start("https://example.com/", owner, ScanOptions(), client)
        except Exception as exc:
            out["error"] = exc
    t = threading.Thread(target=go)
    t.start()
    return t, out


def test_reads_are_not_blocked_by_a_slow_insert(fast_scan):
    listener = SlowListener()
    m = JobManager(listener=listener)
    t, out = _start_in_thread(m)
    assert listener.inserting.wait(5)
    timings = {}
    for name, call in (("list_where", lambda: m.list_where(lambda j: True)), ("peek", lambda: m.peek("0" * 32)),
                       ("active_count", m.active_count), ("stored_count", m.stored_count),
                       ("cancel", lambda: m.cancel("0" * 32, "x"))):
        started = time.monotonic()
        call()
        timings[name] = time.monotonic() - started
    t.join(10)
    m.shutdown(timeout=10)
    assert "job" in out, out
    assert max(timings.values()) < 0.5, f"blocked behind the insert: {timings}"


def test_limits_still_hold_while_an_insert_is_in_flight(fast_scan):
    listener = SlowListener(delay=1.0)
    m = JobManager(max_workers=1, max_queued=0, listener=listener)
    t, out = _start_in_thread(m, owner="a")
    assert listener.inserting.wait(5)
    with pytest.raises(JobLimitError):                         # same owner: one active scan
        m.start("https://example.com/", "a", ScanOptions(), "c1")
    with pytest.raises(ServerBusyError):                       # server-wide capacity counts the reservation
        m.start("https://example.com/", "b", ScanOptions(), "c2")
    t.join(10)
    m.shutdown(timeout=10)
    assert "job" in out


def test_a_refused_insert_releases_the_reservation_and_quota(fast_scan, monkeypatch):
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (1, 600))
    m = JobManager(listener=SlowListener(delay=0.05, fail=JobLimitError("already running elsewhere")))
    with pytest.raises(JobLimitError):
        m.start("https://example.com/", "a", ScanOptions(), "c1")
    assert m.active_count() == 0 and m.stored_count() == 0
    m.listener = SlowListener(delay=0.0)
    job = m.start("https://example.com/", "a", ScanOptions(), "c1")   # quota and owner slot were released
    assert job is not None
    m.shutdown(timeout=10)


def test_concurrent_starts_never_exceed_capacity(fast_scan):
    gate = threading.Event()

    class Gate(SlowListener):
        def job_queued(self, job):
            gate.wait(5)
    m = JobManager(max_workers=1, max_queued=2, listener=Gate())
    results = []

    def go(i):
        try:
            m.start("https://example.com/", f"o{i}", ScanOptions(), f"c{i}")
            results.append("ok")
        except ServerBusyError:
            results.append("busy")
    threads = [threading.Thread(target=go, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    time.sleep(0.3)
    gate.set()
    for t in threads:
        t.join(10)
    m.shutdown(timeout=10)
    assert results.count("ok") == 3 and results.count("busy") == 7


# ---- through the app, with PostgreSQL (the review's reproduction) ---------------------------------
def test_other_users_scan_list_is_not_blocked_by_a_slow_insert(db, tmp_path, site, monkeypatch):
    """P1: the enqueue transaction (holding the queue's advisory lock) runs slowly; reads take no lock."""
    from test_auth import make_app, register
    app = make_app(db, tmp_path)
    queue = app.extensions["webcheck_jobs"]
    real_authorize = queue._authorize
    entered = threading.Event()

    def slow_authorize(s, meta):
        entered.set()
        time.sleep(3)
        real_authorize(s, meta)
    monkeypatch.setattr(queue, "_authorize", slow_authorize)
    ana, bob = app.test_client(), app.test_client()
    register(ana)
    register(bob, email="bob@example.com")
    t = threading.Thread(target=lambda: ana.post("/api/scan", json={"url": site + "/"}))
    t.start()
    assert entered.wait(10)
    started = time.monotonic()
    assert bob.get("/api/scans").status_code == 200
    waited = time.monotonic() - started
    t.join(20)
    app.extensions["webcheck_jobs"].shutdown(timeout=30)
    app.extensions["webcheck_db"].dispose()
    print(f"\nGET /api/scans during a 3 s insert: {waited:.3f} s")
    assert waited < 1.0, f"GET /api/scans waited {waited:.2f} s behind another user's insert"
