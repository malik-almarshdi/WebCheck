"""start() racing with shutdown() (M0 final review).

Problem: shutdown() took the worker list out of the manager before joining the
old workers. A start() during that join saw an empty pool, started a full new
pool and cleared the stop flag, so the old busy worker carried on as well:
more than max_workers scans ran at once, and the survivor was then added back
to the list, which ended up longer than max_workers.

Rules now:
* a worker stays in the pool until it decides to exit, and it removes itself
  under the manager lock in the same step as that decision
* start() during shutdown() cancels the shutdown: the existing workers carry
  on and only missing workers are started, so the pool never exceeds max_workers
* a start() right after workers decided to exit always gets a working pool
"""
import threading
import time

import pytest

import jobs
from scanner import ScanOptions


def _result():
    return {"summary": {"pages_scanned": 1, "total_issues": 0, "requests_made": 1},
            "availability": {"state": "available"}, "finished_at": "2026-01-01T00:00:00Z", "cancelled": False}


class Scans:
    """Fake run_scan that blocks until released and tracks how many run at once."""

    def __init__(self, monkeypatch):
        self.release = threading.Event()
        self.lock = threading.Lock()
        self.running = 0
        self.peak = 0
        self.order = []
        self.n = 0
        self.managers = []
        monkeypatch.setattr(jobs, "run_scan", self.run_scan)

    def run_scan(self, url, options, progress=None, cancel_event=None):
        with self.lock:
            self.running += 1
            self.peak = max(self.peak, self.running)
            self.order.append(url)
        try:
            self.release.wait(10)
            return _result()
        finally:
            with self.lock:
                self.running -= 1

    def manager(self, **kw):
        m = jobs.JobManager(**kw)
        self.managers.append(m)
        return m

    def start(self, m):
        with self.lock:
            self.n += 1
            n = self.n
        return m.start(f"https://example.com/s{n}", f"owner-{n}", ScanOptions(), f"10.7.{n // 250}.{n % 250}")


@pytest.fixture()
def scans(monkeypatch):
    s = Scans(monkeypatch)
    yield s
    s.release.set()
    for m in s.managers:
        m.shutdown(timeout=10)


def _wait(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.005)
    return pred()


def _worker_threads(m):
    """Live threads running this manager's worker loop (independent of the manager's own list)."""
    out = []
    for t in threading.enumerate():
        target = getattr(t, "_target", None)
        if getattr(target, "__self__", None) is m and getattr(target, "__name__", "") == "_worker_loop":
            out.append(t)
    return out


def test_start_while_shutdown_waits_for_a_busy_worker(scans):
    m = scans.manager(max_workers=1, max_queued=3)
    a = scans.start(m)
    assert _wait(lambda: a.status == "running")

    stopper = threading.Thread(target=m.shutdown, kwargs={"timeout": 1.0})
    stopper.start()
    assert _wait(lambda: m._stopping)                         # shutdown() is now waiting in join()
    assert stopper.is_alive()

    b, c = scans.start(m), scans.start(m)                     # start() during shutdown()
    time.sleep(0.2)                                           # give any wrongly started worker time to run b
    assert scans.peak == 1, "more scans ran at once than max_workers"
    assert b.status == "queued" and c.status == "queued"
    assert m.worker_count() <= 1
    assert len(_worker_threads(m)) <= 1

    stopper.join(5)
    assert not stopper.is_alive()
    assert m.worker_count() <= 1 and len(_worker_threads(m)) <= 1

    scans.release.set()                                       # the pool carries on: b and c still run, in order
    assert _wait(lambda: c.status == "completed")
    assert scans.order == [a.url, b.url, c.url]
    assert scans.peak == 1
    assert m.worker_count() <= 1 and len(_worker_threads(m)) <= 1


def test_many_starts_during_shutdown_never_exceed_the_pool(scans):
    m = scans.manager(max_workers=3, max_queued=10)
    busy = [scans.start(m) for _ in range(3)]
    assert _wait(lambda: all(j.status == "running" for j in busy))
    stopper = threading.Thread(target=m.shutdown, kwargs={"timeout": 1.0})
    stopper.start()
    assert _wait(lambda: m._stopping)
    barrier = threading.Barrier(8)

    def burst():
        barrier.wait()
        try:
            scans.start(m)
        except jobs.JobLimitError:
            pass

    threads = [threading.Thread(target=burst) for _ in range(8)]
    [t.start() for t in threads]
    [t.join(5) for t in threads]
    time.sleep(0.2)
    assert scans.peak == 3
    assert m.worker_count() <= 3 and len(_worker_threads(m)) <= 3
    stopper.join(5)
    scans.release.set()
    assert _wait(lambda: m.active_count() == 0)
    assert scans.peak == 3
    assert m.worker_count() <= 3 and len(_worker_threads(m)) <= 3


def test_start_right_after_idle_workers_exit_always_gets_a_worker(monkeypatch):
    """Liveness: a worker that has decided to exit must not count as available."""
    done = threading.Event()
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: _result())
    m = jobs.JobManager(max_workers=2, max_queued=2)
    try:
        for i in range(150):
            m.start("https://example.com/w", f"o{i}", ScanOptions(), f"10.8.{i // 250}.{i % 250}")
            assert _wait(lambda: m.active_count() == 0, timeout=3), f"warm-up scan {i} stuck"
            stopper = threading.Thread(target=m.shutdown, kwargs={"timeout": 0.02})
            stopper.start()
            job = m.start("https://example.com/w", f"p{i}", ScanOptions(), f"10.9.{i // 250}.{i % 250}")
            stopper.join(5)
            assert _wait(lambda j=job: j.status == "completed", timeout=3), f"iteration {i}: job never ran"
            assert m.worker_count() <= 2 and len(_worker_threads(m)) <= 2
        done.set()
    finally:
        m.shutdown(timeout=5)
    assert done.is_set()
    assert _wait(lambda: len(_worker_threads(m)) == 0)


def test_live_worker_threads_never_exceed_the_pool_during_shutdown_cycles(monkeypatch):
    """Sampled continuously: even an exiting worker never coexists with its replacement."""
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: _result())
    m = jobs.JobManager(max_workers=2, max_queued=4)
    stop = threading.Event()
    peak = [0]

    def monitor():
        while not stop.is_set():
            peak[0] = max(peak[0], len(_worker_threads(m)))

    mon = threading.Thread(target=monitor)
    mon.start()
    try:
        for i in range(200):
            stopper = threading.Thread(target=m.shutdown, kwargs={"timeout": 0.01})
            stopper.start()
            job = m.start("https://example.com/c", f"c{i}", ScanOptions(), f"10.6.{i // 250}.{i % 250}")
            stopper.join(5)
            assert _wait(lambda j=job: j.status == "completed", timeout=3), f"cycle {i}: job never ran"
    finally:
        stop.set()
        mon.join(5)
        m.shutdown(timeout=5)
    assert peak[0] <= 2, f"{peak[0]} live worker threads for max_workers=2"
    assert not m._exiting or all(not t.is_alive() for t in m._exiting)


def test_start_after_a_completed_shutdown_restarts_exactly_the_pool(scans):
    m = scans.manager(max_workers=2, max_queued=2)
    scans.release.set()
    j = scans.start(m)
    assert _wait(lambda: j.status == "completed")
    m.shutdown(timeout=5)
    assert m.worker_count() == 0 and _wait(lambda: not _worker_threads(m))
    j2 = scans.start(m)
    assert _wait(lambda: j2.status == "completed")
    assert m.worker_count() == 2 and len(_worker_threads(m)) == 2
