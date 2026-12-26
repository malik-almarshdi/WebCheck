"""Pending-queue compaction (M0 final review).

Problem: cancelling a waiting scan changed its status, but the job object
stayed inside queue.Queue until a worker fetched it. Repeated cancel and
replace cycles with busy workers made the physical queue grow without bound
(reproduced: capacity 2, 200 objects after 200 cycles).

Now waiting jobs are kept in a deque guarded by the manager lock, cancel()
removes the job from it, and workers take jobs under the same lock. These
tests block every worker, cycle enqueue/cancel/replace, and check that:

* cancelled jobs never stay in the pending queue
* the pending queue never exceeds max_queued while all workers are busy
* the remaining jobs keep FIFO order and run in that order
* the worker pool stays fixed
* cancelling exactly while a worker takes the job is safe
"""
import random
import threading
import time

import pytest

import jobs
from scanner import ScanOptions


def _result(cancelled=False):
    return {"summary": {"pages_scanned": 1, "total_issues": 0, "requests_made": 1},
            "availability": {"state": "available"}, "finished_at": "2026-01-01T00:00:00Z",
            "cancelled": cancelled}


class Harness:
    """Controllable run_scan: blocks until released and records the order scans run in."""

    def __init__(self, monkeypatch, delay=0.0):
        self.release = threading.Event()
        self.ran = []                       # URLs in the order run_scan was entered
        self.lock = threading.Lock()
        self.delay = delay
        self.managers = []
        self.n = 0
        monkeypatch.setattr(jobs, "run_scan", self.run_scan)

    def run_scan(self, url, options, progress=None, cancel_event=None):
        with self.lock:
            self.ran.append(url)
        if self.delay:
            time.sleep(self.delay)
        else:
            self.release.wait(10)
        return _result(cancelled=bool(cancel_event and cancel_event.is_set()))

    def manager(self, **kw):
        m = jobs.JobManager(**kw)
        self.managers.append(m)
        return m

    def start(self, m):
        with self.lock:
            self.n += 1
            n = self.n
        return m.start(f"https://example.com/job-{n}", f"owner-{n}", ScanOptions(), f"10.9.{n // 250}.{n % 250}")

    def close(self):
        self.release.set()
        for m in self.managers:
            m.shutdown(timeout=10)


@pytest.fixture()
def h(monkeypatch):
    harness = Harness(monkeypatch)
    yield harness
    harness.close()


def _wait(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.005)
    return pred()


def _assert_pending_is_clean(m, expected):
    ids = m.pending_ids()
    assert ids == [j.id for j in expected], "pending queue lost FIFO order or kept a cancelled job"
    assert m.pending_count() <= m.max_queued
    assert all(j.status == "queued" for j in expected)


def test_issue_reproduction_cancelled_jobs_do_not_accumulate(h):
    m = h.manager(max_workers=1, max_queued=2)
    h.start(m)
    assert _wait(lambda: len(h.ran) == 1)                      # the only worker is now blocked
    for _ in range(200):
        j = h.start(m)
        assert m.cancel(j.id, j.owner) is True
        assert m.pending_count() == 0, "a cancelled job stayed in the pending queue"
    assert m.active_count() == 1 and m.worker_count() == 1


def test_cancel_and_replace_cycles_with_all_workers_blocked(h):
    rng = random.Random(20261226)
    before = threading.active_count()
    m = h.manager(max_workers=3, max_queued=5)
    running = [h.start(m) for _ in range(3)]
    assert _wait(lambda: len(h.ran) == 3 and all(j.status == "running" for j in running))
    waiting = []
    cancelled = []
    for _cycle in range(500):
        while len(waiting) < m.max_queued:                    # fill the queue
            waiting.append(h.start(m))
        with pytest.raises(jobs.ServerBusyError):              # full: no hidden extra capacity
            h.start(m)
        for _ in range(rng.randint(1, 3)):                     # cancel from anywhere in the queue
            victim = waiting.pop(rng.randrange(len(waiting)))
            assert m.cancel(victim.id, victim.owner) is True
            assert victim.status == "cancelled"
            cancelled.append(victim)
        _assert_pending_is_clean(m, waiting)
        assert m.worker_count() == 3
        assert threading.active_count() - before == 3, "the pool grew"
    assert len(cancelled) > 500
    assert m.pending_count() == len(waiting) <= m.max_queued
    expected_valid = [j.url for j in waiting]
    h.release.set()
    assert _wait(lambda: all(j.status == "completed" for j in running + waiting))
    ran_after_block = h.ran[3:]
    assert sorted(ran_after_block) == sorted(expected_valid)   # every valid job ran exactly once
    assert not set(j.url for j in cancelled) & set(h.ran), "a cancelled job was run"
    assert m.pending_count() == 0 and m.worker_count() == 3


def test_fifo_order_of_valid_jobs_is_kept_after_cancellations(h):
    m = h.manager(max_workers=1, max_queued=6)
    blocker = h.start(m)
    assert _wait(lambda: blocker.status == "running")
    a, b, c, d, e, f = (h.start(m) for _ in range(6))
    for j in (b, d):
        m.cancel(j.id, j.owner)
    g, hh = h.start(m), h.start(m)
    m.cancel(a.id, a.owner)
    i = h.start(m)
    expected = [c, e, f, g, hh, i]
    _assert_pending_is_clean(m, expected)
    h.release.set()
    assert _wait(lambda: all(j.status == "completed" for j in expected))
    assert h.ran == [blocker.url] + [j.url for j in expected]  # exact FIFO, one worker
    assert all(j.status == "cancelled" and j.result is None for j in (a, b, d))


def test_pending_queue_stays_bounded_under_concurrent_cancel_and_replace(h):
    m = h.manager(max_workers=2, max_queued=4)
    blockers = [h.start(m) for _ in range(2)]
    assert _wait(lambda: all(j.status == "running" for j in blockers))
    stop = threading.Event()
    peak = [0]
    errors = []

    def monitor():
        while not stop.is_set():
            peak[0] = max(peak[0], m.pending_count())

    def churn(seed):
        rng = random.Random(seed)
        mine = []
        try:
            for _ in range(300):
                try:
                    mine.append(h.start(m))
                except jobs.ServerBusyError:
                    pass
                if mine and rng.random() < 0.7:
                    j = mine.pop(rng.randrange(len(mine)))
                    m.cancel(j.id, j.owner)
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    mon = threading.Thread(target=monitor)
    mon.start()
    workers = [threading.Thread(target=churn, args=(s,)) for s in range(6)]
    [t.start() for t in workers]
    [t.join(30) for t in workers]
    stop.set()
    mon.join(5)
    assert not errors
    assert peak[0] <= m.max_queued, f"pending queue reached {peak[0]} (capacity {m.max_queued})"
    ids = m.pending_ids()
    with m._lock:
        queued = [jid for jid, j in m._jobs.items() if j.status == "queued"]
    # workers are blocked, so every queued job is waiting in the deque and nothing else is
    assert sorted(ids) == sorted(queued) and len(ids) == len(set(ids)) <= m.max_queued
    assert m.worker_count() == 2


def test_cancel_while_a_worker_is_taking_the_job(h, monkeypatch):
    """The worker has removed the job from the queue but not started it yet."""
    m = h.manager(max_workers=1, max_queued=2)
    taken, go = threading.Event(), threading.Event()
    real_run = jobs.JobManager._run

    def paused_run(self, job):
        taken.set()
        go.wait(5)
        real_run(self, job)

    monkeypatch.setattr(jobs.JobManager, "_run", paused_run)
    h.release.set()                                            # scans finish at once once started
    job = h.start(m)
    assert taken.wait(5)
    assert m.pending_count() == 0 and job.status == "queued"   # taken, not started
    assert m.cancel(job.id, job.owner) is True
    assert job.status == "cancelled"
    go.set()
    nxt = h.start(m)
    assert _wait(lambda: nxt.status == "completed")
    assert job.url not in h.ran, "a job cancelled during pickup was still run"
    assert job.status == "cancelled" and job.result is None
    assert m.worker_count() == 1


def test_random_start_and_cancel_with_live_workers(monkeypatch):
    harness = Harness(monkeypatch, delay=0.002)
    try:
        before = threading.active_count()
        m = harness.manager(max_workers=3, max_queued=5)
        created, lock = [], threading.Lock()

        def churn(seed):
            rng = random.Random(seed)
            for _ in range(150):
                try:
                    j = harness.start(m)
                    with lock:
                        created.append(j)
                except jobs.ServerBusyError:
                    time.sleep(0.001)
                with lock:
                    pick = rng.choice(created) if created else None
                if pick is not None and rng.random() < 0.5:
                    m.cancel(pick.id, pick.owner)

        threads = [threading.Thread(target=churn, args=(s,)) for s in range(8)]
        [t.start() for t in threads]
        [t.join(60) for t in threads]
        assert _wait(lambda: m.active_count() == 0, timeout=30)
        assert m.pending_count() == 0
        counts = {}
        for url in harness.ran:
            counts[url] = counts.get(url, 0) + 1
        assert all(c == 1 for c in counts.values()), "a job ran twice"
        for j in created:
            assert j.status in ("completed", "cancelled")
            if j.url not in counts:                            # never ran: must have been cancelled while waiting
                assert j.status == "cancelled" and j.result is None
        assert m.worker_count() == 3
        assert threading.active_count() - before == 3
    finally:
        harness.close()


def test_shutdown_with_a_busy_worker_never_grows_the_pool(h):
    m = h.manager(max_workers=2, max_queued=2)
    first = h.start(m)
    assert _wait(lambda: first.status == "running")
    before = threading.active_count()
    m.shutdown(timeout=0.1)                                     # one worker is stuck in its scan
    assert m.worker_count() == 1                                # the busy worker stays in the pool
    h.start(m)                                                  # restarts the pool up to 2, not 3
    assert m.worker_count() == 2
    assert threading.active_count() <= before
