"""Concurrency and resource regression tests (M0).

These cover the two bugs reproduced in the Phase 1 audit:

* W1 – concurrent POSTs from one session could start several scans although
  only one active scan per session is allowed.
* W2 – once more than MAX_STORED_JOBS jobs existed, the oldest job was evicted
  even while it was still queued or running, so its owner got a 404.

plus the resource/rate-limit fixes (W9 HTTP sessions never closed, W12
unbounded rate-limit state). Scans are replaced by a controllable stub so the
tests are deterministic and need no network.
"""
import threading
import time

import pytest

import jobs
from scanner import ScanOptions


@pytest.fixture()
def blocked_runs(monkeypatch):
    """Make every job stay 'queued' until the test releases it.

    Managers created during the test are shut down before the patch is undone,
    so their worker threads can never pick up a leftover job with the real _run.
    """
    release = threading.Event()
    managers = []
    real_init = jobs.JobManager.__init__

    def tracking_init(self, *a, **kw):
        real_init(self, *a, **kw)
        managers.append(self)

    monkeypatch.setattr(jobs.JobManager, "__init__", tracking_init)
    monkeypatch.setattr(jobs.JobManager, "_run", lambda self, job: release.wait(10))
    yield release
    release.set()
    for m in managers:
        m.shutdown()


@pytest.fixture()
def slow_job_creation(monkeypatch):
    """Widen the window between the 'one active scan' check and the insert.

    Building a ScanJob happens between those two steps in every version of
    start(); slowing it down makes the W1 race reproducible on demand.
    """
    real_init = jobs.ScanJob.__init__

    def slow_init(self, *a, **kw):
        time.sleep(0.02)
        real_init(self, *a, **kw)

    monkeypatch.setattr(jobs.ScanJob, "__init__", slow_init)


def _parallel(n, fn):
    barrier = threading.Barrier(n)
    out = []
    lock = threading.Lock()

    def worker(i):
        barrier.wait()
        try:
            r = fn(i)
        except jobs.JobLimitError as exc:
            r = exc
        with lock:
            out.append(r)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    return out


# ---------------------------------------------------------------- W1
def test_w1_parallel_starts_from_one_session_accept_exactly_one(blocked_runs, slow_job_creation):
    m = jobs.JobManager()
    results = _parallel(10, lambda i: m.start("https://example.com/", "same-owner", ScanOptions(), f"10.0.0.{i}"))
    accepted = [r for r in results if isinstance(r, jobs.ScanJob)]
    rejected = [r for r in results if isinstance(r, jobs.JobLimitError)]
    assert len(accepted) == 1, f"{len(accepted)} scans started for one session (limit 1)"
    assert len(rejected) == 9
    assert all("already running" in str(r) for r in rejected)


def test_w1_different_sessions_are_not_blocked_by_each_other(blocked_runs, slow_job_creation):
    m = jobs.JobManager()
    results = _parallel(6, lambda i: m.start("https://example.com/", f"owner-{i}", ScanOptions(), f"10.0.1.{i}"))
    assert sum(isinstance(r, jobs.ScanJob) for r in results) == 6


def test_rate_limit_is_exact_under_concurrency(blocked_runs, slow_job_creation, monkeypatch):
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (5, 600))
    m = jobs.JobManager()
    results = _parallel(20, lambda i: m.start("https://example.com/", f"owner-{i}", ScanOptions(), "same-ip"))
    assert sum(isinstance(r, jobs.ScanJob) for r in results) == 5
    assert sum("Too many scans" in str(r) for r in results if isinstance(r, jobs.JobLimitError)) == 15


def test_rejected_start_does_not_consume_rate_limit_quota(blocked_runs, monkeypatch):
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (2, 600))
    m = jobs.JobManager()
    m.start("https://example.com/", "owner-a", ScanOptions(), "ip")
    with pytest.raises(jobs.JobLimitError, match="already running"):
        m.start("https://example.com/", "owner-a", ScanOptions(), "ip")   # rejected: session busy
    m.start("https://example.com/", "owner-b", ScanOptions(), "ip")        # still within the quota of 2


# ---------------------------------------------------------------- W2
def test_w2_active_jobs_are_never_evicted(blocked_runs):
    # A queue larger than the store isolates the eviction rule from the global cap,
    # which on its own already keeps active jobs (15 by default) far below MAX_STORED_JOBS.
    m = jobs.JobManager(max_queued=jobs.MAX_STORED_JOBS + 10)
    first = m.start("https://example.com/", "owner-0", ScanOptions(), "x")
    for i in range(1, jobs.MAX_STORED_JOBS + 5):
        m.start("https://example.com/", f"owner-{i}", ScanOptions(), f"ip-{i}")
    assert first.status == "queued"
    assert m.get(first.id, "owner-0") is first, "a queued job was evicted (W2)"


def test_w2_finished_jobs_are_evicted_first_and_store_stays_bounded(blocked_runs, monkeypatch):
    monkeypatch.setattr(jobs, "MAX_STORED_JOBS", 10)
    m = jobs.JobManager()
    done = []
    for i in range(10):
        j = m.start("https://example.com/", f"done-{i}", ScanOptions(), f"ip-d{i}")
        j.status = "completed"
        done.append(j)
    active = m.start("https://example.com/", "active-owner", ScanOptions(), "ip-a")
    for i in range(5):
        m.start("https://example.com/", f"new-{i}", ScanOptions(), f"ip-n{i}")
    assert m.get(active.id, "active-owner") is active
    assert m.stored_count() <= 10
    assert m.get(done[0].id, "done-0") is None          # oldest finished job made room


def test_w2_ttl_prunes_finished_jobs_but_not_active_ones(blocked_runs, monkeypatch):
    m = jobs.JobManager()
    old_done = m.start("https://example.com/", "a", ScanOptions(), "ip1")
    old_active = m.start("https://example.com/", "b", ScanOptions(), "ip2")
    old_done.status = "completed"
    old_done.finished = old_done.created = old_active.created = time.time() - jobs.JOB_TTL_SECONDS - 10
    m.start("https://example.com/", "c", ScanOptions(), "ip3")   # triggers pruning
    assert m.get(old_done.id, "a") is None
    assert m.get(old_active.id, "b") is old_active


# ---------------------------------------------------------------- W12
def test_w12_rate_limit_state_does_not_grow_without_bound(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(jobs.time, "time", lambda: now[0])
    m = jobs.JobManager()
    for i in range(500):
        m.check_rate_limit(f"client-{i}")
    assert m.tracked_clients() == 500
    now[0] += jobs.START_RATE_LIMIT[1] + jobs.RATE_LIMIT_SWEEP_SECONDS + 1   # every entry has expired
    m.check_rate_limit("one-more")
    assert m.tracked_clients() == 1


# ---------------------------------------------------------------- W9
def test_w9_http_sessions_are_closed_after_a_scan(site):
    from scanner import prepare_url, run_scan
    from scanner.http_client import SafeHttpClient

    created = []
    real_session = SafeHttpClient._session

    def spy(self):
        s = real_session(self)
        if s not in created:
            created.append(s)
        return s

    SafeHttpClient._session = spy
    try:
        run_scan(prepare_url(site + "/"), ScanOptions.from_dict({"max_pages": 3}))
    finally:
        SafeHttpClient._session = real_session
    assert created, "the scan made no requests"
    # Session.close() closes each adapter, which clears its urllib3 connection pools;
    # a session that was never closed still holds the pool for the fixture host.
    open_sessions = [s for s in created if any(a.poolmanager.pools for a in s.adapters.values())]
    assert open_sessions == [], f"{len(open_sessions)} of {len(created)} HTTP sessions left open"


def test_w9_client_close_is_idempotent_and_client_reusable(site):
    from scanner.http_client import RateLimiter, SafeHttpClient
    c = SafeHttpClient(rate_limiter=RateLimiter(0))
    assert c.fetch(site + "/about").status_code == 200
    c.close()
    c.close()
    assert c.fetch(site + "/about").status_code == 200   # a fresh session is created after close()
    c.close()
