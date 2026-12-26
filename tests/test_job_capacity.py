"""Server-wide scan capacity and the fixed worker pool (M0 review, item 3).

Before: every accepted scan got its own thread, which then waited on a
semaphore of 3, so the number of waiting threads was unbounded. Now a fixed
pool of ``max_workers`` threads runs scans, at most ``max_queued`` more may
wait, and further starts are refused with ServerBusyError (HTTP 503).

The real JobManager._run is used; only ``run_scan`` is replaced by a stub that
blocks until the test releases it, so tests are deterministic and offline.
"""
import threading
import time

import pytest

import jobs
from app import create_app
from config import load_settings
from scanner import ScanOptions

URL = "https://example.com/"


def _fake_result(cancelled=False):
    return {"summary": {"pages_scanned": 1, "total_issues": 0, "requests_made": 1},
            "availability": {"state": "available"}, "finished_at": "2026-01-01T00:00:00Z",
            "cancelled": cancelled}


@pytest.fixture()
def gate(monkeypatch):
    """run_scan blocks until gate.set(); records which jobs actually ran."""
    release = threading.Event()
    ran = []
    lock = threading.Lock()

    def fake_run_scan(url, options, progress=None, cancel_event=None):
        with lock:
            ran.append(threading.current_thread().name)
        release.wait(10)
        return _fake_result()

    monkeypatch.setattr(jobs, "run_scan", fake_run_scan)
    release.ran = ran
    managers = []
    yield release, managers
    release.set()
    for m in managers:
        m.shutdown()


def _manager(managers, **kw):
    m = jobs.JobManager(**kw)
    managers.append(m)
    return m


def _wait(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.01)
    return pred()


def _start(m, i):
    return m.start(URL, f"owner-{i}", ScanOptions(), f"10.1.0.{i}")


def test_waiting_scans_do_not_create_threads(gate):
    release, managers = gate
    before = threading.active_count()
    m = _manager(managers, max_workers=3, max_queued=5)
    accepted = [_start(m, i) for i in range(8)]
    assert _wait(lambda: len(release.ran) == 3)
    assert m.worker_count() == 3
    assert threading.active_count() - before == 3, "one thread per waiting scan again"
    assert sorted(j.status for j in accepted) == ["queued"] * 5 + ["running"] * 3


def test_global_limit_refuses_with_server_busy(gate):
    release, managers = gate
    m = _manager(managers, max_workers=3, max_queued=5)
    for i in range(8):
        _start(m, i)
    with pytest.raises(jobs.ServerBusyError, match="busy") as exc:
        _start(m, 99)
    assert isinstance(exc.value, jobs.JobLimitError)          # existing except-clauses still catch it
    assert exc.value.retry_after == jobs.BUSY_RETRY_AFTER_SECONDS
    assert m.active_count() == 8 == m.max_active


def test_global_limit_is_exact_under_concurrency(gate):
    release, managers = gate
    m = _manager(managers, max_workers=3, max_queued=7)
    barrier = threading.Barrier(40)
    results, lock = [], threading.Lock()

    def worker(i):
        barrier.wait()
        try:
            r = _start(m, i)
        except jobs.JobLimitError as e:
            r = e
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    assert sum(isinstance(r, jobs.ScanJob) for r in results) == 10
    assert sum(isinstance(r, jobs.ServerBusyError) for r in results) == 30
    assert m.worker_count() == 3


def test_busy_rejection_does_not_consume_rate_limit_quota(gate, monkeypatch):
    release, managers = gate
    monkeypatch.setattr(jobs, "START_RATE_LIMIT", (2, 600))
    m = _manager(managers, max_workers=1, max_queued=0)
    m.start(URL, "a", ScanOptions(), "same-ip")                       # quota 1/2, fills the server
    for _ in range(5):
        with pytest.raises(jobs.ServerBusyError):
            m.start(URL, "b", ScanOptions(), "same-ip")
    release.set()
    assert _wait(lambda: m.active_count() == 0)
    m.start(URL, "b", ScanOptions(), "same-ip")                       # quota 2/2 still available


def test_capacity_is_released_when_scans_finish_and_queue_is_fifo(gate):
    release, managers = gate
    m = _manager(managers, max_workers=1, max_queued=3)
    started = [_start(m, i) for i in range(4)]
    with pytest.raises(jobs.ServerBusyError):
        _start(m, 9)
    release.set()
    assert _wait(lambda: all(j.status == "completed" for j in started))
    assert m.active_count() == 0
    assert _start(m, 10).status in ("queued", "running", "completed")
    finished = sorted(started, key=lambda j: j.finished)
    assert [j.id for j in finished] == [j.id for j in started]          # first in, first out


def test_cancelling_a_waiting_scan_frees_its_place_immediately(gate):
    release, managers = gate
    m = _manager(managers, max_workers=1, max_queued=1)
    running = _start(m, 0)
    waiting = _start(m, 1)
    assert _wait(lambda: running.status == "running")
    with pytest.raises(jobs.ServerBusyError):
        _start(m, 2)
    assert m.cancel(waiting.id, "owner-1") is True
    assert waiting.status == "cancelled" and waiting.finished is not None
    assert waiting.public()["progress"]["message"] == "Cancelled before it started"
    replacement = _start(m, 2)                                         # place freed without waiting
    release.set()
    assert _wait(lambda: replacement.status == "completed")
    assert len(release.ran) == 2, "the cancelled scan was run anyway"
    assert waiting.status == "cancelled"
    assert m.cancel(waiting.id, "owner-1") is False                    # already finished


def test_cancelling_a_running_scan_signals_it(gate, monkeypatch):
    release, managers = gate
    seen = {}

    def fake_run_scan(url, options, progress=None, cancel_event=None):
        seen["event"] = cancel_event
        cancel_event.wait(10)
        return _fake_result(cancelled=True)

    monkeypatch.setattr(jobs, "run_scan", fake_run_scan)
    m = _manager(managers, max_workers=1, max_queued=0)
    job = _start(m, 0)
    assert _wait(lambda: job.status == "running")
    assert m.cancel(job.id, "owner-0") is True
    assert _wait(lambda: job.status == "cancelled")
    assert job.result is not None                                      # partial result kept, as in 1.0


def test_a_failing_scan_does_not_kill_its_worker(gate, monkeypatch):
    release, managers = gate
    calls = []

    def flaky(url, options, progress=None, cancel_event=None):
        calls.append(url)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return _fake_result()

    monkeypatch.setattr(jobs, "run_scan", flaky)
    m = _manager(managers, max_workers=1, max_queued=1)
    bad, good = _start(m, 0), _start(m, 1)
    assert _wait(lambda: good.status == "completed")
    assert bad.status == "failed" and "RuntimeError" in bad.error
    assert m.worker_count() == 1


def test_shutdown_stops_the_workers(gate):
    release, managers = gate
    m = jobs.JobManager(max_workers=2, max_queued=0)
    _start(m, 0)
    assert m.worker_count() == 2
    release.set()
    m.shutdown()
    assert m.worker_count() == 0


def test_defaults_match_the_documented_limits():
    m = jobs.JobManager()
    assert (m.max_workers, m.max_queued, m.max_active) == (3, 10, 13)
    assert m.worker_count() == 0                                       # workers start on first scan


def test_max_queued_scans_env_is_read():
    import os
    import pathlib
    import subprocess
    import sys
    root = pathlib.Path(__file__).resolve().parents[1]
    env = {**os.environ, "WEBCHECK_MAX_QUEUED_SCANS": "4"}
    r = subprocess.run([sys.executable, "-c", "import jobs; print(jobs.JobManager().max_active)"],
                       cwd=root, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "7"                                      # 3 workers + 4 waiting


# ---------------------------------------------------------------- HTTP API
def _local_app():
    a = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1"}))
    a.config.update(TESTING=True)
    return a


def test_api_returns_503_with_retry_after_when_server_is_busy(gate, monkeypatch, site):
    release, managers = gate
    # the app builds its own JobManager from the module defaults; shrink them to 1 + 0
    monkeypatch.setattr(jobs, "MAX_QUEUED_SCANS", 0)
    monkeypatch.setattr(jobs, "MAX_CONCURRENT_SCANS", 1)
    a = _local_app()
    managers.append(a.extensions["webcheck_jobs"])
    first = a.test_client().post("/api/scan", json={"url": site + "/"})
    assert first.status_code == 202
    r = a.test_client().post("/api/scan", json={"url": site + "/"})     # another browser session
    assert r.status_code == 503
    assert r.headers["Retry-After"] == str(jobs.BUSY_RETRY_AFTER_SECONDS)
    body = r.get_json()
    assert body["ok"] is False and "busy" in body["error"]


def test_api_per_session_limit_is_still_429(gate, site):
    release, managers = gate
    a = _local_app()
    managers.append(a.extensions["webcheck_jobs"])
    c = a.test_client()
    assert c.post("/api/scan", json={"url": site + "/"}).status_code == 202
    r = c.post("/api/scan", json={"url": site + "/"})
    assert r.status_code == 429 and "already running" in r.get_json()["error"]


# ---------------------------------------------------------------- retention (item 1)
def test_job_retention_is_four_hours_as_documented():
    import pathlib
    assert jobs.JOB_TTL_HOURS == 4 and jobs.JOB_TTL_SECONDS == 4 * 3600
    readme = (pathlib.Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert "4 hours" in readme


def test_retention_counts_from_when_a_job_finished(gate):
    release, managers = gate
    m = _manager(managers, max_workers=1, max_queued=5)
    job = _start(m, 0)
    release.set()
    assert _wait(lambda: job.status == "completed")
    long_ago = time.time() - jobs.JOB_TTL_SECONDS - 60
    job.created = long_ago                                  # created long ago, but finished just now
    _start(m, 1)                                            # triggers pruning
    assert m.get(job.id, "owner-0") is job
    job.finished = long_ago                                 # finished more than 4 hours ago
    _start(m, 2)
    assert m.get(job.id, "owner-0") is None
