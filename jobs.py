"""In-memory background job manager for scans.

Scans run in worker threads so the HTTP request that starts a scan returns
immediately and the browser polls for progress. Jobs are kept in memory for
the lifetime of the process (persistence arrives with the database in M1).

Concurrency rules (see tests/test_concurrency.py):

* ``start()`` checks the per-session limit, checks the rate limit, creates the
  job and stores it inside ONE critical section, so concurrent requests from
  the same session can never start more than one scan (audit finding W1).
* Pruning only ever removes finished jobs; a queued or running job is never
  evicted, even when the store is over capacity (audit finding W2).
* Rate-limit bookkeeping is swept periodically so it stays bounded by the
  number of clients active in the last window (audit finding W12).
"""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque

from scanner import ScanOptions, run_scan

log = logging.getLogger("webcheck.jobs")

MAX_CONCURRENT_SCANS = 3          # across the whole server
MAX_ACTIVE_PER_OWNER = 1          # one running scan per browser session
MAX_STORED_JOBS = 200
JOB_TTL_SECONDS = 4 * 3600        # finished jobs are kept this long after they finish
RATE_LIMIT_SWEEP_SECONDS = 60     # how often stale rate-limit entries are removed

ACTIVE_STATES = ("queued", "running")
FINISHED_STATES = ("completed", "failed", "cancelled")


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


# max scans started per client IP per 10 minutes (abuse protection)
START_RATE_LIMIT = (_int_env("WEBCHECK_SCANS_PER_10_MIN", 20), 600)


class JobLimitError(RuntimeError):
    pass


class ScanJob:
    def __init__(self, url: str, owner: str, options: ScanOptions):
        self.id = uuid.uuid4().hex
        self.url = url
        self.owner = owner
        self.options = options
        self.status = "queued"   # queued | running | completed | failed | cancelled
        self.progress = {"stage": "queued", "percent": 0, "message": "Waiting to start",
                         "pages_scanned": 0, "links_checked": 0, "images_checked": 0}
        self.result: dict | None = None
        self.error: str | None = None
        self.created = time.time()
        self.finished: float | None = None
        self.cancel_event = threading.Event()
        self.lock = threading.Lock()

    def update_progress(self, **kw):
        with self.lock:
            self.progress.update({k: v for k, v in kw.items() if v is not None})

    def set_status(self, status: str) -> None:
        with self.lock:
            self.status = status
            if status in FINISHED_STATES and self.finished is None:
                self.finished = time.time()

    def public(self, include_result: bool = True) -> dict:
        with self.lock:
            data = {
                "id": self.id,
                "url": self.url,
                "status": self.status,
                "progress": dict(self.progress),
                "error": self.error,
                "created": self.created,
            }
            if self.result is not None:
                data["summary"] = self.result["summary"]
                data["finished_at"] = self.result["finished_at"]
                if include_result:
                    data["result"] = self.result
        return data


def _log_target(url: str) -> str:
    """URL for logs without query string or fragment (they may carry tokens)."""
    return url.split("?", 1)[0].split("#", 1)[0]


class JobManager:
    def __init__(self):
        self._jobs: "OrderedDict[str, ScanJob]" = OrderedDict()
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
        self._starts: "defaultdict[str, deque]" = defaultdict(deque)
        self._last_sweep = time.time()

    # -- rate limiting -----------------------------------------------------------
    def _check_rate_limit_locked(self, client_id: str, now: float) -> None:
        """Record one scan start for ``client_id`` or raise. Caller holds self._lock."""
        limit, window = START_RATE_LIMIT
        if now - self._last_sweep >= RATE_LIMIT_SWEEP_SECONDS or now < self._last_sweep:
            self._sweep_rate_limits_locked(now, window)
        q = self._starts[client_id]
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            wait = int(window - (now - q[0])) + 1
            raise JobLimitError(f"Too many scans started. Please wait {wait} seconds and try again.")
        q.append(now)

    def _sweep_rate_limits_locked(self, now: float, window: float) -> None:
        for key in list(self._starts):
            q = self._starts[key]
            while q and now - q[0] > window:
                q.popleft()
            if not q:
                del self._starts[key]
        self._last_sweep = now

    def check_rate_limit(self, client_id: str) -> None:
        """Public, thread-safe rate-limit check (kept for backward compatibility)."""
        with self._lock:
            self._check_rate_limit_locked(client_id, time.time())

    def tracked_clients(self) -> int:
        with self._lock:
            return len(self._starts)

    # -- lifecycle ------------------------------------------------------------------
    def _prune_locked(self, reserve: int = 0) -> None:
        """Drop expired finished jobs, then the oldest finished jobs while over capacity.

        ``reserve`` keeps room for jobs about to be inserted.

        Queued and running jobs are never removed (W2). If the store is full of
        active jobs it may temporarily exceed MAX_STORED_JOBS; the per-session
        and rate limits bound how far.
        """
        now = time.time()
        for jid in list(self._jobs):
            job = self._jobs[jid]
            if job.status in FINISHED_STATES and now - (job.finished or job.created) > JOB_TTL_SECONDS:
                del self._jobs[jid]
        capacity = max(0, MAX_STORED_JOBS - reserve)
        if len(self._jobs) <= capacity:
            return
        for jid in list(self._jobs):                      # oldest first (insertion order)
            if len(self._jobs) <= capacity:
                break
            if self._jobs[jid].status in FINISHED_STATES:
                del self._jobs[jid]
        if len(self._jobs) > capacity:
            log.warning("job store over capacity with active jobs",
                        extra={"event": "job_store_over_capacity", "stored": len(self._jobs),
                               "capacity": MAX_STORED_JOBS})

    def start(self, url: str, owner: str, options: ScanOptions, client_id: str) -> ScanJob:
        with self._lock:
            # one critical section: session limit -> rate limit -> create -> store (W1)
            active = sum(1 for j in self._jobs.values() if j.owner == owner and j.status in ACTIVE_STATES)
            if active >= MAX_ACTIVE_PER_OWNER:
                raise JobLimitError("A scan is already running in this session. Wait for it to finish or cancel it.")
            try:
                self._check_rate_limit_locked(client_id, time.time())
            except JobLimitError:
                log.warning("scan rejected by rate limit",
                            extra={"event": "scan_rate_limited", "client": client_id})
                raise
            job = ScanJob(url, owner, options)
            self._prune_locked(reserve=1)
            self._jobs[job.id] = job
        log.info("scan queued", extra={"event": "scan_queued", "scan_id": job.id, "target": _log_target(url),
                                       "max_pages": options.max_pages, "max_depth": options.max_depth})
        threading.Thread(target=self._run, args=(job,), daemon=True, name=f"scan-{job.id[:8]}").start()
        return job

    def _run(self, job: ScanJob) -> None:
        with self._slots:
            if job.cancel_event.is_set():
                job.set_status("cancelled")
                log.info("scan cancelled before start", extra={"event": "scan_cancelled", "scan_id": job.id})
                return
            job.set_status("running")
            started = time.monotonic()
            log.info("scan started", extra={"event": "scan_started", "scan_id": job.id})
            try:
                result = run_scan(job.url, job.options, progress=job.update_progress, cancel_event=job.cancel_event)
                with job.lock:
                    job.result = result
                job.set_status("cancelled" if result.get("cancelled") else "completed")
                s = result["summary"]
                log.info("scan finished", extra={
                    "event": "scan_finished", "scan_id": job.id, "status": job.status,
                    "availability_state": result["availability"].get("state"),
                    "duration_s": round(time.monotonic() - started, 2), "pages": s["pages_scanned"],
                    "issues": s["total_issues"], "requests": s["requests_made"],
                    "timed_out": result.get("timed_out", False)})
            except Exception as exc:  # never leak a traceback to the client
                log.exception("scan failed", extra={"event": "scan_failed", "scan_id": job.id})
                with job.lock:
                    job.error = f"The scan failed unexpectedly ({exc.__class__.__name__})."
                job.set_status("failed")

    def get(self, job_id: str, owner: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            return None
        return job

    def cancel(self, job_id: str, owner: str) -> bool:
        job = self.get(job_id, owner)
        if not job or job.status not in ACTIVE_STATES:
            return False
        job.cancel_event.set()
        log.info("scan cancel requested", extra={"event": "scan_cancel_requested", "scan_id": job.id})
        return True

    def list_for(self, owner: str, limit: int = 10) -> list[ScanJob]:
        with self._lock:
            jobs = [j for j in self._jobs.values() if j.owner == owner]
        return sorted(jobs, key=lambda j: j.created, reverse=True)[:limit]

    def stored_count(self) -> int:
        with self._lock:
            return len(self._jobs)
