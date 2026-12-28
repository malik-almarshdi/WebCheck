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
* Scans run on a fixed pool of MAX_CONCURRENT_SCANS worker threads, and at most
  MAX_QUEUED_SCANS more may wait. Further starts are refused with
  ServerBusyError (HTTP 503), so waiting scans can never pile up threads.
* Waiting jobs live in one FIFO deque guarded by the manager lock (the same
  lock as the job store). Cancelling a waiting job removes it from the deque
  under that lock, so cancelled jobs never accumulate. A worker takes a job
  from the deque under the same lock, so a job is either still waiting (and
  cancel removes it) or already taken (and cancel marks it; _run skips it).
  The deque therefore only ever holds queued jobs, and
  len(pending) <= max_active - jobs held by workers; when every worker is
  busy, len(pending) <= max_queued.
* Finished jobs are kept for JOB_TTL_SECONDS (4 hours) after they finish.
* An optional ``listener`` (M1: webcheck.store.ScanStore) is told about every
  lifecycle step so scans can be persisted. ``job_queued`` (the database
  INSERT) may refuse the start by raising JobLimitError; every other hook is
  best-effort: an error there is logged and never stops or fails the scan
  itself. Without a listener nothing changes.
* No I/O under the manager lock (P0, finding F-08): start() checks the limits
  and *reserves* a slot under the lock, calls ``job_queued`` with the lock
  released, then publishes the job (or releases the reservation and the rate
  quota if the insert fails). Reserved jobs count towards the per-owner and
  server-wide limits but are not visible until saved, so reads, cancels and
  other starts never wait for the database.
"""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque

from log_safety import redact_url
from scanner import ScanOptions, run_scan

log = logging.getLogger("webcheck.jobs")

MAX_CONCURRENT_SCANS = 3          # worker threads = scans running at once, across the whole server
MAX_ACTIVE_PER_OWNER = 1          # one queued/running scan per browser session
MAX_STORED_JOBS = 200
JOB_TTL_HOURS = 4                 # unchanged since v1.0
JOB_TTL_SECONDS = JOB_TTL_HOURS * 3600   # finished jobs are kept this long after they finish
RATE_LIMIT_SWEEP_SECONDS = 60     # how often stale rate-limit entries are removed
BUSY_RETRY_AFTER_SECONDS = 30     # Retry-After sent with "server busy" (HTTP 503)

ACTIVE_STATES = ("queued", "running")
FINISHED_STATES = ("completed", "failed", "cancelled")


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


# max scans started per client IP per 10 minutes (abuse protection)
START_RATE_LIMIT = (_int_env("WEBCHECK_SCANS_PER_10_MIN", 20), 600)
# scans that may wait for a worker, server-wide (validated by config.py; 1–100)
MAX_QUEUED_SCANS = _int_env("WEBCHECK_MAX_QUEUED_SCANS", 10)


class JobLimitError(RuntimeError):
    """A start was refused by a per-session or per-client limit (HTTP 429)."""


class ServerBusyError(JobLimitError):
    """The server-wide queue is full (HTTP 503). Subclass of JobLimitError for compatibility."""

    retry_after = BUSY_RETRY_AFTER_SECONDS


class ScanJob:
    def __init__(self, url: str, owner: str, options: ScanOptions, meta: dict | None = None):
        self.id = uuid.uuid4().hex
        self.url = url
        self.owner = owner
        self.options = options
        self.meta: dict = dict(meta or {})       # platform context (user, website, trigger); not used for limits
        self.final_status: str | None = None     # set just before the finished hook runs
        self.extra_public: dict = {}             # extra fields a listener adds to public() (e.g. health_score)
        self.status = "queued"   # queued | running | completed | failed | cancelled
        self.progress = {"stage": "queued", "percent": 0, "message": "Waiting to start",
                         "pages_scanned": 0, "links_checked": 0, "images_checked": 0}
        self.result: dict | None = None
        self.error: str | None = None
        self.created = time.time()
        self.started: float | None = None
        self.finished: float | None = None
        self.cancel_event = threading.Event()
        self.lock = threading.Lock()

    def update_progress(self, **kw):
        with self.lock:
            self.progress.update({k: v for k, v in kw.items() if v is not None})

    def set_status(self, status: str) -> None:
        with self.lock:
            self._set_status_locked(status)

    def _set_status_locked(self, status: str) -> None:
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
            data.update(self.extra_public)
            if self.result is not None:
                data["summary"] = self.result["summary"]
                data["finished_at"] = self.result["finished_at"]
                if include_result:
                    data["result"] = self.result
        return data


class JobManager:
    def __init__(self, max_workers: int | None = None, max_queued: int | None = None, listener=None):
        self._jobs: "OrderedDict[str, ScanJob]" = OrderedDict()
        self._lock = threading.Lock()
        self._starts: "defaultdict[str, deque]" = defaultdict(deque)
        self._last_sweep = time.time()
        self.max_workers = max(1, max_workers if max_workers is not None else MAX_CONCURRENT_SCANS)
        self.max_queued = max(0, max_queued if max_queued is not None else MAX_QUEUED_SCANS)
        self.listener = listener
        self._pending: "deque[ScanJob]" = deque()      # waiting jobs, FIFO; guarded by self._lock
        self._reserved: "dict[str, ScanJob]" = {}       # being saved by job_queued; count for limits; guarded
        self._work = threading.Condition(self._lock)     # signalled when a job is added or on shutdown
        self._stopping = False
        self._workers: list[threading.Thread] = []      # workers that may still take a job; guarded by self._lock
        self._exiting: list[threading.Thread] = []      # left the pool, may still be unwinding; guarded by self._lock
        self._next_worker = 1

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

    # -- capacity -------------------------------------------------------------------
    @property
    def max_active(self) -> int:
        """Queued + running scans the server accepts at once."""
        return self.max_workers + self.max_queued

    def _active_total_locked(self) -> int:
        return sum(1 for j in self._jobs.values() if j.status in ACTIVE_STATES) + len(self._reserved)

    def active_count(self) -> int:
        with self._lock:
            return self._active_total_locked()

    def pending_count(self) -> int:
        """Jobs physically waiting for a worker (never includes cancelled jobs)."""
        with self._lock:
            return len(self._pending)

    def pending_ids(self) -> list[str]:
        """Ids of waiting jobs in the order they will run."""
        with self._lock:
            return [j.id for j in self._pending]

    def worker_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._workers if t.is_alive())

    def _ensure_workers_locked(self) -> None:
        """Start the fixed worker pool on first use, and top it up to max_workers.

        ``self._workers`` holds every worker that may still take a job: a worker is
        removed only by itself, under this lock, in the same step as deciding to
        exit (see _worker_loop). Workers still finishing a scan during shutdown()
        stay listed, so they are counted here and the pool can never exceed
        max_workers. A start() during shutdown() cancels the shutdown: the
        existing workers carry on and only missing ones are started.
        """
        self._workers = [t for t in self._workers if t.is_alive()]   # only drops a thread killed abnormally
        self._stopping = False
        if len(self._workers) < self.max_workers:
            # A worker that has left the pool no longer needs this lock, so it can be joined here
            # (it only has to return). This keeps live worker threads <= max_workers at all times.
            for t in self._exiting:
                t.join()
            self._exiting.clear()
        while len(self._workers) < self.max_workers:
            t = threading.Thread(target=self._worker_loop, daemon=True, name=f"scan-worker-{self._next_worker}")
            self._next_worker += 1
            self._workers.append(t)
            t.start()

    def _worker_loop(self) -> None:
        me = threading.current_thread()
        while True:
            with self._work:
                while not self._pending and not self._stopping:
                    self._work.wait()
                if not self._pending:            # stopping and nothing left to run
                    try:
                        self._workers.remove(me)  # leave the pool in the same locked step as deciding to exit
                    except ValueError:
                        pass
                    self._exiting.append(me)
                    return                        # nothing below needs the lock again
                job = self._pending.popleft()    # taken under the lock: cancel() can no longer find it here
            try:
                self._run(job)
            except Exception:                    # a worker must survive anything a job does
                log.exception("scan worker error", extra={"event": "worker_error", "scan_id": job.id})

    def shutdown(self, timeout: float = 5.0) -> None:
        """Ask the workers to stop once no job is waiting, and wait up to ``timeout`` for them.

        Used by tests. The workers stay in the pool until they exit; a worker
        still busy after the timeout simply finishes later. A start() while
        this waits cancels the shutdown (the pool carries on, never larger
        than max_workers).
        """
        with self._work:
            self._stopping = True
            workers = list(self._workers)
            self._work.notify_all()
        deadline = time.monotonic() + max(0.0, timeout)
        for t in workers:
            t.join(max(0.0, deadline - time.monotonic()))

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

    def _notify(self, hook: str, job: ScanJob) -> None:
        """Best-effort listener call: never lets persistence problems break a scan."""
        if self.listener is None:
            return
        try:
            getattr(self.listener, hook)(job)
        except Exception:
            log.exception("scan listener error", extra={"event": "listener_error", "hook": hook, "scan_id": job.id})

    def start(self, url: str, owner: str, options: ScanOptions, client_id: str,
              meta: dict | None = None, rate_limited: bool = True) -> ScanJob:
        """Queue a scan. ``rate_limited=False`` is for the scheduler, which has its own pacing;
        the per-owner and server-wide limits always apply."""
        with self._lock:
            # one critical section: session limit -> rate limit -> reserve (W1). Reservations count.
            active = sum(1 for j in self._jobs.values() if j.owner == owner and j.status in ACTIVE_STATES) + \
                sum(1 for j in self._reserved.values() if j.owner == owner)
            if active >= MAX_ACTIVE_PER_OWNER:
                raise JobLimitError("A scan is already running in this session. Wait for it to finish or cancel it.")
            active_total = self._active_total_locked()
            if active_total >= self.max_active:       # checked before the rate limit: costs no quota
                log.warning("scan rejected: server busy",
                            extra={"event": "scan_rejected_busy", "client": client_id,
                                   "active": active_total, "max_active": self.max_active})
                raise ServerBusyError("The server is busy with other scans right now. "
                                      f"Please try again in about {BUSY_RETRY_AFTER_SECONDS} seconds.")
            started_at = time.time()
            if rate_limited:
                try:
                    self._check_rate_limit_locked(client_id, started_at)
                except JobLimitError:
                    log.warning("scan rejected by rate limit",
                                extra={"event": "scan_rate_limited", "client": client_id})
                    raise
            job = ScanJob(url, owner, options, meta)
            self._reserved[job.id] = job
        if self.listener is not None:
            try:
                self.listener.job_queued(job)            # e.g. insert the row (no lock held); may refuse
            except BaseException:
                with self._lock:
                    self._reserved.pop(job.id, None)
                    q = self._starts.get(client_id)
                    if rate_limited and q:
                        try:
                            q.remove(started_at)         # the refused start costs no quota
                        except ValueError:
                            pass                         # already swept out of the window
                raise
        with self._lock:
            self._reserved.pop(job.id, None)
            active_total = self._active_total_locked()
            self._prune_locked(reserve=1)
            self._jobs[job.id] = job
            self._ensure_workers_locked()
            self._pending.append(job)
            self._work.notify()
            queued = active_total + 1 - self.max_workers
        log.info("scan queued", extra={"event": "scan_queued", "scan_id": job.id, "target": redact_url(url),
                                       "max_pages": options.max_pages, "max_depth": options.max_depth,
                                       "waiting": max(0, queued)})
        return job

    def _run(self, job: ScanJob) -> None:
        """Run one job on the calling worker thread."""
        with job.lock:
            if job.status != "queued":                     # cancelled while waiting
                return
            if job.cancel_event.is_set():
                job._set_status_locked("cancelled")
                cancelled = True
            else:
                job._set_status_locked("running")
                cancelled = False
        if cancelled:
            log.info("scan cancelled before start", extra={"event": "scan_cancelled", "scan_id": job.id})
            self._notify("job_finished", job)
            return
        started = time.monotonic()
        job.started = time.time()
        log.info("scan started", extra={"event": "scan_started", "scan_id": job.id})
        self._notify("job_started", job)

        def progress(**kw):
            job.update_progress(**kw)
            self._notify("job_progress", job)

        try:
            result = run_scan(job.url, job.options, progress=progress if self.listener else job.update_progress,
                              cancel_event=job.cancel_event)
            with job.lock:
                job.result = result
            final = "cancelled" if result.get("cancelled") else "completed"
            self._finish(job, final)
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
            self._finish(job, "failed")

    def _finish(self, job: ScanJob, status: str) -> None:
        """Save first, then publish: once a job shows as finished, its result is already stored."""
        job.final_status = status
        self._notify("job_finished", job)
        job.set_status(status)

    def get(self, job_id: str, owner: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            return None
        return job

    def cancel(self, job_id: str, owner: str) -> bool:
        # Lock order everywhere: manager lock, then job lock. Holding the manager lock
        # means no worker can take this job from the pending deque while we decide.
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != owner:
                return False
            with job.lock:
                if job.status not in ACTIVE_STATES:
                    return False
                job.cancel_event.set()
                waiting = job.status == "queued"
                if waiting:
                    try:
                        self._pending.remove(job)     # physically drop it; FIFO order of the rest is kept
                    except ValueError:
                        pass                          # a worker has just taken it; _run will skip it
                    job._set_status_locked("cancelled")
                    job.progress.update({"stage": "cancelled", "message": "Cancelled before it started"})
        if waiting:
            log.info("scan cancelled before start", extra={"event": "scan_cancelled", "scan_id": job.id})
            self._notify("job_finished", job)
        else:
            log.info("scan cancel requested", extra={"event": "scan_cancel_requested", "scan_id": job.id})
        return True

    def list_where(self, predicate, limit: int = 10) -> list[ScanJob]:
        with self._lock:
            jobs = [j for j in self._jobs.values() if predicate(j)]
        return sorted(jobs, key=lambda j: j.created, reverse=True)[:limit]

    def list_for(self, owner: str, limit: int = 10) -> list[ScanJob]:
        with self._lock:
            jobs = [j for j in self._jobs.values() if j.owner == owner]
        return sorted(jobs, key=lambda j: j.created, reverse=True)[:limit]

    def peek(self, job_id: str) -> ScanJob | None:
        """The in-memory job, without an owner check (callers authorise it themselves)."""
        with self._lock:
            return self._jobs.get(job_id)

    def active_ids(self) -> list[str]:
        with self._lock:
            return [j.id for j in self._jobs.values() if j.status in ACTIVE_STATES]

    def active_for(self, owner: str) -> list[ScanJob]:
        with self._lock:
            return [j for j in self._jobs.values() if j.owner == owner and j.status in ACTIVE_STATES]

    def stored_count(self) -> int:
        with self._lock:
            return len(self._jobs)
