"""In-memory background job manager for scans.

Scans run in worker threads so the HTTP request that starts a scan returns
immediately and the browser polls for progress. Jobs are kept in memory for
the lifetime of the process (this MVP has no database).
"""
from __future__ import annotations

import os
import threading
import time
import traceback
import uuid
from collections import OrderedDict, defaultdict, deque

from scanner import ScanOptions, run_scan

MAX_CONCURRENT_SCANS = 3          # across the whole server
MAX_ACTIVE_PER_OWNER = 1          # one running scan per browser session
MAX_STORED_JOBS = 200
JOB_TTL_SECONDS = 4 * 3600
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
        self.cancel_event = threading.Event()
        self.lock = threading.Lock()

    def update_progress(self, **kw):
        with self.lock:
            self.progress.update({k: v for k, v in kw.items() if v is not None})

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


class JobManager:
    def __init__(self):
        self._jobs: "OrderedDict[str, ScanJob]" = OrderedDict()
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)
        self._starts = defaultdict(deque)

    # -- rate limiting -----------------------------------------------------------
    def check_rate_limit(self, client_id: str) -> None:
        limit, window = START_RATE_LIMIT
        now = time.time()
        with self._lock:
            q = self._starts[client_id]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                wait = int(window - (now - q[0])) + 1
                raise JobLimitError(f"Too many scans started. Please wait {wait} seconds and try again.")
            q.append(now)

    # -- lifecycle ------------------------------------------------------------------
    def _prune(self) -> None:
        now = time.time()
        for jid in list(self._jobs):
            job = self._jobs[jid]
            if job.status in ("completed", "failed", "cancelled") and now - job.created > JOB_TTL_SECONDS:
                del self._jobs[jid]
        while len(self._jobs) > MAX_STORED_JOBS:
            self._jobs.popitem(last=False)

    def start(self, url: str, owner: str, options: ScanOptions, client_id: str) -> ScanJob:
        with self._lock:
            active = [j for j in self._jobs.values() if j.owner == owner and j.status in ("queued", "running")]
            if len(active) >= MAX_ACTIVE_PER_OWNER:
                raise JobLimitError("A scan is already running in this session. Wait for it to finish or cancel it.")
        self.check_rate_limit(client_id)
        job = ScanJob(url, owner, options)
        with self._lock:
            self._prune()
            self._jobs[job.id] = job
        threading.Thread(target=self._run, args=(job,), daemon=True, name=f"scan-{job.id[:8]}").start()
        return job

    def _run(self, job: ScanJob) -> None:
        with self._slots:
            if job.cancel_event.is_set():
                job.status = "cancelled"
                return
            job.status = "running"
            try:
                result = run_scan(job.url, job.options, progress=job.update_progress, cancel_event=job.cancel_event)
                with job.lock:
                    job.result = result
                    job.status = "cancelled" if result.get("cancelled") else "completed"
            except Exception as exc:  # never leak a traceback to the client
                traceback.print_exc()
                with job.lock:
                    job.status = "failed"
                    job.error = f"The scan failed unexpectedly ({exc.__class__.__name__})."

    def get(self, job_id: str, owner: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            return None
        return job

    def cancel(self, job_id: str, owner: str) -> bool:
        job = self.get(job_id, owner)
        if not job or job.status not in ("queued", "running"):
            return False
        job.cancel_event.set()
        return True

    def list_for(self, owner: str, limit: int = 10) -> list[ScanJob]:
        with self._lock:
            jobs = [j for j in self._jobs.values() if j.owner == owner]
        return sorted(jobs, key=lambda j: j.created, reverse=True)[:limit]
