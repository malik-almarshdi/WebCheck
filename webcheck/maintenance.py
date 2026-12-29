"""Background maintenance thread (one per process): heartbeats and stale-scan recovery.

Each tick:
1. refresh the heartbeat (lease) of every scan this process is holding (waiting, running,
   or finished but not yet saved); cancel those another process recovered or asked to cancel
2. retry saving finished scans whose save failed (e.g. the database was briefly down)
3. mark scans whose heartbeat stopped (another process crashed, or this one restarted) as failed
4. run any extra tasks registered later (scheduler, rate-limit clean-up)

``ensure_running()`` starts the thread in the current process if it is not
running there: threads do not survive fork(), so a worker created by
``gunicorn --preload`` starts its own on its first request.

Every step is independent and best-effort: an error is logged and the next tick tries again.
"""
from __future__ import annotations

import logging
import os
import threading
from typing import Callable

log = logging.getLogger("webcheck.maintenance")

TICK_SECONDS = 60


class Maintenance:
    def __init__(self, store, jobs, interval: float = TICK_SECONDS, queue_mode: bool = False):
        self.store = store
        self.jobs = jobs
        # P1: with the durable queue, the worker pools renew their own leases, retry their saves and
        # recover stale scans (webcheck/worker.py); this thread only runs the extra tasks
        self.queue_mode = queue_mode
        self.interval = interval
        self.tasks: list[tuple[str, Callable[[], object]]] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pid: int | None = None
        self._start_lock = threading.Lock()

    def add_task(self, name: str, fn: Callable[[], object]) -> None:
        self.tasks.append((name, fn))

    def tick(self) -> None:
        if self.queue_mode:
            steps = list(self.tasks)
        else:
            steps = [("heartbeat", self._heartbeat),
                     ("retry_saves", self.store.retry_unsaved),
                     ("recover_stale", self.store.recover_stale), *self.tasks]
        for name, fn in steps:
            try:
                fn()
            except Exception:
                log.exception("maintenance step failed", extra={"event": "maintenance_error", "step": name})

    def _heartbeat(self) -> None:
        """Refresh our leases; stop scans that another process recovered or that someone asked to cancel."""
        result = self.store.touch(self.jobs.active_ids() + self.store.unsaved_ids()) or {}
        for scan_id in result.get("lost", []):
            job = self.jobs.peek(scan_id)
            if job is not None:
                self.store._lease_lost(job)
                self.jobs.cancel(scan_id, job.owner)
        for scan_id in result.get("cancel", []):
            job = self.jobs.peek(scan_id)
            if job is not None:
                self.jobs.cancel(scan_id, job.owner)

    def start(self) -> None:
        with self._start_lock:
            if self._thread and self._thread.is_alive() and self._pid == os.getpid():
                return
            self._stop = threading.Event()             # fresh state, also after a fork
            self._pid = os.getpid()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="webcheck-maintenance")
            self._thread.start()

    def ensure_running(self) -> None:
        """Cheap check, called per request: (re)start the thread in this process when needed."""
        t = self._thread
        if t is None or self._pid != os.getpid() or not t.is_alive():
            self.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _loop(self) -> None:
        from webcheck.db import reset_actor
        reset_actor()                  # system work, never a request's actor
        self.tick()                      # recover right after start-up
        while not self._stop.wait(self.interval):
            self.tick()
