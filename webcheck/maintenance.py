"""Background maintenance thread (one per process): heartbeats and stale-scan recovery.

Each tick:
1. refresh the heartbeat of every scan this process is holding (waiting or running)
2. mark scans whose heartbeat stopped (another process crashed, or this one restarted) as failed
3. run any extra tasks registered later (the M1.5 scheduler)

Every step is independent and best-effort: an error is logged and the next tick tries again.
"""
from __future__ import annotations

import logging
import threading
from typing import Callable

log = logging.getLogger("webcheck.maintenance")

TICK_SECONDS = 60


class Maintenance:
    def __init__(self, store, jobs, interval: float = TICK_SECONDS):
        self.store = store
        self.jobs = jobs
        self.interval = interval
        self.tasks: list[tuple[str, Callable[[], object]]] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def add_task(self, name: str, fn: Callable[[], object]) -> None:
        self.tasks.append((name, fn))

    def tick(self) -> None:
        steps = [("heartbeat", lambda: self.store.touch(self.jobs.active_ids())),
                 ("recover_stale", self.store.recover_stale), *self.tasks]
        for name, fn in steps:
            try:
                fn()
            except Exception:
                log.exception("maintenance step failed", extra={"event": "maintenance_error", "step": name})

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="webcheck-maintenance")
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _loop(self) -> None:
        self.tick()                      # recover right after start-up
        while not self._stop.wait(self.interval):
            self.tick()
