"""Scan workers (P1, F-09): claim scans from the durable queue and run them.

A ``WorkerPool`` is a fixed number of threads in one process plus a housekeeping thread:

* each thread claims the next due scan (webcheck/queue.py ``claim_next``), runs it with
  ``jobs.run_scan`` and saves it through webcheck/store.py (lease-checked, website locked
  first: N-09);
* housekeeping, every HOUSEKEEPING_SECONDS: renews the lease of every scan this process
  holds (running, or finished but not yet saved), stops scans someone cancelled or another
  process recovered, puts stale scans of crashed workers back in the queue, retries failed
  saves, and records the pool in ``scan_workers`` for health checks.

Two ways to run it:

* ``python -m webcheck worker`` (production): its own service, separate from the web
  processes, so a heavy scan never competes with page requests. SIGTERM stops claiming,
  lets running scans finish for up to STOP_GRACE_SECONDS, then exits; anything still
  running is recovered by another worker once its lease goes stale.
* embedded (development, tests, small installs): ``WEBCHECK_EMBEDDED_WORKERS`` threads
  inside each web process, same code. Production defaults to 0 embedded workers.
"""
from __future__ import annotations

import logging
import threading
import time
import weakref

from sqlalchemy import case, delete, func, update
from sqlalchemy.dialects.postgresql import insert

import jobs as jobs_module
from scanner import ScanOptions
from webcheck.db import reset_actor
from webcheck.models import Scan, ScanWorker
from webcheck.queue import claim_next

log = logging.getLogger("webcheck.worker")

POLL_SECONDS = 1.0
HOUSEKEEPING_SECONDS = 20
PROGRESS_SECONDS = 1.0          # how often a running scan's progress (and lease) is written
STOP_GRACE_SECONDS = 60
WORKER_SEEN_SECONDS = 120       # a pool not seen for this long counts as gone (health check)


_pools: "weakref.WeakSet[WorkerPool]" = weakref.WeakSet()


def stop_all(timeout: float = 10.0) -> None:
    """Stop every worker pool in this process (tests: no pool outlives its test)."""
    for pool in list(_pools):
        pool.stop(timeout)


class WorkerPool:
    def __init__(self, db, store, queue, threads: int, *, extra_tasks=(), engine=None):
        self.db = db
        self.engine = engine                              # webcheck.engines.ExtendedEngine (Phases 5-9)
        self.store = store
        self.queue = queue
        self.threads = max(0, threads)
        self.extra_tasks = list(extra_tasks)              # (name, fn) run by housekeeping (scheduler...)
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._running: dict[str, jobs_module.ScanJob] = {}
        self._lock = threading.Lock()
        self._house: threading.Thread | None = None
        if store.progress_seconds is None:
            store.progress_seconds = PROGRESS_SECONDS
        _pools.add(self)

    # -- lifecycle --------------------------------------------------------------------------
    def start(self) -> "WorkerPool":
        if self.threads == 0 or self.alive():
            return self
        self._stop = threading.Event()
        self._register()
        self._threads = [threading.Thread(target=self._loop, daemon=True, name=f"scan-worker-{i + 1}")
                         for i in range(self.threads)]
        for t in self._threads:
            t.start()
        self._house = threading.Thread(target=self._housekeeping_loop, daemon=True, name="scan-housekeeping")
        self._house.start()
        log.info("scan workers started", extra={"event": "workers_started", "threads": self.threads,
                                                "worker_id": self.store.worker_id})
        return self

    def alive(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    def thread_count(self) -> int:
        return sum(1 for t in self._threads if t.is_alive())

    def stop(self, timeout: float = STOP_GRACE_SECONDS) -> None:
        """Stop claiming; wait up to ``timeout`` for running scans; hand back the rest; unregister."""
        self._stop.set()
        self.queue.wake.set()
        deadline = time.monotonic() + max(0.0, timeout)
        for t in self._threads + ([self._house] if self._house else []):
            t.join(max(0.0, deadline - time.monotonic()))
        self._release_unfinished()
        try:
            with self.db.session() as s:
                s.execute(delete(ScanWorker).where(ScanWorker.id == self.store.worker_id))
        except Exception:
            log.warning("could not unregister the worker pool", extra={"event": "worker_unregister_failed"})

    def ensure_running(self) -> None:
        """Threads do not survive fork(): restart the pool in a forked child (gunicorn --preload)."""
        if self.threads and not self.alive() and not self._stop.is_set():
            self.start()

    # -- work -------------------------------------------------------------------------------
    def _loop(self) -> None:
        reset_actor()        # system work: never a request's actor (threads may inherit contexts, e.g. free-threaded 3.14)
        while not self._stop.is_set():
            try:
                row = claim_next(self.db, self.store.worker_id)
            except Exception:
                log.exception("could not claim a scan", extra={"event": "claim_failed"})
                self._stop.wait(POLL_SECONDS * 5)
                continue
            if row is None:
                self.queue.wake.wait(POLL_SECONDS)
                self.queue.wake.clear()
                continue
            try:
                self._run(row)
            except Exception:                          # a worker must survive anything a scan does
                log.exception("scan worker error", extra={"event": "worker_error", "scan_id": row.id})

    def _options(self, row) -> ScanOptions:
        """Basic options from the scan row; extended ones only from the website's saved test profile, read
        now (review P5R-01): the credential is then always one of the website's own project."""
        import dataclasses
        base = ScanOptions.from_dict(row.options or {})
        if row.website_id is None or self.engine is None:
            return base
        from webcheck.models import Website
        from webcheck.test_profiles import scan_options_for
        try:
            with self.db.session() as s:
                site = s.get(Website, row.website_id)
                profiled = scan_options_for(site) if site is not None else None
        except Exception:                                # noqa: BLE001 - no profile: basic options only
            log.exception("test profile unavailable", extra={"event": "profile_unavailable", "scan_id": row.id})
            return base
        if profiled is None:
            return base
        ext = {k: getattr(profiled, k) for k in ("project_id", "browser", "credential_id", "login_url",
                                                  "api_spec_url", "restricted_paths", "allow_unsafe_api",
                                                  "security_probes", "site_url", "api_examples",
                                                  "rate_limit_probe", "standard_account")}
        ext["website_id"] = str(row.website_id)          # from the scan row: what the browser authorisation names
        settings = getattr(self.engine, "settings", None)
        if getattr(settings, "browser_testing", None) == "authorized" and (ext["security_probes"]
                                                                          or ext["rate_limit_probe"]):
            # review NR-01: the owner's condition "intrusive testing only if separately authorised" covers the
            # scan's HTTP probes too, not only the browser's
            from webcheck.browser_authorizations import PROBES_WITHHELD, intrusive_allowed
            try:
                allowed = intrusive_allowed(self.db, row.website_id, ext["site_url"] or "")
            except Exception:                            # noqa: BLE001 - fail closed
                log.exception("authorisation check failed", extra={"event": "authorisation_check", "scan_id": row.id})
                allowed = False
            if not allowed:
                ext["probes_withheld"] = PROBES_WITHHELD
        return dataclasses.replace(base, **ext)

    def _run(self, row) -> None:
        job = jobs_module.ScanJob(row.url, row.owner_key or "", self._options(row),
                                  meta={"user_id": row.user_id, "website_id": row.website_id,
                                        "trigger": row.trigger, "owner_session": row.owner_session})
        job.id = row.id
        job.meta["lease"] = row.lease_owner              # this claim's own lease (P1-4)
        job.status = "running"
        job.started = time.time()
        job.progress.update(row.progress or {})
        with self._lock:
            self._running[job.id] = job
        started = time.monotonic()
        log.info("scan started", extra={"event": "scan_started", "scan_id": job.id, "attempt": row.attempts})

        def progress(**kw):
            job.update_progress(**kw)
            self.store.job_progress(job)                 # lease renewal; sees cancels and lost leases

        try:
            result = jobs_module.run_scan(job.url, job.options, progress=progress, cancel_event=job.cancel_event)
            if self.engine is not None and not result.get("cancelled") and self.engine.wanted(job.options):
                progress(stage="extended", percent=97, message="Browser, API and asset checks")
                try:
                    result = self.engine.extend(job.id, job.options, result, stop=job.cancel_event)
                except Exception as exc:                 # the HTTP results still count; the gap is recorded
                    log.exception("extended checks failed", extra={"event": "extended_failed", "scan_id": job.id})
                    result["extended"] = {"error": f"Extended checks failed ({exc.__class__.__name__})."}
            with job.lock:
                job.result = result
            final = "cancelled" if result.get("cancelled") else "completed"
        except Exception as exc:
            log.exception("scan failed", extra={"event": "scan_failed", "scan_id": job.id})
            with job.lock:
                job.error = f"The scan failed unexpectedly ({exc.__class__.__name__})."
            final = "failed"
        job.final_status = final
        self.store.job_finished(job)                     # saved before anyone sees it as finished
        job.set_status(final)
        with self._lock:
            self._running.pop(job.id, None)
        log.info("scan finished", extra={"event": "scan_finished", "scan_id": job.id, "status": final,
                                         "duration_s": round(time.monotonic() - started, 2)})

    def _release_unfinished(self) -> None:
        """Scans still running after the grace period go straight back to the queue (P1-R08 follow-up).

        The lease is released FIRST, so the stopping thread's own save (as "cancelled") no longer
        matches and is skipped; then the thread is told to stop. Stopping is not the scan's fault, so the
        attempt is given back. A scan someone asked to cancel is cancelled instead.
        """
        with self._lock:
            jobs = dict(self._running)
        if not jobs:
            return
        released = []
        try:
            with self.db.session() as s:
                for scan_id, job in jobs.items():
                    res = s.execute(update(Scan).where(Scan.id == scan_id, Scan.status.in_(("queued", "running")),
                                                       self.store._held(job)).values(
                        status=case((Scan.cancel_requested_at.is_not(None), "cancelled"), else_="queued"),
                        finished_at=case((Scan.cancel_requested_at.is_not(None), func.now()), else_=None),
                        lease_owner=None, heartbeat_at=None, available_at=func.now(),
                        attempts=func.greatest(Scan.attempts - 1, 0),
                        progress=case((Scan.cancel_requested_at.is_not(None),
                                       func.jsonb_build_object("stage", "cancelled", "percent", 0, "message", "Cancelled")),
                                      else_=func.jsonb_build_object("stage", "queued", "percent", 0,
                                                                    "message", "Waiting for a worker"))))
                    if res.rowcount:
                        released.append(scan_id)
        except Exception:
            log.exception("could not hand back unfinished scans; they are recovered when their lease is stale",
                          extra={"event": "worker_release_failed"})
        for job in jobs.values():
            job.cancel_event.set()
        if released:
            log.info("unfinished scans handed back to the queue", extra={"event": "scans_released",
                                                                         "count": len(released)})

    def running_ids(self) -> list[str]:
        with self._lock:
            return list(self._running)

    # -- housekeeping -----------------------------------------------------------------------
    def housekeeping(self) -> None:
        steps = [("leases", self._renew_leases), ("retry_saves", self.store.retry_unsaved),
                 ("requeue_stale", self.queue.requeue_stale), ("register", self._register), *self.extra_tasks]
        for name, fn in steps:
            try:
                fn()
            except Exception:
                log.exception("worker housekeeping step failed", extra={"event": "housekeeping_error", "step": name})

    def _renew_leases(self) -> None:
        with self._lock:
            jobs = dict(self._running)
        leases = {i: j.meta.get("lease") for i, j in jobs.items()}
        leases.update(self.store.unsaved_leases())
        result = self.store.touch(leases) or {}
        for scan_id in result.get("lost", []):
            if scan_id in jobs:
                self.store._lease_lost(jobs[scan_id])
        for scan_id in result.get("cancel", []):
            if scan_id in jobs:
                jobs[scan_id].cancel_event.set()

    def _register(self) -> None:
        stmt = insert(ScanWorker).values(id=self.store.worker_id, threads=self.threads)
        with self.db.session() as s:
            s.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={"last_seen_at": func.now(),
                                                                              "threads": self.threads}))

    def _housekeeping_loop(self) -> None:
        reset_actor()
        while not self._stop.wait(HOUSEKEEPING_SECONDS):
            self.housekeeping()


def live_workers(db) -> int:
    """Worker threads seen recently, across every process (for /healthz)."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import select
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=WORKER_SEEN_SECONDS)
    with db.session() as s:
        return int(s.scalar(select(func.coalesce(func.sum(ScanWorker.threads), 0))
                            .where(ScanWorker.last_seen_at > cutoff)) or 0)


def worker_role_problem(db) -> str | None:
    """The scan workers need a role that row-level security treats as system, and that cannot alter
    the audit trail (P1, F-11 / R-06). None when the role is fine."""
    from sqlalchemy import text
    risk = db.audit_tamper_risk()
    if risk:
        return f"Audit trail not protected: {risk}. Run the worker as its own role (python -m webcheck grant-worker-role)."
    with db.engine.connect() as c:
        srr = c.scalar(text("SELECT current_setting('session_replication_role')"))
        if srr != "origin":                                   # review F3-03: protective triggers would not fire
            return (f"session_replication_role is {srr!r} for the worker's role, which switches off the audit, "
                    "membership-history and created_by triggers.")
        if c.scalar(text("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user")):
            return ("The worker's database role has BYPASSRLS. Run the worker as its own role "
                    "(python -m webcheck grant-worker-role).")
        system = c.scalar(text("SELECT webcheck_is_system()"))
    if not system:
        return ("The worker's database role is not a system role, so row-level security hides the queue from it. "
                "Register it with: python -m webcheck grant-worker-role <role> (owner's URL).")
    # Final hardening: the complete privilege policy, including indirect role memberships
    problems = db.privilege_problems("worker")
    if problems:
        return ("The worker's database role breaks the privilege policy: " + "; ".join(problems)
                + ". Re-run python -m webcheck grant-worker-role <role> with the owner's URL (it also revokes CREATE on "
                  "schema public and TEMPORARY from PUBLIC), remove any other grant or membership, and check with "
                  "python -m webcheck verify-db.")
    return None


def main(threads: int) -> int:
    """``python -m webcheck worker``: run a worker pool until SIGTERM or SIGINT."""
    import signal

    from config import load_settings
    from logging_config import configure_logging
    from webcheck.audit import AuditLog
    from webcheck.db import Database
    from webcheck.notifications import NotificationService
    from webcheck.queue import ScanQueue
    from webcheck.ratelimit import purge_old
    from webcheck.scheduler import Scheduler
    from webcheck.store import ScanStore
    settings = load_settings()
    configure_logging(settings.log_level, settings.log_format)
    if not settings.database_url:
        log.error("the worker needs WEBCHECK_DATABASE_URL", extra={"event": "worker_no_database"})
        return 2
    db = Database(settings.database_url, pool_size=max(2, threads + 2))
    db.check_schema()
    problem = worker_role_problem(db)
    if problem:
        log.error(problem, extra={"event": "worker_role_unsafe"})
        if settings.is_production:
            db.dispose()
            return 2
    store = ScanStore(db)
    store.notifier = NotificationService(db)
    queue = ScanQueue(db, store, audit=AuditLog(db), max_active=settings.max_active_scans,
                      secret=settings.secret_key)
    scheduler = Scheduler(db, queue)
    from webcheck.retention import purge_expired_scans
    audit = AuditLog(db)
    from webcheck.engines import ExtendedEngine
    tasks = [("scheduler", scheduler.tick), ("purge_rate_limits", lambda: purge_old(db)),
             ("retention", lambda: purge_expired_scans(db, audit))]
    if settings.browser_testing != "off":
        from webcheck.browser.runner import BrowserRunner, BrowserUnavailable

        def browser_sweep():                         # review P3-17: sandboxes of a worker that died
            try:
                BrowserRunner().sweep()
            except BrowserUnavailable:
                pass
        browser_sweep()
        tasks.append(("browser_sweep", browser_sweep))
    pool = WorkerPool(db, store, queue, threads, engine=ExtendedEngine(db, settings), extra_tasks=tasks)
    queue.pool = pool
    stopping = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopping.set())
    pool.start()
    while not stopping.wait(1.0):
        pool.ensure_running()
    log.info("stopping scan workers", extra={"event": "workers_stopping", "running": len(pool.running_ids())})
    pool.stop(STOP_GRACE_SECONDS)
    db.dispose()
    return 0
