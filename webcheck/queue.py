"""Durable scan queue in PostgreSQL (P1, findings F-09 and F-19; review N-07, N-09, R-11).

With a database, a scan is a row, not an object in one process's memory:

* **Enqueue** (any web process): one short transaction takes a server-wide advisory lock,
  re-checks the caller's role (R-02), enforces the limits, inserts the row as ``queued`` and
  writes the ``scan.start`` audit event (R-11). Limits hold across every process:
  - one active scan per owner (``owner_key``: the user, the anonymous browser session or
    the website), also enforced by the partial unique index ``uq_scans_owner_active``;
  - one active scan per website (``uq_scans_website_active``);
  - a server-wide cap on queued + running scans (``max_active``);
  - the per-client start rate limit, shared through the database.
* **Claim** (any worker, webcheck/worker.py): ``UPDATE ... WHERE id = (SELECT ... FOR UPDATE
  SKIP LOCKED LIMIT 1)`` marks the row ``running`` with this process's lease. No two workers
  can claim the same row.
* **Run**: progress heartbeats renew the lease; start, heartbeat and save only touch the row
  while it still names this worker (P0 leases), so a stalled worker never resumes or
  overwrites a recovered scan.
* **Cancel** (any process): a queued scan is cancelled at once; a running one gets
  ``cancel_requested_at`` and stops at its worker's next heartbeat (about a second). The
  role is re-checked inside the same transaction (N-07).
* **Recover**: a running scan whose heartbeat stopped is put back in the queue (with a
  short back-off) until MAX_ATTEMPTS, then marked failed.

``ScanQueue`` offers the parts of jobs.JobManager's interface the app, the scheduler and
the website service use, so callers do not care which one they hold. Without a database
WebCheck keeps the in-memory JobManager (v1.1 behaviour).
"""
from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

import jobs as _jobs
from jobs import BUSY_RETRY_AFTER_SECONDS, MAX_CONCURRENT_SCANS, MAX_QUEUED_SCANS, JobLimitError, ServerBusyError
from log_safety import redact_url
from webcheck.db import DatabaseError
from webcheck.models import ACTIVE_SCAN_STATUSES, ProjectMember, Scan, Website
from webcheck.store import INTERRUPTED_ERROR, ScanAlreadyActive, scan_public

log = logging.getLogger("webcheck.queue")

QUEUE_LOCK_KEY = 0x5743514C434B          # pg_advisory_xact_lock key for enqueue ("WCQLCK")
MAX_ATTEMPTS = 3                          # claims per scan before an interrupted scan is marked failed
REQUEUE_BACKOFF_SECONDS = 15              # x attempts
PRIORITY = {"manual": 0, "scheduled": 1}  # lower runs first


def _now() -> datetime:
    return datetime.now(timezone.utc)


class QueuedJob:
    """Read-only view of a scan row with the attributes callers used on jobs.ScanJob."""

    def __init__(self, row: Scan):
        self.row = row
        self.id = row.id
        self.url = row.url
        self.owner = row.owner_key
        self.status = row.status
        self.meta = {"user_id": row.user_id, "website_id": row.website_id, "trigger": row.trigger,
                     "owner_session": row.owner_session}

    def public(self, include_result: bool = True) -> dict:
        return scan_public(self.row, include_result=include_result)


class ScanQueue:
    def __init__(self, db, store, *, audit=None, max_active: int | None = None, secret: str = ""):
        from webcheck.ratelimit import SharedRateLimiter
        self.db = db
        self.store = store
        self.audit = audit
        self.max_workers = MAX_CONCURRENT_SCANS          # informational (scheduler reserve); workers decide
        self._max_active = max(1, max_active if max_active is not None else MAX_CONCURRENT_SCANS + MAX_QUEUED_SCANS)
        limit, window = _jobs.START_RATE_LIMIT                # read now: configurable (and patchable in tests)
        self.limiter = SharedRateLimiter(db, secret, "scan-start", limit, window)
        self.pool = None                                 # embedded webcheck.worker.WorkerPool, if any
        self.wake = threading.Event()                    # set on enqueue: embedded workers claim at once

    # -- capacity ---------------------------------------------------------------------------
    @property
    def max_active(self) -> int:
        return self._max_active

    @staticmethod
    def _counts(s, owner_key=None, website_id=None):
        """Server-wide active-scan counts (total, by owner, by website, queued) from a SECURITY DEFINER
        function: under row-level security the web role only sees its own rows, but the limits are global."""
        return s.execute(select(func.webcheck_scan_counts(owner_key, website_id).table_valued(
            "total", "by_owner", "by_website", "queued"))).one()

    def active_count(self) -> int:
        with self.db.session() as s:
            return int(self._counts(s).total)

    def pending_count(self) -> int:
        with self.db.session() as s:
            return int(self._counts(s).queued)

    def active_ids(self) -> list[str]:
        with self.db.session() as s:
            return list(s.scalars(select(Scan.id).where(Scan.status.in_(ACTIVE_SCAN_STATUSES))))

    def worker_count(self) -> int:
        return self.pool.thread_count() if self.pool else 0

    # -- enqueue ----------------------------------------------------------------------------
    def start(self, url: str, owner: str, options, client_id: str, meta: dict | None = None,
              rate_limited: bool = True) -> QueuedJob:
        meta = dict(meta or {})
        trigger = meta.get("trigger", "manual")
        try:
            with self.db.session() as s:
                s.execute(select(func.pg_advisory_xact_lock(QUEUE_LOCK_KEY)))      # starts take turns, briefly
                self._authorize(s, meta)
                counts = self._counts(s, owner, meta.get("website_id"))
                if counts.by_owner:
                    raise JobLimitError("A scan is already running in this session. "
                                        "Wait for it to finish or cancel it.")
                if meta.get("website_id") is not None and counts.by_website:
                    raise ScanAlreadyActive("A scan of this website is already running.")
                active = int(counts.total)
                if active >= self.max_active:
                    log.warning("scan rejected: server busy", extra={"event": "scan_rejected_busy",
                                                                     "client": client_id, "active": active,
                                                                     "max_active": self.max_active})
                    raise ServerBusyError("The server is busy with other scans right now. "
                                          f"Please try again in about {BUSY_RETRY_AFTER_SECONDS} seconds.")
                if rate_limited and not self.limiter.hit(client_id, session=s):     # same transaction
                    log.warning("scan rejected by rate limit", extra={"event": "scan_rate_limited", "client": client_id})
                    raise JobLimitError("Too many scans started. Please wait a few minutes and try again.")
                import uuid
                row = Scan(id=uuid.uuid4().hex, user_id=meta.get("user_id"), website_id=meta.get("website_id"),
                           owner_session=meta.get("owner_session"), owner_key=owner, trigger=trigger, url=url,
                           status="queued", priority=PRIORITY.get(trigger, 0), options=dict(options.__dict__),
                           progress={"stage": "queued", "percent": 0, "message": "Waiting to start",
                                     "pages_scanned": 0, "links_checked": 0, "images_checked": 0})
                s.add(row)
                s.flush()
                if self.audit is not None and trigger == "manual":      # R-11: in the same transaction
                    project_id = s.scalar(select(Website.project_id).where(Website.id == row.website_id)) \
                        if row.website_id else None
                    actor = (meta.get("authorize") or {}).get("user_id") or meta.get("user_id")
                    self.audit.record(s, actor_id=actor, action="scan.start", project_id=project_id,
                                      target_type="scan", target_id=row.id,
                                      details={"url": url, "website_id": row.website_id})
        except IntegrityError as exc:
            if "uq_scans_website_active" in str(exc.orig):
                raise ScanAlreadyActive("A scan of this website is already running.") from None
            if "fk_scans_website_id_websites" in str(exc.orig):      # deleted meanwhile (re-review V7)
                raise LookupError("website not found") from None
            if "uq_scans_owner_active" in str(exc.orig):
                raise JobLimitError("A scan is already running in this session. "
                                    "Wait for it to finish or cancel it.") from None
            raise DatabaseError(f"could not queue the scan ({exc.__class__.__name__})") from exc
        except (JobLimitError, PermissionError):
            raise
        except SQLAlchemyError as exc:
            raise DatabaseError(f"could not queue the scan ({exc.__class__.__name__})") from exc
        self.wake.set()
        log.info("scan queued", extra={"event": "scan_queued", "scan_id": row.id, "target": redact_url(url),
                                       "trigger": trigger, "max_pages": options.max_pages,
                                       "max_depth": options.max_depth})
        return QueuedJob(row)

    @staticmethod
    def _authorize(s, meta: dict) -> None:
        """R-02: re-check the starter's role inside the enqueue transaction (membership FOR SHARE)."""
        check = meta.get("authorize")
        if not check:
            return
        from webcheck.policy import Forbidden, allows
        role = s.scalar(select(ProjectMember.role).join(Website, Website.project_id == ProjectMember.project_id)
                        .where(Website.id == meta.get("website_id"), ProjectMember.user_id == check["user_id"])
                        .with_for_update(read=True, of=ProjectMember))
        if not allows(role, check["action"]):
            raise Forbidden("Your role in this project no longer allows this.")

    # -- read -------------------------------------------------------------------------------
    def peek(self, scan_id: str) -> QueuedJob | None:
        with self.db.session() as s:
            row = s.get(Scan, scan_id)
        return QueuedJob(row) if row is not None else None

    def get(self, scan_id: str, owner: str) -> QueuedJob | None:
        job = self.peek(scan_id)
        return job if job is not None and job.owner == owner else None

    def list_where(self, predicate, limit: int = 10) -> list[QueuedJob]:
        with self.db.session() as s:
            rows = list(s.scalars(select(Scan).where(Scan.status.in_(ACTIVE_SCAN_STATUSES))
                                  .order_by(Scan.created_at.desc())))
        return [j for j in map(QueuedJob, rows) if predicate(j)][:limit]

    def list_for(self, owner: str, limit: int = 10) -> list[QueuedJob]:
        return self.list_where(lambda j: j.owner == owner, limit)

    # -- cancel -----------------------------------------------------------------------------
    def cancel(self, scan_id: str, owner: str | None = None, *, actor_id=None) -> bool:
        """Cancel a queued scan now, or ask a running one to stop. N-07: when ``actor_id`` is given,
        the actor's role on a website scan is re-checked in this transaction (Forbidden if too low)."""
        from webcheck.policy import Forbidden, allows
        with self.db.session() as s:
            row = s.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())
            if row is None or row.status not in ACTIVE_SCAN_STATUSES:
                return False
            if owner is not None and row.owner_key != owner:
                return False
            project_id = None
            if actor_id is not None and row.website_id is not None:
                found = s.execute(select(Website.project_id, ProjectMember.role)
                                  .join(ProjectMember, ProjectMember.project_id == Website.project_id)
                                  .where(Website.id == row.website_id, ProjectMember.user_id == actor_id)
                                  .with_for_update(read=True, of=ProjectMember)).first()
                if found is None:
                    return False
                if not allows(found[1], "scan.cancel"):
                    raise Forbidden()
                project_id = found[0]
            now = _now()
            if row.status == "queued":
                row.status, row.finished_at = "cancelled", now
                row.progress = {**(row.progress or {}), "stage": "cancelled", "message": "Cancelled before it started"}
            else:
                row.cancel_requested_at = now
            if self.audit is not None and actor_id is not None:
                self.audit.record(s, actor_id=actor_id, action="scan.cancel", project_id=project_id,
                                  target_type="scan", target_id=scan_id, details={"was": row.status})
        log.info("scan cancel requested", extra={"event": "scan_cancel_requested", "scan_id": scan_id})
        return True

    # -- recovery ---------------------------------------------------------------------------
    def requeue_stale(self, older_than: float | None = None) -> dict:
        """Running scans whose heartbeat stopped go back to the queue, or fail after MAX_ATTEMPTS."""
        from webcheck.store import STALE_AFTER_SECONDS
        cutoff = _now() - timedelta(seconds=older_than if older_than is not None else STALE_AFTER_SECONDS)
        out = {"requeued": 0, "failed": 0}
        with self.db.session() as s:
            stale = list(s.scalars(select(Scan).where(Scan.status == "running", Scan.heartbeat_at < cutoff)
                                   .with_for_update(skip_locked=True)))
            for row in stale:
                if row.cancel_requested_at is not None or row.attempts >= MAX_ATTEMPTS:
                    row.status, row.error, row.finished_at = (
                        ("cancelled", None, _now()) if row.cancel_requested_at is not None
                        else ("failed", INTERRUPTED_ERROR, _now()))
                    row.progress = {"stage": row.status, "percent": 0, "message": "Interrupted"}
                    out["failed"] += 1
                else:
                    row.status = "queued"
                    row.available_at = _now() + timedelta(seconds=REQUEUE_BACKOFF_SECONDS * row.attempts)
                    row.progress = {"stage": "queued", "percent": 0,
                                    "message": "Waiting to start again (a worker stopped)"}
                    out["requeued"] += 1
                row.lease_owner, row.heartbeat_at = None, None
        if any(out.values()):
            log.warning("stale scans recovered", extra={"event": "scans_recovered", **out})
        return out

    # -- embedded workers -------------------------------------------------------------------
    def shutdown(self, timeout: float = 5.0) -> None:
        if self.pool is not None:
            self.pool.stop(timeout)

    def stored_count(self) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(Scan))


def claim_next(db, worker_id: str) -> Scan | None:
    """Claim the next due scan for ``worker_id``; None when nothing is due.

    The lease names this claim, not only the process: ``<worker_id>#<random>`` (P1-4; a random nonce,
    not the attempt number, which a hand-back on stop gives back: review Q-07). A thread whose scan was
    requeued and claimed again, even by another thread of the same process, no longer holds it.
    """
    lease = f"{worker_id}#{uuid.uuid4().hex[:8]}"
    due = (select(Scan.id).where(Scan.status == "queued", Scan.available_at <= func.now())
           .order_by(Scan.priority, Scan.created_at).limit(1).with_for_update(skip_locked=True).scalar_subquery())
    with db.session() as s:
        return s.scalar(update(Scan).where(Scan.id == due, Scan.status == "queued")
                        .values(status="running",
                                lease_owner=lease,
                                heartbeat_at=func.now(),
                                started_at=func.coalesce(Scan.started_at, func.now()), attempts=Scan.attempts + 1,
                                progress={"stage": "starting", "percent": 1, "message": "Starting",
                                          "pages_scanned": 0, "links_checked": 0, "images_checked": 0})
                        .returning(Scan).execution_options(synchronize_session=False))
