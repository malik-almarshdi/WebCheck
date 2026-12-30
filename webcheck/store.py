"""Persistent scan storage (M1.2).

``ScanStore`` is the JobManager listener that writes each scan's lifecycle to
PostgreSQL, and the read side used by the API once a scan has left memory
(evicted after 4 hours, finished in another process, or from before a restart).

Access rule (enforced in every query here): a scan is visible only to its
owner. In M1.2 the owner is the anonymous browser session (``owner_session``),
exactly as in v1.1; later milestones add the signed-in user.

Crash safety: the process holding a scan refreshes its ``heartbeat_at``: the
maintenance thread touches every queued or running scan it holds about every
minute, and progress updates touch running scans at most every HEARTBEAT_SECONDS. ``recover_stale`` marks queued/running scans whose
heartbeat is older than STALE_AFTER_SECONDS as failed, so a restart or a
killed process never leaves scans "running" forever. Because it goes by the
heartbeat, it is safe with several processes.

Leases (P0, F-19): every row names the process holding it (``lease_owner``).
Start, heartbeat and save only touch the row while it still names this
process. If a process stalls past STALE_AFTER_SECONDS, recovery fails its
scans and clears the lease; when the stalled process wakes, its next
heartbeat finds the lease gone, cancels the scan locally and never
overwrites the recovered row. A second scan of the website may run in the
meantime, but the first stops at its next heartbeat (at most
HEARTBEAT_SECONDS of scanning after it wakes).

Cancel from any process (P0, F-09 groundwork): ``request_cancel`` sets
``cancel_requested_at``; the holding process sees it on its next heartbeat.
"""
from __future__ import annotations

import hashlib
import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import delete, func, select, tuple_, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from jobs import JobLimitError

from webcheck.db import Database, DatabaseError
from webcheck.models import ACTIVE_SCAN_STATUSES, RESULT_SCHEMA_VERSION, Finding, Scan
from webcheck.scoring import compute as compute_score

log = logging.getLogger("webcheck.store")

HEARTBEAT_SECONDS = 15
STALE_AFTER_SECONDS = 5 * 60
INTERRUPTED_ERROR = "The scan was interrupted (the server restarted or stopped) and did not finish."


class ScanAlreadyActive(JobLimitError):
    """The database already holds a queued or running scan of this website (HTTP 429/409)."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ts(epoch: float | None) -> datetime | None:
    return datetime.fromtimestamp(epoch, timezone.utc) if epoch else None


# ---- fingerprints ---------------------------------------------------------------------
def normalise_url(url: str | None) -> str:
    """Lower-case scheme and host, drop default ports, fragments and a trailing slash."""
    if not url:
        return ""
    try:
        p = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    host = (p.hostname or "").lower()
    port = p.port
    if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return urlunsplit((p.scheme.lower(), host, path, p.query, ""))


def _norm_snippet(s: str | None) -> str:
    return " ".join((s or "").split())[:300]


def fingerprint(f: dict) -> str:
    """Stable identity of one problem across scans: what, where, and the offending markup.

    Line numbers are deliberately left out: they shift whenever content above changes.
    """
    loc = (f.get("locations") or [{}])[0] or {}
    parts = [f.get("check_id", ""), f.get("issue_type", ""), normalise_url(f.get("url")),
             normalise_url(f.get("source_page")) if not loc else normalise_url(loc.get("page")),
             _norm_snippet(loc.get("snippet") or loc.get("where"))]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


# ---- public view (same shape as jobs.ScanJob.public) -----------------------------------
def scan_public(row: Scan, include_result: bool = True) -> dict:
    data = {
        "id": row.id,
        "url": row.url,
        "status": row.status,
        "progress": dict(row.progress or {}),
        "error": row.error,
        "created": row.created_at.timestamp() if row.created_at else None,
        "website_id": str(row.website_id) if row.website_id else None,
    }
    if row.health_score is not None:
        data["health_score"] = row.health_score
    if row.result is not None:
        data["summary"] = row.result.get("summary")
        data["finished_at"] = row.result.get("finished_at")
        if include_result:
            data["result"] = row.result
    return data


class ScanStore:
    """JobManager listener + queries. Thread-safe: every call opens its own session."""

    MAX_UNSAVED = 500

    def __init__(self, db: Database, progress_seconds: float | None = None):
        self.db = db
        # how often a running scan's progress and heartbeat are written; None = HEARTBEAT_SECONDS
        # (the durable-queue workers use about a second, so the UI follows the scan from the database)
        self.progress_seconds = progress_seconds
        self._worker = (None, None)                  # (pid, id): a new id after fork
        self._beats: dict[str, float] = {}
        self._beats_lock = threading.Lock()
        self._unsaved: "dict[str, object]" = {}      # finished jobs whose save failed; retried by maintenance
        self._unsaved_lock = threading.Lock()

    @property
    def worker_id(self) -> str:
        """Identity of this process for scan leases; changes after fork()."""
        pid, wid = self._worker
        if pid != os.getpid():
            wid = f"{socket.gethostname()[:30]}:{os.getpid()}:{uuid.uuid4().hex[:12]}"
            self._worker = (os.getpid(), wid)
        return wid

    def _held(self, job=None):
        """The row is still this claim's: a queue claim's own lease (P1-4), else this process's."""
        lease = job.meta.get("lease") if job is not None else None
        return Scan.lease_owner == (lease or self.worker_id)

    # -- listener hooks (called by jobs.JobManager) ----------------------------------------
    def job_queued(self, job) -> None:
        try:
            self._insert(job)
        except IntegrityError as exc:
            if "uq_scans_website_active" in str(exc.orig):      # another process is already scanning it
                raise ScanAlreadyActive("A scan of this website is already running.") from None
            raise DatabaseError(f"could not save the scan ({exc.__class__.__name__})") from exc
        except SQLAlchemyError as exc:
            raise DatabaseError(f"could not save the scan ({exc.__class__.__name__})") from exc

    def _insert(self, job) -> None:
        with self.db.session() as s:
            check = job.meta.get("authorize")
            if check:                                    # R-02: the role is re-checked in the INSERT's transaction
                from webcheck.models import ProjectMember, Website
                from webcheck.policy import Forbidden, allows
                role = s.scalar(select(ProjectMember.role)
                                .join(Website, Website.project_id == ProjectMember.project_id)
                                .where(Website.id == job.meta.get("website_id"),
                                       ProjectMember.user_id == check["user_id"])
                                .with_for_update(read=True, of=ProjectMember))
                if not allows(role, check["action"]):
                    raise Forbidden("Your role in this project no longer allows this.")
            s.add(Scan(
                id=job.id, user_id=job.meta.get("user_id"), website_id=job.meta.get("website_id"),
                owner_session=job.meta.get("owner_session", job.owner),
                trigger=job.meta.get("trigger", "manual"), url=job.url, status="queued",
                options=dict(job.options.__dict__), progress=dict(job.progress), heartbeat_at=_now(),
                lease_owner=self.worker_id))

    def job_started(self, job) -> None:
        now = _now()
        with self._beats_lock:
            self._beats[job.id] = time.monotonic()
        with self.db.session() as s:
            s.execute(update(Scan).where(Scan.id == job.id, Scan.status == "queued", self._held(job)).values(
                status="running", started_at=_ts(job.started) or now, heartbeat_at=now,
                progress=dict(job.progress)))

    def job_progress(self, job) -> None:
        """Heartbeat: at most one small UPDATE every HEARTBEAT_SECONDS per scan."""
        now_m = time.monotonic()
        interval = HEARTBEAT_SECONDS if self.progress_seconds is None else min(self.progress_seconds,
                                                                                 HEARTBEAT_SECONDS)
        with self._beats_lock:
            if now_m - self._beats.get(job.id, 0) < interval:
                return
            self._beats[job.id] = now_m
        with job.lock:
            progress = dict(job.progress)
        with self.db.session() as s:
            # review R-12: "queued" too, so a scan whose job_started update failed (best-effort) is
            # marked running here instead of being taken for a lost lease and cancelled
            row = s.execute(update(Scan).where(Scan.id == job.id, Scan.status.in_(ACTIVE_SCAN_STATUSES),
                                               self._held(job))
                            .values(heartbeat_at=_now(), progress=progress, status="running",
                                    started_at=func.coalesce(Scan.started_at, _now()))
                            .returning(Scan.cancel_requested_at)).first()
        if row is None:
            self._lease_lost(job)
        elif row[0] is not None and not job.cancel_event.is_set():
            log.info("scan cancel requested from another process",
                     extra={"event": "scan_cancel_requested", "scan_id": job.id})
            job.cancel_event.set()

    def _lease_lost(self, job) -> None:
        """Another process recovered this scan (we stalled): stop it, and never save over its row."""
        if not job.cancel_event.is_set():
            log.warning("scan lease lost; stopping the scan", extra={"event": "scan_lease_lost", "scan_id": job.id})
        job.meta["lease_lost"] = True
        job.cancel_event.set()

    def job_finished(self, job) -> None:
        """Save the finished job. If that fails, keep it and let the maintenance thread retry."""
        with self._beats_lock:
            self._beats.pop(job.id, None)
        try:
            self._save(job)
        except Exception:
            with self._unsaved_lock:
                if len(self._unsaved) >= self.MAX_UNSAVED:
                    dropped = next(iter(self._unsaved))
                    self._unsaved.pop(dropped)
                    log.error("unsaved scan dropped", extra={"event": "scan_save_dropped", "scan_id": dropped})
                self._unsaved[job.id] = job
            log.exception("could not save the scan; will retry", extra={"event": "scan_save_failed",
                                                                        "scan_id": job.id})
            return
        with self._unsaved_lock:
            self._unsaved.pop(job.id, None)

    def unsaved_ids(self) -> list[str]:
        with self._unsaved_lock:
            return list(self._unsaved)

    def unsaved_leases(self) -> dict:
        with self._unsaved_lock:
            return {i: job.meta.get("lease") for i, job in self._unsaved.items()}

    def retry_unsaved(self) -> int:
        with self._unsaved_lock:
            pending = list(self._unsaved.values())
        saved = 0
        for job in pending:
            try:
                self._save(job)
            except Exception:
                log.warning("scan save retry failed", extra={"event": "scan_save_retry_failed", "scan_id": job.id})
                continue
            with self._unsaved_lock:
                self._unsaved.pop(job.id, None)
            saved += 1
            log.info("scan saved on retry", extra={"event": "scan_save_retried", "scan_id": job.id})
        return saved

    def _save(self, job) -> None:
        with job.lock:
            status = job.final_status or job.status
            result, error, progress = job.result, job.error, dict(job.progress)
            finished = _ts(job.finished) or _now()
        values = {"status": status, "error": error, "progress": progress, "finished_at": finished,
                  "heartbeat_at": None, "lease_owner": None}
        if result is not None:
            summary = result.get("summary") or {}
            score = self._score(job.id, result) if status == "completed" else None
            if score and score.get("score") is not None:
                with job.lock:
                    job.extra_public["health_score"] = score["score"]
            values.update(health_score=score["score"] if score else None,
                          score_version=score["version"] if score else None, score_breakdown=score)
            values.update(
                result=result, result_schema_version=RESULT_SCHEMA_VERSION, final_url=result.get("final_url"),
                availability_state=(result.get("availability") or {}).get("state"),
                pages_scanned=summary.get("pages_scanned"), total_issues=summary.get("total_issues"),
                severity_counts=summary.get("severity_counts"))
        with self.db.session() as s:
            # Review N-09: lock the website before the scan row, the same order as deleting a website
            # (website, then its scans by cascade). Without this, a delete and a save each held one lock
            # and waited for the other: a deadlock. If the website is gone, so is the scan.
            website_id = job.meta.get("website_id")
            if website_id is not None:
                from webcheck.models import Website
                if s.scalar(select(Website.id).where(Website.id == website_id)
                            .with_for_update(read=True, key_share=True)) is None:      # FOR KEY SHARE
                    log.info("website deleted; scan not saved", extra={"event": "scan_save_skipped", "scan_id": job.id})
                    return
            res = s.execute(update(Scan).where(Scan.id == job.id, self._held(job)).values(**values))
            if not res.rowcount:      # deleted with its website, or recovered by another process (lease lost)
                log.info("scan no longer held here; not saved", extra={"event": "scan_save_skipped",
                                                                       "scan_id": job.id})
                return
            if result is not None:
                s.execute(delete(Finding).where(Finding.scan_id == job.id))   # idempotent re-save
                s.add_all(self._finding_rows(job.id, result.get("findings") or []))
            self.after_finish(s, job.id)
        log.info("scan saved", extra={"event": "scan_saved", "scan_id": job.id, "status": status,
                                      "findings": len((result or {}).get("findings") or [])})

    @staticmethod
    def _score(scan_id: str, result: dict) -> dict | None:
        try:
            return compute_score(result)
        except Exception:                    # a scoring bug must never stop the scan from being saved
            log.exception("could not score scan", extra={"event": "score_failed", "scan_id": scan_id})
            return None

    notifier = None                          # webcheck.notifications.NotificationService, set by the app

    def after_finish(self, session, scan_id: str) -> None:
        """Runs in the same transaction as the saved result (alerts use their own SAVEPOINT)."""
        if self.notifier is not None:
            self.notifier.on_scan_finished(session, scan_id)

    @staticmethod
    def _finding_rows(scan_id: str, findings: list[dict]) -> list[Finding]:
        rows = []
        for i, f in enumerate(findings):
            rows.append(Finding(
                scan_id=scan_id, position=i, fingerprint=fingerprint(f), check_id=f.get("check_id", ""),
                issue_type=f.get("issue_type", ""), category=f.get("category", ""),
                severity=f.get("severity", "info"), url=f.get("url") or "", source_page=f.get("source_page"),
                description=f.get("description") or "", solution=f.get("solution") or "",
                impact=f.get("impact"), evidence=f.get("evidence"), locations=f.get("locations") or []))
        return rows

    # -- queries (always owner-scoped) ------------------------------------------------------
    @staticmethod
    def visible_to(user_id, owner_session: str | None):
        """WHERE clause: a signed-in user sees the scans their projects allow (webcheck/policy.py);
        an anonymous session sees its own anonymous scans."""
        if user_id is not None:
            from webcheck.policy import scan_visible_to
            return scan_visible_to(user_id)
        return (Scan.user_id.is_(None)) & (Scan.owner_session == owner_session)

    def get_visible(self, scan_id: str, user_id, owner_session: str | None) -> Scan | None:
        with self.db.session() as s:
            return s.scalar(select(Scan).where(Scan.id == scan_id, self.visible_to(user_id, owner_session)))

    def list_visible(self, user_id, owner_session: str | None, limit: int = 10) -> list[Scan]:
        with self.db.session() as s:
            return list(s.scalars(select(Scan).where(self.visible_to(user_id, owner_session))
                                  .order_by(Scan.created_at.desc()).limit(limit)))

    # v1.1 names (anonymous sessions)
    def get_for_session(self, scan_id: str, owner_session: str) -> Scan | None:
        return self.get_visible(scan_id, None, owner_session)

    def list_for_session(self, owner_session: str, limit: int = 10) -> list[Scan]:
        return self.list_visible(None, owner_session, limit)

    def findings_for(self, scan_id: str) -> list[Finding]:
        with self.db.session() as s:
            return list(s.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.position)))

    # -- maintenance --------------------------------------------------------------------------
    def touch(self, scan_ids) -> dict:
        """Refresh the heartbeat of scans this process still holds (waiting or running).

        ``scan_ids``: a list of ids (held by this process), or {id: lease} for queue claims (P1-4).
        Returns {"lost": ids no longer held here, "cancel": ids someone asked to cancel}.
        """
        out = {"lost": [], "cancel": []}
        if not scan_ids:
            return out
        leases = dict(scan_ids) if isinstance(scan_ids, dict) else {i: None for i in scan_ids}
        scan_ids = list(leases)
        held_by = tuple_(Scan.id, Scan.lease_owner).in_([(i, lease or self.worker_id) for i, lease in leases.items()])
        with self.db.session() as s:
            rows = s.execute(update(Scan).where(Scan.id.in_(scan_ids), Scan.status.in_(ACTIVE_SCAN_STATUSES),
                                                held_by)
                             .values(heartbeat_at=_now()).returning(Scan.id, Scan.cancel_requested_at)).all()
            held = {r[0] for r in rows}
            out["cancel"] = [r[0] for r in rows if r[1] is not None]
            missing = [i for i in scan_ids if i not in held]
            if missing:              # finished rows are fine; only an active row held by someone else is "lost"
                out["lost"] = list(s.scalars(select(Scan.id).where(
                    Scan.id.in_(missing), Scan.status.in_(("failed",)), Scan.error == INTERRUPTED_ERROR)))
        return out

    def request_cancel(self, scan_id: str) -> bool:
        """Ask whichever process holds this queued/running scan to cancel it (seen at its next heartbeat)."""
        with self.db.session() as s:
            res = s.execute(update(Scan).where(Scan.id == scan_id, Scan.status.in_(ACTIVE_SCAN_STATUSES))
                            .values(cancel_requested_at=_now()))
            return bool(res.rowcount)

    def recover_stale(self, older_than: float = STALE_AFTER_SECONDS) -> int:
        """Fail queued/running scans whose heartbeat stopped (crash or restart). Returns the count."""
        cutoff = _now() - timedelta(seconds=older_than)
        with self.db.session() as s:
            ids = list(s.scalars(
                update(Scan)
                .where(Scan.status.in_(ACTIVE_SCAN_STATUSES),
                       (Scan.heartbeat_at < cutoff) | (Scan.heartbeat_at.is_(None)))
                .values(status="failed", error=INTERRUPTED_ERROR, finished_at=_now(), heartbeat_at=None,
                        lease_owner=None,
                        progress={"stage": "failed", "percent": 0, "message": "Interrupted"})
                .returning(Scan.id)))
        if ids:
            log.warning("interrupted scans marked failed", extra={"event": "scans_recovered", "count": len(ids)})
        return len(ids)
