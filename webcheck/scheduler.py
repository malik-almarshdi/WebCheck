"""Scheduled monitoring (M1.5).

Every maintenance tick (about once a minute) in every process:

1. Claim websites whose ``next_scan_at`` has passed with
   ``SELECT … FOR NO KEY UPDATE SKIP LOCKED``: two processes never claim the
   same website at the same time.
2. Start each scan through the same path as a manual scan, so it gets the
   same URL re-check, per-website limit (one active scan, also enforced by the
   uq_scans_website_active index) and server-wide queue limit.
3. Use only spare capacity: scheduled scans leave INTERACTIVE_RESERVE places
   in the queue for people starting scans by hand. When the server is busy,
   the website stays due and is retried on the next tick.
4. Move ``next_scan_at`` forward by the frequency, counted from now. A site
   that was missed while the server was down is scanned once, not once per
   missed day.

A website whose scan is already running (manual or from another process)
counts as scanned for this period. A website whose address now resolves to a
blocked network is skipped for the period and logged.
"""
from __future__ import annotations

import logging
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from jobs import JobLimitError, ServerBusyError
from scanner import UnsafeURLError
from webcheck.db import DatabaseError
from webcheck.models import Website
from webcheck.websites import start_website_scan

log = logging.getLogger("webcheck.scheduler")

INTERVALS = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}
INTERACTIVE_RESERVE = 2
BATCH = 20
FIRST_SCAN_JITTER_SECONDS = 120      # spreads first scans when many sites are enabled at once


def _now() -> datetime:
    return datetime.now(timezone.utc)


def first_scan_time(now: datetime | None = None) -> datetime:
    return (now or _now()) + timedelta(seconds=random.uniform(0, FIRST_SCAN_JITTER_SECONDS))


class Scheduler:
    def __init__(self, db, jobs, reserve: int = INTERACTIVE_RESERVE, batch: int = BATCH):
        self.db = db
        self.jobs = jobs
        self.reserve = reserve
        self.batch = batch

    def spare_capacity(self) -> int:
        return max(0, self.jobs.max_active - self.jobs.active_count() - self.reserve)

    def tick(self, now: datetime | None = None) -> dict:
        """Start due scans. Returns counts (for logs and tests)."""
        now = now or _now()
        stats = {"started": 0, "already_running": 0, "blocked": 0, "deferred": 0}
        room = min(self.spare_capacity(), self.batch)
        if room <= 0:
            return stats
        with self.db.session() as s:
            due = list(s.scalars(
                select(Website).where(Website.monitoring_enabled.is_(True), Website.next_scan_at <= now)
                .order_by(Website.next_scan_at).limit(room)
                # FOR NO KEY UPDATE: the scan row inserted (on another connection) references this website,
                # and its FK check takes FOR KEY SHARE, which a plain FOR UPDATE would block (self-deadlock).
                .with_for_update(skip_locked=True, key_share=True)))
            for site in due:
                interval = INTERVALS.get(site.monitoring_frequency, INTERVALS["daily"])
                try:
                    job = start_website_scan(self.jobs, site, trigger="scheduled", client="scheduler")
                except (ServerBusyError, DatabaseError):
                    stats["deferred"] += 1           # stays due; next tick tries again
                    break
                except UnsafeURLError as exc:
                    stats["blocked"] += 1
                    log.warning("scheduled scan skipped: address not allowed",
                                extra={"event": "scheduled_scan_blocked", "website_id": str(site.id),
                                       "reason": str(exc)})
                except JobLimitError:
                    stats["already_running"] += 1   # a scan of it is running: counts for this period
                else:
                    stats["started"] += 1
                    site.last_scheduled_at = now
                    log.info("scheduled scan started", extra={"event": "scheduled_scan_started",
                                                              "website_id": str(site.id), "scan_id": job.id})
                site.next_scan_at = now + interval
        if any(stats.values()):
            log.info("scheduler tick", extra={"event": "scheduler_tick", **stats})
        return stats
