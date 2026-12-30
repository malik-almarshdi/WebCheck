"""Scan retention (Phase 2): finished scans older than their project's ``retention_days`` are deleted.

Runs in the scan workers' maintenance (the worker role, a system role for row-level security, so it
sees every project), in batches so one run never holds long locks. A scan's findings and evidence go
with it (foreign keys ON DELETE CASCADE). Only finished scans are considered (completed, failed,
cancelled): queued and running ones are never touched. A scan without a website (an ad-hoc scan) uses
``DEFAULT_DAYS``. Each run that deletes something writes one audit event with the counts.

The audit trail and membership history are not affected: they have their own, owner-only retention.
"""
from __future__ import annotations

import logging

from sqlalchemy import text

log = logging.getLogger("webcheck.retention")

DEFAULT_DAYS = 365
BATCH = 500

_DUE = text(f"""
    SELECT s.id FROM scans s
    LEFT JOIN websites w ON w.id = s.website_id
    LEFT JOIN projects p ON p.id = w.project_id
    WHERE s.status IN ('completed', 'failed', 'cancelled') AND s.finished_at IS NOT NULL
      AND s.finished_at < clock_timestamp() - make_interval(days => coalesce(p.retention_days, {DEFAULT_DAYS}))
    ORDER BY s.finished_at
    LIMIT :batch
    FOR UPDATE OF s SKIP LOCKED
""")


def purge_expired_scans(db, audit=None, batch: int = BATCH, max_batches: int = 20) -> int:
    """Delete expired scans (and their findings and evidence); returns how many scans went."""
    total = 0
    for _ in range(max_batches):
        with db.session() as s:
            ids = list(s.scalars(_DUE, {"batch": batch}))
            if not ids:
                break
            evidence = s.scalar(text("SELECT count(*) FROM evidence WHERE scan_id = ANY(:ids)"), {"ids": ids})
            s.execute(text("DELETE FROM scans WHERE id = ANY(:ids)"), {"ids": ids})
            total += len(ids)
            if audit is not None:
                audit.record(s, action="retention.purge", client="maintenance",
                             details={"scans": len(ids), "evidence": evidence})
        if len(ids) < batch:
            break
    if total:
        log.info("expired scans deleted", extra={"event": "retention_purge", "scans": total})
    return total
