"""Prometheus metrics read from the database at scrape time (docs/MONITORING.md).

Counts only: the web role cannot read other projects' scans (row-level security), so queue and outcome
counts come from the definer function ``webcheck_scan_metrics()`` (migration 0024), which returns numbers,
never rows. Every process answers the same, so any web process can be scraped.
"""
from __future__ import annotations

import logging

from sqlalchemy import text

log = logging.getLogger("webcheck.metrics")
STATUSES = ("completed", "failed", "cancelled")


def database_metrics(db) -> list[str]:
    lines = ["# HELP webcheck_db_up 1 when the database answers.", "# TYPE webcheck_db_up gauge"]
    if not db.ping():
        return lines + ["webcheck_db_up 0"]
    lines.append("webcheck_db_up 1")
    try:
        from webcheck.worker import live_workers
        workers = live_workers(db)
        with db.session() as s:
            rows = s.execute(text("SELECT metric, status, n FROM webcheck_scan_metrics()")).all()
    except Exception:                                   # noqa: BLE001 - a scrape must not fail the app
        log.exception("metrics query failed", extra={"event": "metrics_failed"})
        return lines
    active = {r.status: int(r.n) for r in rows if r.metric == "active"}
    finished = {r.status: int(r.n) for r in rows if r.metric == "finished_last_hour"}
    lines += ["# HELP webcheck_workers_live Scan worker threads seen in the last minute.",
              "# TYPE webcheck_workers_live gauge", f"webcheck_workers_live {workers}",
              "# HELP webcheck_queue_queued Scans waiting for a worker.", "# TYPE webcheck_queue_queued gauge",
              f"webcheck_queue_queued {active.get('queued', 0)}",
              "# HELP webcheck_queue_running Scans being run.", "# TYPE webcheck_queue_running gauge",
              f"webcheck_queue_running {active.get('running', 0)}",
              "# HELP webcheck_scans_finished_last_hour Scans that finished in the last hour, by outcome.",
              "# TYPE webcheck_scans_finished_last_hour gauge"]
    lines += [f'webcheck_scans_finished_last_hour{{status="{st}"}} {finished.get(st, 0)}' for st in STATUSES]
    return lines
