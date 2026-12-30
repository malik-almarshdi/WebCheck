"""Alerts (M1.7): new critical/high issues and availability changes, without duplicates.

Created when a website scan is saved, inside the same transaction but behind
a SAVEPOINT, so a problem here can never lose the scan itself. Only completed
scans of a website are considered.

* ``site_down``      – the website was not available in this scan, and it was
                       available in the previous completed scan (or there is none).
                       A site that stays down is not alerted again.
* ``site_recovered`` – available again after a scan in which it was not.
* ``new_issues``     – critical or high issues that were not in the previous
                       completed scan and have not been alerted for this website
                       in the last REALERT_AFTER (an issue that disappears and
                       returns a month later is alerted again). One alert per
                       scan lists them all.

Every active member of the website's project gets each alert (P0, F-01).

Duplicates are impossible at the database level: each alert's ``dedupe_key``
(``down:<scan>``, ``up:<scan>``, ``issues:<scan>``) is unique per user, and the
insert is ``ON CONFLICT DO NOTHING``.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert

from webcheck.models import AlertedIssue, Finding, Notification, ProjectMember, Scan, User, Website

log = logging.getLogger("webcheck.notifications")

ALERT_SEVERITIES = ("critical", "high")
REALERT_AFTER = timedelta(days=7)
LIST_ITEMS = 5


def _now() -> datetime:
    return datetime.now(timezone.utc)


def notification_public(n: Notification) -> dict:
    return {"id": n.id, "kind": n.kind, "severity": n.severity, "title": n.title, "body": n.body,
            "website_id": str(n.website_id) if n.website_id else None, "scan_id": n.scan_id,
            "details": n.details or {}, "created_at": n.created_at.isoformat() if n.created_at else None,
            "read": n.read_at is not None}


class NotificationService:
    def __init__(self, db):
        self.db = db

    # -- creation (called by ScanStore.after_finish) ----------------------------------------------
    def on_scan_finished(self, session, scan_id: str) -> int:
        try:
            with session.begin_nested():                       # SAVEPOINT: never takes the scan save down
                return self._evaluate(session, scan_id)
        except Exception:
            log.exception("could not create notifications", extra={"event": "notify_failed", "scan_id": scan_id})
            return 0

    def _evaluate(self, s, scan_id: str) -> int:
        s.flush()
        scan = s.get(Scan, scan_id)
        if scan is None or scan.website_id is None or scan.status != "completed":
            return 0
        site = s.get(Website, scan.website_id)
        prev = s.scalar(select(Scan).where(Scan.website_id == scan.website_id, Scan.status == "completed",
                                           Scan.created_at < scan.created_at, Scan.id != scan.id)
                        .order_by(Scan.created_at.desc()).limit(1))
        created = 0
        up = scan.availability_state == "available"
        was_up = prev is None or prev.availability_state == "available"
        if not up and was_up:
            label = (scan.result or {}).get("availability", {}).get("state_label") or scan.availability_state
            created += self._add(s, scan, site, "site_down", "critical", f"down:{scan.id}",
                                 f"{site.name} is not available",
                                 f"The scan at {scan.created_at:%Y-%m-%d %H:%M} UTC could not load {site.url}: {label}.",
                                 {"state": scan.availability_state})
        elif up and prev is not None and not was_up:
            created += self._add(s, scan, site, "site_recovered", "info", f"up:{scan.id}",
                                 f"{site.name} is available again",
                                 f"{site.url} loaded normally in the scan at {scan.created_at:%Y-%m-%d %H:%M} UTC.",
                                 {"previous_state": prev.availability_state})
        if up:
            created += self._new_issue_alert(s, scan, site, prev)
        return created

    def _new_issue_alert(self, s, scan: Scan, site: Website, prev: Scan | None) -> int:
        current = list(s.scalars(select(Finding).where(Finding.scan_id == scan.id,
                                                       Finding.severity.in_(ALERT_SEVERITIES))
                                 .order_by(Finding.position)))
        if not current:
            return 0
        before = set(s.scalars(select(Finding.fingerprint).where(Finding.scan_id == prev.id))) if prev else set()
        recent = set(s.scalars(select(AlertedIssue.fingerprint).where(
            AlertedIssue.website_id == site.id, AlertedIssue.last_alerted_at > _now() - REALERT_AFTER)))
        new, seen = [], set()
        for f in current:
            if f.fingerprint in before or f.fingerprint in recent or f.fingerprint in seen:
                continue
            seen.add(f.fingerprint)
            new.append(f)
        if not new:
            return 0
        worst = "critical" if any(f.severity == "critical" for f in new) else "high"
        n = len(new)
        lines = [f"• {f.issue_type} ({f.severity}): {f.url}" for f in new[:LIST_ITEMS]]
        if n > LIST_ITEMS:
            lines.append(f"• and {n - LIST_ITEMS} more")
        made = self._add(s, scan, site, "new_issues", worst, f"issues:{scan.id}",
                         f"{n} new {'critical' if worst == 'critical' else 'high'}-severity issue{'s' if n != 1 else ''} on {site.name}",
                         "\n".join(lines),
                         {"fingerprints": [f.fingerprint for f in new],
                          "items": [{"issue_type": f.issue_type, "severity": f.severity, "url": f.url}
                                    for f in new[:LIST_ITEMS]]})
        if made:
            stmt = insert(AlertedIssue).values([{"website_id": site.id, "fingerprint": f.fingerprint,
                                                 "last_alerted_at": _now()} for f in new])
            s.execute(stmt.on_conflict_do_update(index_elements=["website_id", "fingerprint"],
                                                 set_={"last_alerted_at": stmt.excluded.last_alerted_at}))
        return made

    def _add(self, s, scan, site, kind, severity, key, title, body, details) -> int:
        """One notification per active member of the website's project (P0: projects replace owners)."""
        recipients = list(s.scalars(select(ProjectMember.user_id).join(User, User.id == ProjectMember.user_id)
                                    .where(ProjectMember.project_id == site.project_id, User.is_active.is_(True))))
        if not recipients:
            return 0
        res = s.execute(insert(Notification).values([dict(
            user_id=uid, website_id=site.id, scan_id=scan.id, kind=kind, severity=severity,
            title=title, body=body, details=details, dedupe_key=key) for uid in recipients])
            .on_conflict_do_nothing(index_elements=["user_id", "dedupe_key"]))
        if res.rowcount:
            log.info("notification created", extra={"event": "notification_created", "kind": kind,
                                                     "website_id": str(site.id), "scan_id": scan.id})
        return res.rowcount or 0

    # -- reading (always the user's own) ----------------------------------------------------------
    @staticmethod
    def _current(user_id):
        """Review R-08: only alerts about websites the user can still see (a removed member's copies
        stay in the table for the record, but are no longer shown or counted)."""
        from webcheck.policy import website_ids_where
        return ((Notification.user_id == user_id)
                & (Notification.website_id.is_(None) | Notification.website_id.in_(website_ids_where(user_id,
                                                                                               "website.view"))))

    def list_for(self, user_id, limit: int = 50, unread_only: bool = False) -> list[Notification]:
        q = select(Notification).where(self._current(user_id))
        if unread_only:
            q = q.where(Notification.read_at.is_(None))
        with self.db.session() as s:
            return list(s.scalars(q.order_by(Notification.created_at.desc(), Notification.id.desc()).limit(limit)))

    def unread_count(self, user_id) -> int:
        with self.db.session() as s:
            return s.scalar(select(func.count()).select_from(Notification)
                            .where(self._current(user_id), Notification.read_at.is_(None))) or 0

    def mark_read(self, user_id, notification_id) -> bool:
        try:
            nid = int(notification_id)
        except (TypeError, ValueError):
            return False
        with self.db.session() as s:
            res = s.execute(update(Notification).where(Notification.id == nid, self._current(user_id))
                            .values(read_at=func.coalesce(Notification.read_at, func.now())))
            return bool(res.rowcount)

    def mark_all_read(self, user_id) -> int:
        with self.db.session() as s:
            res = s.execute(update(Notification).where(self._current(user_id),
                                                       Notification.read_at.is_(None)).values(read_at=func.now()))
            return res.rowcount or 0
