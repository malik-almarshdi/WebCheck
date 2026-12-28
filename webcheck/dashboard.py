"""The signed-in dashboard (M1.8): one view over all of a user's websites.

Every figure is computed from stored scans, with these definitions:

* overall health       – average of each website's latest Health Score
                         (websites without a completed scan are left out)
* availability         – how many websites were available in their latest
                         completed scan, out of those scanned
* open issues          – sum of non-informational findings in each website's
                         latest completed scan
* new / resolved       – sum over websites of the issues that are new, or
                         were fixed, in the latest scan compared with the scan
                         before it (webcheck/history.py)
* trend                – per day, the average score of the completed website
                         scans of that day (last TREND_DAYS days)
* monitoring           – websites with scheduled scans turned on
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import cast, func, select
from sqlalchemy.types import Date

from webcheck.models import Scan, Website
from webcheck.policy import scan_visible_to, website_ids_where
from webcheck.store import scan_public

TREND_DAYS = 30


class DashboardService:
    def __init__(self, db, history, notifications):
        self.db = db
        self.history = history
        self.notifications = notifications

    def _latest_completed(self, s, user_id) -> dict:
        ranked = (select(Scan.id, func.row_number().over(partition_by=Scan.website_id,
                                                         order_by=Scan.created_at.desc()).label("rn"))
                  .where(scan_visible_to(user_id), Scan.website_id.is_not(None), Scan.status == "completed")
                  .subquery())
        rows = s.scalars(select(Scan).join(ranked, Scan.id == ranked.c.id).where(ranked.c.rn == 1))
        return {r.website_id: r for r in rows}

    def build(self, user_id) -> dict:
        with self.db.session() as s:
            sites = list(s.scalars(select(Website).where(Website.id.in_(website_ids_where(user_id, "website.view")))
                                   .order_by(func.lower(Website.name))))
            latest = self._latest_completed(s, user_id)
            active = {w for (w,) in s.execute(select(Scan.website_id).where(
                scan_visible_to(user_id), Scan.status.in_(("queued", "running")), Scan.website_id.is_not(None)))}
            since = datetime.now(timezone.utc) - timedelta(days=TREND_DAYS)
            day = cast(func.timezone("UTC", Scan.created_at), Date)
            trend_rows = s.execute(
                select(day.label("day"), func.round(func.avg(Scan.health_score)).label("score"),
                       func.count().label("scans"))
                .where(scan_visible_to(user_id), Scan.website_id.is_not(None), Scan.status == "completed",
                       Scan.health_score.is_not(None), Scan.created_at >= since)
                .group_by(day).order_by(day)).all()
            recent = list(s.scalars(select(Scan).where(scan_visible_to(user_id))
                                    .order_by(Scan.created_at.desc()).limit(10)))
        names = {w.id: w.name for w in sites}

        rows, scores, new_total, resolved_total, open_total, up = [], [], 0, 0, 0, 0
        for w in sites:
            last = latest.get(w.id)
            changes = self.history.changes(user_id, last.id) if last else None
            if last is not None:
                if last.health_score is not None:
                    scores.append(last.health_score)
                open_total += last.total_issues or 0
                up += 1 if last.availability_state == "available" else 0
            if changes and changes["previous_scan_id"]:
                new_total += changes["counts"]["new"]
                resolved_total += changes["counts"]["resolved"]
            rows.append({
                "id": str(w.id), "name": w.name, "url": w.url,
                "score": last.health_score if last else None,
                "grade": (last.score_breakdown or {}).get("grade") if last else None,
                "score_change": changes["score_change"] if changes else None,
                "available": (last.availability_state == "available") if last else None,
                "availability_state": last.availability_state if last else None,
                "open_issues": last.total_issues if last else None,
                "new_issues": changes["counts"]["new"] if changes and changes["previous_scan_id"] else None,
                "resolved_issues": changes["counts"]["resolved"] if changes and changes["previous_scan_id"] else None,
                "last_scan_at": last.created_at.isoformat() if last else None,
                "last_scan_id": last.id if last else None,
                "scanning": w.id in active,
                "monitoring": {"enabled": bool(w.monitoring_enabled), "frequency": w.monitoring_frequency,
                               "next_scan_at": w.next_scan_at.isoformat() if w.next_scan_at else None},
            })
        scanned = sum(1 for r in rows if r["score"] is not None or r["available"] is not None)
        overall = round(sum(scores) / len(scores)) if scores else None
        from webcheck.scoring import grade
        unread = self.notifications.list_for(user_id, limit=5, unread_only=True)
        from webcheck.notifications import notification_public
        return {
            "summary": {
                "websites": len(sites), "scanned": scanned, "health_score": overall, "grade": grade(overall),
                "available": up, "open_issues": open_total, "new_issues": new_total,
                "resolved_issues": resolved_total,
                "monitored": sum(1 for w in sites if w.monitoring_enabled),
            },
            "websites": rows,
            "trend": [{"day": d.isoformat(), "score": int(sc), "scans": n} for d, sc, n in trend_rows],
            "recent_scans": [{**scan_public(r, include_result=False),
                              "website": names.get(r.website_id), "website_id": str(r.website_id) if r.website_id else None,
                              "trigger": r.trigger, "health_score": r.health_score} for r in recent],
            "notifications": [notification_public(n) for n in unread],
        }
