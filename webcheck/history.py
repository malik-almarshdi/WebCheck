"""Historical analysis (M1.6): what changed between scans of a website, and the trend over time.

Only completed scans of the same website are compared. Two findings are "the
same problem" when their fingerprints match (webcheck/store.py: check, issue
type, normalised URL and offending markup, never line numbers). Informational
notes are not issues and are left out.

For a scan and the completed scan of the same website just before it:

* new        – in this scan, not in the previous one
* resolved   – in the previous scan, gone in this one
* recurring  – in both; ``first_seen`` is the earliest scan of this website
               where it appeared, and ``seen_in`` how many scans it was in
"""
from __future__ import annotations

from sqlalchemy import func, select

from webcheck.models import Finding, Scan
from webcheck.policy import scan_visible_to

ISSUE_SEVERITIES = ("critical", "high", "medium", "low")
LIST_LIMIT = 200


def _issue(f: Finding) -> dict:
    return {"fingerprint": f.fingerprint, "issue_type": f.issue_type, "severity": f.severity,
            "category": f.category, "url": f.url, "check_id": f.check_id}


class HistoryService:
    def __init__(self, db):
        self.db = db

    def _issues(self, s, scan_id: str) -> dict[str, Finding]:
        rows = s.scalars(select(Finding).where(Finding.scan_id == scan_id, Finding.severity.in_(ISSUE_SEVERITIES))
                         .order_by(Finding.position))
        out: dict[str, Finding] = {}
        for f in rows:
            out.setdefault(f.fingerprint, f)
        return out

    def previous_completed(self, s, scan: Scan) -> Scan | None:
        if scan.website_id is None:
            return None
        return s.scalar(select(Scan).where(Scan.website_id == scan.website_id, Scan.status == "completed",
                                           Scan.created_at < scan.created_at)
                        .order_by(Scan.created_at.desc()).limit(1))

    def latest_completed(self, user_id, website_id) -> Scan | None:
        with self.db.session() as s:
            return s.scalar(select(Scan).where(Scan.website_id == website_id, scan_visible_to(user_id),
                                               Scan.status == "completed")
                            .order_by(Scan.created_at.desc()).limit(1))

    def changes(self, user_id, scan_id: str, website_id=None) -> dict | None:
        """Changes for a website scan the user may see, compared with the previous completed one."""
        with self.db.session() as s:
            q = select(Scan).where(Scan.id == scan_id, scan_visible_to(user_id))
            if website_id is not None:
                q = q.where(Scan.website_id == website_id)
            scan = s.scalar(q)
            if scan is None or scan.website_id is None or scan.status != "completed":
                return None
            prev = self.previous_completed(s, scan)
            cur = self._issues(s, scan.id)
            old = self._issues(s, prev.id) if prev else {}
            seen = {}
            if cur:
                seen = {fp: (first, n) for fp, first, n in s.execute(
                    select(Finding.fingerprint, func.min(Scan.created_at), func.count(func.distinct(Scan.id)))
                    .join(Scan, Scan.id == Finding.scan_id)
                    .where(Scan.website_id == scan.website_id, Scan.status == "completed",
                           Scan.created_at <= scan.created_at, Finding.fingerprint.in_(list(cur)))
                    .group_by(Finding.fingerprint))}
        new = [_issue(f) for fp, f in cur.items() if fp not in old]
        resolved = [_issue(f) for fp, f in old.items() if fp not in cur]
        recurring = []
        for fp, f in cur.items():
            if fp in old:
                first, n = seen.get(fp, (None, 2))
                recurring.append({**_issue(f), "first_seen": first.isoformat() if first else None, "seen_in": n})
        return {
            "scan_id": scan.id, "previous_scan_id": prev.id if prev else None,
            "score": scan.health_score, "previous_score": prev.health_score if prev else None,
            # scores of different formula versions are not compared (final verification pass: v3)
            "score_change": (scan.health_score - prev.health_score)
            if prev and scan.health_score is not None and prev.health_score is not None
            and scan.score_version == prev.score_version else None,
            "score_versions_differ": bool(prev and prev.score_version != scan.score_version),
            "counts": {"new": len(new), "resolved": len(resolved), "recurring": len(recurring),
                       "open": len(cur)},
            "new": new[:LIST_LIMIT], "resolved": resolved[:LIST_LIMIT], "recurring": recurring[:LIST_LIMIT],
        }

    def fingerprints(self, scan_id: str) -> list[str]:
        """Fingerprints in the order of result["findings"] (findings.position)."""
        with self.db.session() as s:
            return list(s.scalars(select(Finding.fingerprint).where(Finding.scan_id == scan_id)
                                  .order_by(Finding.position)))

    def trend(self, user_id, website_id, limit: int = 30) -> list[dict]:
        """Completed scans, oldest first: score, issue counts, availability and category scores."""
        with self.db.session() as s:
            rows = list(s.scalars(select(Scan).where(Scan.website_id == website_id, scan_visible_to(user_id),
                                                     Scan.status == "completed")
                                  .order_by(Scan.created_at.desc()).limit(limit)))
        out = []
        for r in reversed(rows):
            cats = {c["key"]: c["score"] for c in (r.score_breakdown or {}).get("categories", [])}
            out.append({"scan_id": r.id, "at": r.created_at.isoformat(), "score": r.health_score,
                        "issues": r.total_issues, "availability": r.availability_state, "categories": cats,
                        "trigger": r.trigger})
        return out
