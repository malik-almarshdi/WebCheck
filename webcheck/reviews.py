"""Finding review and retest (Phase 9).

A reviewer marks a finding of a website as confirmed, a false positive, an accepted risk or fixed. "Fixed"
means "waiting for a retest": the next scan of the website either no longer finds it (``verified``) or
still does (``reopened``). Reviews are per website and finding fingerprint, so they carry over between scans.
Every change is audited in the same transaction.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from webcheck.models import REVIEW_STATUSES, FindingReview
from webcheck.policy import require

FP = re.compile(r"^[0-9a-f]{16,64}$")
LABELS = {"open": "Open", "confirmed": "Confirmed", "false_positive": "False positive",
          "accepted_risk": "Accepted risk", "fixed": "Fixed – awaiting retest"}


class ReviewError(ValueError):
    pass


def review_public(r: FindingReview) -> dict:
    return {"fingerprint": r.fingerprint, "status": r.status, "label": LABELS[r.status], "note": r.note,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
            "updated_by": str(r.updated_by) if r.updated_by else None}


class ReviewService:
    def __init__(self, db, websites, audit=None):
        self.db, self.websites, self.audit = db, websites, audit

    def list(self, user_id, website_id) -> dict[str, dict]:
        site = self.websites.authorize(user_id, website_id, "website.view")
        with self.db.session() as s:
            rows = s.scalars(select(FindingReview).where(FindingReview.website_id == site.id))
            return {r.fingerprint: review_public(r) for r in rows}

    def set(self, user_id, website_id, fingerprint: str, status, note="") -> dict:
        found = self.websites.get_with_role(user_id, website_id)
        if found is None:
            raise LookupError("website not found")
        site, role = found
        require(role, "finding.review")
        if not isinstance(fingerprint, str) or not FP.match(fingerprint):
            raise ReviewError("Unknown finding.")
        if status not in REVIEW_STATUSES:
            raise ReviewError(f"Status must be one of: {', '.join(REVIEW_STATUSES)}.")
        note = note if isinstance(note, str) else ""
        if len(note) > 1000:
            raise ReviewError("Notes are limited to 1000 characters.")
        if status in ("false_positive", "accepted_risk") and not note.strip():
            raise ReviewError("Explain why in a note: false positives and accepted risks need a reason.")
        with self.db.session() as s:
            row = self.websites._lock_site(s, user_id, site.id, "finding.review")    # re-checked (R-02)
            before = s.scalar(select(FindingReview.status).where(FindingReview.website_id == row.id,
                                                                 FindingReview.fingerprint == fingerprint))
            now = datetime.now(timezone.utc)
            s.execute(insert(FindingReview).values(
                website_id=row.id, project_id=row.project_id, fingerprint=fingerprint, status=status,
                note=note.strip(), updated_by=user_id, updated_at=now).on_conflict_do_update(
                index_elements=[FindingReview.website_id, FindingReview.fingerprint],
                set_={"status": status, "note": note.strip(), "updated_by": user_id, "updated_at": now}))
            if self.audit is not None:
                self.audit.record(s, actor_id=user_id, action="finding.review", project_id=row.project_id,
                                  target_type="website", target_id=row.id,
                                  details={"fingerprint": fingerprint, "from": before or "open", "to": status})
            r = s.scalar(select(FindingReview).where(FindingReview.website_id == row.id,
                                                     FindingReview.fingerprint == fingerprint))
            return review_public(r)


def annotate(changes: dict | None, reviews: dict[str, dict]) -> dict | None:
    """Add review state and retest outcome to a scan's change list (webcheck/history.py)."""
    if not changes:
        return changes
    for key in ("new", "recurring", "resolved"):
        for item in changes.get(key, []):
            r = reviews.get(item.get("fingerprint"))
            item["review"] = r
            if r and r["status"] == "fixed":
                item["retest"] = "verified" if key == "resolved" else "reopened"
    changes["retest"] = {
        "verified": sum(1 for i in changes.get("resolved", []) if i.get("retest") == "verified"),
        "reopened": sum(1 for k in ("new", "recurring") for i in changes.get(k, []) if i.get("retest") == "reopened"),
    }
    return changes
