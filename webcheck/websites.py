"""Website management (M1.4).

Every query takes the owner's user id: a website id alone never reaches
another user's data (others get "not found", which also hides existence).

URLs are checked with the scanner's own ``prepare_url`` (scheme, credentials,
private and reserved addresses, DNS) when a website is added or changed, and
again for every scan, because DNS can change in between.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from scanner import ScanOptions, UnsafeURLError, prepare_url
from webcheck.models import Scan, User, Website
from webcheck.store import normalise_url, scan_public

log = logging.getLogger("webcheck.websites")

MAX_WEBSITES_PER_USER = 50
MAX_NAME = 100


class WebsiteError(ValueError):
    pass


def _uuid(value) -> uuid.UUID | None:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _clean_name(name, url: str) -> str:
    name = " ".join(str(name or "").split())
    if not name:
        from urllib.parse import urlsplit
        name = urlsplit(url).hostname or url
    if len(name) > MAX_NAME:
        raise WebsiteError(f"Use at most {MAX_NAME} characters for the name.")
    return name


def _check_url(raw) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise WebsiteError("Enter the website's address, for example https://www.example.com.")
    try:
        return prepare_url(raw)
    except UnsafeURLError as exc:
        raise WebsiteError(str(exc)) from None


class WebsiteService:
    def __init__(self, db):
        self.db = db

    # -- reads ------------------------------------------------------------------------------
    def list_for(self, user_id) -> list[Website]:
        with self.db.session() as s:
            return list(s.scalars(select(Website).where(Website.user_id == user_id)
                                  .order_by(func.lower(Website.name), Website.created_at)))

    def get(self, user_id, website_id) -> Website | None:
        wid = _uuid(website_id)
        if wid is None:
            return None
        with self.db.session() as s:
            return s.scalar(select(Website).where(Website.id == wid, Website.user_id == user_id))

    def scans(self, user_id, website_id, limit: int = 20) -> list[Scan]:
        with self.db.session() as s:
            return list(s.scalars(select(Scan).where(Scan.website_id == website_id, Scan.user_id == user_id)
                                  .order_by(Scan.created_at.desc()).limit(limit)))

    def latest_scans(self, user_id) -> dict:
        """website_id -> most recent scan (one query for the whole list)."""
        ranked = (select(Scan.id, func.row_number().over(partition_by=Scan.website_id,
                                                         order_by=Scan.created_at.desc()).label("rn"))
                  .where(Scan.user_id == user_id, Scan.website_id.is_not(None)).subquery())
        with self.db.session() as s:
            rows = s.scalars(select(Scan).join(ranked, Scan.id == ranked.c.id).where(ranked.c.rn == 1))
            return {r.website_id: r for r in rows}

    # -- writes -----------------------------------------------------------------------------
    def create(self, user_id, name, url) -> Website:
        url = _check_url(url)                       # DNS lookups happen before any lock is taken
        name = _clean_name(name, url)
        site = Website(user_id=user_id, name=name, url=url, normalized_url=normalise_url(url))
        try:
            with self.db.session() as s:
                # One transaction, serialised per user: lock the user's row, then count and insert.
                # FOR NO KEY UPDATE does not block the FK checks of the user's scans and websites.
                locked = s.scalar(select(User.id).where(User.id == user_id).with_for_update(key_share=True))
                if locked is None:
                    raise WebsiteError("Your account no longer exists.")
                count = s.scalar(select(func.count()).select_from(Website).where(Website.user_id == user_id))
                if count >= MAX_WEBSITES_PER_USER:
                    raise WebsiteError(f"You can manage up to {MAX_WEBSITES_PER_USER} websites.")
                s.add(site)
        except IntegrityError:
            raise WebsiteError("You have already added this website.") from None
        log.info("website added", extra={"event": "website_added", "website_id": str(site.id)})
        return site

    def update(self, user_id, website_id, name=None, url=None) -> Website:
        site = self.get(user_id, website_id)
        if site is None:
            raise LookupError("website not found")
        new_url = _check_url(url) if url is not None else site.url
        new_name = _clean_name(name if name is not None else site.name, new_url)
        try:
            with self.db.session() as s:
                row = s.get(Website, site.id)
                row.name, row.url, row.normalized_url = new_name, new_url, normalise_url(new_url)
                row.updated_at = datetime.now(timezone.utc)
                site = row
        except IntegrityError:
            raise WebsiteError("You have already added this website.") from None
        return site

    def set_monitoring(self, user_id, website_id, enabled, frequency=None) -> Website:
        """Turn scheduled scans on or off. Turning on schedules the first scan within a few minutes."""
        from webcheck.models import MONITORING_FREQUENCIES
        from webcheck.scheduler import first_scan_time
        site = self.get(user_id, website_id)
        if site is None:
            raise LookupError("website not found")
        if not isinstance(enabled, bool):
            raise WebsiteError("'enabled' must be true or false.")
        frequency = frequency or site.monitoring_frequency
        if frequency not in MONITORING_FREQUENCIES:
            raise WebsiteError("Frequency must be 'daily' or 'weekly'.")
        with self.db.session() as s:
            row = s.get(Website, site.id)
            turning_on = enabled and not row.monitoring_enabled
            changed_freq = frequency != row.monitoring_frequency
            row.monitoring_enabled, row.monitoring_frequency = enabled, frequency
            if not enabled:
                row.next_scan_at = None
            elif turning_on or row.next_scan_at is None:
                row.next_scan_at = first_scan_time()
            elif changed_freq and row.last_scheduled_at is not None:
                from webcheck.scheduler import INTERVALS
                row.next_scan_at = max(row.last_scheduled_at + INTERVALS[frequency], first_scan_time())
            row.updated_at = datetime.now(timezone.utc)
            site = row
        log.info("monitoring changed", extra={"event": "monitoring_changed", "website_id": str(site.id),
                                              "enabled": enabled, "frequency": frequency})
        return site

    def delete(self, user_id, website_id) -> bool:
        site = self.get(user_id, website_id)
        if site is None:
            return False
        with self.db.session() as s:
            s.delete(s.get(Website, site.id))          # its scans and findings go with it (CASCADE)
        log.info("website deleted", extra={"event": "website_deleted", "website_id": str(site.id)})
        return True


def website_public(site: Website, latest: Scan | None = None, **extra) -> dict:
    data = {"id": str(site.id), "name": site.name, "url": site.url,
            "created_at": site.created_at.isoformat() if site.created_at else None,
            "monitoring": {"enabled": bool(site.monitoring_enabled), "frequency": site.monitoring_frequency,
                           "next_scan_at": site.next_scan_at.isoformat() if site.next_scan_at else None},
            "latest_scan": scan_public(latest, include_result=False) if latest is not None else None}
    data.update(extra)
    return data


def start_website_scan(jobs, site: Website, *, trigger: str = "manual", client: str = "scheduler",
                       options: ScanOptions | None = None):
    """Queue a scan of ``site``. One active scan per website: in this process (owner key) and in the
    database (uq_scans_website_active). Manual scans count against the client's rate limit; scheduled
    ones do not, but both respect the per-website and server-wide limits."""
    url = prepare_url(site.url)                         # re-checked at scan time: DNS may have changed
    return jobs.start(url, f"site:{site.id}", options or ScanOptions(), client,
                      meta={"user_id": site.user_id, "website_id": site.id, "trigger": trigger,
                            "owner_session": None},
                      rate_limited=(trigger == "manual"))
