"""Website management (M1.4; projects and roles since P0, finding F-01).

A website belongs to a project. Every query goes through the caller's project
memberships (webcheck/policy.py): a website id alone never reaches data of a
project the user is not a member of (they get "not found", which also hides
existence), and a member whose role is too low gets ``Forbidden`` (HTTP 403).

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
from webcheck.models import Project, ProjectMember, Scan, Website
from webcheck.policy import require, website_ids_where
from webcheck.store import normalise_url, scan_public

log = logging.getLogger("webcheck.websites")

MAX_WEBSITES_PER_PROJECT = 50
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
    def __init__(self, db, projects=None, audit=None):
        self.db = db
        self.projects = projects                 # webcheck.projects.ProjectService
        self.audit = audit                       # webcheck.audit.AuditLog

    def _record(self, s, **kw) -> None:
        if self.audit is not None:
            self.audit.record(s, **kw)

    # -- reads ------------------------------------------------------------------------------
    def list_for(self, user_id, project_id=None) -> list[Website]:
        q = select(Website).where(Website.id.in_(website_ids_where(user_id, "website.view")))
        if project_id is not None:
            pid = _uuid(project_id)
            if pid is None:
                return []
            q = q.where(Website.project_id == pid)
        with self.db.session() as s:
            return list(s.scalars(q.order_by(func.lower(Website.name), Website.created_at)))

    def visible_ids(self, user_id) -> set:
        with self.db.session() as s:
            return set(s.scalars(website_ids_where(user_id, "website.view")))

    def get_with_role(self, user_id, website_id) -> tuple[Website, str] | None:
        wid = _uuid(website_id)
        if wid is None:
            return None
        with self.db.session() as s:
            row = s.execute(select(Website, ProjectMember.role).join(
                ProjectMember, ProjectMember.project_id == Website.project_id)
                .where(Website.id == wid, ProjectMember.user_id == user_id)).first()
        return (row[0], row[1]) if row else None

    def get(self, user_id, website_id) -> Website | None:
        found = self.get_with_role(user_id, website_id)
        return found[0] if found else None

    def authorize(self, user_id, website_id, action: str) -> Website:
        """The website if the user may take ``action`` on it. LookupError if they cannot see it at all."""
        found = self.get_with_role(user_id, website_id)
        if found is None:
            raise LookupError("website not found")
        require(found[1], action)
        return found[0]

    def scans(self, user_id, website_id, limit: int = 20) -> list[Scan]:
        if self.get(user_id, website_id) is None:
            return []
        with self.db.session() as s:
            return list(s.scalars(select(Scan).where(Scan.website_id == _uuid(website_id))
                                  .order_by(Scan.created_at.desc()).limit(limit)))

    def latest_scans(self, user_id) -> dict:
        """website_id -> most recent scan (one query for the whole list)."""
        ranked = (select(Scan.id, func.row_number().over(partition_by=Scan.website_id,
                                                         order_by=Scan.created_at.desc()).label("rn"))
                  .where(Scan.website_id.in_(website_ids_where(user_id, "scan.view"))).subquery())
        with self.db.session() as s:
            rows = s.scalars(select(Scan).join(ranked, Scan.id == ranked.c.id).where(ranked.c.rn == 1))
            return {r.website_id: r for r in rows}

    # -- writes -----------------------------------------------------------------------------
    @staticmethod
    def _lock_site(s, user_id, website_id, action: str) -> Website:
        """The website row locked, after re-checking the user's role in this same transaction (R-02).

        The membership row is read FOR SHARE, so a concurrent removal or demotion either commits
        first (and the check fails) or waits until this write has committed.
        """
        row = s.get(Website, website_id, with_for_update=True)
        if row is None:
            raise LookupError("website not found")
        role = s.scalar(select(ProjectMember.role).where(ProjectMember.project_id == row.project_id,
                                                         ProjectMember.user_id == user_id)
                        .with_for_update(read=True))
        if role is None:
            raise LookupError("website not found")
        require(role, action)
        return row

    def _resolve_project(self, s, user_id, project_id) -> uuid.UUID:
        if project_id is None:
            if self.projects is None:
                raise WebsiteError("No project given.")
            return self.projects.ensure_personal(s, user_id)
        pid = _uuid(project_id)
        # Review P1-R05: the project row first, then the member row: the order project rename takes. Taking
        # the member lock first made a three-way deadlock with rename and add-member.
        if pid and s.scalar(select(Project.id).where(Project.id == pid).with_for_update(key_share=True)) is None:
            raise LookupError("project not found")
        role = s.scalar(select(ProjectMember.role).where(ProjectMember.project_id == pid,
                                                         ProjectMember.user_id == user_id)
                        .with_for_update(read=True)) if pid else None          # locked: R-02
        if role is None:
            raise LookupError("project not found")
        require(role, "website.create")
        return pid

    def create(self, user_id, name, url, project_id=None) -> Website:
        url = _check_url(url)                       # DNS lookups happen before any lock is taken
        name = _clean_name(name, url)
        try:
            with self.db.session() as s:
                pid = self._resolve_project(s, user_id, project_id)
                # One transaction, serialised per project: lock the project row, then count and insert.
                # FOR NO KEY UPDATE does not block the FK checks of the project's websites.
                if s.scalar(select(Project.id).where(Project.id == pid).with_for_update(key_share=True)) is None:
                    raise LookupError("project not found")
                count = s.scalar(select(func.count()).select_from(Website).where(Website.project_id == pid))
                if count >= MAX_WEBSITES_PER_PROJECT:
                    raise WebsiteError(f"A project can have up to {MAX_WEBSITES_PER_PROJECT} websites.")
                site = Website(project_id=pid, user_id=user_id, name=name, url=url, normalized_url=normalise_url(url))
                s.add(site)
                s.flush()
                self._record(s, actor_id=user_id, action="website.create", project_id=pid, target_type="website",
                             target_id=site.id, details={"name": name, "url": url})
        except IntegrityError:
            raise WebsiteError("This website is already in the project.") from None
        log.info("website added", extra={"event": "website_added", "website_id": str(site.id)})
        return site

    def update(self, user_id, website_id, name=None, url=None) -> Website:
        site = self.authorize(user_id, website_id, "website.update")
        new_url = _check_url(url) if url is not None else site.url
        new_name = _clean_name(name if name is not None else site.name, new_url)
        try:
            with self.db.session() as s:
                row = self._lock_site(s, user_id, site.id, "website.update")
                changes = {k: v for k, v in (("name", new_name), ("url", new_url))
                           if getattr(row, k) != v}
                if row.test_profile and row.url != new_url:
                    # review R3-01: URLs in the test profile belonged to the old address; a new origin needs
                    # them set again (an old API document must not drive credentialed calls to the new one)
                    from scanner.api_tests import origin_of
                    if origin_of(row.url) != origin_of(new_url):
                        kept = {k: v for k, v in row.test_profile.items() if k not in ("api_spec_url", "login_url",
                                                                                 "credential_id")}
                        if kept != row.test_profile:
                            changes["test_profile"] = "sign-in and API document URLs cleared (new origin)"
                            row.test_profile = kept
                from webcheck.browser_authorizations import origin_of_url
                if origin_of_url(row.url) != origin_of_url(new_url):
                    # production readiness (0025): the target owner authorised browser testing of the old
                    # address only; open authorisations end with the move (runs also refuse a mismatch)
                    from sqlalchemy import select as _select

                    from webcheck.models import BrowserAuthorization
                    open_auths = list(s.scalars(_select(BrowserAuthorization).where(
                        BrowserAuthorization.website_id == row.id,
                        BrowserAuthorization.status.in_(("pending", "approved"))).with_for_update()))
                    for a in open_auths:
                        a.status, a.decided_by, a.decided_at = "revoked", user_id, datetime.now(timezone.utc)
                        # review NR-05: each one is its own browser_auth.revoke event, not only website.update detail
                        self._record(s, actor_id=user_id, action="browser_auth.revoke", project_id=row.project_id,
                                     target_type="browser_authorization", target_id=a.id,
                                     details={"website_id": str(row.id), "origin": a.origin,
                                              "reason": "the website moved to a new origin"})
                    if open_auths:
                        changes["browser_authorizations"] = f"{len(open_auths)} revoked (new origin)"
                row.name, row.url, row.normalized_url = new_name, new_url, normalise_url(new_url)
                row.updated_at = datetime.now(timezone.utc)
                if changes:
                    self._record(s, actor_id=user_id, action="website.update", project_id=row.project_id,
                                 target_type="website", target_id=row.id, details=changes)
                site = row
        except IntegrityError:
            raise WebsiteError("This website is already in the project.") from None
        return site

    def set_monitoring(self, user_id, website_id, enabled, frequency=None) -> Website:
        """Turn scheduled scans on or off. Turning on schedules the first scan within a few minutes."""
        from webcheck.models import MONITORING_FREQUENCIES
        from webcheck.scheduler import first_scan_time
        site = self.authorize(user_id, website_id, "website.monitoring")
        if not isinstance(enabled, bool):
            raise WebsiteError("'enabled' must be true or false.")
        frequency = frequency or site.monitoring_frequency
        if frequency not in MONITORING_FREQUENCIES:
            raise WebsiteError("Frequency must be 'daily' or 'weekly'.")
        with self.db.session() as s:
            row = self._lock_site(s, user_id, site.id, "website.monitoring")
            turning_on = enabled and not row.monitoring_enabled
            changed_freq = frequency != row.monitoring_frequency
            changed = enabled != row.monitoring_enabled or changed_freq
            row.monitoring_enabled, row.monitoring_frequency = enabled, frequency
            if not enabled:
                row.next_scan_at = None
            elif turning_on or row.next_scan_at is None:
                row.next_scan_at = first_scan_time()
            elif changed_freq and row.last_scheduled_at is not None:
                from webcheck.scheduler import INTERVALS
                row.next_scan_at = max(row.last_scheduled_at + INTERVALS[frequency], first_scan_time())
            row.updated_at = datetime.now(timezone.utc)
            if changed:
                self._record(s, actor_id=user_id, action="website.monitoring", project_id=row.project_id,
                             target_type="website", target_id=row.id,
                             details={"enabled": enabled, "frequency": frequency})
            site = row
        log.info("monitoring changed", extra={"event": "monitoring_changed", "website_id": str(site.id),
                                              "enabled": enabled, "frequency": frequency})
        return site

    def delete(self, user_id, website_id) -> bool:
        try:
            site = self.authorize(user_id, website_id, "website.delete")
        except LookupError:
            return False
        with self.db.session() as s:
            try:
                row = self._lock_site(s, user_id, site.id, "website.delete")
            except LookupError:
                return False
            s.delete(row)                              # its scans and findings go with it (CASCADE)
            self._record(s, actor_id=user_id, action="website.delete", project_id=site.project_id,
                         target_type="website", target_id=site.id, details={"name": site.name, "url": site.url})
        log.info("website deleted", extra={"event": "website_deleted", "website_id": str(site.id)})
        return True


def website_public(site: Website, latest: Scan | None = None, **extra) -> dict:
    data = {"id": str(site.id), "name": site.name, "url": site.url,
            "project_id": str(site.project_id) if site.project_id else None,
            "created_at": site.created_at.isoformat() if site.created_at else None,
            "monitoring": {"enabled": bool(site.monitoring_enabled), "frequency": site.monitoring_frequency,
                           "next_scan_at": site.next_scan_at.isoformat() if site.next_scan_at else None},
            "test_profile": dict(site.test_profile or {}),
            "latest_scan": scan_public(latest, include_result=False) if latest is not None else None}
    data.update(extra)
    return data


def start_website_scan(jobs, site: Website, *, trigger: str = "manual", client: str = "scheduler",
                       options: ScanOptions | None = None, actor_id=None):
    """Queue a scan of ``site``. One active scan per website: in this process (owner key) and in the
    database (uq_scans_website_active). Manual scans count against the client's rate limit; scheduled
    ones do not, but both respect the per-website and server-wide limits. ``actor_id`` is who started
    it (recorded on the scan); callers check the ``scan.start`` permission first."""
    url = prepare_url(site.url)                         # re-checked at scan time: DNS may have changed
    meta = {"user_id": actor_id or site.user_id, "website_id": site.id, "trigger": trigger, "owner_session": None}
    if actor_id is not None:
        meta["authorize"] = {"user_id": actor_id, "action": "scan.start"}   # re-checked in the INSERT (R-02)
    if options is None:
        from webcheck.test_profiles import scan_options_for
        options = scan_options_for(site)
    return jobs.start(url, f"site:{site.id}", options, client,
                      meta=meta,
                      rate_limited=(trigger == "manual"))
