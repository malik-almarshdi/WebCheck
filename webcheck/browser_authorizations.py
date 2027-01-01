"""The target owner's authorisation for real-site browser testing (production readiness; migration 0025).

The repository owner's conditions for testing real websites with the isolated browser, enforced in code:

1. **The target owner has explicitly authorised testing.** A project owner records who authorised it (name and
   contact, outside WebCheck) and where the written authorisation is kept; WebCheck cannot verify a signature,
   so a platform administrator who never belonged to the project reviews and approves it (two-person rule, as
   for internal targets), for at most 90 days.
2. **The exact target and permitted scope are registered.** The authorisation names the website's exact origin
   and the host names the browser may connect to. A website whose address changes no longer matches.
3. **SSRF and egress protections remain enforced.** The run uses the production egress policy with exactly the
   registered scope (webcheck/browser/proxy.py): public addresses only, unless an approved internal target
   covers the host; third-party hosts are blocked unless the authorisation allows public ones.
4. **Destructive, load or intrusive testing is disabled unless separately authorised.** Without
   ``intrusive_allowed`` the browser run is observation only: no input probes, no search-field probe, no
   neighbouring-object reads, no re-probing of URLs the browser saw. Data-changing API calls keep their own
   separate confirmation (the test profile's ``allow_unsafe_api``).

The worker calls :func:`check_run` when each browser run starts (not when the scan is queued), so an
authorisation that expired, was revoked or no longer matches the website stops the next run. A run that has
already started is not interrupted (it is bounded to 150 seconds).
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import select

from webcheck import public_suffix
from webcheck.egress import TargetError, TargetService, _uuid
from webcheck.models import BrowserAuthorization, Website
from webcheck.policy import Forbidden, allows, platform_allows, require

log = logging.getLogger("webcheck.browser_authorizations")

MAX_DAYS = 90
MAX_SCOPE = 10
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOST_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})+$")
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def origin_of_url(url: str) -> str | None:
    """scheme://host[:port] with the default port left out, lower-cased; None if not http(s)."""
    raw = str(url or "").strip()
    i = raw.find("://")
    if i >= 0:                                    # review SR-06: a backslash before the path reads differently in
        rest = raw[i + 3:]                        # browsers ("\\" is "/") and in Python
        end = min([j for j in (rest.find("/"), rest.find("?"), rest.find("#")) if j >= 0] or [len(rest)])
        if "\\" in rest[:end]:
            return None
    try:
        p = urlsplit(raw)
        host = (p.hostname or "").lower().rstrip(".")
        port = p.port
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not host:
        return None
    default = 443 if p.scheme == "https" else 80
    if ":" in host:                              # an IPv6 literal keeps its brackets (as browsers write it)
        host = f"[{host}]"
    return f"{p.scheme}://{host}" + (f":{port}" if port and port != default else "")


def _clean(text, limit: int, what: str, required: bool = True) -> str:
    value = " ".join(str(text or "").split())
    if required and not value:
        raise TargetError(f"Give the {what}.")
    if len(value) > limit:
        raise TargetError(f"The {what} is longer than {limit} characters.")
    return value


# Review NR-04 / RV-02: a wildcard may not cover a public suffix (*.co.uk, *.co.il, *.github.io,
# *.s3.amazonaws.com): it must stay inside the website's own registrable domain, taken from the full, pinned Public
# Suffix List (webcheck/public_suffix.py). A few shared domains the list does not mark as suffixes are treated as
# suffixes as well, which is only ever stricter.
EXTRA_SUFFIXES = frozenset({"amazonaws.com", "wordpress.com", "com.ae"})


def _suffix(host: str) -> str:
    h = host.lower().rstrip(".")
    best = public_suffix.public_suffix(h)
    for extra in EXTRA_SUFFIXES:
        if (h == extra or h.endswith("." + extra)) and extra.count(".") > best.count("."):
            best = extra
    return best


def is_public_suffix(host: str) -> bool:
    h = host.lower().rstrip(".")
    return bool(h) and _suffix(h) == h


def covers_other_owners(name: str) -> bool:
    """A wildcard ``*.name`` would reach domains of other owners: ``name`` is a public suffix, or one lies below
    it (``*.kawasaki.jp``, ``*.fastly.net``; review IR-01)."""
    h = name.lower().rstrip(".")
    return is_public_suffix(h) or public_suffix.has_suffix_below(h) or any(
        e.endswith("." + h) for e in EXTRA_SUFFIXES)


def registrable_domain(host: str) -> str:
    labels = [x for x in host.lower().rstrip(".").split(".") if x]
    n = len(_suffix(host).split("."))
    return ".".join(labels[-(n + 1):] if len(labels) > n else labels)


def validate_scope(scope, website_host: str) -> list[str]:
    if isinstance(scope, str):
        scope = [s for s in re.split(r"[\s,]+", scope) if s]
    if not isinstance(scope, list) or not scope:
        raise TargetError("Give the host names the browser may connect to (the website's own host first).")
    out: list[str] = []
    for raw in scope:
        h = str(raw or "").strip().lower().rstrip(".")
        wildcard = h.startswith("*.")
        name = h[2:] if wildcard else h
        if _IPV4_RE.match(name) and not wildcard:
            pass                                  # an IP-literal website; the egress policy still checks it
        elif not _HOST_RE.match(name) or (wildcard and name.count(".") < 1):
            raise TargetError(f"{raw!r} is not a host name (use shop.example.com or *.example.com).")
        if wildcard:
            if _IPV4_RE.match(website_host):
                raise TargetError("Wildcards are not allowed for a website addressed by IP.")
            base = registrable_domain(website_host)
            if covers_other_owners(name) or not (name == base or name.endswith("." + base)):
                raise TargetError(f"A wildcard must stay inside the website's own domain ({base}): "
                                  f"{raw!r} is not allowed.")
        if h not in out:
            out.append(h)
    if website_host not in out:
        raise TargetError(f"The scope must include the website's own host, {website_host}.")
    if len(out) > MAX_SCOPE:
        raise TargetError(f"At most {MAX_SCOPE} host names.")
    return out


@dataclass
class RunCheck:
    """What a browser run may do, or why it may not run."""
    allowed: bool
    reason: str
    authorization_id: str | None = None
    scope: tuple[str, ...] = ()
    third_party: str = "block"
    intrusive_allowed: bool = False
    expires_at: str | None = None


def check_run(db, website_id, site_url: str, scan_id: str | None = None, now: datetime | None = None) -> RunCheck:
    """Called by the worker when a browser run starts. Uses the system (worker) session: no user check. Every
    decision, allowed or refused, is written to the audit trail (``browser.run``) in the same transaction."""
    from webcheck.models import AuditEvent
    now = now or _now()
    wid = _uuid(website_id)
    with db.session() as s:
        site = s.get(Website, wid) if wid else None
        rows = list(s.scalars(select(BrowserAuthorization).where(BrowserAuthorization.website_id == wid)
                              .order_by(BrowserAuthorization.requested_at.desc()))) if site else []
        result = _decide_run(site, rows, site_url, now)
        # review NR-05: refusals for a missing website are audited too (no project to file them under)
        s.add(AuditEvent(action="browser.run", outcome="success" if result.allowed else "failure",
                         project_id=site.project_id if site is not None else None, target_type="website",
                         target_id=str(site.id) if site is not None else (str(website_id)[:64] if website_id else None),
                         client="worker", details={"scan_id": scan_id, "authorization_id": result.authorization_id,
                                                   "reason": result.reason, "scope": list(result.scope),
                                                   "intrusive_allowed": result.intrusive_allowed}))
    return result


PROBES_WITHHELD = ("Not run: intrusive probes (injection, reflection, redirect and file probes, the sign-in rate-limit "
                   "probe) need the website owner's separate authorisation for intrusive testing on this server "
                   "(WEBCHECK_BROWSER_TESTING=authorized; project page, Browser testing authorisation).")


def intrusive_allowed(db, website_id, site_url: str, now: datetime | None = None) -> bool:
    """Review NR-01: with WEBCHECK_BROWSER_TESTING=authorized, the scan's HTTP probes (not only the browser's) run
    only under an active authorisation that also allows intrusive testing. Read-only: the run decision itself is
    audited by check_run."""
    wid = _uuid(website_id)
    if wid is None:
        return False
    with db.session() as s:
        site = s.get(Website, wid)
        rows = list(s.scalars(select(BrowserAuthorization).where(BrowserAuthorization.website_id == wid))) if site else []
    r = _decide_run(site, rows, site_url, now or _now())
    return r.allowed and r.intrusive_allowed


def _decide_run(site, rows, site_url: str, now: datetime) -> RunCheck:
    origin = origin_of_url(site_url)
    if site is None or origin is None:
        return RunCheck(False, "Browser testing needs a registered website with an http(s) address.")
    current = origin_of_url(site.url)
    if current != origin:
        return RunCheck(False, "The scan's address is not the website's registered address.")
    # review NR-05: a record counts only for the website's own project (the database does not tie the two)
    rows = [r for r in rows if getattr(r, "project_id", site.project_id) == site.project_id]
    active = [r for r in rows if r.status == "approved" and r.expires_at is not None and r.expires_at > now]
    if not active:
        if any(r.status == "approved" for r in rows):
            why = "The target owner's authorisation for browser testing has expired."
        elif any(r.status == "revoked" for r in rows) and not any(r.status == "pending" for r in rows):
            why = "The target owner's authorisation for browser testing was revoked."
        elif any(r.status == "pending" for r in rows):
            why = "The target owner's authorisation for browser testing is waiting for a platform administrator."
        else:
            why = ("No authorisation from the target's owner is recorded for browser testing of this website "
                   "(project page: Browser testing authorisation).")
        return RunCheck(False, why)
    matching = [r for r in active if r.origin == current]
    if not matching:
        return RunCheck(False, "The website's address changed after browser testing was authorised; the "
                               "authorisation covers only the address it names.")
    # review NR-07: the most recent approval decides, so a newer, narrower authorisation replaces an older, broader
    # one without waiting for a revocation
    r = max(matching, key=lambda x: (x.decided_at or x.requested_at or now, x.expires_at))
    host = urlsplit(current).hostname or ""
    if host not in (r.scope or []):
        return RunCheck(False, "The authorised scope does not include the website's own host.")
    # review IR-08: a scope recorded under older wildcard rules is checked again with the current ones
    try:
        validate_scope(list(r.scope or []), host)
    except TargetError as exc:
        return RunCheck(False, f"The authorised scope is no longer allowed ({exc}) Revoke it and ask for a new one.")
    except public_suffix.PublicSuffixListError as exc:       # fail closed, as a refusal (review IR-13)
        log.error("browser run refused: %s", exc)
        return RunCheck(False, "The public suffix list could not be loaded; browser testing is refused until it is "
                               "restored.")
    return RunCheck(True, "authorised", str(r.id), tuple(r.scope), r.third_party, bool(r.intrusive_allowed),
                    r.expires_at.isoformat())


class BrowserAuthorizationService(TargetService):
    """Requests, two-person approval and revocation. Reuses the internal-target rules for the approver's
    independence (never a member of the project, now or before) and the requester's continuing role."""

    def request(self, user_id, project_id, website_id, scope, third_party, intrusive_allowed, owner_name,
                owner_contact, evidence_ref, reason, days) -> BrowserAuthorization:
        pid, wid = _uuid(project_id), _uuid(website_id)
        with self.db.session() as s:
            role = self._role(s, user_id, pid) if pid else None
            if role is None:
                raise LookupError("project not found")
            require(role, "browser_auth.request")       # membership and role first: input errors reveal nothing
            site = s.get(Website, wid) if wid else None
            if site is None or site.project_id != pid:
                raise LookupError("website not found")
            origin = origin_of_url(site.url)
            if origin is None:
                raise TargetError("The website's address is not an http(s) address.")
            host = urlsplit(origin).hostname or ""
            sc = validate_scope(scope, host)
            if third_party not in ("block", "public"):
                raise TargetError("third_party must be 'block' (default) or 'public'.")
            try:
                d = int(days)
            except (TypeError, ValueError):
                raise TargetError("Give the number of days (1 to 90).") from None
            if not 1 <= d <= MAX_DAYS:
                raise TargetError(f"An authorisation lasts 1 to {MAX_DAYS} days.")
            row = BrowserAuthorization(
                project_id=pid, website_id=wid, origin=origin, scope=sc, third_party=third_party,
                intrusive_allowed=intrusive_allowed is True,
                owner_name=_clean(owner_name, 200, "name of the person who authorised testing"),
                owner_contact=_clean(owner_contact, 254, "contact of the person who authorised testing"),
                evidence_ref=_clean(evidence_ref, 500, "reference to the written authorisation"),
                reason=_clean(reason, 2000, "reason"), requested_by=user_id, requested_days=d, status="pending")
            s.add(row)
            s.flush()
            self._record(s, actor_id=user_id, action="browser_auth.request", project_id=pid,
                         target_type="browser_authorization", target_id=row.id,
                         details={"website_id": str(wid), "origin": origin, "scope": sc, "third_party": third_party,
                                  "intrusive_allowed": row.intrusive_allowed, "days": d,
                                  "owner_name": row.owner_name, "evidence_ref": row.evidence_ref})
        return row

    def for_project(self, user_id, project_id) -> list[BrowserAuthorization]:
        pid = _uuid(project_id)
        with self.db.session() as s:
            role = self._role(s, user_id, pid) if pid else None
            if role is None:
                raise LookupError("project not found")
            require(role, "browser_auth.view")
            return list(s.scalars(select(BrowserAuthorization).where(BrowserAuthorization.project_id == pid)
                                  .order_by(BrowserAuthorization.requested_at.desc())))

    def list_all(self, admin, status: str | None = None) -> list[BrowserAuthorization]:
        if not platform_allows(admin, "browser_auth.approve"):
            raise Forbidden("Only platform administrators can review browser testing authorisations.")
        q = select(BrowserAuthorization).order_by(BrowserAuthorization.requested_at.desc()).limit(500)
        if status:
            q = q.where(BrowserAuthorization.status == status)
        with self.db.session() as s:
            return list(s.scalars(q))

    def decide(self, admin, auth_id, approve: bool, note: str = "") -> BrowserAuthorization:
        if not platform_allows(admin, "browser_auth.approve"):
            raise Forbidden("Only platform administrators can approve browser testing.")
        aid = _uuid(auth_id)
        with self.db.session() as s:
            row = s.scalar(select(BrowserAuthorization).where(BrowserAuthorization.id == aid)
                           .with_for_update()) if aid else None
            if row is None:
                raise LookupError("authorisation not found")
            if row.status != "pending":
                raise TargetError(f"This request is already {row.status}.")
            if row.requested_by == admin.id:
                raise Forbidden("Someone other than the requester must decide on browser testing.")
            if self._role(s, admin.id, row.project_id) is not None or self._was_member(s, admin.id, row.project_id):
                raise Forbidden("Members and former members of this project cannot decide on its browser testing. "
                                "Ask a platform administrator who never belonged to it.")
            if approve and (row.requested_by is None
                            or not allows(self._role(s, row.requested_by, row.project_id), "browser_auth.request")):
                raise TargetError("The requester is no longer an owner of this project. Reject it and ask a "
                                  "current owner to request it again.")
            site = s.get(Website, row.website_id)
            if approve and (site is None or origin_of_url(site.url) != row.origin):
                raise TargetError("The website's address changed after this request; reject it and ask for a new "
                                  "one for the current address.")
            if approve:                                  # review IR-08: the current wildcard rules, not the old ones
                validate_scope(list(row.scope or []), urlsplit(row.origin).hostname or "")
            now = _now()
            row.status, row.decided_by, row.decided_at = ("approved" if approve else "rejected"), admin.id, now
            if approve:
                row.expires_at = now + timedelta(days=row.requested_days)
            self._record(s, actor_id=admin.id, action="browser_auth.approve" if approve else "browser_auth.reject",
                         project_id=row.project_id, target_type="browser_authorization", target_id=row.id,
                         details={"website_id": str(row.website_id), "origin": row.origin, "scope": row.scope,
                                  "intrusive_allowed": row.intrusive_allowed,
                                  "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                                  "note": " ".join(str(note or "").split())[:500]})
        log.info("browser authorisation decided", extra={"event": "browser_auth_decided", "id": str(row.id),
                                                         "approved": approve})
        return row

    def revoke(self, user, auth_id) -> BrowserAuthorization:
        """Platform administrators, or an owner of the project, may revoke at any time."""
        aid = _uuid(auth_id)
        with self.db.session() as s:
            row = s.scalar(select(BrowserAuthorization).where(BrowserAuthorization.id == aid)
                           .with_for_update()) if aid else None
            if row is None:
                raise LookupError("authorisation not found")
            if not platform_allows(user, "browser_auth.revoke"):
                role = self._role(s, user.id, row.project_id)
                if role is None:
                    raise LookupError("authorisation not found")
                require(role, "browser_auth.request")
            if row.status not in ("pending", "approved"):
                raise TargetError(f"This request is already {row.status}.")
            row.status, row.decided_by, row.decided_at = "revoked", user.id, _now()
            self._record(s, actor_id=user.id, action="browser_auth.revoke", project_id=row.project_id,
                         target_type="browser_authorization", target_id=row.id,
                         details={"website_id": str(row.website_id), "origin": row.origin})
        return row


def authorization_public(r: BrowserAuthorization, now: datetime | None = None) -> dict:
    now = now or _now()
    active = r.status == "approved" and r.expires_at is not None and r.expires_at > now
    host = urlsplit(r.origin).hostname or ""
    base = registrable_domain(host) if host and not _IPV4_RE.match(host) else host
    outside = [h for h in (r.scope or []) if not (h.lstrip("*.") == base or h.lstrip("*.").endswith("." + base))]
    return {"outside_domain": outside,
            "id": str(r.id), "project_id": str(r.project_id), "website_id": str(r.website_id), "origin": r.origin,
            "scope": list(r.scope or []), "third_party": r.third_party, "intrusive_allowed": r.intrusive_allowed,
            "owner_name": r.owner_name, "owner_contact": r.owner_contact, "evidence_ref": r.evidence_ref,
            "reason": r.reason, "status": r.status if r.status != "approved" or active else "expired",
            "requested_days": r.requested_days,
            "requested_by": str(r.requested_by) if r.requested_by else None,
            "requested_at": r.requested_at.isoformat() if r.requested_at else None,
            "decided_by": str(r.decided_by) if r.decided_by else None,
            "decided_at": r.decided_at.isoformat() if r.decided_at else None,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None}
