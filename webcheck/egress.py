"""Egress policy: where a test may connect (P0, findings F-04 and F-05).

Default deny. ``decide()`` allows a connection only when:

1. **public**: the URL passes the scanner's existing SSRF rules unchanged
   (scanner/url_safety.py: scheme, no credentials, standard ports, no
   internal host names, *every* resolved address globally routable); or
2. **approved internal**: the project has an *approved, unexpired* target
   for exactly this host name, the port is one the approval lists, and
   *every* resolved address lies inside the approval's networks.

Whatever is approved, these are never reachable (``NEVER_ALLOWED``): cloud
metadata services, loopback, link-local, unspecified, multicast, broadcast
and reserved ranges, including their IPv4-mapped, NAT64 and 6to4 forms.

``WEBCHECK_DEV_ALLOW_HOSTS`` has no effect here: there is no development bypass.

Approvals (``TargetService``):

* requested by a project admin, with a reason, specific networks (each at
  most a /24 in IPv4 or a /64 in IPv6, and only private ranges) and ports;
* decided by a platform administrator who is **not** the requester;
* expire after at most MAX_APPROVAL_DAYS; revocable at any time;
* every request and decision is audited.

Where this is enforced: nothing in WebCheck connects to internal targets yet.
HTTP scans keep using the strict public-only rules. The browser workers'
egress proxy (P3) will call ``decide()`` for every connection, with the
addresses it resolved itself, and connect only to those addresses (DNS
pinning), on a network with no other route out. See docs/SECURITY.md,
"Browser isolation". Which internal environments may be approved, and who
approves them, is a pending decision (D-5); until then nothing is approved.
"""
from __future__ import annotations

import ipaddress
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import select

from scanner.url_safety import (ALLOWED_PORTS, BLOCKED_HOSTNAMES, BLOCKED_SUFFIXES, embedded_ipv4,
                                is_public_ip)
from webcheck.models import InternalTarget, ProjectMember
from webcheck.policy import Forbidden, platform_allows, require

log = logging.getLogger("webcheck.egress")

MAX_APPROVAL_DAYS = 90
MAX_NETWORKS = 8
MAX_PORTS = 8
MIN_PREFIX = {4: 24, 6: 64}               # an approval may not cover more than a /24 (IPv4) or /64 (IPv6)

# Never reachable, whatever is approved.
NEVER_ALLOWED = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",          # unspecified, loopback, link-local (incl. metadata)
    "100.100.100.200/32",                                   # Alibaba Cloud metadata
    "192.0.0.0/24",                                         # IETF protocol assignments (incl. Oracle 192.0.0.192)
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",     # multicast, reserved, broadcast
    "::/128", "::1/128", "fe80::/10", "ff00::/8",            # unspecified, loopback, link-local, multicast
    "fd00:ec2::254/128",                                    # AWS metadata over IPv6
))
METADATA_HOSTNAMES = frozenset({"metadata", "metadata.google.internal", "metadata.goog", "instance-data",
                                "instance-data.ec2.internal", "metadata.azure.com"})
# ranges an internal approval may cover (RFC 1918, RFC 6598 shared space, IPv6 unique local)
APPROVABLE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                     "100.64.0.0/10", "fc00::/7"))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ip(addr: str):
    try:
        return ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return None


def never_allowed(addr: str) -> bool:
    """True for metadata, loopback, link-local and similar addresses (also inside IPv6 forms)."""
    ip = _ip(addr)
    if ip is None or "%" in addr:
        return True
    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        v4 = embedded_ipv4(ip)
        if v4 is not None:
            candidates.append(v4)
    return any(c.version == n.version and c in n for c in candidates for n in NEVER_ALLOWED)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    kind: str               # "public" | "approved_internal" | "blocked"
    reason: str
    target_id: str | None = None


def _deny(reason: str) -> Decision:
    return Decision(False, "blocked", reason)


def decide(url: str, addresses: list[str] | tuple[str, ...], targets=(), now: datetime | None = None) -> Decision:
    """May a test connect to ``url`` at ``addresses`` (resolved by the caller, who connects only to them)?

    ``targets``: the project's InternalTarget rows (any status; only approved, unexpired ones count).
    """
    now = now or _now()
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return _deny("malformed URL")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return _deny("only http and https are allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        return _deny("URLs with credentials are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return _deny("no host name")
    port = port if port is not None else (443 if scheme == "https" else 80)
    if not addresses:
        return _deny("the host did not resolve")
    if host in METADATA_HOSTNAMES or host.endswith(".metadata.google.internal"):
        return _deny("cloud metadata services are never allowed")
    if any(never_allowed(a) for a in addresses):
        return _deny("metadata, loopback and link-local addresses are never allowed")

    if all(is_public_ip(a) for a in addresses):
        literal = _ip(host.strip("[]"))
        if port not in ALLOWED_PORTS:
            return _deny("non-standard port")
        if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
            return _deny("internal host name")
        if literal is None and "." not in host:
            return _deny("not a fully qualified host name")
        return Decision(True, "public", "public address")

    outside = False
    for t in targets:
        if t.status != "approved" or t.expires_at is None or t.expires_at <= now:
            continue
        if t.hostname != host or port not in (t.ports or []):
            continue
        nets = [ipaddress.ip_network(n) for n in (t.networks or [])]
        if all((ip := _ip(a)) is not None and any(ip.version == n.version and ip in n for n in nets)
               for a in addresses):
            return Decision(True, "approved_internal", "approved internal target", str(t.id))
        outside = True
    if outside:
        return _deny("the host resolved outside its approved networks")
    return _deny("internal address without an approved target")


# ---- approvals --------------------------------------------------------------------------------
class TargetError(ValueError):
    pass


def _uuid(value):
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def validate_request(hostname, networks, ports, reason, days) -> tuple[str, list[str], list[int], str, int]:
    host = str(hostname or "").strip().lower().rstrip(".")
    if not host or len(host) > 253 or any(c in host for c in "/:@*? \\") or "." not in host:
        raise TargetError("Give the exact, fully qualified host name (no wildcards, ports or paths).")
    if _ip(host) is not None:
        raise TargetError("Give the host name, not an IP address.")
    if host in METADATA_HOSTNAMES or host in BLOCKED_HOSTNAMES:
        raise TargetError("This host can never be approved.")
    if not isinstance(networks, list) or not 1 <= len(networks) <= MAX_NETWORKS:
        raise TargetError(f"List 1 to {MAX_NETWORKS} networks (CIDR), for example 10.20.30.0/26.")
    clean_nets = []
    for n in networks:
        try:
            net = ipaddress.ip_network(str(n), strict=True)
        except ValueError:
            raise TargetError(f"{n!r} is not a valid network (use CIDR with the host bits zero).") from None
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise TargetError(f"{net} is too wide: at most a /{MIN_PREFIX[net.version]} per network.")
        if not any(net.version == a.version and net.subnet_of(a) for a in APPROVABLE):
            raise TargetError(f"{net} is not a private network range.")
        if any(net.version == b.version and net.overlaps(b) for b in NEVER_ALLOWED):
            raise TargetError(f"{net} overlaps addresses that are never allowed.")
        clean_nets.append(str(net))
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS or \
            not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports):
        raise TargetError(f"List 1 to {MAX_PORTS} ports (numbers from 1 to 65535).")
    reason = " ".join(str(reason or "").split())
    if len(reason) < 10 or len(reason) > 1000:
        raise TargetError("Explain in 10 to 1000 characters what will be tested and why.")
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_APPROVAL_DAYS:
        raise TargetError(f"Ask for 1 to {MAX_APPROVAL_DAYS} days.")
    return host, sorted(set(clean_nets)), sorted(set(ports)), reason, days


class TargetService:
    def __init__(self, db, audit=None):
        self.db = db
        self.audit = audit

    def _record(self, s, **kw):
        if self.audit is not None:
            self.audit.record(s, **kw)

    def _role(self, s, user_id, project_id):
        return s.scalar(select(ProjectMember.role).where(ProjectMember.project_id == project_id,
                                                         ProjectMember.user_id == user_id))

    def request(self, user_id, project_id, hostname, networks, ports, reason, days) -> InternalTarget:
        pid = _uuid(project_id)
        with self.db.session() as s:
            role = self._role(s, user_id, pid) if pid else None
            if role is None:
                raise LookupError("project not found")
            require(role, "target.request")             # membership and role first: input errors reveal nothing
            host, nets, ports, reason, days = validate_request(hostname, networks, ports, reason, days)
            t = InternalTarget(project_id=pid, hostname=host, networks=nets, ports=ports, reason=reason,
                               requested_by=user_id, requested_days=days, status="pending")
            s.add(t)
            s.flush()
            self._record(s, actor_id=user_id, action="target.request", project_id=pid, target_type="target",
                         target_id=t.id, details={"hostname": host, "networks": nets, "ports": ports,
                                                  "days": days, "reason": reason})
        return t

    def for_project(self, user_id, project_id) -> list[InternalTarget]:
        pid = _uuid(project_id)
        with self.db.session() as s:
            role = self._role(s, user_id, pid) if pid else None
            if role is None:
                raise LookupError("project not found")
            require(role, "project.view")
            return list(s.scalars(select(InternalTarget).where(InternalTarget.project_id == pid)
                                  .order_by(InternalTarget.requested_at.desc())))

    def approved_for(self, project_id) -> list[InternalTarget]:
        """What ``decide()`` needs for one project (used by the egress proxy; no user check)."""
        with self.db.session() as s:
            return list(s.scalars(select(InternalTarget).where(
                InternalTarget.project_id == project_id, InternalTarget.status == "approved",
                InternalTarget.expires_at > _now())))

    def list_all(self, admin, status: str | None = None) -> list[InternalTarget]:
        if not platform_allows(admin, "target.approve"):
            raise Forbidden("Only platform administrators can review internal targets.")
        q = select(InternalTarget).order_by(InternalTarget.requested_at.desc()).limit(500)
        if status:
            q = q.where(InternalTarget.status == status)
        with self.db.session() as s:
            return list(s.scalars(q))

    def decide(self, admin, target_id, approve: bool, note: str = "") -> InternalTarget:
        if not platform_allows(admin, "target.approve"):
            raise Forbidden("Only platform administrators can approve internal targets.")
        tid = _uuid(target_id)
        with self.db.session() as s:
            t = s.scalar(select(InternalTarget).where(InternalTarget.id == tid).with_for_update()) if tid else None
            if t is None:
                raise LookupError("target not found")
            if t.status != "pending":
                raise TargetError(f"This request is already {t.status}.")
            if t.requested_by == admin.id:
                raise Forbidden("Someone other than the requester must decide on an internal target.")
            now = _now()
            t.status, t.decided_by, t.decided_at = ("approved" if approve else "rejected"), admin.id, now
            if approve:
                t.expires_at = now + timedelta(days=t.requested_days)
            self._record(s, actor_id=admin.id, action="target.approve" if approve else "target.reject",
                         project_id=t.project_id, target_type="target", target_id=t.id,
                         details={"hostname": t.hostname, "networks": t.networks, "ports": t.ports,
                                  "expires_at": t.expires_at.isoformat() if t.expires_at else None,
                                  "note": " ".join(str(note or "").split())[:500]})
        log.info("internal target decided", extra={"event": "target_decided", "target_id": str(t.id),
                                                   "approved": approve})
        return t

    def revoke(self, user, target_id) -> InternalTarget:
        """Platform administrators, or an admin of the target's project, may revoke at any time."""
        tid = _uuid(target_id)
        with self.db.session() as s:
            t = s.scalar(select(InternalTarget).where(InternalTarget.id == tid).with_for_update()) if tid else None
            if t is None:
                raise LookupError("target not found")
            if not platform_allows(user, "target.revoke"):
                role = self._role(s, user.id, t.project_id)
                if role is None:
                    raise LookupError("target not found")
                require(role, "target.request")
            if t.status not in ("pending", "approved"):
                raise TargetError(f"This request is already {t.status}.")
            t.status, t.decided_by, t.decided_at = "revoked", user.id, _now()
            self._record(s, actor_id=user.id, action="target.revoke", project_id=t.project_id,
                         target_type="target", target_id=t.id, details={"hostname": t.hostname})
        return t


def target_public(t: InternalTarget, now: datetime | None = None) -> dict:
    now = now or _now()
    active = t.status == "approved" and t.expires_at is not None and t.expires_at > now
    return {"id": str(t.id), "project_id": str(t.project_id), "hostname": t.hostname, "networks": t.networks,
            "ports": t.ports, "reason": t.reason, "status": t.status if t.status != "approved" or active else "expired",
            "requested_days": t.requested_days,
            "requested_by": str(t.requested_by) if t.requested_by else None,
            "requested_at": t.requested_at.isoformat() if t.requested_at else None,
            "decided_by": str(t.decided_by) if t.decided_by else None,
            "decided_at": t.decided_at.isoformat() if t.decided_at else None,
            "expires_at": t.expires_at.isoformat() if t.expires_at else None}
