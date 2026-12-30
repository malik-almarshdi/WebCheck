"""URL validation and SSRF protection.

Every URL that WebCheck fetches (the start URL, every crawled page, every link,
every image and every redirect hop) passes through :func:`validate_url` first.
A URL is accepted only when:

* the scheme is http or https,
* it carries no embedded credentials,
* the port is a standard web port,
* the host name is not an obviously internal name, and
* **every** IP address the host resolves to is a public, globally routable
  address (no loopback, private, link-local, CGNAT, multicast, reserved or
  unspecified ranges, including IPv4-mapped IPv6 forms of those).
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_URL_LENGTH = 2048
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")

# ---- the shared never-allowed policy (P0 review R-01) -------------------------------------------
# One list, used by this module (HTTP scans) and by webcheck/egress.py (the browser workers' egress
# rule). Nothing reaches these, whatever is configured or approved. Sources: AWS, Google Cloud, Azure,
# Oracle Cloud and Alibaba Cloud instance-metadata documentation.
METADATA_HOSTNAMES = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog", "instance-data",
    "instance-data.ec2.internal", "metadata.azure.com", "metadata.oraclecloud.com",
})
METADATA_SUFFIXES = (".metadata.google.internal",)
NEVER_ALLOWED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",          # unspecified, loopback, link-local (AWS/GCP/Azure/Oracle metadata)
    "100.100.100.200/32",                                   # Alibaba Cloud metadata
    "168.63.129.16/32",                                     # Azure WireServer (host agent, DNS, health): N-08
    "192.0.0.0/24",                                         # IETF protocol assignments (incl. Oracle 192.0.0.192)
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",     # multicast, reserved, broadcast
    "::/128", "::1/128", "fe80::/10", "ff00::/8",            # unspecified, loopback, link-local, multicast
    "fd00:ec2::254/128",                                    # AWS metadata over IPv6
    "fd20:ce::254/128",                                     # Google Cloud metadata over IPv6
))


def is_metadata_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".").strip("[]")
    return host in METADATA_HOSTNAMES or host.endswith(METADATA_SUFFIXES)


BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
} | set(METADATA_HOSTNAMES)
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".intranet", ".lan", ".home.arpa", ".corp") + METADATA_SUFFIXES


class UnsafeURLError(ValueError):
    """Raised when a URL is malformed or points at a forbidden destination."""


@dataclass(frozen=True)
class SafeURL:
    url: str
    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]


def _dev_allowed_hosts() -> set[str]:
    """Hosts explicitly allowed for local development/testing only.

    Set ``WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1`` to let the test-suite scan a local
    fixture site. Never set this in production: config.py refuses it there, and it
    is ignored here whenever ``WEBCHECK_ENV=production`` (defence in depth). Even
    when set, a listed host may only reach **loopback** addresses (P0, F-16): the
    switch can never open private networks or cloud metadata.
    """
    if os.environ.get("WEBCHECK_ENV", "").strip().lower() == "production":
        return set()
    raw = os.environ.get("WEBCHECK_DEV_ALLOW_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _is_loopback(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


# RFC 6052 well-known NAT64 prefix: the IPv4 destination is the last 32 bits.
NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
# RFC 8215 local-use NAT64 prefix: operator-defined, never globally routable.
NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _is_public_ipv4(ip: ipaddress.IPv4Address) -> bool:
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified or not ip.is_global or ip in CGNAT
    )


def embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Return the IPv4 address carried inside a translation/mapping IPv6 address.

    Covers IPv4-mapped (::ffff:a.b.c.d), NAT64 well-known prefix
    (64:ff9b::a.b.c.d) and 6to4 (2002:aabb:ccdd::/48). Returns None otherwise.
    """
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in NAT64_WELL_KNOWN:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour is not None:
        return ip.sixtofour
    return None


def never_allowed(addr: str) -> bool:
    """True for addresses nothing may reach (NEVER_ALLOWED_NETWORKS), also inside IPv4-mapped,
    NAT64 and 6to4 IPv6 forms, and for anything that is not a plain IP address."""
    if not addr or "%" in addr:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True
    candidates = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        v4 = embedded_ipv4(ip)
        if v4 is not None:
            candidates.append(v4)
    return any(c.version == n.version and c in n for c in candidates for n in NEVER_ALLOWED_NETWORKS)


def is_public_ip(ip_str: str) -> bool:
    """True only for globally routable unicast destinations.

    IPv6 addresses that embed an IPv4 address (IPv4-mapped, NAT64 64:ff9b::/96,
    6to4) are judged by the embedded IPv4 address, so a NAT64-synthesised
    address for a public site is allowed while 64:ff9b::7f00:1 (127.0.0.1) or
    64:ff9b::a9fe:a9fe (169.254.169.254) stays blocked.
    """
    if not ip_str or "%" in ip_str:   # zone/scope ids only occur on link-local addresses
        return False
    if never_allowed(ip_str):         # the shared list wins over everything else
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return _is_public_ipv4(ip)

    if ip in NAT64_LOCAL_USE or ip.teredo is not None:
        return False
    v4 = embedded_ipv4(ip)
    if v4 is not None:
        return _is_public_ipv4(v4)
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_site_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified or not ip.is_global
    )


class BlockedDestinationError(UnsafeURLError):
    """The host resolves to (or connected to) an address that may not be contacted."""


def destination_allowed(host: str, ip_str: str) -> bool:
    host = (host or "").lower().rstrip(".").strip("[]")
    if is_public_ip(ip_str):
        return True
    return host in _dev_allowed_hosts() and _is_loopback(ip_str)       # bypass: loopback only (F-16)


def resolve_public_addresses(host: str, port: int) -> list[str]:
    """Resolve ``host`` once and return its addresses, all of which must be allowed.

    This is the single source of truth for DNS-based SSRF checks. The HTTP
    client connects *only* to an address returned from here, so the address
    that was validated is the address that is used (no DNS rebinding window).

    Raises socket.gaierror when the name does not resolve and
    BlockedDestinationError when any address is not public.
    """
    host = (host or "").lower().rstrip(".").strip("[]")
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addresses:
            addresses.append(addr)
    if not addresses:
        raise socket.gaierror(socket.EAI_NONAME, "no addresses")
    for addr in addresses:
        if not destination_allowed(host, addr):
            raise BlockedDestinationError(
                "This host resolves to a private or internal network address and cannot be scanned."
            )
    return addresses


def normalize_input_url(raw: str) -> str:
    """Turn user input into an absolute URL (adds https:// when no scheme)."""
    if raw is None:
        raise UnsafeURLError("Please enter a URL.")
    raw = raw.strip()
    if not raw:
        raise UnsafeURLError("Please enter a URL.")
    if len(raw) > MAX_URL_LENGTH:
        raise UnsafeURLError("URL is too long.")
    if any(c in raw for c in ("\n", "\r", "\t", " ")):
        raise UnsafeURLError("URL must not contain whitespace.")
    if not _SCHEME_RE.match(raw):
        raw = "https://" + raw
    return raw


def validate_url(url: str, resolve: bool = True) -> SafeURL:
    """Validate a URL and return its parsed, resolved form, or raise UnsafeURLError."""
    if not url or len(url) > MAX_URL_LENGTH:
        raise UnsafeURLError("URL is empty or too long.")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UnsafeURLError(f"Malformed URL: {exc}") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError("Only http:// and https:// URLs can be scanned.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeURLError("URLs with embedded credentials are not allowed.")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeURLError("URL has no host name.")
    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise UnsafeURLError("URL has an invalid port.") from exc
    if explicit_port == 0:
        raise UnsafeURLError("URL has an invalid port.")
    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

    dev_hosts = _dev_allowed_hosts()
    dev_allowed = host in dev_hosts

    if not dev_allowed:
        if port not in ALLOWED_PORTS:
            raise UnsafeURLError(f"Port {port} is not allowed. Use a standard web port (80, 443, 8080, 8443).")
        if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
            raise UnsafeURLError("Local and internal host names cannot be scanned.")
        # A literal IP in the URL is checked directly.
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            literal = None
            if "." not in host:
                raise UnsafeURLError("Please enter a fully qualified domain name (e.g. example.com).") from None
        if literal is not None and not is_public_ip(str(literal)):
            raise UnsafeURLError("Private, loopback, link-local and reserved IP addresses cannot be scanned.")

    addresses: tuple[str, ...] = ()
    if resolve:
        if dev_allowed:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except (socket.gaierror, UnicodeError) as exc:
                raise UnsafeURLError(f"Could not resolve host '{host}'.") from exc
            addresses = tuple(dict.fromkeys(i[4][0] for i in infos))
            if not all(destination_allowed(host, a) for a in addresses):
                raise UnsafeURLError("The development bypass only reaches loopback addresses; "
                                     "this host resolves to a private or internal network address.")
        else:
            try:
                addresses = tuple(resolve_public_addresses(host, port))
            except (socket.gaierror, UnicodeError) as exc:
                raise UnsafeURLError(f"Could not resolve host '{host}'.") from exc

    clean = urlunsplit((scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))
    return SafeURL(url=clean, scheme=scheme, host=host, port=port, addresses=addresses)
