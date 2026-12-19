"""DNS-pinned HTTP(S) connections, to stop DNS rebinding.

A plain ``requests`` call does its own DNS lookup when it opens a socket.
If we validated the host earlier, a hostile DNS server could answer
"public IP" for the check and "127.0.0.1" for the connection.

To close that gap, the connection classes here:

1. resolve the host name **once**, at the moment a socket is opened,
2. validate **every** returned address (:func:`resolve_public_addresses`),
3. connect only to one of those validated IP literals, and
4. after connecting, check the socket's real peer address again.

TLS still uses the original host name for SNI and certificate verification,
because only the socket's destination address changes, not ``conn.host``.

Pooled keep-alive connections are reused only for the same host, and their
socket is already bound to a validated IP, so reuse is safe.
"""
from __future__ import annotations

import socket
import sys
import threading
from socket import timeout as SocketTimeout

from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NameResolutionError, NewConnectionError
from urllib3.util import connection as _u3conn

from .url_safety import BlockedDestinationError, destination_allowed, resolve_public_addresses

MAX_ADDRESSES_TRIED = 3


def create_connection(address, timeout, source_address=None, socket_options=None):
    """Indirection so tests can observe/override the raw connect step."""
    return _u3conn.create_connection(address, timeout, source_address=source_address,
                                     socket_options=socket_options)


class _PinnedConnectionMixin:
    def _new_conn(self) -> socket.socket:  # type: ignore[override]
        host = self.host  # the real host name (used for SNI / cert checks by urllib3)
        try:
            addresses = resolve_public_addresses(host, self.port)
        except socket.gaierror as e:
            raise NameResolutionError(host, self, e) from e
        # BlockedDestinationError deliberately propagates: it is not an OSError,
        # so neither urllib3 nor requests retries or wraps it.

        last_exc: Exception | None = None
        for ip in addresses[:MAX_ADDRESSES_TRIED]:
            try:
                sock = create_connection((ip, self.port), self.timeout,
                                         source_address=self.source_address,
                                         socket_options=self.socket_options)
            except SocketTimeout as e:
                last_exc = ConnectTimeoutError(self, f"Connection to {host} timed out. (connect timeout={self.timeout})")
                last_exc.__cause__ = e
                continue
            except OSError as e:
                last_exc = NewConnectionError(self, f"Failed to establish a new connection: {e}")
                last_exc.__cause__ = e
                continue

            # Defence in depth: verify where the socket actually ended up.
            try:
                peer_ip = sock.getpeername()[0]
            except OSError:
                peer_ip = ""
            if not destination_allowed(host, peer_ip):
                sock.close()
                raise BlockedDestinationError(
                    "The connection reached a private or internal network address and was closed."
                )
            sys.audit("http.client.connect", self, host, self.port)
            return sock

        assert last_exc is not None
        raise last_exc


class PinnedHTTPConnection(_PinnedConnectionMixin, HTTPConnection):
    pass


class PinnedHTTPSConnection(_PinnedConnectionMixin, HTTPSConnection):
    pass


class PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = PinnedHTTPConnection


class PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = PinnedHTTPSConnection


_SYSTEM_TRUST_CONTEXT = None
_SYSTEM_TRUST_LOCK = threading.Lock()


def system_trust_context():
    """An SSL context that verifies certificates with the operating system's
    trust store (Windows certificate store, macOS keychain, Linux CA bundle) –
    the same store Chrome and curl.exe use – via the ``truststore`` package.
    Returns None when truststore is unavailable (requests then uses certifi)."""
    global _SYSTEM_TRUST_CONTEXT
    with _SYSTEM_TRUST_LOCK:
        if _SYSTEM_TRUST_CONTEXT is None:
            try:
                import ssl

                import truststore
                _SYSTEM_TRUST_CONTEXT = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            except Exception:
                _SYSTEM_TRUST_CONTEXT = False
        return _SYSTEM_TRUST_CONTEXT or None


class PinnedHTTPAdapter(HTTPAdapter):
    """requests adapter whose pools use the DNS-pinned connection classes."""

    def __init__(self, *args, use_system_trust: bool = True, **kwargs):
        self.use_system_trust = use_system_trust
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": PinnedHTTPConnectionPool,
            "https": PinnedHTTPSConnectionPool,
        }

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, verify, cert)
        # Default verification (verify=True) uses the OS trust store when available.
        # An explicit CA bundle (verify="path") or verify=False is left untouched.
        if verify is True and self.use_system_trust and host_params.get("scheme") == "https":
            ctx = system_trust_context()
            if ctx is not None:
                pool_kwargs["ssl_context"] = ctx
        return host_params, pool_kwargs

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)
        if verify is True and self.use_system_trust and system_trust_context() is not None \
                and url.lower().startswith("https"):
            # the OS store is authoritative; do not also force the certifi bundle
            conn.ca_certs = None
            conn.ca_cert_dir = None

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        # A proxy would do its own DNS lookups and defeat pinning.
        raise BlockedDestinationError("Proxies are disabled for scanning requests.")
