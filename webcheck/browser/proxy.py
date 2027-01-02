"""The browser's egress proxy: default deny, every connection checked, DNS pinned (Phase 3).

Speaks HTTP/1.1 forward-proxy on a Unix socket: ``CONNECT host:port`` (HTTPS and anything else; TLS is
passed through, never intercepted) and absolute-form plain HTTP requests (``GET http://host/path``,
forwarded with ``Connection: close``). For each:

1. the host is normalised; credentials, odd schemes and malformed targets are refused;
2. it is resolved **once** by the proxy (``resolver``); every address is checked;
3. ``EgressPolicy.decide``: in scope or (if allowed) public third party, then ``webcheck.egress.decide``
   (public, or an approved internal target for an in-scope host), with ``WEBCHECK_DEV_ALLOW_HOSTS``
   having no effect; a test-only loopback allowance exists only when explicitly configured, never in
   production, and only for listed ports;
4. the proxy connects only to an address it checked, so a rebinding DNS answer cannot change the
   destination after the check (a new connection is a new check).

Limits per run: connections at once, requests in total, bytes in total, idle time per connection.
Every decision is logged (host, port, allowed, reason, bytes; never paths or query strings of HTTPS,
which the proxy does not see).
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import os
import socket
import threading
import time
from dataclasses import dataclass, field

from scanner.url_safety import is_metadata_host
from webcheck import egress

log = logging.getLogger("webcheck.browser.proxy")

MAX_HEADER_BYTES = 64 * 1024
MAX_REQUEST_BODY = 10 * 1024 * 1024        # per plain-HTTP request (review P3-13: streamed, never buffered whole)
_HOST_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-.")


@dataclass
class Limits:
    max_connections: int = 32                    # at once
    max_requests: int = 2000                     # per run
    max_bytes: int = 200 * 1024 * 1024           # per run, both directions
    idle_seconds: float = 30.0                   # per connection


@dataclass
class EgressPolicy:
    """Where one browser run may connect.

    ``scope``: host names the run is authorised to test (exact, or ``*.example.com`` for subdomains).
    ``third_party``: ``"public"`` lets out-of-scope hosts load if they are public (CDNs, fonts), under the
    same public-only rules; ``"block"`` refuses everything outside the scope.
    ``targets``: the project's internal-target approvals (only approved, unexpired ones count, and only for
    in-scope hosts). ``dev_loopback``: tests only (host -> ports on loopback); refused in production.
    """
    scope: tuple[str, ...]
    third_party: str = "public"
    targets: tuple = ()
    dev_loopback: dict = field(default_factory=dict)
    production: bool = True

    def __post_init__(self):
        if self.third_party not in ("public", "block"):
            raise ValueError("third_party must be 'public' or 'block'")
        if self.dev_loopback and self.production:
            raise ValueError("the test-only loopback allowance is refused in production")
        self.scope = tuple(h.strip().lower().rstrip(".") for h in self.scope if h and h.strip())

    def in_scope(self, host: str) -> bool:
        for s in self.scope:
            if s.startswith("*."):
                if host.endswith(s[1:]) and host != s[2:]:
                    return True
            elif host == s:
                return True
        return False

    def refuse_before_resolving(self, host: str) -> egress.Decision | None:
        """Review SR-03: with third parties blocked, a host outside the scope is refused by its name, before any
        DNS lookup. Resolving it first would already send the name (which a page can build from a secret, as in
        ``<hex of the password>.attacker.example``) to the attacker's name server."""
        h = host.lower().rstrip(".")
        if not self.production and h in self.dev_loopback:
            return None                          # test fixtures: decided after resolving, as before
        if self.third_party == "block" and not self.in_scope(h):
            return egress.Decision(False, "blocked", "outside the authorised scope")
        return None

    def decide(self, host: str, port: int, addresses: list[str]) -> egress.Decision:
        if not addresses:
            return egress.Decision(False, "blocked", "the host did not resolve")
        ports = self.dev_loopback.get(host)
        if ports is not None and not self.production:
            if port in ports and all(_is_loopback(a) for a in addresses):
                return egress.Decision(True, "dev_loopback", "test fixture on loopback")
        in_scope = self.in_scope(host)
        if not in_scope and self.third_party == "block":
            return egress.Decision(False, "blocked", "outside the authorised scope")
        scheme = "https" if port in (443, 8443) else "http"
        literal = f"[{host}]" if ":" in host else host
        return egress.decide(f"{scheme}://{literal}:{port}/", addresses, self.targets if in_scope else ())


def _is_loopback(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def normalise_host(raw: str) -> str | None:
    """A host name or IP literal, lower case, or None if it is not one."""
    host = (raw or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError:
            return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not host or len(host) > 253 or not set(host) <= _HOST_CHARS or ".." in host:
        return None
    if any(not 1 <= len(label) <= 63 or label.startswith("-") or label.endswith("-") for label in host.split(".")):
        return None
    return host


def split_authority(authority: str) -> tuple[str | None, int | None]:
    authority = authority.strip()
    if "@" in authority:
        return None, None
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None, None
        host, rest = authority[: end + 1], authority[end + 1:]
        port_s = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port_s = authority.rpartition(":") if authority.count(":") == 1 else (authority, "", "")
    try:
        port = int(port_s) if port_s else None
    except ValueError:
        return None, None
    if port is not None and not 1 <= port <= 65535:
        return None, None
    return normalise_host(host), port


async def default_resolver(host: str, port: int) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    out: list[str] = []
    for info in infos:
        a = info[4][0]
        if a not in out:
            out.append(a)
    return out


class EgressProxy:
    """One proxy per browser run. ``start()`` listens on ``socket_path``; ``stop()`` closes everything."""

    def __init__(self, socket_path: str, policy: EgressPolicy, limits: Limits | None = None, resolver=None,
                 socket_owner: tuple[int, int] | None = None, signin_lock: tuple[str, int] | None = None,
                 unlock_token: str | None = None):
        """``signin_lock`` (review SR-12/SR-13): while a form-login password is in the browser, only this
        (host, port), the target's, may be reached, whatever channel the page uses (beacons, keep-alive requests on
        page close, a worker's WebSocket...), refused before any DNS lookup. The child lifts it with
        ``unlock_token``, which it alone knows (from its job file, which page content cannot read), once its own
        guard is lifted; if it never does, the run stays on the target (fails closed)."""
        if signin_lock is not None and (not unlock_token or len(unlock_token) < 32):
            raise ValueError("a sign-in lock needs an unlock token of at least 32 characters")
        self.socket_path, self.policy = socket_path, policy
        self._signin = (signin_lock[0].lower().rstrip("."), int(signin_lock[1])) if signin_lock else None
        self._unlock_token = unlock_token
        self.limits = limits or Limits()
        self.resolver = resolver or default_resolver
        self.socket_owner = socket_owner
        self.events: list[dict] = []
        self.requests = self.bytes = self.active = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._server = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._lock = threading.Lock()

    # -- lifecycle ---------------------------------------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="egress-proxy", daemon=True)
        self._thread.start()
        if not self._ready.wait(10):
            raise RuntimeError("egress proxy did not start")
        if self._error:
            raise RuntimeError(f"egress proxy failed to start: {self._error}")

    def _run(self) -> None:
        loop = self._loop = asyncio.new_event_loop()
        try:
            self._server = loop.run_until_complete(asyncio.start_unix_server(self._handle, path=self.socket_path))
            os.chmod(self.socket_path, 0o660)
            if self.socket_owner is not None:
                os.chown(self.socket_path, *self.socket_owner, follow_symlinks=False)
        except BaseException as exc:                      # noqa: BLE001 - reported to start()
            self._error = exc
            self._ready.set()
            return
        self._ready.set()
        loop.run_forever()
        loop.run_until_complete(loop.shutdown_asyncgens())
        loop.close()

    def stop(self) -> None:
        loop = self._loop
        if loop is None:
            return

        async def _close():
            if self._server is not None:
                self._server.close()
            for task in [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]:
                task.cancel()
        try:
            asyncio.run_coroutine_threadsafe(_close(), loop).result(10)
        except Exception:                                  # noqa: BLE001 - best effort
            pass
        loop.call_soon_threadsafe(loop.stop)
        if self._thread:
            self._thread.join(10)
        try:
            os.unlink(self.socket_path)
        except FileNotFoundError:
            pass

    # -- bookkeeping -------------------------------------------------------------------------------------
    def _event(self, **kw) -> dict:
        kw.setdefault("at", round(time.time(), 3))
        with self._lock:
            self.events.append(kw)
        if not kw.get("allowed"):
            log.info("browser egress refused", extra={"event": "egress_refused", "host": kw.get("host"),
                                                      "port": kw.get("port"), "reason": kw.get("reason")})
        return kw

    def summary(self) -> dict:
        with self._lock:
            allowed = sum(1 for e in self.events if e.get("allowed"))
            return {"requests": self.requests, "allowed": allowed, "refused": len(self.events) - allowed,
                    "bytes": self.bytes, "events": list(self.events)}

    # -- protocol ----------------------------------------------------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream_writer = None
        try:
            with self._lock:                             # every accepted connection counts while handled (P3-06)
                self.active += 1
                over_connections = self.active > self.limits.max_connections
                over_requests = not over_connections and self.requests >= self.limits.max_requests
                if not (over_connections or over_requests):
                    self.requests += 1
            if over_connections:                         # close at once: no file descriptor held for a refusal
                self._event(host=None, port=None, allowed=False, reason="too many connections at once")
                return
            if over_requests:
                self._event(host=None, port=None, allowed=False, reason="request limit for this run reached")
                try:                                     # read the request first, so the client gets the 429
                    await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
                except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                    pass
                await self._reply(writer, 429, "request limit for this run reached")
                return
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.limits.idle_seconds)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                await self._reply(writer, 400, "malformed request")
                return
            if len(head) > MAX_HEADER_BYTES:
                await self._reply(writer, 431, "request headers too large")
                return
            text = head.decode("latin-1")
            bare = text.replace("\r\n", "")
            if any(c in bare for c in "\r\n") or any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in bare):
                await self._reply(writer, 400, "control characters in the request head")  # review P3-15/P3-20
                return
            lines = text.split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                await self._reply(writer, 400, "malformed request line")
                return
            method, target, version = parts
            if method == "WEBCHECK-UNLOCK":               # the child lifts the sign-in lock (review SR-12)
                token = ""
                for line in lines[1:]:
                    name, _, value = line.partition(":")
                    if name.strip().lower() == "x-webcheck-token":
                        token = value.strip()
                ok = bool(self._unlock_token) and hmac.compare_digest(token.encode(), self._unlock_token.encode())
                if ok:
                    self._signin = None
                self._event(host=None, port=None, method="WEBCHECK-UNLOCK", allowed=ok,
                            reason="sign-in lock lifted" if ok else "sign-in unlock refused: wrong token")
                await self._reply(writer, 200 if ok else 403, "unlocked" if ok else "refused")
                return
            if method == "CONNECT":
                host, port = split_authority(target)
                if host is None or port is None:
                    self._event(host=target[:100], port=None, allowed=False, reason="malformed CONNECT target")
                    await self._reply(writer, 400, "malformed CONNECT target")
                    return
                upstream = await self._open(host, port, "CONNECT")
                if upstream is None:
                    await self._reply(writer, 403, "destination not allowed")
                    return
                up_reader, upstream_writer = upstream
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
                await self._pipe(reader, writer, up_reader, upstream_writer)
                return
            # plain HTTP: absolute form only
            if not target.lower().startswith("http://"):
                self._event(host=None, port=None, allowed=False, reason="only absolute http:// requests or CONNECT")
                await self._reply(writer, 400, "send absolute-form http:// requests or CONNECT")
                return
            rest = target[7:]
            authority, slash, path = rest.partition("/")
            authority = authority.split("?", 1)[0].split("#", 1)[0]
            host, port = split_authority(authority)
            if host is None:
                self._event(host=authority[:100], port=None, allowed=False, reason="malformed URL")
                await self._reply(writer, 400, "malformed URL")
                return
            port = port or 80
            headers, length, seen_length = [], 0, False
            for line in lines[1:]:
                if not line:
                    continue
                name, _, value = line.partition(":")
                name = name.strip().lower()
                if name == "transfer-encoding":          # one framed request only (review P3-05)
                    await self._reply(writer, 411, "send a Content-Length instead of chunked request bodies")
                    return
                if name == "content-length":
                    if seen_length:                              # duplicates could frame a second request (P3-15)
                        await self._reply(writer, 400, "more than one Content-Length")
                        return
                    seen_length = True
                    v = value.strip()
                    length = int(v) if v.isascii() and v.isdigit() else -1         # "²" is a digit, not ASCII
                    if not 0 <= length <= MAX_REQUEST_BODY:
                        await self._reply(writer, 413 if length > 0 else 400, "invalid or too large Content-Length")
                        return
                if name.startswith("proxy-") or name in ("connection", "keep-alive", "upgrade"):
                    continue
                headers.append(line)
            upstream = await self._open(host, port, method)      # only once the request head is valid
            if upstream is None:
                await self._reply(writer, 403, "destination not allowed")
                return
            up_reader, upstream_writer = upstream
            request = f"{method} /{path} {version}\r\n" + "\r\n".join(headers) + "\r\nConnection: close\r\n\r\n"
            upstream_writer.write(request.encode("latin-1"))
            remaining = length
            while remaining:                                     # streamed in bounded chunks, charged as read
                chunk = await asyncio.wait_for(reader.read(min(65536, remaining)), self.limits.idle_seconds)
                if not chunk:
                    return
                remaining -= len(chunk)
                with self._lock:
                    self.bytes += len(chunk)
                    over = self.bytes > self.limits.max_bytes
                if over:
                    self._event(host=None, port=None, allowed=False, reason="byte limit for this run reached")
                    return
                upstream_writer.write(chunk)
                await upstream_writer.drain()
            await upstream_writer.drain()
            # nothing more is read from the client: a pipelined second request is never forwarded (P3-05)
            await self._pipe(None, writer, up_reader, upstream_writer)
        except (ConnectionError, asyncio.CancelledError, asyncio.IncompleteReadError, asyncio.TimeoutError,
                asyncio.LimitOverrunError):
            pass
        finally:
            with self._lock:
                self.active = max(0, self.active - 1)
            for w in (upstream_writer, writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:                      # noqa: BLE001
                        pass

    async def _open(self, host: str, port: int, method: str):
        if is_metadata_host(host):
            self._event(host=host, port=port, method=method, allowed=False,
                        reason="cloud metadata services are never allowed")
            return None
        lock = self._signin
        if lock is not None and (host.lower().rstrip("."), int(port)) != lock:     # review SR-12/SR-13
            self._event(host=host, port=port, method=method, allowed=False, kind="signin_lock",
                        reason="a sign-in is in progress: only the target origin may be reached")
            return None
        early = getattr(self.policy, "refuse_before_resolving", lambda h: None)(host)
        if early is not None:                              # SR-03: no DNS lookup for a refused name
            self._event(host=host, port=port, method=method, allowed=False, kind=early.kind, reason=early.reason)
            return None
        try:
            addresses = await asyncio.wait_for(self.resolver(host, port), 10)
        except Exception:                                  # noqa: BLE001 - unresolvable = refused
            addresses = []
        decision = self.policy.decide(host, port, list(addresses))
        self._event(host=host, port=port, method=method, allowed=decision.allowed, kind=decision.kind,
                    reason=decision.reason, addresses=list(addresses)[:8])
        if not decision.allowed:
            return None
        for addr in addresses:                             # only the addresses that were checked
            try:
                return await asyncio.wait_for(asyncio.open_connection(addr, port), 10)
            except (OSError, asyncio.TimeoutError):
                continue
        self._event(host=host, port=port, method=method, allowed=False, reason="could not connect")
        return None

    async def _pipe(self, c_reader, c_writer, u_reader, u_writer) -> None:
        async def copy(src, dst):
            try:
                while True:
                    chunk = await asyncio.wait_for(src.read(65536), self.limits.idle_seconds)
                    if not chunk:
                        break
                    with self._lock:
                        self.bytes += len(chunk)
                        over = self.bytes > self.limits.max_bytes
                    if over:
                        self._event(host=None, port=None, allowed=False, reason="byte limit for this run reached")
                        break
                    dst.write(chunk)
                    await dst.drain()
            except (ConnectionError, asyncio.TimeoutError, asyncio.CancelledError):
                pass
            finally:
                try:
                    dst.close()
                except Exception:                          # noqa: BLE001
                    pass
        if c_reader is None:                             # one plain-HTTP request: only the response flows back
            await copy(u_reader, c_writer)
            return
        await asyncio.gather(copy(c_reader, u_writer), copy(u_reader, c_writer))

    @staticmethod
    async def _reply(writer, status: int, reason: str) -> None:
        body = f"WebCheck egress proxy: {reason}\n".encode()
        writer.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                     f"X-WebCheck-Egress: refused\r\nConnection: close\r\n\r\n".encode() + body)
        try:
            await writer.drain()
        except ConnectionError:
            pass
