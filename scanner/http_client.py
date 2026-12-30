"""A small, defensive HTTP client used by every scanner module.

* Redirects are followed manually so each hop is re-validated against the SSRF
  rules in :mod:`scanner.url_safety`; connections are DNS-pinned
  (:mod:`scanner.pinned_connection`).
* Every request has connect/read timeouts and a hard overall time limit.
* A shared rate limiter spaces out requests to the target site.
* Transient gateway errors (502/503/504, hosting cold starts) are retried a
  limited number of times with short, capped back-off – never for errors that
  are known to be persistent (suspended service, bot-protection challenge).
* Failures are classified precisely: DNS, connection, timeout, TLS, blocked.
* Response bodies are read in a streaming fashion and capped in size.
* Only GET and HEAD are ever sent; forms are never submitted.
"""
from __future__ import annotations

import errno
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests
from urllib3.exceptions import NameResolutionError, NewConnectionError

from .pinned_connection import PinnedHTTPAdapter
from .response_analysis import detect_signal, is_retryable, parse_retry_after
from .url_safety import BlockedDestinationError, UnsafeURLError, validate_url

try:
    from version import __version__ as _VERSION
except ImportError:  # pragma: no cover - scanner used outside the app
    _VERSION = "1.0"

# Honest identification in the conventional "compatible" format used by
# well-behaved crawlers: it is recognisably an automated tool, not a browser.
USER_AGENT = f"Mozilla/5.0 (compatible; WebCheck/{_VERSION}; website quality scanner)"
DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,ar;q=0.8",
    # Accept-Encoding is left to requests/urllib3, which only advertises the
    # encodings it can actually decode (gzip, deflate, + br/zstd if installed).
}
DEFAULT_TIMEOUT = (5, 12)  # (connect, read) seconds
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 3 * 1024 * 1024  # 3 MB per HTML page
MAX_REQUEST_SECONDS = 30          # hard cap on one request incl. slow body downloads
MAX_BACKOFF_INTERVAL = 2.0        # slowest request pace after the site answers 429
MAX_RETRY_WAIT = 5.0              # longest single wait between ordinary retries


class RateLimiter:
    """Thread-safe limiter that enforces a minimum interval between requests."""

    def __init__(self, min_interval: float = 0.2):
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def backoff(self) -> None:
        """Slow down after the server signals overload (HTTP 429/503)."""
        with self._lock:
            self.min_interval = min(MAX_BACKOFF_INTERVAL, max(0.5, self.min_interval * 2))

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            delay = self._next_allowed - now
            self._next_allowed = max(now, self._next_allowed) + self.min_interval
        if delay > 0:
            time.sleep(delay)


@dataclass
class FetchResult:
    requested_url: str
    final_url: str
    status_code: int | None = None
    headers: dict = field(default_factory=dict)
    content_type: str = ""
    body: bytes = b""
    elapsed_ms: float | None = None
    redirects: list = field(default_factory=list)
    error: str | None = None
    # "blocked" | "dns" | "connection" | "timeout" | "ssl" | "too_many_redirects" | "other"
    error_kind: str | None = None
    signal: dict | None = None          # hosting / bot-protection diagnosis, see response_analysis
    attempts: list = field(default_factory=list)  # one entry per attempt when retries happened

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code is not None and self.status_code < 400

    @property
    def is_html(self) -> bool:
        return "html" in (self.content_type or "").lower()

    @property
    def text(self) -> str:
        enc = "utf-8"
        ct = self.content_type or ""
        if "charset=" in ct.lower():
            enc = ct.lower().split("charset=", 1)[1].split(";")[0].strip().strip('"') or "utf-8"
        try:
            return self.body.decode(enc, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def attempt_summary(self) -> dict:
        return {
            "status": self.status_code,
            "error_kind": self.error_kind,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "signal": self.signal["kind"] if self.signal else None,
            "evidence": self.signal["evidence"] if self.signal else None,
        }


def _classify_connection_error(exc: Exception) -> tuple[str, str]:
    """Turn a requests ConnectionError into (error_kind, human message)."""
    reason = exc.args[0] if exc.args else None
    reason = getattr(reason, "reason", reason)  # MaxRetryError -> underlying error
    if isinstance(reason, NameResolutionError):
        return "dns", "DNS resolution failed: the domain name could not be resolved."
    if isinstance(reason, NewConnectionError):
        cause = reason.__cause__
        code = getattr(cause, "errno", None)
        if code in (errno.ECONNREFUSED, 10061):
            return "connection", "Connection refused: nothing is accepting connections on that address and port."
        if code in (errno.ENETUNREACH, errno.EHOSTUNREACH, 10051, 10065):
            return "connection", "Network unreachable: no route to the server."
        return "connection", "Could not connect to the server."
    text = str(exc).lower()
    if "remotedisconnected" in text or "connection aborted" in text or "reset" in text:
        return "connection", "The server closed the connection unexpectedly."
    return "connection", "Could not connect to the server."


class SafeHttpClient:
    def __init__(self, rate_limiter: RateLimiter | None = None, timeout=DEFAULT_TIMEOUT,
                 max_redirects: int = MAX_REDIRECTS, max_body_bytes: int = MAX_BODY_BYTES,
                 use_system_trust: bool = True):
        self.rate_limiter = rate_limiter or RateLimiter()
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.max_body_bytes = max_body_bytes
        self.use_system_trust = use_system_trust
        self._local = threading.local()
        self.request_count = 0
        self.retry_count = 0
        self._count_lock = threading.Lock()
        # Every session created by any thread is tracked so close() can release
        # all pooled connections deterministically (audit finding W9). The
        # generation number makes threads open a fresh session after close().
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()
        self._generation = 0

    def _session(self) -> requests.Session:
        sess = getattr(self._local, "session", None)
        if sess is None or getattr(self._local, "generation", None) != self._generation:
            sess = requests.Session()
            # Connect directly: ignore HTTP(S)_PROXY, .netrc etc. A proxy would
            # resolve DNS itself and bypass destination-IP pinning.
            sess.trust_env = False
            sess.proxies = {}
            adapter = PinnedHTTPAdapter(max_retries=0, use_system_trust=self.use_system_trust)
            sess.mount("http://", adapter)
            sess.mount("https://", adapter)
            sess.headers.update(DEFAULT_HEADERS)
            with self._sessions_lock:
                self._sessions.append(sess)
                self._local.session = sess
                self._local.generation = self._generation
        return sess

    def close(self) -> None:
        """Close every HTTP session (and its pooled sockets) this client opened.

        Safe to call more than once; the client can still be used afterwards
        and will simply open new sessions.
        """
        with self._sessions_lock:
            sessions, self._sessions = self._sessions, []
            self._generation += 1
        for sess in sessions:
            try:
                sess.close()
            except Exception:  # closing must never break a scan's result
                pass

    def __enter__(self) -> "SafeHttpClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ single attempt
    def _fetch_once(self, url: str, method: str, read_body: bool, timeout, extra_headers: dict | None,
                    data: bytes | None = None, follow: bool = True) -> FetchResult:
        result = FetchResult(requested_url=url, final_url=url)
        current = url
        started = time.perf_counter()
        for hop in range(self.max_redirects + 1):
            try:
                # Syntax, scheme, port, host-name and literal-IP checks for every hop.
                # DNS-based checks happen at connect time in the pinned adapter, on
                # the exact addresses the socket uses.
                safe = validate_url(current, resolve=False)
            except UnsafeURLError as exc:
                result.error = str(exc) if hop == 0 else f"Redirect to a blocked destination was refused: {exc}"
                result.error_kind = "blocked"
                result.final_url = current
                return result

            self.rate_limiter.wait()
            with self._count_lock:
                self.request_count += 1
            try:
                resp = self._session().request(
                    method, safe.url, timeout=timeout, allow_redirects=False, stream=True,
                    headers=extra_headers, data=data,
                )
            except BlockedDestinationError as exc:
                result.error = str(exc) if hop == 0 else f"Redirect to a blocked destination was refused: {exc}"
                result.error_kind = "blocked"
                result.final_url = current
                return result
            except requests.exceptions.ConnectTimeout:
                result.error, result.error_kind = "Connection timed out: the server did not answer.", "timeout"
                result.final_url = current
                return result
            except requests.exceptions.Timeout:
                result.error, result.error_kind = "The server accepted the connection but did not respond in time.", "timeout"
                result.final_url = current
                return result
            except requests.exceptions.SSLError:
                result.error = ("TLS/SSL error: the secure connection could not be established "
                                "(certificate not trusted, expired, or for a different host name).")
                result.error_kind = "ssl"
                result.final_url = current
                return result
            except requests.exceptions.ConnectionError as exc:
                result.error_kind, result.error = _classify_connection_error(exc)
                result.final_url = current
                return result
            except requests.exceptions.RequestException as exc:
                result.error, result.error_kind = f"Request failed: {exc.__class__.__name__}", "other"
                result.final_url = current
                return result

            try:
                if follow and resp.is_redirect and resp.headers.get("Location"):
                    nxt = urljoin(safe.url, resp.headers["Location"])
                    result.redirects.append({"from": safe.url, "to": nxt, "status": resp.status_code})
                    current = nxt
                    continue

                result.final_url = safe.url
                result.status_code = resp.status_code
                if resp.status_code == 429:
                    self.rate_limiter.backoff()
                result.headers = {k: v for k, v in resp.headers.items()}
                result.content_type = resp.headers.get("Content-Type", "")
                if method != "HEAD" and (read_body or resp.status_code in (403, 429, 503)):
                    # error bodies are read (capped) so challenge pages can be recognised
                    limit = self.max_body_bytes if read_body else 65536
                    chunks, total = [], 0
                    for chunk in resp.iter_content(chunk_size=65536):
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= limit:
                            break
                        if time.perf_counter() - started > MAX_REQUEST_SECONDS:
                            result.error = f"The response took longer than {MAX_REQUEST_SECONDS} seconds to download."
                            result.error_kind = "timeout"
                            break
                    result.body = b"".join(chunks)[:limit]
                result.signal = detect_signal(resp.status_code, result.headers, result.body)
                result.elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
                return result
            except requests.exceptions.RequestException as exc:
                result.error, result.error_kind = f"Error while reading response: {exc.__class__.__name__}", "other"
                return result
            finally:
                resp.close()

        result.error = f"Too many redirects (more than {self.max_redirects})."
        result.error_kind = "too_many_redirects"
        result.final_url = current
        return result

    # ------------------------------------------------------------------ public API
    def fetch(self, url: str, method: str = "GET", read_body: bool = True, retries: int = 0,
              backoff: float = 1.0, stop=None, timeout=None, extra_headers: dict | None = None) -> FetchResult:
        """Fetch ``url`` safely, following and re-validating redirects.

        ``retries`` extra attempts are made only for transient gateway errors
        (502/503/504, hosting cold starts) and abrupt connection drops. The wait
        doubles each time (``backoff``, 2x, 4x…), honours a numeric Retry-After
        and is capped at MAX_RETRY_WAIT seconds. ``stop`` (anything with
        ``is_set()``) aborts waiting early.
        """
        method = method.upper()
        if method not in ("GET", "HEAD"):
            raise ValueError("WebCheck only sends GET and HEAD requests.")
        timeout = timeout or self.timeout

        attempts = []
        for attempt in range(retries + 1):
            res = self._fetch_once(url, method, read_body, timeout, extra_headers)
            attempts.append(res.attempt_summary())
            transient = (res.error is None and is_retryable(res.status_code, res.signal)) or (
                res.error_kind == "connection" and "closed the connection" in (res.error or ""))
            if not transient or attempt == retries:
                break
            wait = parse_retry_after(res.headers.get("Retry-After"), MAX_RETRY_WAIT)
            if wait is None:
                wait = min(MAX_RETRY_WAIT, backoff * (2 ** attempt))
            with self._count_lock:
                self.retry_count += 1
            if _sleep_unless_stopped(wait, stop):
                break
        if len(attempts) > 1:
            res.attempts = attempts
        return res

    SAFE_METHODS = ("GET", "HEAD", "OPTIONS")

    def api_request(self, url: str, method: str = "GET", body: bytes | None = None,
                    extra_headers: dict | None = None, allow_unsafe: bool = False, timeout=None) -> FetchResult:
        """One API request under the same SSRF rules (every hop validated, pinned connections).

        Only GET, HEAD and OPTIONS unless ``allow_unsafe`` (an explicit, audited authorisation on the
        website's test profile): state-changing requests are never sent by default. Redirects are never
        followed (review P5R-02: following one re-sent the credential headers to another origin); a 3xx is
        returned as the answer."""
        method = method.upper()
        if method not in self.SAFE_METHODS and not allow_unsafe:
            raise ValueError(f"{method} requests change data and need explicit authorisation.")
        return self._fetch_once(url, method, True, timeout or self.timeout, extra_headers, data=body,
                                follow=False)

    def check(self, url: str, stop=None) -> FetchResult:
        """Lightweight existence check (links, images).

        Sends HEAD first. Because some servers mishandle HEAD, any error status
        (or a non-network failure) is confirmed with a GET before being reported,
        which avoids false "broken" results. One retry is allowed for transient
        gateway errors.
        """
        res = self.fetch(url, method="HEAD", read_body=False)
        if res.error_kind == "blocked" or res.status_code == 429 or (res.signal and not res.signal["transient"]):
            return res
        if (res.error is None and res.status_code is not None and res.status_code >= 400) or res.error_kind == "other":
            res = self.fetch(url, method="GET", read_body=False, retries=1, backoff=1.0, stop=stop)
        return res


def _sleep_unless_stopped(seconds: float, stop) -> bool:
    """Sleep in small steps; return True if ``stop`` was set meanwhile."""
    end = time.monotonic() + seconds
    while True:
        if stop is not None and stop.is_set():
            return True
        remaining = end - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.25, remaining))
