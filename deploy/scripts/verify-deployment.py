"""Verify a deployed WebCheck from outside, after every deployment (docs/DEPLOYMENT.md, "Verifying a deployment").

Provider-neutral: it needs only the public URL, the CA that signs the certificate (the system store by default),
and, for the detailed checks, the monitoring token. It changes nothing on the target. Standard library only.

Checks, each reported PASS or FAIL:
  * HTTPS: the certificate validates for the host name, TLS 1.2 or later is negotiated, and the certificate is
    valid for at least --min-cert-days more days;
  * plain HTTP redirects to HTTPS (skipped with --no-http);
  * GET /healthz answers 200 {"ok": true} within --wait seconds (the readiness of the new release);
  * the sign-in page answers 200 with WebCheck's security headers: exactly one HSTS header with a max-age of at
    least a year, a Content-Security-Policy, nosniff, X-Frame-Options DENY, a Referrer-Policy; no version in Server;
  * /metrics and /healthz/details are refused from the public side (nginx hides them: 404; the app alone: 401);
  * with --monitoring-token-file and --details-url: /healthz/details reports the database ok, the expected version
    (--expect-version), at least --min-workers live scan worker threads, and no warning. The proxy hides this
    endpoint from the public side, so --details-url is the web tier's INTERNAL address, as Prometheus reaches it:
    in Kubernetes through `kubectl port-forward svc/webcheck-web 18000:8000` (http://127.0.0.1:18000), on a host
    http://127.0.0.1:8000. Its answer is read over that connection only.

Usage:
  python3 deploy/scripts/verify-deployment.py https://webcheck.example.com \\
      [--ca-file CA.pem] [--monitoring-token-file FILE --details-url http://127.0.0.1:18000] \\
      [--expect-version 2.0.0] [--min-workers 1] \\
      [--wait 180] [--min-cert-days 14] [--no-http] [--report report.json]
Exit 0 = every check passed; 1 = a check failed; 2 = bad arguments.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import socket
import ssl
import sys
import time
import urllib.parse

RESULTS: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({"check": name, "ok": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""), flush=True)
    return bool(ok)


class Target:
    def __init__(self, url: str, cafile: str | None, timeout: float = 10.0):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment:
            raise SystemExit("verify-deployment: give the base https:// URL, e.g. https://webcheck.example.com")
        self.host, self.port, self.timeout = u.hostname, u.port or 443, timeout
        self.ctx = ssl.create_default_context(cafile=cafile)   # hostname checking and CERT_REQUIRED by default
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(self, path: str, headers: dict | None = None) -> tuple[int, http.client.HTTPMessage, bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
        try:
            conn.request("GET", path, headers={"User-Agent": "webcheck-verify-deployment", **(headers or {})})
            r = conn.getresponse()
            return r.status, r.headers, r.read(1 << 20)
        finally:
            conn.close()

    def tls(self) -> tuple[str, dict]:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as raw:
            with self.ctx.wrap_socket(raw, server_hostname=self.host) as s:
                return s.version() or "", s.getpeercert()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url")
    ap.add_argument("--ca-file")
    ap.add_argument("--monitoring-token-file")
    ap.add_argument("--details-url", help="the web tier's internal base URL for /healthz/details")
    ap.add_argument("--expect-version")
    ap.add_argument("--min-workers", type=int, default=1)
    ap.add_argument("--wait", type=float, default=180.0, help="seconds to wait for /healthz (default 180)")
    ap.add_argument("--min-cert-days", type=int, default=14)
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--no-http", action="store_true", help="skip the plain-HTTP redirect check")
    ap.add_argument("--report")
    a = ap.parse_args(argv)
    if bool(a.monitoring_token_file) != bool(a.details_url):
        ap.error("--monitoring-token-file and --details-url go together")
    t = Target(a.url, a.ca_file)

    # 1. readiness: the new release answers
    deadline, last, ready = time.monotonic() + a.wait, "", False
    while True:
        try:
            st, _, body = t.request("/healthz")
            last = f"HTTP {st} {body[:80]!r}"
            ready = st == 200 and json.loads(body).get("ok") is True
            if ready:
                break
        except (OSError, ssl.SSLError, ValueError, AttributeError, http.client.HTTPException) as e:
            last, ready = f"{type(e).__name__}: {e}", False
        if time.monotonic() >= deadline:
            break
        time.sleep(3)
    if not check("/healthz answers 200 ok", ready, last):
        return finish(a)

    # 2. TLS
    try:
        version, cert = t.tls()
        check("TLS 1.2 or later negotiated, certificate valid for the host name", version in ("TLSv1.2", "TLSv1.3"), version)
        left = (dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
                - dt.datetime.now(dt.timezone.utc)).days
        check(f"certificate valid for at least {a.min_cert_days} more days", left >= a.min_cert_days, f"{left} days")
    except (OSError, ssl.SSLError) as e:
        check("TLS handshake", False, f"{type(e).__name__}: {e}")

    # 3. plain HTTP redirects to HTTPS
    if not a.no_http:
        try:
            c = http.client.HTTPConnection(t.host, a.http_port, timeout=t.timeout)
            c.request("GET", "/login", headers={"User-Agent": "webcheck-verify-deployment"})
            r = c.getresponse()
            loc = r.getheader("Location", "")
            c.close()
            check("plain HTTP redirects to HTTPS", r.status in (301, 308) and loc.startswith(f"https://{t.host}"),
                  f"HTTP {r.status} -> {loc}")
        except OSError as e:
            check("plain HTTP redirects to HTTPS", False, f"{type(e).__name__}: {e}")

    # 4. the sign-in page and its headers
    try:
        st, h, body = t.request("/login")
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        check("sign-in page answers 200", False, f"{type(e).__name__}: {e}")
        return finish(a)
    check("sign-in page answers 200", st == 200, f"HTTP {st}")
    hsts = h.get_all("Strict-Transport-Security") or []
    age = 0
    if len(hsts) == 1:
        for part in hsts[0].split(";"):
            k, _, v = part.strip().partition("=")
            if k.lower() == "max-age" and v.isdigit():
                age = int(v)
    check("exactly one HSTS header, max-age of at least a year", len(hsts) == 1 and age >= 31536000, "; ".join(hsts))
    check("Content-Security-Policy set", bool(h.get("Content-Security-Policy")))
    check("X-Content-Type-Options nosniff", (h.get("X-Content-Type-Options") or "").lower() == "nosniff")
    check("X-Frame-Options DENY", (h.get("X-Frame-Options") or "").upper() == "DENY")
    check("Referrer-Policy set", bool(h.get("Referrer-Policy")))
    server = h.get("Server") or ""
    check("no version in the Server header", not any(ch.isdigit() for ch in server), server or "(none)")

    # 5. monitoring endpoints are not public
    for path in ("/metrics", "/healthz/details"):
        try:
            st, _, _ = t.request(path)
            check(f"{path} refused without the token", st in (401, 403, 404), f"HTTP {st}")
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            check(f"{path} refused without the token", False, f"{type(e).__name__}: {e}")

    # 6. details, with the monitoring token, from the internal address
    if a.monitoring_token_file:
        token = open(a.monitoring_token_file, encoding="utf-8").read().strip()
        st, d, detail = details(a.details_url, token)
        got = st == 200 and isinstance(d, dict)
        check("/healthz/details with the token: database ok", got and d.get("database") == "ok", detail)
        if not got:
            d = {}
        if a.expect_version:
            check("running the expected version", got and d.get("version") == a.expect_version,
                  f"{d.get('version')!r}, expected {a.expect_version!r}")
        workers = d.get("workers")                 # live worker threads (webcheck.worker.live_workers)
        n = workers if isinstance(workers, int) and not isinstance(workers, bool) else 0
        check(f"at least {a.min_workers} live scan worker thread(s)", got and n >= a.min_workers, f"{n}")
        check("no warning from the service", got and "warning" not in d, d.get("warning", "") if got else detail)
    return finish(a)


def details(base: str, token: str):
    """GET <base>/healthz/details with the bearer token: (status, parsed body or None, a short description)."""
    u = urllib.parse.urlsplit(base)
    if u.scheme not in ("http", "https") or not u.hostname or u.path not in ("", "/"):
        raise SystemExit("verify-deployment: --details-url is a base URL such as http://127.0.0.1:18000")
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = cls(u.hostname, u.port or (443 if u.scheme == "https" else 80), timeout=10)
    try:
        conn.request("GET", "/healthz/details", headers={"Authorization": f"Bearer {token}",
                                                         "User-Agent": "webcheck-verify-deployment"})
        r = conn.getresponse()
        body = r.read(1 << 20)
    except OSError as e:
        return 0, None, f"{type(e).__name__}: {e}"
    finally:
        conn.close()
    try:
        return r.status, json.loads(body), f"HTTP {r.status}"
    except ValueError:
        return r.status, None, f"HTTP {r.status}, not JSON"


def finish(a) -> int:
    ok = all(r["ok"] for r in RESULTS) and bool(RESULTS)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            json.dump({"url": a.url, "ok": ok, "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                       "checks": RESULTS}, f, indent=2)
    print("DEPLOYMENT VERIFIED" if ok else "DEPLOYMENT VERIFICATION FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
