"""Container health check for the web app: GET /healthz on the local gunicorn, healthy on HTTP 200.

/healthz answers 503 when the database is unreachable, so an unhealthy web container means "no database" as
often as "app down"; the alert rules (deploy/monitoring) tell the two apart. Standard library only.
"""
import http.client
import os
import sys

host, _, port = os.environ.get("GUNICORN_BIND", "127.0.0.1:8000").rpartition(":")
host = "127.0.0.1" if host in ("", "0.0.0.0", "[::]") else host.strip("[]")
try:
    conn = http.client.HTTPConnection(host, int(port), timeout=5)
    # the Host header must be one nginx would pass; the app does not check it, X-Forwarded-* are not sent
    conn.request("GET", "/healthz", headers={"Host": "localhost", "User-Agent": "webcheck-healthcheck"})
    status = conn.getresponse().status
except OSError as exc:
    print(f"unhealthy: {exc}", file=sys.stderr)
    sys.exit(1)
sys.exit(0 if status == 200 else 1)
