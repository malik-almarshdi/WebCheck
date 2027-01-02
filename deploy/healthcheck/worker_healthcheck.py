"""Container health check for a scan worker: healthy when THIS container's worker pool has written its heartbeat
to ``scan_workers`` within the last 120 s (webcheck.worker.WORKER_SEEN_SECONDS, the same rule /healthz uses).

The pool's id is ``<hostname[:30]>:<pid>:<random>`` (webcheck/store.py), and a container's hostname is its own, so
the row is found by its hostname prefix. Connects with the worker's own URL (WEBCHECK_DATABASE_URL or
WEBCHECK_DATABASE_URL_FILE), read-only, with a 5 s timeout; prints nothing secret.
"""
import os
import socket
import sys

sys.path.insert(0, os.environ.get("WEBCHECK_APP_DIR", "/app"))

from config import ConfigError, apply_secret_files  # noqa: E402

SEEN_SECONDS = 120

try:
    apply_secret_files(os.environ)
except ConfigError as exc:
    print(f"unhealthy: {exc}", file=sys.stderr)
    sys.exit(1)
url = os.environ.get("WEBCHECK_DATABASE_URL", "")
if not url:
    print("unhealthy: WEBCHECK_DATABASE_URL is not set", file=sys.stderr)
    sys.exit(1)
url = url.replace("postgresql+psycopg://", "postgresql://", 1)
prefix = socket.gethostname()[:30].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + ":%"
try:
    import psycopg
    with psycopg.connect(url, connect_timeout=5, options="-c search_path=public,pg_temp "
                         "-c default_transaction_read_only=on -c statement_timeout=5000") as conn:
        row = conn.execute("SELECT count(*) FROM scan_workers WHERE id LIKE %s "
                           "AND last_seen_at > now() - make_interval(secs => %s)", (prefix, SEEN_SECONDS)).fetchone()
except Exception as exc:                                  # any failure is "unhealthy"
    print(f"unhealthy: database check failed ({exc.__class__.__name__})", file=sys.stderr)
    sys.exit(1)
if not row or not row[0]:
    print(f"unhealthy: no heartbeat from this worker in {SEEN_SECONDS} s", file=sys.stderr)
    sys.exit(1)
sys.exit(0)
