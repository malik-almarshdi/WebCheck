"""gunicorn settings for the WebCheck web app (production). WSGI entry point: ``app:app`` (app.py builds it at import
with ``create_app()`` and exits with a readable message on a configuration error).

    gunicorn --config deploy/gunicorn.conf.py app:app

Every value can be changed without editing this file, through the environment variables named below (GUNICORN_*
are read only here; WEB_CONCURRENCY is gunicorn's own convention).
"""
import multiprocessing
import os


def _int(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    value = int(raw)
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}, not {value}")
    return value


# -- sockets ---------------------------------------------------------------------------------------------------
bind = [os.environ.get("GUNICORN_BIND", "0.0.0.0:8000")]       # inside the container; only the proxy reaches it
backlog = 256

# -- processes ---------------------------------------------------------------------------------------------------
# Never preload: app.py creates the app (and its maintenance thread, and with WEBCHECK_EMBEDDED_WORKERS>0 scan
# worker threads) at import; the master must not hold them (docs/OPERATIONS.md, pre-forking servers).
preload_app = False
workers = _int("WEB_CONCURRENCY", min(2 * multiprocessing.cpu_count() + 1, 8), 1, 64)
worker_class = "gthread"
threads = _int("GUNICORN_THREADS", 4, 1, 32)
# Requests are short: scans run in the separate workers. 60 s covers a PDF report; a stuck request is killed.
timeout = _int("GUNICORN_TIMEOUT", 60, 10, 600)
graceful_timeout = 30
keepalive = 5                                   # behind nginx (its upstream keepalive is shorter: 4 s idle)
max_requests = 2000                             # recycle workers now and then (memory hygiene)
max_requests_jitter = 200
worker_tmp_dir = "/dev/shm"                     # heartbeat files: works with a read-only root filesystem
control_socket_disable = True                   # no runtime control socket (nothing writable needed in $HOME)

# -- request limits (defence in depth; nginx and the app's 16 KiB body limit come first) --------------------------
limit_request_line = 4094
limit_request_fields = 60
limit_request_field_size = 8190

# -- proxies -------------------------------------------------------------------------------------------------------
# WEBCHECK_TRUST_PROXY is the number of trusted proxies the APP honours (Werkzeug ProxyFix: client address, scheme
# and host). gunicorn itself only uses the forwarded scheme (wsgi.url_scheme) and only from these addresses: with
# no trusted proxy, nobody's; otherwise the proxy's address(es) in GUNICORN_FORWARDED_ALLOW_IPS (IPs or CIDRs).
_hops = (os.environ.get("WEBCHECK_TRUST_PROXY") or "0").strip().lower()
if _hops in ("", "0", "false", "no", "off"):
    forwarded_allow_ips = "127.0.0.1,::1"
else:
    forwarded_allow_ips = os.environ.get("GUNICORN_FORWARDED_ALLOW_IPS", "").strip()
    if not forwarded_allow_ips or "*" in forwarded_allow_ips:
        raise ValueError("WEBCHECK_TRUST_PROXY is set: set GUNICORN_FORWARDED_ALLOW_IPS to the reverse proxy's "
                         "address or network (never '*')")
proxy_protocol = "off"
header_map = "drop"                             # headers with underscores are dropped, not mapped (spoofing)

# -- logging -------------------------------------------------------------------------------------------------------
# One line per request on stdout, WITHOUT the query string (%(U)s is the path only: tokens, e-mail addresses and
# search terms in query strings never reach the logs) and without the Referer (it can carry another query string).
# %(h)s is the proxy; the client address is the X-Forwarded-For value nginx sets ($remote_addr).
accesslog = "-"
access_log_format = '%({x-forwarded-for}i)s via %(h)s "%(m)s %(U)s %(H)s" %(s)s %(B)s %(M)sms "%(a)s"'
# One-time tokens travel in the path (/reset/<token>, /invitations/<token>): the logger replaces every
# secret-looking path segment with the app's own redaction (log_safety.redact_path) before writing a line.
logger_class = "deploy.gunicorn_logging.RedactingLogger"
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOGLEVEL", "info")
capture_output = False
proc_name = "webcheck-web"
