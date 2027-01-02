"""WebCheck – Automated Website Quality Scanner (Flask web layer).

Routes only handle HTTP concerns; all scanning logic lives in ``scanner/`` and
report rendering in ``reporting/``.
"""
from __future__ import annotations

import hmac
import io
import logging
import os
import re
import time
import uuid
from urllib.parse import urlsplit

from flask import Flask, abort, g, jsonify, render_template, request, send_file, session

from config import ConfigError, Settings, load_settings
from log_safety import redact_path
from jobs import JobLimitError, JobManager, ServerBusyError
from logging_config import configure_logging
from reporting.pdf_report import generate_pdf
from scanner import ScanOptions, UnsafeURLError, prepare_url
from version import __version__
from webcheck.db import DatabaseError
from webcheck.store import scan_public

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
REPORT_RETENTION_SECONDS = 24 * 3600
SCAN_ID_RE = re.compile(r"[0-9a-f]{32}")
REQUEST_ID_RE = re.compile(r"[A-Za-z0-9._-]{8,64}")
QUIET_PATHS = re.compile(r"^/(static/|healthz$|api/scan/[0-9a-f]{32}$)")   # logged at DEBUG (polling, assets)

log = logging.getLogger("webcheck.app")


def _prune_reports(directory: str) -> None:
    """Delete every saved PDF report: since SEC-09 none is written, so any copy here is left over from an
    earlier version, outside row-level security and retention (final verification pass: all, not only old)."""
    try:
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            if name.endswith(".pdf") and os.path.isfile(path):
                os.remove(path)
    except OSError:
        pass


def create_app(settings: Settings | None = None, *, start_background: bool = True) -> Flask:
    """Build the Flask app. Raises ConfigError if the environment is invalid, and
    DatabaseError if WEBCHECK_DATABASE_URL is set but the database is unreachable or not migrated.

    ``start_background=False`` (tests) skips the maintenance thread; call
    ``app.extensions["webcheck_maintenance"].tick()`` instead.
    """
    settings = settings or load_settings()
    configure_logging(settings.log_level, settings.log_format)
    for warning in settings.warnings:
        log.warning(warning, extra={"event": "config_warning"})

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=settings.secure_cookies,
        # __Host- prefix (HTTPS only): browsers refuse it unless Secure, Path=/ and no Domain, so a
        # sibling subdomain cannot plant or overwrite the session cookie
        SESSION_COOKIE_NAME="__Host-session" if settings.secure_cookies else "session",
        MAX_CONTENT_LENGTH=16 * 1024,
        PERMANENT_SESSION_LIFETIME=7 * 24 * 3600,     # signed-in sessions; anonymous ones end with the browser
        REPORTS_DIR=REPORTS_DIR,
        WEBCHECK_SETTINGS=settings,
    )
    app.json.sort_keys = False
    _prune_reports(REPORTS_DIR)        # copies kept by older versions (SEC-09: none are written any more)

    if settings.trust_proxy_hops:
        # Behind N trusted reverse proxies: take the client address they append,
        # instead of trusting a spoofable left-most X-Forwarded-For entry.
        from werkzeug.middleware.proxy_fix import ProxyFix
        hops = settings.trust_proxy_hops
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=settings.trust_proxy_proto_hops,
                                x_host=settings.trust_proxy_host_hops)

    store = None
    if settings.database_url:                       # M1: persistent scans (optional)
        from webcheck.db import Database
        from webcheck.maintenance import Maintenance
        from webcheck.store import ScanStore
        db = Database(settings.database_url)
        try:
            db.check_schema()
        except BaseException:
            db.dispose()                            # do not leak pooled connections when refusing to start
            raise
        try:                                        # R-06: the app role must not be able to alter the audit trail
            risk = db.audit_tamper_risk()
        except BaseException:
            db.dispose()
            raise
        if risk:
            msg = (f"Audit trail not protected: {risk}. Connect the app as a separate role with only INSERT and "
                   "SELECT on audit_events: python -m webcheck grant-app-role <role> (see docs/SECURITY.md).")
            if settings.is_production:
                db.dispose()
                raise DatabaseError(msg)
            log.warning(msg, extra={"event": "audit_role_not_separated"})
        rls = db.rls_risk()                         # P1 (F-11): project isolation enforced by the database too
        if rls:
            msg = (f"Row-level security does not apply: {rls}. Run the web app as the application role "
                   "(python -m webcheck grant-app-role) and the scan workers as a separate worker role.")
            if settings.is_production:
                db.dispose()
                raise DatabaseError(msg)
            log.warning(msg, extra={"event": "rls_not_enforced"})
        # Final hardening: the complete privilege policy, including indirect role memberships
        problems = db.privilege_problems("app")
        if problems:
            msg = ("The web app's database role breaks the privilege policy: " + "; ".join(problems)
                   + ". Re-run python -m webcheck grant-app-role <role> with the owner's URL (it also revokes CREATE on "
                     "schema public and TEMPORARY from PUBLIC), remove any other grant or membership, and check "
                     "with python -m webcheck verify-db (docs/SECURITY.md).")
            if settings.is_production:
                db.dispose()
                raise DatabaseError(msg)
            log.warning(msg, extra={"event": "app_role_policy"})
        store = ScanStore(db)
        app.extensions["webcheck_db"] = db
        app.extensions["webcheck_store"] = store
        from webcheck.audit import AuditLog
        from webcheck.projects import ProjectService
        audit = app.extensions["webcheck_audit"] = AuditLog(db)
        projects = app.extensions["webcheck_projects"] = ProjectService(db, audit)
        from webcheck.egress import TargetService
        app.extensions["webcheck_targets"] = TargetService(db, audit)
        from webcheck.browser_authorizations import BrowserAuthorizationService
        app.extensions["webcheck_browser_auth"] = BrowserAuthorizationService(db, audit)
        from webcheck.auth import AuthService, create_blueprint
        app.extensions["webcheck_auth"] = AuthService(db, settings.secret_key, audit=audit)
        from webcheck.identity import IdentityService
        from webcheck.mailer import Mailer
        app.extensions["webcheck_mailer"] = Mailer(settings)
        app.extensions["webcheck_identity"] = IdentityService(db, settings, audit=audit,
                                                              mailer=app.extensions["webcheck_mailer"],
                                                              auth=app.extensions["webcheck_auth"])
        if settings.oidc_issuer:
            from webcheck.oidc import OidcClient
            app.extensions["webcheck_oidc"] = OidcClient(settings)
        app.register_blueprint(create_blueprint(settings))
        from webcheck.web_projects import bp as projects_bp
        app.register_blueprint(projects_bp)
        from webcheck.web_websites import bp as websites_bp
        from webcheck.websites import WebsiteService
        app.extensions["webcheck_websites"] = WebsiteService(db, projects, audit)
        from webcheck.history import HistoryService
        app.extensions["webcheck_history"] = HistoryService(db)
        from webcheck.notifications import NotificationService
        from webcheck.web_notifications import bp as notifications_bp
        store.notifier = app.extensions["webcheck_notifications"] = NotificationService(db)
        app.register_blueprint(notifications_bp)
        from webcheck.dashboard import DashboardService
        from webcheck.web_dashboard import bp as overview_bp
        app.extensions["webcheck_dashboard"] = DashboardService(
            db, app.extensions["webcheck_history"], app.extensions["webcheck_notifications"])
        app.register_blueprint(overview_bp)
        app.register_blueprint(websites_bp)
        # Phase 2: environments, retention, evidence, user administration
        from webcheck.environments import EnvironmentService
        from webcheck.evidence import EvidenceReader
        from webcheck.users import UserAdminService
        from webcheck.web_platform import bp as platform_bp
        app.extensions["webcheck_environments"] = EnvironmentService(db, projects, audit)
        app.extensions["webcheck_evidence"] = EvidenceReader(db)
        app.extensions["webcheck_users"] = UserAdminService(db, audit, app.extensions["webcheck_auth"])
        app.register_blueprint(platform_bp)
        # Phase 4: the web app seals credentials with the vault's PUBLIC keys only (never opens them)
        from webcheck import vault as _vault
        from webcheck.credentials import CredentialService
        keys = None
        if settings.vault_key_dir:
            keys = _vault.load_keys(settings.vault_key_dir, private=False, production=settings.is_production,
                                    current=settings.vault_current_key)
        app.extensions["webcheck_credentials"] = CredentialService(db, projects, audit, keys)
        from webcheck.web_pages import bp as pages_bp
        app.register_blueprint(pages_bp)
    if store is None:
        log.info("persistence disabled: scans are kept in memory only (set WEBCHECK_DATABASE_URL to store them)",
                 extra={"event": "persistence_disabled"})
    if store is None:
        jobs = JobManager()                         # no database: in memory, as in v1.1
    else:                                           # P1: the durable queue in PostgreSQL (webcheck/queue.py)
        from webcheck.queue import ScanQueue
        from webcheck.worker import WorkerPool
        jobs = ScanQueue(store.db, store, audit=app.extensions["webcheck_audit"],
                         max_active=settings.max_active_scans, secret=settings.secret_key)
        # Embedded workers do system work (every project's scans), which row-level security only allows a
        # worker role: WEBCHECK_WORKER_DATABASE_URL gives them their own connection as that role.
        worker_store = store
        if settings.worker_database_url and settings.embedded_workers:
            from webcheck.db import Database as _Db
            from webcheck.store import ScanStore as _Store
            worker_store = _Store(_Db(settings.worker_database_url))
            worker_store.notifier = None              # set below, with the worker's database
        # Review P1-R02: the pool's recovery (requeue_stale) and the scheduler's enqueues are system work
        # too, so they go through a queue on the worker's connection, not the web role's. It shares the
        # web queue's wake event, so a scan started on a page is claimed at once.
        worker_queue = jobs
        if worker_store is not store:
            worker_queue = ScanQueue(worker_store.db, worker_store, audit=AuditLog(worker_store.db),
                                     max_active=settings.max_active_scans, secret=settings.secret_key)
            worker_queue.wake = jobs.wake
        from webcheck.engines import ExtendedEngine
        jobs.pool = WorkerPool(worker_store.db, worker_store, worker_queue, settings.embedded_workers,
                               engine=ExtendedEngine(worker_store.db, settings, embedded=True))
        worker_queue.pool = jobs.pool
        app.extensions["webcheck_workers"] = jobs.pool
        app.extensions["webcheck_worker_store"] = worker_store
        app.extensions["webcheck_worker_queue"] = worker_queue
        if worker_store is not store:
            worker_store.notifier = NotificationService(worker_store.db)
        # Review P1-R03: embedded workers on a role that row-level security restricts see no queue at all.
        # Review Q-02: in production the embedded workers' role is always checked, like the worker command:
        # a role that bypasses RLS (owner, superuser, BYPASSRLS) could alter the audit trail.
        jobs.pool.blind = False
        if settings.embedded_workers:
            from webcheck.worker import worker_role_problem
            problem = worker_role_problem(worker_store.db)
            subject_to_rls = worker_store.db.rls_risk() is None
            if problem and (settings.is_production or subject_to_rls):
                msg = (f"Embedded scan workers cannot work the queue safely: {problem} Set "
                       "WEBCHECK_WORKER_DATABASE_URL to the worker role, or WEBCHECK_EMBEDDED_WORKERS=0 and run "
                       "python -m webcheck worker.")
                if settings.is_production:
                    raise DatabaseError(msg)
                log.warning(msg, extra={"event": "embedded_workers_blind"})
                jobs.pool.blind = True
    app.extensions["webcheck_jobs"] = jobs
    if store is not None:
        maintenance = Maintenance(store, jobs, queue_mode=True)
        from webcheck.scheduler import Scheduler
        scheduler = Scheduler(worker_store.db, app.extensions["webcheck_worker_queue"])   # as the worker role
        if settings.embedded_workers:                     # otherwise the worker service schedules
            maintenance.add_task("scheduler", scheduler.tick)
        from webcheck.ratelimit import purge_old
        maintenance.add_task("purge_rate_limits", lambda: purge_old(store.db))
        maintenance.add_task("purge_sessions", app.extensions["webcheck_auth"].sessions.purge)
        if settings.embedded_workers:                     # otherwise the worker service applies retention
            from webcheck.audit import AuditLog as _Audit
            from webcheck.retention import purge_expired_scans
            _retention_audit = _Audit(worker_store.db)
            maintenance.add_task("retention", lambda: purge_expired_scans(worker_store.db, _retention_audit))
        app.extensions["webcheck_scheduler"] = scheduler
        app.extensions["webcheck_maintenance"] = maintenance
        # embedded scan workers: started now in tests (start_background=False runs maintenance by hand,
        # but scans must still run), and kept alive after fork like the maintenance thread
        jobs.pool.start()
        if start_background:
            maintenance.start()

            @app.before_request
            def keep_maintenance_running():          # threads do not survive fork (gunicorn --preload)
                maintenance.ensure_running()
                jobs.pool.ensure_running()
        log.info("persistence enabled", extra={"event": "persistence_enabled"})

    def owner_id() -> str:
        if "sid" not in session:
            session["sid"] = uuid.uuid4().hex
            session.permanent = False
            if store is not None:                   # RLS: later transactions act for this browser session
                from webcheck.db import set_actor
                user = g.get("user")
                set_actor(user.id if user else None, session["sid"], bool(user and user.is_platform_admin))
        return session["sid"]

    def client_id() -> str:
        return request.remote_addr or "unknown"

    def user_id():
        user = g.get("user")
        return user.id if user is not None else None

    def owner_key() -> str:
        """Key for the one-active-scan limit: the user when signed in, else the browser session."""
        uid = user_id()
        return f"user:{uid}" if uid is not None else owner_id()

    def visible_websites() -> set:
        """Website ids the signed-in user may see (once per request)."""
        if "visible_websites" not in g:
            g.visible_websites = (app.extensions["webcheck_websites"].visible_ids(user_id())
                                  if store is not None and user_id() is not None else set())
        return g.visible_websites

    def can_see(job) -> bool:
        """Same rule as the database (webcheck/policy.py): website scans through the project,
        typed-in scans only by whoever ran them."""
        uid = user_id()
        if uid is not None:
            if job.meta.get("website_id") is not None:
                return job.meta["website_id"] in visible_websites()
            return job.meta.get("user_id") == uid
        return job.meta.get("user_id") is None and job.meta.get("website_id") is None and job.owner == owner_id()

    def api_error(message: str, status: int):
        return jsonify({"ok": False, "error": message}), status

    @app.context_processor
    def inject_version():
        ctx = {"app_version": __version__, "brand_suffix": settings.brand_suffix,
               "brand_tagline": settings.brand_tagline}
        if store is None:                     # the auth blueprint provides these when the platform is on
            ctx.update(platform_enabled=False, current_user=None)
        return ctx

    @app.before_request
    def require_login_if_configured():
        if settings.require_login and g.get("user") is None and (
                request.path == "/" or request.path.startswith("/api/scan")):
            if request.path.startswith("/api/"):
                return api_error("Sign in to continue.", 401)
            from flask import redirect, url_for
            return redirect(url_for("auth.login", next=request.path))

    proxy_warning = {"sent": False}

    @app.before_request
    def warn_untrusted_forwarding():
        if not settings.trust_proxy_hops and not proxy_warning["sent"] and "X-Forwarded-For" in request.headers:
            proxy_warning["sent"] = True
            log.warning("requests carry X-Forwarded-For but WEBCHECK_TRUST_PROXY is 0: every client behind the "
                        "proxy shares one address for rate limits. Set WEBCHECK_TRUST_PROXY to the number of "
                        "proxies in front of WebCheck (only if it cannot be reached directly).",
                        extra={"event": "proxy_not_trusted"})

    @app.before_request
    def start_request_context():
        """Request id (reuses a sane incoming X-Request-ID) and timer for the access log."""
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if REQUEST_ID_RE.fullmatch(incoming) else uuid.uuid4().hex
        g.request_started = time.perf_counter()

    @app.before_request
    def same_origin_for_writes():
        """Reject cross-site state-changing requests (CSRF defence).

        Browsers send an Origin header on cross-origin POSTs; it must match
        this server. Requests without Origin (curl, tests) are allowed, and
        the session cookie is SameSite=Lax as a second layer.
        """
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.headers.get("Sec-Fetch-Site") == "cross-site":
                # modern browsers say so even when they leave out Origin (privacy settings, old modes)
                log.warning("cross-site request blocked", extra={"event": "csrf_blocked", "path": redact_path(request.path)})
                return api_error("Cross-site request blocked.", 403)
            origin = request.headers.get("Origin")
            if origin and origin != "null":
                if urlsplit(origin).netloc.lower() != request.host.lower():
                    log.warning("cross-site request blocked", extra={"event": "csrf_blocked", "path": redact_path(request.path)})
                    return api_error("Cross-site request blocked.", 403)
            elif origin == "null":
                log.warning("cross-site request blocked", extra={"event": "csrf_blocked", "path": redact_path(request.path)})
                return api_error("Cross-site request blocked.", 403)
            # Review R-09: a cross-site HTML form (or a no-cors fetch) can only send these content types,
            # with or without an Origin header. The JSON API accepts JSON or no body, never these.
            if request.path.startswith("/api/") and request.mimetype in (
                    "application/x-www-form-urlencoded", "multipart/form-data", "text/plain"):
                log.warning("form-type request to the JSON API refused",
                            extra={"event": "csrf_blocked", "path": redact_path(request.path)})
                return api_error("Send JSON (Content-Type: application/json).", 415)

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
            "object-src 'none'",
        )
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if settings.secure_cookies:
            # served over HTTPS (production default): tell browsers to never use plain HTTP
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.path.startswith("/api/") or (g.get("user") is not None and not request.path.startswith("/static/")):
            # signed-in pages hold project data: never kept by browsers or shared caches (review SR-12)
            resp.headers.setdefault("Cache-Control", "no-store")
        rid = g.get("request_id")
        if rid:
            resp.headers["X-Request-ID"] = rid
        return resp

    @app.after_request
    def access_log(resp):
        started = g.get("request_started")
        level = logging.DEBUG if QUIET_PATHS.match(request.path) and resp.status_code < 400 else logging.INFO
        fields = {
            "event": "http_request", "method": request.method,
            "path": redact_path(request.path),           # never the query string; secret-looking segments redacted
            "route": request.url_rule.rule if request.url_rule else None,
            "status": resp.status_code, "client": request.remote_addr,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1) if started else None}
        scan_id = (request.view_args or {}).get("scan_id")
        if scan_id and SCAN_ID_RE.fullmatch(scan_id):    # session-bound id, safe and useful for tracing
            fields["scan_id"] = scan_id
        log.log(level, "request", extra=fields)
        return resp

    # ---- Pages ------------------------------------------------------------------------
    @app.get("/")
    def dashboard():
        owner_id()
        return render_template("index.html")

    @app.get("/api/openapi.json")
    def openapi_document():
        """WebCheck's own read-only API description. SEC-12: only for signed-in users when sign-in is required
        (it lists every route, which helps an attacker map the application)."""
        from webcheck.openapi import document
        if store is None:
            abort(404)                          # without the platform there is no such API
        if settings.require_login and not user_id():
            return api_error("Sign in to read the API description.", 401)
        return jsonify(document("/", anonymous_scans=not settings.require_login,
                                cookie_name=app.config["SESSION_COOKIE_NAME"]))

    def monitoring_allowed() -> bool:
        """SEC-12: the detailed health and the metrics are for the operator's monitoring (a bearer token,
        WEBCHECK_MONITORING_TOKEN, compared in constant time) or a signed-in platform administrator."""
        token = settings.monitoring_token
        given = request.headers.get("Authorization", "")
        if token and given.startswith("Bearer ") and hmac.compare_digest(given[7:].strip().encode(), token.encode()):
            return True
        user = g.get("user")
        return bool(user is not None and user.is_platform_admin)

    @app.get("/healthz")
    def health():
        """Public liveness and readiness: only whether the service can answer (SEC-12: no version, queue or
        worker details for anonymous callers; those are at /healthz/details and /metrics)."""
        if store is None:
            return jsonify({"ok": True, "status": "ok"})
        db_ok = store.db.ping()
        return jsonify({"ok": db_ok, "status": "ok" if db_ok else "unavailable"}), (200 if db_ok else 503)

    @app.get("/healthz/details")
    def health_details():
        if not monitoring_allowed():
            return api_error("Not authorised.", 401)
        if store is None:
            return jsonify({"ok": True, "version": __version__})
        db_ok = store.db.ping()
        body = {"ok": db_ok, "version": __version__, "database": "ok" if db_ok else "unavailable"}
        if db_ok:                               # P1: is anyone working the queue?
            from webcheck.worker import live_workers
            try:
                body["workers"] = live_workers(store.db)
                body["queued"] = jobs.pending_count()
                pool = getattr(jobs, "pool", None)
                if pool is not None and getattr(pool, "blind", False):      # review P1-R03
                    body["warning"] = ("This process's embedded scan workers cannot see the queue (their database "
                                       "role is not a worker role).")
                elif body["queued"] and not body["workers"]:
                    body["warning"] = "Scans are queued but no scan worker is running."
            except Exception:
                body["workers"] = None
        return jsonify(body), (200 if db_ok else 503)

    @app.get("/metrics")
    def metrics():
        """Prometheus text format for the operator's monitoring (docs/MONITORING.md). Gauges read from the
        database at scrape time, so every process answers the same."""
        if not monitoring_allowed():
            return api_error("Not authorised.", 401)
        lines = ["# HELP webcheck_up 1 when this process answers.", "# TYPE webcheck_up gauge", "webcheck_up 1",
                 "# HELP webcheck_info Build information.", "# TYPE webcheck_info gauge",
                 f'webcheck_info{{version="{__version__}"}} 1']
        if store is not None:
            from webcheck.metrics import database_metrics
            lines += database_metrics(store.db)
        resp = app.make_response("\n".join(lines) + "\n")
        resp.headers["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---- API --------------------------------------------------------------------------
    @app.post("/api/scan")
    def start_scan():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return api_error("Send a JSON body with a 'url' field.", 400)
        url_in = data.get("url", "")
        if not isinstance(url_in, str):
            return api_error("The 'url' field must be a string.", 400)
        try:
            url = prepare_url(url_in)
        except UnsafeURLError as exc:
            return api_error(str(exc), 400)
        options = ScanOptions.from_dict(data.get("options") if isinstance(data.get("options"), dict) else None)
        try:
            job = jobs.start(url, owner_key(), options, client_id(),
                             meta={"owner_session": owner_id(), "user_id": user_id()})
        except DatabaseError:
            log.exception("could not save the scan", extra={"event": "scan_store_failed"})
            return api_error("Scan history is temporarily unavailable. Please try again shortly.", 503)
        except ServerBusyError as exc:          # server-wide queue full
            resp, status = api_error(str(exc), 503)
            resp.headers["Retry-After"] = str(exc.retry_after)
            return resp, status
        except JobLimitError as exc:            # per-session / per-client limits
            return api_error(str(exc), 429)
        # F-03/R-11: with a database the queue writes the scan.start audit event in the enqueue transaction
        return jsonify({"ok": True, "scan": job.public(include_result=False)}), 202

    def find_scan(scan_id: str, include_result: bool):
        """The caller's scan as a public dict: live job first, then the database. None if not theirs."""
        if not SCAN_ID_RE.fullmatch(scan_id):
            return None
        if store is not None:                   # the durable queue: the row is the scan, live or finished
            row = store.get_visible(scan_id, user_id(), owner_id())
            if row is None:
                return None
            pub = scan_public(row, include_result=include_result)
            if include_result and pub.get("result") and (row.options or {}).get("credential_id") and user_id():
                # FR-08 (SEC-03): a viewer of a signed-in scan gets the result without what the credential saw
                from webcheck.evidence import RESTRICTED, redact_signed_in
                ev = app.extensions["webcheck_evidence"]
                with ev.db.session() as s:
                    restricted = ev.access(s, scan_id, user_id()) == RESTRICTED
                if restricted:
                    pub["result"] = redact_signed_in(pub["result"])
            return pub
        job = jobs.peek(scan_id)
        return job.public(include_result=include_result) if job and can_see(job) else None

    @app.get("/api/scan/<scan_id>")
    def scan_status(scan_id):
        scan = find_scan(scan_id, include_result=True)
        if not scan:
            return api_error("Scan not found. Scans are kept only for the current browser session.", 404)
        return jsonify({"ok": True, "scan": scan})

    @app.post("/api/scan/<scan_id>/cancel")
    def cancel_scan(scan_id):
        if not SCAN_ID_RE.fullmatch(scan_id):
            return api_error("Scan is not running.", 409)
        if store is not None:
            # visible to the caller (project or own scan), then cancelled in one transaction that re-checks the
            # role on website scans (N-07) and writes the audit event; any process can do it
            row = store.get_visible(scan_id, user_id(), owner_id())
            if row is None or row.status not in ("queued", "running"):
                return api_error("Scan is not running.", 409)
            if not jobs.cancel(scan_id, actor_id=user_id()):
                return api_error("Scan is not running.", 409)
            return jsonify({"ok": True, "pending": row.status == "running"})
        job = jobs.peek(scan_id)
        if job is None or not can_see(job) or not jobs.cancel(scan_id, job.owner):
            return api_error("Scan is not running.", 409)
        return jsonify({"ok": True})

    @app.get("/api/scans")
    def recent_scans():
        if store is None:
            items = [j.public(include_result=False) for j in jobs.list_where(can_see)]
        else:                                   # the database holds live and finished scans alike
            items = [scan_public(r, include_result=False) for r in store.list_visible(user_id(), owner_id(), limit=10)]
        return jsonify({"ok": True, "scans": items})

    @app.get("/api/scan/<scan_id>/report.pdf")
    def scan_report(scan_id):
        scan = find_scan(scan_id, include_result=True)
        if not scan or scan.get("result") is None:
            return api_error("The report is available once the scan has finished.", 404)
        result = scan["result"]
        host = re.sub(r"[^A-Za-z0-9.-]+", "-", urlsplit(result["final_url"]).hostname or "site")[:60]
        stamp = result["started_at"][:19].replace(":", "").replace("-", "")
        filename = f"webcheck-report-{host}-{stamp}.pdf"

        audit_report(scan, "pdf")
        buf = io.BytesIO()
        generate_pdf(result, buf, **report_extras(scan))
        data = buf.getvalue()
        # No copy is kept on disk any more (security review SEC-09): a file in reports/ sat outside row-level
        # security, project retention and backups, and outlived a deleted scan. Old copies are pruned at start.

        return send_file(io.BytesIO(data), mimetype="application/pdf", as_attachment=True,
                         download_name=filename, max_age=0)

    def audit_report(scan: dict, fmt: str) -> None:
        """SEC-10: every report opened or downloaded by a signed-in user is in the audit trail."""
        if store is None or not user_id():
            return
        project_id = None
        if scan.get("website_id"):
            site = None
            try:
                site = app.extensions["webcheck_websites"].get(user_id(), scan["website_id"])
            except (LookupError, DatabaseError):
                pass
            project_id = site.get("project_id") if isinstance(site, dict) else getattr(site, "project_id", None)
        app.extensions["webcheck_audit"].record_now(
            actor_id=user_id(), action="report.download", project_id=project_id, target_type="scan",
            target_id=scan["id"], details={"format": fmt, "website_id": scan.get("website_id")})

    def report_extras(scan: dict) -> dict:
        """Comparison, reviews and evidence for a stored website scan (Phase 9); empty without a database."""
        out = {"org_name": settings.org_name, "scan_id": scan["id"],
               "brand": {"suffix": settings.brand_suffix, "tagline": settings.brand_tagline}}
        if store is None or not user_id():
            return out
        try:
            items = app.extensions["webcheck_evidence"].list(scan["id"], user_id())
            out["evidence"] = items if isinstance(items, list) else []       # RESTRICTED (SEC-03): not listed
            if scan.get("website_id"):
                from webcheck.reviews import ReviewService, annotate
                sites = app.extensions["webcheck_websites"]
                reviews = ReviewService(sites.db, sites, None).list(user_id(), scan["website_id"])
                out["reviews"] = reviews
                out["changes"] = annotate(app.extensions["webcheck_history"].changes(
                    user_id(), scan["id"], website_id=scan["website_id"]), reviews)
        except (LookupError, DatabaseError):
            pass
        return out

    @app.get("/scans/<scan_id>/report")
    def report_html(scan_id):
        from reporting.context import report_context
        scan = find_scan(scan_id, include_result=True)
        if not scan or scan.get("result") is None:
            abort(404)
        audit_report(scan, "html")
        ctx = report_context(scan["result"], **report_extras(scan))
        resp = app.make_response(render_template("report.html", **ctx))
        resp.headers["Content-Disposition"] = "inline"
        return resp

    # ---- Errors -----------------------------------------------------------------------
    from webcheck.policy import Forbidden

    @app.errorhandler(Forbidden)
    def forbidden(e):
        """A member whose role is too low (or a non-administrator on an admin route): 403, audited."""
        user = g.get("user")
        if store is not None:
            app.extensions["webcheck_audit"].record_now(
                actor_id=user.id if user else None, action="authz.denied", outcome="denied",
                details={"method": request.method, "path": redact_path(request.path),
                         "endpoint": request.endpoint})
        log.warning("action refused by role", extra={"event": "authz_denied", "path": redact_path(request.path)})
        if request.path.startswith("/api/"):
            return api_error(str(e), 403)
        return render_template("403.html", message=str(e)), 403

    from sqlalchemy.exc import SQLAlchemyError

    @app.errorhandler(SQLAlchemyError)
    @app.errorhandler(DatabaseError)
    def database_unavailable(e):
        """Database down or failing: fail closed with 503. Nobody is let in, nothing is half-done
        on purpose, and a sign-out that could not reach the server keeps the cookie so it can be retried."""
        log.error("database unavailable", extra={"event": "database_unavailable", "path": redact_path(request.path),
                                                 "error": e.__class__.__name__})
        msg = "WebCheck's database is temporarily unavailable. Please try again shortly."
        if request.path.startswith("/api/"):
            resp, status = api_error(msg, 503)
        else:
            resp, status = app.response_class(msg, mimetype="text/plain"), 503
        resp.headers["Retry-After"] = "30"
        return resp, status

    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith("/api/"):
            return api_error("Not found.", 404)
        return render_template("404.html"), 404

    @app.errorhandler(405)
    def method_not_allowed(e):
        if request.path.startswith("/api/"):
            return api_error("Method not allowed.", 405)
        return render_template("404.html"), 405

    @app.errorhandler(413)
    def too_large(e):
        return api_error("Request too large.", 413)

    @app.errorhandler(500)
    def server_error(e):
        log.error("unhandled error", extra={"event": "http_500", "path": redact_path(request.path)},
                  exc_info=getattr(e, "original_exception", None) or True)
        if request.path.startswith("/api/"):
            return api_error("Internal server error.", 500)
        return "Internal server error", 500

    return app


try:
    app = create_app()
except ConfigError as exc:   # fail fast with a readable message instead of starting insecurely
    raise SystemExit(f"WebCheck configuration error: {exc}") from None
except DatabaseError as exc:
    raise SystemExit(f"WebCheck database error: {exc}") from None

def _quiet_dev_server() -> None:
    """The development server announces "Werkzeug/x.y Python/x.y" in every Server header (found by WebCheck's
    own scan, self-test round 1): replace it with a name without versions. Production servers (gunicorn) are
    configured in docs/OPERATIONS.md."""
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.server_version = "WebCheck"
    WSGIRequestHandler.sys_version = ""


if __name__ == "__main__":
    _quiet_dev_server()
    _settings: Settings = app.config["WEBCHECK_SETTINGS"]
    _scheme = "https" if _settings.tls_cert else "http"
    log.info(f"WebCheck {__version__} running on {_scheme}://{_settings.host}:{_settings.port}/",
             extra={"event": "startup", "env": _settings.env, "version": __version__})
    app.run(host=_settings.host, port=_settings.port, debug=_settings.debug, threaded=True,
            ssl_context=(_settings.tls_cert, _settings.tls_key) if _settings.tls_cert else None)
