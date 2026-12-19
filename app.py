"""WebCheck – Automated Website Quality Scanner (Flask web layer).

Routes only handle HTTP concerns; all scanning logic lives in ``scanner/`` and
report rendering in ``reporting/``.
"""
from __future__ import annotations

import io
import os
import re
import secrets
import time
import uuid
from urllib.parse import urlsplit

from flask import Flask, jsonify, render_template, request, send_file, session

from jobs import JobLimitError, JobManager
from reporting.pdf_report import generate_pdf
from scanner import ScanOptions, UnsafeURLError, prepare_url
from version import __version__

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
REPORT_RETENTION_SECONDS = 24 * 3600
SCAN_ID_RE = re.compile(r"[0-9a-f]{32}")


def _prune_reports(directory: str) -> None:
    """Delete saved PDF reports older than the retention period."""
    cutoff = time.time() - REPORT_RETENTION_SECONDS
    try:
        for name in os.listdir(directory):
            path = os.path.join(directory, name)
            if name.endswith(".pdf") and os.path.isfile(path) and os.path.getmtime(path) < cutoff:
                os.remove(path)
    except OSError:
        pass


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("WEBCHECK_SECRET_KEY") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("WEBCHECK_SECURE_COOKIES") == "1",
        MAX_CONTENT_LENGTH=16 * 1024,
        REPORTS_DIR=REPORTS_DIR,
    )
    app.json.sort_keys = False

    if os.environ.get("WEBCHECK_TRUST_PROXY") == "1":
        # Behind exactly one reverse proxy: take the client address it appends,
        # instead of trusting a spoofable left-most X-Forwarded-For entry.
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    jobs = JobManager()
    app.extensions["webcheck_jobs"] = jobs

    def owner_id() -> str:
        if "sid" not in session:
            session["sid"] = uuid.uuid4().hex
            session.permanent = False
        return session["sid"]

    def client_id() -> str:
        return request.remote_addr or "unknown"

    def api_error(message: str, status: int):
        return jsonify({"ok": False, "error": message}), status

    @app.context_processor
    def inject_version():
        return {"app_version": __version__}

    @app.before_request
    def same_origin_for_writes():
        """Reject cross-site state-changing requests (CSRF defence).

        Browsers send an Origin header on cross-origin POSTs; it must match
        this server. Requests without Origin (curl, tests) are allowed, and
        the session cookie is SameSite=Lax as a second layer.
        """
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("Origin")
            if origin and origin != "null":
                if urlsplit(origin).netloc.lower() != request.host.lower():
                    return api_error("Cross-site request blocked.", 403)
            elif origin == "null":
                return api_error("Cross-site request blocked.", 403)

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        if request.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    # ---- Pages ------------------------------------------------------------------------
    @app.get("/")
    def dashboard():
        owner_id()
        return render_template("index.html")

    @app.get("/healthz")
    def health():
        return jsonify({"ok": True, "version": __version__})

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
            job = jobs.start(url, owner_id(), options, client_id())
        except JobLimitError as exc:
            return api_error(str(exc), 429)
        return jsonify({"ok": True, "scan": job.public(include_result=False)}), 202

    @app.get("/api/scan/<scan_id>")
    def scan_status(scan_id):
        job = jobs.get(scan_id, owner_id()) if SCAN_ID_RE.fullmatch(scan_id) else None
        if not job:
            return api_error("Scan not found. Scans are kept only for the current browser session.", 404)
        return jsonify({"ok": True, "scan": job.public(include_result=True)})

    @app.post("/api/scan/<scan_id>/cancel")
    def cancel_scan(scan_id):
        if not SCAN_ID_RE.fullmatch(scan_id) or not jobs.cancel(scan_id, owner_id()):
            return api_error("Scan is not running.", 409)
        return jsonify({"ok": True})

    @app.get("/api/scans")
    def recent_scans():
        items = [j.public(include_result=False) for j in jobs.list_for(owner_id())]
        return jsonify({"ok": True, "scans": items})

    @app.get("/api/scan/<scan_id>/report.pdf")
    def scan_report(scan_id):
        job = jobs.get(scan_id, owner_id()) if SCAN_ID_RE.fullmatch(scan_id) else None
        if not job or job.result is None:
            return api_error("The report is available once the scan has finished.", 404)
        result = job.result
        host = re.sub(r"[^A-Za-z0-9.-]+", "-", urlsplit(result["final_url"]).hostname or "site")[:60]
        stamp = result["started_at"][:19].replace(":", "").replace("-", "")
        filename = f"webcheck-report-{host}-{stamp}.pdf"

        buf = io.BytesIO()
        generate_pdf(result, buf)
        data = buf.getvalue()

        # Keep a copy in reports/ (written atomically so concurrent downloads never clash).
        reports_dir = app.config["REPORTS_DIR"]
        try:
            os.makedirs(reports_dir, exist_ok=True)
            _prune_reports(reports_dir)
            tmp = os.path.join(reports_dir, f".{scan_id}.{uuid.uuid4().hex}.tmp")
            with open(tmp, "wb") as fh:
                fh.write(data)
            os.replace(tmp, os.path.join(reports_dir, f"{scan_id}.pdf"))
        except OSError:
            app.logger.warning("Could not save a copy of the PDF report in %s", reports_dir)

        return send_file(io.BytesIO(data), mimetype="application/pdf", as_attachment=True,
                         download_name=filename, max_age=0)

    # ---- Errors -----------------------------------------------------------------------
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
        if request.path.startswith("/api/"):
            return api_error("Internal server error.", 500)
        return "Internal server error", 500

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("WEBCHECK_HOST", "127.0.0.1")
    port = int(os.environ.get("WEBCHECK_PORT", "5000"))
    print(f" * WebCheck {__version__} running on http://{host}:{port}/")
    app.run(host=host, port=port, debug=os.environ.get("FLASK_DEBUG") == "1", threaded=True)
