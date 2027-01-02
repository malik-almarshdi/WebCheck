"""deploy/scripts/verify-deployment.py against a local HTTPS server that behaves like a deployment, or not."""
import http.server
import json
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "scripts" / "verify-deployment.py"
GOOD_HEADERS = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY", "Referrer-Policy": "strict-origin-when-cross-origin"}


def _server(handler_cls, tls_ctx=None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if tls_ctx:
        srv.socket = tls_ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _handler(routes):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def version_string(self):                             # the proxy's Server header: no version
            return routes.get("server", "nginx")

        def do_GET(self):
            status, body, headers = routes.get(self.path, (404, b"not found", {}))
            if callable(body):
                body = body(self)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H


@pytest.fixture
def deployment(tmp_path):
    sys.path.insert(0, str(ROOT / "tests"))
    from _tls import make_lab_ca
    (tmp_path / "tls").mkdir()
    make_lab_ca(str(tmp_path / "tls"), days=30)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(str(tmp_path / "tls" / "server.pem"), str(tmp_path / "tls" / "server.key"))
    token = tmp_path / "token"
    token.write_text("secret-token")
    servers = []

    def run(public=None, details=None, *extra):
        pub = {"/healthz": (200, b'{"ok": true, "status": "ok"}', {}), "/login": (200, b"<html>", dict(GOOD_HEADERS)),
               "/metrics": (404, b"", {}), "/healthz/details": (404, b"", {})}
        pub.update(public or {})

        def details_body(req):
            if req.headers.get("Authorization") != "Bearer secret-token":
                return b'{"error": "no"}'
            return json.dumps(details if details is not None else
                              {"ok": True, "version": "2.0.0", "database": "ok", "workers": 2, "queued": 0}).encode()
        det = {"/healthz/details": (200, details_body, {"Content-Type": "application/json"})}
        s1, s2 = _server(_handler(pub), ctx), _server(_handler(det))
        servers.extend([s1, s2])
        r = subprocess.run([sys.executable, str(SCRIPT), f"https://localhost:{s1.server_address[1]}", "--no-http",
                            "--ca-file", str(tmp_path / "tls" / "ca.pem"), "--wait", "2",
                            "--monitoring-token-file", str(token), "--details-url", f"http://127.0.0.1:{s2.server_address[1]}",
                            "--expect-version", "2.0.0", "--report", str(tmp_path / "report.json"), *extra],
                           capture_output=True, text=True, timeout=60)
        return r, json.loads((tmp_path / "report.json").read_text())
    yield run
    for s in servers:
        s.shutdown()


def _failed(report):
    return [c["check"] for c in report["checks"] if not c["ok"]]


def test_a_healthy_deployment_passes(deployment):
    r, rep = deployment()
    assert r.returncode == 0 and rep["ok"], r.stdout
    assert len(rep["checks"]) >= 14


def test_readiness_needs_ok_true_not_just_http_200(deployment):
    r, rep = deployment({"/healthz": (200, b'{"ok": false, "status": "unavailable"}', {})})
    assert r.returncode == 1 and _failed(rep) == ["/healthz answers 200 ok"]


def test_missing_or_doubled_security_headers_fail(deployment):
    weak = dict(GOOD_HEADERS)
    del weak["X-Frame-Options"]
    r, rep = deployment({"/login": (200, b"<html>", weak), "server": "nginx/1.30.9"})
    assert r.returncode == 1
    assert set(_failed(rep)) == {"X-Frame-Options DENY", "no version in the Server header"}


def test_public_monitoring_endpoints_fail(deployment):
    r, rep = deployment({"/metrics": (200, b"webcheck_up 1", {})})
    assert r.returncode == 1 and _failed(rep) == ["/metrics refused without the token"]


def test_wrong_version_no_workers_or_a_warning_fail(deployment):
    r, rep = deployment(details={"ok": True, "version": "1.9.0", "database": "ok", "workers": 0,
                                 "warning": "Scans are queued but no scan worker is running."})
    assert r.returncode == 1
    assert set(_failed(rep)) == {"running the expected version", "at least 1 live scan worker thread(s)",
                                 "no warning from the service"}


def test_unreadable_details_fail_every_detail_check(deployment):
    """Regression: 'no warning' once passed when the details request itself had failed."""
    r, rep = deployment(details=[])                           # not an object
    assert r.returncode == 1
    assert {"/healthz/details with the token: database ok", "no warning from the service"} <= set(_failed(rep))
