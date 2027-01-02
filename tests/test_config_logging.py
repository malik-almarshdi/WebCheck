"""Configuration validation, production security and structured logging (M0)."""
import io
import json
import os
import subprocess
import sys
import time

import pytest

from config import ConfigError, load_settings
from logging_config import configure_logging

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOOD_SECRET = "x" * 48
PROD = {"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": GOOD_SECRET}


# ---------------------------------------------------------------- settings
def test_development_defaults_keep_v1_behaviour():
    s = load_settings({})
    assert s.env == "development" and not s.is_production
    assert s.secret_key_generated and len(s.secret_key) >= 32
    assert s.secure_cookies is False and s.trust_proxy_hops == 0 and s.debug is False
    assert s.log_format == "text" and s.log_level == "INFO"
    assert any("WEBCHECK_SECRET_KEY is not set" in w for w in s.warnings)


def test_production_requires_a_secret():
    with pytest.raises(ConfigError, match="required in production"):
        load_settings({"WEBCHECK_ENV": "production"})
    with pytest.raises(ConfigError, match="shorter than 32"):
        load_settings({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "too-short"})


@pytest.mark.parametrize("env,match", [
    ({"FLASK_DEBUG": "1"}, "FLASK_DEBUG"),
    ({"WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1"}, "WEBCHECK_DEV_ALLOW_HOSTS"),
])
def test_production_refuses_unsafe_switches(env, match):
    with pytest.raises(ConfigError, match=match):
        load_settings({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": GOOD_SECRET, **env})


def test_production_secure_defaults():
    s = load_settings({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": GOOD_SECRET})
    assert s.is_production and s.secure_cookies and s.log_format == "json" and not s.secret_key_generated
    assert s.warnings == ()


def test_production_refuses_insecure_cookies():
    for off in ("0", "false", "no", "off"):
        with pytest.raises(ConfigError, match="WEBCHECK_SECURE_COOKIES=0 is not allowed in production"):
            load_settings({**PROD, "WEBCHECK_SECURE_COOKIES": off})


def test_secure_cookies_can_still_be_switched_off_outside_production():
    s = load_settings({"WEBCHECK_SECURE_COOKIES": "0"})
    assert s.secure_cookies is False and not s.is_production
    s = load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_SECURE_COOKIES": "0"})
    assert s.secure_cookies is False


def test_production_explicit_secure_cookies_on_is_accepted():
    assert load_settings({**PROD, "WEBCHECK_SECURE_COOKIES": "1"}).secure_cookies is True


@pytest.mark.parametrize("raw,hops", [("", 0), ("0", 0), ("1", 1), ("true", 1), ("2", 2), ("5", 5)])
def test_trust_proxy_hops_backward_compatible(raw, hops):
    assert load_settings({"WEBCHECK_TRUST_PROXY": raw}).trust_proxy_hops == hops


@pytest.mark.parametrize("env", [
    {"WEBCHECK_ENV": "staging"}, {"WEBCHECK_TRUST_PROXY": "6"}, {"WEBCHECK_TRUST_PROXY": "maybe"},
    {"WEBCHECK_PORT": "70000"}, {"WEBCHECK_PORT": "abc"}, {"WEBCHECK_LOG_FORMAT": "xml"},
    {"WEBCHECK_LOG_LEVEL": "LOUD"}, {"FLASK_DEBUG": "perhaps"},
])
def test_invalid_values_are_rejected(env):
    with pytest.raises(ConfigError):
        load_settings(env)


def test_app_import_fails_fast_with_readable_message_in_unsafe_production():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBCHECK_", "FLASK_"))}
    env["WEBCHECK_ENV"] = "production"
    r = subprocess.run([sys.executable, "-c", "import app"], cwd=ROOT, env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode != 0
    assert "WebCheck configuration error: WEBCHECK_SECRET_KEY is required in production" in r.stderr
    assert "Traceback" not in r.stderr


def test_app_import_fails_fast_when_production_disables_secure_cookies():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBCHECK_", "FLASK_"))}
    env.update({**PROD, "WEBCHECK_SECURE_COOKIES": "0"})
    r = subprocess.run([sys.executable, "-c", "import app"], cwd=ROOT, env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode != 0
    assert "WebCheck configuration error: WEBCHECK_SECURE_COOKIES=0 is not allowed in production" in r.stderr
    assert "Traceback" not in r.stderr


@pytest.mark.parametrize("value", ["0", "101", "abc", "-5"])
def test_invalid_max_queued_scans_is_rejected(value):
    with pytest.raises(ConfigError, match="WEBCHECK_MAX_QUEUED_SCANS"):
        load_settings({"WEBCHECK_MAX_QUEUED_SCANS": value})


def test_app_import_succeeds_in_valid_production():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBCHECK_", "FLASK_"))}
    env.update({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": GOOD_SECRET})
    r = subprocess.run([sys.executable, "-c", "import app; print(app.app.config['SESSION_COOKIE_SECURE'])"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "True"


# ---------------------------------------------------------------- headers / cookies
def _app(**env):
    from app import create_app
    a = create_app(load_settings(env))
    a.config["TESTING"] = True
    return a


def test_production_sends_hsts_and_secure_session_cookie():
    a = _app(WEBCHECK_ENV="production", WEBCHECK_SECRET_KEY=GOOD_SECRET)
    r = a.test_client().get("/")
    assert r.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
    cookie = r.headers.get("Set-Cookie", "")
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_development_has_no_hsts_but_keeps_other_security_headers():
    r = _app().test_client().get("/")
    assert "Strict-Transport-Security" not in r.headers
    for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Permissions-Policy",
              "Cross-Origin-Opener-Policy", "Referrer-Policy"):
        assert h in r.headers, h


def test_request_id_generated_reused_or_replaced():
    c = _app().test_client()
    generated = c.get("/healthz").headers["X-Request-ID"]
    assert len(generated) == 32
    assert c.get("/healthz", headers={"X-Request-ID": "abc-12345678"}).headers["X-Request-ID"] == "abc-12345678"
    bad = c.get("/healthz", headers={"X-Request-ID": "<script>"}).headers["X-Request-ID"]
    assert bad != "<script>" and len(bad) == 32


def test_trusted_proxy_hops_select_the_right_client_address():
    buf = io.StringIO()
    a = _app(WEBCHECK_TRUST_PROXY="2")
    configure_logging("INFO", "json", stream=buf)
    a.test_client().get("/", headers={"X-Forwarded-For": "6.6.6.6, 1.2.3.4, 10.0.0.2"})
    entry = [json.loads(line) for line in buf.getvalue().splitlines() if '"http_request"' in line][-1]
    assert entry["client"] == "1.2.3.4"     # 2 trusted hops: the spoofed left-most value is ignored


# ---------------------------------------------------------------- structured logs
def test_json_access_log_has_fields_and_no_query_string():
    buf = io.StringIO()
    a = _app()
    configure_logging("INFO", "json", stream=buf)
    a.test_client().get("/?token=SECRET123", headers={"X-Request-ID": "req-abcdef12"})
    lines = [json.loads(line) for line in buf.getvalue().splitlines()]
    entry = next(e for e in lines if e.get("event") == "http_request")
    assert entry["method"] == "GET" and entry["path"] == "/" and entry["status"] == 200
    assert entry["request_id"] == "req-abcdef12" and isinstance(entry["duration_ms"], float)
    assert entry["level"] == "INFO" and entry["ts"].endswith("Z")
    assert "SECRET123" not in buf.getvalue()


def test_polling_and_static_requests_are_logged_at_debug_only():
    buf = io.StringIO()
    a = _app()
    configure_logging("INFO", "json", stream=buf)
    c = a.test_client()
    c.get("/healthz")
    c.get("/static/css/app.css")
    assert '"http_request"' not in buf.getvalue()


def test_scan_lifecycle_events_are_logged_with_ids(site):
    buf = io.StringIO()
    a = _app()
    configure_logging("INFO", "json", stream=buf)
    c = a.test_client()
    r = c.post("/api/scan", json={"url": site + "/?q=private-token", "options": {"max_pages": 2}},
               headers={"X-Request-ID": "req-scan-0001"})
    scan_id = r.get_json()["scan"]["id"]
    for _ in range(300):
        if c.get(f"/api/scan/{scan_id}").get_json()["scan"]["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    time.sleep(0.2)
    events = [json.loads(line) for line in buf.getvalue().splitlines()]
    by_event = {e.get("event"): e for e in events if e.get("scan_id") == scan_id}
    assert {"scan_queued", "scan_started", "scan_finished"} <= set(by_event)
    assert by_event["scan_queued"]["request_id"] == "req-scan-0001"     # request -> scan correlation
    assert by_event["scan_queued"]["target"] == site + "/?[redacted]" and "private-token" not in buf.getvalue()
    fin = by_event["scan_finished"]
    assert fin["status"] == "completed" and fin["pages"] >= 1 and fin["availability_state"] == "available"


def test_failed_scan_is_logged_with_traceback(site, monkeypatch):
    import jobs
    buf = io.StringIO()
    a = _app()
    configure_logging("INFO", "json", stream=buf)

    def boom(*args, **kw):
        raise RuntimeError("engine exploded")

    monkeypatch.setattr(jobs, "run_scan", boom)
    c = a.test_client()
    scan_id = c.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    for _ in range(100):
        scan = c.get(f"/api/scan/{scan_id}").get_json()["scan"]
        if scan["status"] == "failed":
            break
        time.sleep(0.05)
    assert scan["error"] == "The scan failed unexpectedly (RuntimeError)."   # no internals leaked to the client
    failed = [json.loads(line) for line in buf.getvalue().splitlines() if '"scan_failed"' in line]
    assert failed and "engine exploded" in failed[0]["exc"]


def test_text_format_is_readable():
    buf = io.StringIO()
    log = configure_logging("INFO", "text", stream=buf)
    log.getChild("test").info("hello", extra={"event": "demo", "n": 3})
    line = buf.getvalue().strip()
    assert "INFO" in line and "webcheck.test hello" in line and "event=demo" in line and "n=3" in line


def test_configure_logging_is_idempotent():
    buf = io.StringIO()
    configure_logging("INFO", "text", stream=io.StringIO())
    log = configure_logging("INFO", "text", stream=buf)
    log.info("once")
    assert buf.getvalue().count("once") == 1


# ---------------------------------------------------------------- proxies that do not add every header
def test_proxy_proto_and_host_hops_default_to_the_proxy_hops():
    s = load_settings({"WEBCHECK_TRUST_PROXY": "2"})
    assert (s.trust_proxy_hops, s.trust_proxy_proto_hops, s.trust_proxy_host_hops) == (2, 2, 2)
    s = load_settings({"WEBCHECK_TRUST_PROXY": "2", "WEBCHECK_TRUST_PROXY_PROTO": "1", "WEBCHECK_TRUST_PROXY_HOST": "0"})
    assert (s.trust_proxy_hops, s.trust_proxy_proto_hops, s.trust_proxy_host_hops) == (2, 1, 0)


@pytest.mark.parametrize("env", [
    {"WEBCHECK_TRUST_PROXY_PROTO": "1"},                                   # no proxies trusted at all
    {"WEBCHECK_TRUST_PROXY": "1", "WEBCHECK_TRUST_PROXY_PROTO": "2"},      # more than the proxies
    {"WEBCHECK_TRUST_PROXY": "2", "WEBCHECK_TRUST_PROXY_HOST": "-1"},
    {"WEBCHECK_TRUST_PROXY": "2", "WEBCHECK_TRUST_PROXY_HOST": "yes"},
    {"WEBCHECK_TRUST_PROXY": "2", "WEBCHECK_TRUST_PROXY_HOST": "\u00b2"},   # '²'.isdigit() is True (GR-16)
])
def test_invalid_proxy_part_hops_are_rejected(env):
    with pytest.raises(ConfigError):
        load_settings(env)


def _probe(a):
    from flask import request

    @a.route("/_probe")
    def probe():
        return {"addr": request.remote_addr, "scheme": request.scheme, "host": request.host}
    return a.test_client()


GOOGLE_LB = {"X-Forwarded-For": "6.6.6.6, 1.2.3.4, 34.120.0.1", "X-Forwarded-Proto": "https",
             "X-Forwarded-Host": "evil.example, attacker.example", "Host": "webcheck.example.com"}


def test_google_load_balancer_headers_with_the_documented_settings():
    """docs/CLOUD_ARCHITECTURE.md: the LB appends the client and itself to X-Forwarded-For, sends one
    X-Forwarded-Proto, and passes a client's X-Forwarded-Host through."""
    c = _probe(_app(WEBCHECK_TRUST_PROXY="2", WEBCHECK_TRUST_PROXY_PROTO="1", WEBCHECK_TRUST_PROXY_HOST="0"))
    got = c.get("/_probe", headers=GOOGLE_LB).get_json()
    assert got == {"addr": "1.2.3.4", "scheme": "https", "host": "webcheck.example.com"}


def test_one_hop_count_for_everything_gets_google_load_balancer_headers_wrong():
    """Why the separate settings exist: with 2 for every header the scheme is lost and a spoofed host is taken."""
    got = _probe(_app(WEBCHECK_TRUST_PROXY="2")).get("/_probe", headers=GOOGLE_LB).get_json()
    assert got["scheme"] == "http" and got["host"] == "evil.example"
