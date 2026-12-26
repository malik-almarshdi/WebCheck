"""Log sanitisation regression tests (M0 review, item 4).

Logs must never contain credentials, query strings, tokens or secret-looking
path segments: not in WebCheck's own fields, not in messages, not in
tracebacks, and not in the development server's request lines.
"""
import io
import json
import logging
import time

import pytest

import jobs
from config import load_settings
from log_safety import REDACTED, looks_secret, redact_path, redact_url, scrub_text
from logging_config import configure_logging

SECRETS = [
    "hunter2", "S3cr3tP4ss", "private-token-value", "Zx9kQ2mP7vL4tR8wYb3N",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl",
    "0f8fad5b-d9cb-469f-a165-70867728950e", "9f86d081884c7d659a2feaa0c55ad015",
    "alice@example.com", "sk_live_51HxYzAbCdEf0123456789",
]


# ---------------------------------------------------------------- redact_url
@pytest.mark.parametrize("url, expected", [
    ("https://user:hunter2@shop.example/account", "https://shop.example/account"),
    ("https://shop.example/search?q=shoes&token=hunter2", "https://shop.example/search?[redacted]"),
    ("https://shop.example/#access_token=hunter2", "https://shop.example/"),
    ("https://shop.example/reset/hunter2", "https://shop.example/reset/[redacted]"),
    ("https://shop.example/reset-password/abc", "https://shop.example/reset-password/[redacted]"),
    ("https://shop.example/invite/Zx9kQ2mP7vL4tR8wYb3N/accept", "https://shop.example/invite/[redacted]/accept"),
    ("https://shop.example/u/0f8fad5b-d9cb-469f-a165-70867728950e", "https://shop.example/u/[redacted]"),
    ("https://shop.example/files/9f86d081884c7d659a2feaa0c55ad015.pdf", "https://shop.example/files/[redacted]"),
    ("https://shop.example/f/9f86d081884c7d659a2feaa0c55ad015", "https://shop.example/f/[redacted]"),
    ("https://shop.example/j/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln", "https://shop.example/j/[redacted]"),
    ("https://shop.example/users/alice@example.com", "https://shop.example/users/[redacted]"),
    ("https://shop.example/cart;jsessionid=ABC123", "https://shop.example/[redacted]"),
    ("https://api.example/v1/keys/sk_live_51HxYzAbCdEf0123456789", "https://api.example/v1/keys/[redacted]"),
    ("https://shop.example/a/sk_live_51HxYzAbCdEf0123456789", "https://shop.example/a/[redacted]"),
    ("https://shop.example/a/%73ecret%3Dvalue", "https://shop.example/a/[redacted]"),
    ("http://[2001:db8::1]:8080/x?y=1", "http://[2001:db8::1]:8080/x?[redacted]"),
    ("http://127.0.0.1:5000/", "http://127.0.0.1:5000/"),
])
def test_redact_url(url, expected):
    assert redact_url(url) == expected


@pytest.mark.parametrize("path", [
    "/", "/about", "/blog/2024/my-first-post", "/static/css/app.css", "/products/shoes-size-42",
    "/static/vendor/fonts/jetbrains-mono-latin-500-normal.woff2", "/api/scans", "/healthz",
    "/en-us/docs/getting-started", "/images/logo-2x.png", "/2026/12/26/release-notes",
])
def test_ordinary_paths_are_kept(path):
    assert redact_path(path) == path


def test_redaction_is_idempotent():
    for url in ["https://u:p@h.example/reset/Zx9kQ2mP7vL4tR8wYb3N?token=a#f", "http://127.0.0.1:1/?q=1",
                "http://[::1]/invite/abc"]:
        once = redact_url(url)
        assert redact_url(once) == once and scrub_text(once) == once


def test_unparsable_url_is_fully_redacted():
    assert redact_url("http://[::1/broken?token=hunter2") == REDACTED


def test_looks_secret_ignores_redacted_marker_and_short_words():
    assert not looks_secret(REDACTED) and not looks_secret("pricing") and not looks_secret("v2")


# ---------------------------------------------------------------- scrub_text
@pytest.mark.parametrize("text, secret", [
    ("Authorization: Bearer abcDEF123456789xyz", "abcDEF123456789xyz"),
    ("login failed password=hunter2 for user", "hunter2"),
    ('payload {"api_key": "sk_live_51HxYzAbCdEf0123456789"}', "sk_live_51HxYzAbCdEf0123456789"),
    ("Max retries exceeded with url: /reset/S3cr3tP4ss?x=1 (Caused by NewConnectionError)", "S3cr3tP4ss"),
    ("404 Client Error: Not Found for url: https://u:hunter2@h.example/p?token=abc", "hunter2"),
    ('127.0.0.1 - - [26/Dec/2026 10:00:00] "GET /api/x?token=private-token-value HTTP/1.1" 200 -',
     "private-token-value"),
    ("cookie=session=Zx9kQ2mP7vL4tR8wYb3N", "Zx9kQ2mP7vL4tR8wYb3N"),
    ('127.0.0.1 - - [26/Dec/2026 10:00:00] "GET /reset/Zx9kQ2mP7vL4tR8wYb3N HTTP/1.1" 404 -',
     "Zx9kQ2mP7vL4tR8wYb3N"),
    ('"POST /invite/private-token-value/accept HTTP/1.1" 200', "private-token-value"),
])
def test_scrub_text_removes_secrets(text, secret):
    out = scrub_text(text)
    assert secret not in out and REDACTED in out


def test_scrub_text_keeps_ordinary_messages():
    for msg in ["scan finished", "HTTP status code: 500", "WebCheck 1.1.0 running on http://127.0.0.1:5000/",
                "Traceback (most recent call last):\n  File \"/srv/app/jobs.py\", line 10, in _run"]:
        assert scrub_text(msg) == msg


# ---------------------------------------------------------------- end to end through the app
def _app():
    from app import create_app
    a = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1"}))
    a.config["TESTING"] = True
    return a


@pytest.fixture(params=["json", "text"])
def captured(request):
    buf = io.StringIO()
    app = _app()
    configure_logging("DEBUG", request.param, stream=buf)
    yield app, buf
    app.extensions["webcheck_jobs"].shutdown(timeout=10)
    configure_logging("INFO", "text")


def _assert_clean(output):
    for s in SECRETS:
        assert s not in output, f"secret {s!r} reached the log"


def test_access_log_redacts_sensitive_paths_and_query_strings(captured):
    app, buf = captured
    c = app.test_client()
    c.get("/reset-password/Zx9kQ2mP7vL4tR8wYb3N?token=hunter2&email=alice@example.com")
    c.get("/u/0f8fad5b-d9cb-469f-a165-70867728950e/keys/sk_live_51HxYzAbCdEf0123456789")
    c.get("/static/css/app.css?v=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl")
    c.post("/api/scan?api_key=S3cr3tP4ss", json={"url": "notaurl"}, headers={"Origin": "https://evil.example"})
    out = buf.getvalue()
    _assert_clean(out)
    assert "/reset-password/[redacted]" in out          # the access log never includes query strings
    assert "/u/[redacted]/keys/[redacted]" in out
    assert "path=/static/css/app.css " in out or '"path": "/static/css/app.css"' in out
    assert "?" not in "".join(ln for ln in out.splitlines() if "http_request" in ln)
    assert "csrf_blocked" in out


def test_access_log_keeps_route_and_scan_id(captured):
    app, buf = captured
    scan_id = "a" * 32
    app.test_client().get(f"/api/scan/{scan_id}")
    lines = [ln for ln in buf.getvalue().splitlines() if "http_request" in ln]
    assert lines
    line = lines[-1]
    assert "/api/scan/<scan_id>" in line and scan_id in line


def test_scan_target_with_tokens_is_redacted_in_every_event(captured, site):
    app, buf = captured
    c = app.test_client()
    target = site + "/invite/Zx9kQ2mP7vL4tR8wYb3N?token=hunter2#access_token=private-token-value"
    r = c.post("/api/scan", json={"url": target, "options": {"max_pages": 1, "max_depth": 0}})
    assert r.status_code == 202
    scan_id = r.get_json()["scan"]["id"]
    for _ in range(200):
        if c.get(f"/api/scan/{scan_id}").get_json()["scan"]["status"] not in ("queued", "running"):
            break
        time.sleep(0.05)
    out = buf.getvalue()
    _assert_clean(out)
    assert site + "/invite/[redacted]?[redacted]" in out
    assert "scan_finished" in out


def test_url_with_credentials_is_rejected_and_never_logged(captured):
    app, buf = captured
    r = app.test_client().post("/api/scan", json={"url": "https://alice:hunter2@example.com/"})
    assert r.status_code == 400
    _assert_clean(buf.getvalue())


def test_failed_scan_traceback_is_scrubbed(captured, site, monkeypatch):
    app, buf = captured

    def boom(url, options, progress=None, cancel_event=None):
        raise ConnectionError("HTTPSConnectionPool(host='h.example', port=443): Max retries exceeded with url: "
                              "/reset/S3cr3tP4ss?token=hunter2 (Caused by x); see "
                              "https://alice:private-token-value@h.example/a?sig=Zx9kQ2mP7vL4tR8wYb3N")

    monkeypatch.setattr(jobs, "run_scan", boom)
    c = app.test_client()
    scan_id = c.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    for _ in range(100):
        if c.get(f"/api/scan/{scan_id}").get_json()["scan"]["status"] == "failed":
            break
        time.sleep(0.05)
    time.sleep(0.1)
    out = buf.getvalue()
    assert "scan_failed" in out and "ConnectionError" in out and "Traceback" in out
    _assert_clean(out)


def test_messages_and_extra_fields_are_scrubbed(captured):
    app, buf = captured
    log = logging.getLogger("webcheck.test")
    log.warning("calling https://u:hunter2@h.example/x?token=S3cr3tP4ss with Bearer abcDEF123456789xyz",
                extra={"event": "test_event", "url": "https://h.example/reset/private-token-value",
                       "note": "password=S3cr3tP4ss", "obj": ["api_key=sk_live_51HxYzAbCdEf0123456789"]})
    out = buf.getvalue()
    assert "test_event" in out
    _assert_clean(out)


def test_werkzeug_request_lines_are_scrubbed(captured):
    app, buf = captured
    wz_buf = io.StringIO()
    handler = logging.StreamHandler(wz_buf)
    wz = logging.getLogger("werkzeug")
    old_level = wz.level
    wz.setLevel(logging.INFO)                 # as the development server does
    wz.addHandler(handler)
    try:
        wz.info('%s - - [%s] "%s" %s -', "127.0.0.1", "26/Dec/2026 10:00:00",
                "GET /reset/Zx9kQ2mP7vL4tR8wYb3N?token=hunter2 HTTP/1.1", 200)
    finally:
        wz.removeHandler(handler)
        wz.setLevel(old_level)
    line = wz_buf.getvalue()
    assert "GET /reset/[redacted]?[redacted] HTTP/1.1" in line
    _assert_clean(line)


def test_json_log_lines_stay_valid_json():
    buf = io.StringIO()
    app = _app()
    configure_logging("DEBUG", "json", stream=buf)
    try:
        app.test_client().get('/healthz?token=hunter2&x="quoted"')
        app.test_client().get("/reset/Zx9kQ2mP7vL4tR8wYb3N")
    finally:
        configure_logging("INFO", "text")
    lines = buf.getvalue().splitlines()
    assert len(lines) >= 2
    records = [json.loads(ln) for ln in lines]                 # every line still parses
    assert any(r.get("path") == "/reset/[redacted]" for r in records)
    _assert_clean(buf.getvalue())
