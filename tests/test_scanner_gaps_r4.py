"""Regression tests for the scanner gaps the blind benchmark exposed (self-test round 4, docs/SELFTEST.md).

Each uses a stub site written for the test (not the benchmark): the checks are generic, the blind benchmark
only showed they were missing.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from scanner import api_tests, browser_checks
from scanner.http_client import SafeHttpClient
from scanner.security_extra import (DB_ERRORS, check_db_errors, check_exposed_files, check_open_redirect,
                                    check_reflection)


@pytest.fixture(autouse=True)
def _dev_hosts(monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")


def serve(handler):
    class H(BaseHTTPRequestHandler):
        def do_GET(h):
            status, headers, body = handler(h)
            data = body.encode() if isinstance(body, str) else body
            h.send_response(status)
            for k, v in headers.items():
                h.send_header(k, v)
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)

        def log_message(h, *a):
            pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_port}"


HTML = {"Content-Type": "text/html"}


def test_reflection_into_a_javascript_string_is_found_and_escaped_strings_are_not():
    def h(r):
        q = parse_qs(urlsplit(r.path).query).get("theme", [""])[0]
        if urlsplit(r.path).path == "/raw":
            return 200, HTML, f"<html><script>var theme='{q}';</script></html>"
        safe = q.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("<", "\\u003c")
        return 200, HTML, f"<html><script>var theme='{safe}';</script></html>"
    s, base = serve(h)
    try:
        res = check_reflection(SafeHttpClient(), [base + "/raw?theme=light", base + "/safe?theme=light"])
        assert [f.url for f in res.findings] == [base + "/raw?theme=light"]
        assert "script" in res.findings[0].issue_type
    finally:
        s.shutdown()


def test_sqlite_error_wording_and_error_details_after_bad_input():
    assert DB_ERRORS.search('unrecognized token: "\'Lisbon\'"')
    assert DB_ERRORS.search('near "Lisbon": syntax error')

    def h(r):
        q = parse_qs(urlsplit(r.path).query)
        if "city" in q and "'" in q["city"][0]:
            return 500, HTML, '<pre>OperationalError: near "x": syntax error</pre>'
        if "year" in q and not q["year"][0].isdigit():
            return 500, HTML, "<pre>Traceback (most recent call last):\n  File app.py</pre>"
        return 200, HTML, "<html>ok</html>"
    s, base = serve(h)
    try:
        res = check_db_errors(SafeHttpClient(), [base + "/availability?city=Lisbon", base + "/report?year=2026"])
        assert [f.url for f in res.findings] == [base + "/availability?city=Lisbon"]
        assert [f.url for f in res.extra] == [base + "/report?year=2026"]
    finally:
        s.shutdown()


def test_exposed_files_are_found_and_soft_404_sites_are_not_judged():
    def h(r):
        path = urlsplit(r.path).path
        pages = {"/.env": "APP_SECRET=abc\nDB_PASSWORD=x\n", "/robots.txt": "Disallow: /old/\n",
                 "/backup/": "<html><title>Index of /backup/</title><a href=\"db.sql.bak\">db.sql.bak</a></html>",
                 "/old/": "<html><title>Index of /old/</title></html>"}
        return (200, HTML, pages[path]) if path in pages else (404, HTML, "no")
    s, base = serve(h)
    try:
        res = check_exposed_files(SafeHttpClient(), base + "/")
        got = {(urlsplit(f.url).path, f.severity) for f in res.findings}
        assert ("/.env", "high") in got and ("/backup/", "high") in got and ("/old/", "medium") in got
        assert not any(urlsplit(f.url).path == "/.git/HEAD" for f in res.findings)
    finally:
        s.shutdown()
    s, base = serve(lambda r: (200, HTML, "APP_SECRET=everything answers 200"))
    try:
        # QA phase: a catch-all site is judged, but answers equal to its missing-page answer are ignored
        res = check_exposed_files(SafeHttpClient(), base + "/")
        assert res.findings == [] and res.status == "passed" and "ignored" in res.summary
    finally:
        s.shutdown()


def test_open_redirect_found_and_relative_only_redirect_not():
    def h(r):
        u = urlsplit(r.path)
        target = parse_qs(u.query).get("url" if u.path == "/go" else "to", ["/"])[0]
        if u.path == "/next" and not target.startswith("/"):
            target = "/"
        return 302, {"Location": target}, ""
    s, base = serve(h)
    try:
        res = check_open_redirect(SafeHttpClient(), [base + "/go?url=https://partner.example/", base + "/next?to=/home"])
        assert [f.url for f in res.findings] == [base + "/go?url=https://partner.example/"]
    finally:
        s.shutdown()


def _api(routes, security=None):
    doc = {"openapi": "3.0.0", "info": {"title": "t"}, "security": [{"b": []}],
           "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
           "paths": {p: {"get": {"responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}
                     for p in routes}}

    def h(r):
        path = urlsplit(r.path).path
        if path == "/spec.json":
            return 200, {"Content-Type": "application/json"}, json.dumps(doc)
        if path not in routes:
            return 404, {"Content-Type": "application/json"}, json.dumps({"error": "not found"})
        status, headers, body = routes[path](r)
        return status, {"Content-Type": "application/json", **headers}, json.dumps(body)
    return serve(h)


def test_invalid_credentials_and_api_cors_reflection_are_found():
    good = "Bearer right-token-1"
    data = {"bookings": [{"id": 1}, {"id": 2}]}

    def prefix_only(r):        # accepts any bearer
        return (200, {}, data) if r.headers.get("Authorization", "").startswith("Bearer ") else (401, {}, {})

    def exact(r):              # the real thing, and reflects origins
        o = r.headers.get("Origin")
        cors = {"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"} if o else {}
        return (200, cors, data) if r.headers.get("Authorization") == good else (401, {}, {})
    s, base = _api({"/export": prefix_only, "/me": exact})
    try:
        checks, _ = api_tests.run_api_tests(SafeHttpClient(), base + "/spec.json", base, {"Authorization": good})
        found = {(f.check_id, f.issue_type, urlsplit(f.url).path) for c in checks for f in c.findings}
        assert ("api_auth", "Protected operation accepts an invalid credential", "/export") in found
        assert not any(i == "Protected operation accepts an invalid credential" and p == "/me" for _, i, p in found)
        assert any(c == "cors" and "credentials" in i for c, i, _ in found)
    finally:
        s.shutdown()


def test_browser_results_no_longer_raise_the_false_alarms_of_round_4():
    data = {"pages": [
        {"url": "http://s.example/go?url=https://partner.example/", "error": "Error: net::ERR_TUNNEL_CONNECTION_FAILED"},
        {"url": "http://s.example/admin/reports", "status": 403, "console": [
            {"type": "error", "text": "Failed to load resource: the server responded with a status of 403"}]},
        {"url": "http://s.example/help", "status": 200, "failed_requests": [
            {"url": "https://cdn.partner.example/w.js", "error": "net::ERR_TUNNEL_CONNECTION_FAILED"}]}]}
    nav = browser_checks.navigation(data)
    sev = {f.issue_type: f.severity for f in nav.findings}
    assert sev == {"Page left the authorised scope": "info", "Linked page refused to this account (HTTP 403)": "low"}
    assert browser_checks.console(data).findings == []
    net = browser_checks.network(data)
    assert net.findings == [] and "outside the test scope" in net.summary


def test_scorer_does_not_credit_a_version_banner_for_an_exposed_file():
    import importlib.util
    import os
    spec = importlib.util.spec_from_file_location("score_blind", os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "selftest", "score_blind.py"))
    sb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sb)
    truth = {"defects": [{"id": "D1", "class": "info_disclosure", "path": "/.env", "severity": "high"},
                         {"id": "D2", "class": "api_contract", "path": "/api/rooms/{id}", "severity": "low"}],
             "hard_negatives": []}
    res = {"findings": [{"check_id": "information_disclosure", "issue_type": "Software version disclosed",
                         "severity": "low", "url": "http://s/"},
                        {"check_id": "api_contract", "issue_type": "Response does not match its schema",
                         "severity": "medium", "url": "http://s/api/rooms/1"}]}
    out = sb.score(res, truth)
    assert [r["detected"] for r in out["rows"]] == [False, True]


def test_open_redirect_parameters_are_probed_even_behind_many_other_links():
    """Round 5: the redirect parameter came after 15 other parameters and was never probed."""
    def h(r):
        u = urlsplit(r.path)
        if u.path == "/go":
            return 302, {"Location": parse_qs(u.query)["url"][0]}, ""
        return 200, HTML, "<html>ok</html>"
    s, base = serve(h)
    try:
        pages = [f"{base}/p{i}?q={i}" for i in range(20)] + [base + "/go?url=https://partner.example/"]
        res = check_open_redirect(SafeHttpClient(), pages)
        assert [f.url for f in res.findings] == [base + "/go?url=https://partner.example/"]
    finally:
        s.shutdown()


def test_report_tables_scroll_inside_their_container():
    """Round 5: WebCheck's own HTML report was wider than a phone screen (tables)."""
    import os
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    html = open(os.path.join(root, "templates", "report.html"), encoding="utf-8").read()
    assert len(re.findall(r"<table", html)) == len(re.findall(r'<div class="tbl"><table', html)) > 0
    assert ".tbl { overflow-x: auto; }" in open(os.path.join(root, "static", "css", "report.css")).read()
