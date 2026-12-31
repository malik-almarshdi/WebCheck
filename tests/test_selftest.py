"""Regression tests for what WebCheck found when it scanned itself (self-test round 1, docs/SELFTEST.md).

ST-01  /api/scans answered without a session while WebCheck's own API document said a session is required
       (anonymous quick scans are open in development): the document now says so per instance, and the API
       engine no longer calls a different anonymous answer a High data exposure.
ST-02  /api/projects/{id}/targets answers 403 to non-admins, undeclared in the document.
ST-03  The development server announced "Werkzeug/x Python/x" in every Server header.
ST-04  The signed-in browser crawl spent its page budget on many pages of one kind (website pages) and never
       reached project, report and administration pages.
And WebCheck's API engine run against WebCheck's own API: every operation matches the document.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from scanner import api_tests
from scanner.http_client import SafeHttpClient
from webcheck.openapi import ANONYMOUS_SCAN_PATHS, document


@pytest.fixture(autouse=True)
def _dev_hosts(monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")


def test_st01_document_declares_anonymous_scans_only_when_open():
    closed, open_ = document("/"), document("/", anonymous_scans=True)
    for path in ANONYMOUS_SCAN_PATHS:
        assert "security" not in closed["paths"][path]["get"]               # global: session required
        assert open_["paths"][path]["get"]["security"] == [{}, {"session": []}]
    assert open_["paths"]["/api/projects"]["get"].get("security") is None and open_["security"] == [{"session": []}]


def _server(routes):
    class H(BaseHTTPRequestHandler):
        def do_GET(h):
            authed = h.headers.get("Cookie") == "session=s3cret-value"
            status, body = routes[h.path.split("?")[0]](authed)
            data = json.dumps(body).encode()
            h.send_response(status)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)

        def log_message(h, *a):
            pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def _spec(security=None):
    op = {"responses": {"200": {"description": "ok"}}}
    if security is not None:
        op["security"] = security
    return {"openapi": "3.0.0", "info": {"title": "t"}, "security": [{"s": []}],
            "components": {"securitySchemes": {"s": {"type": "apiKey", "in": "cookie", "name": "session"}}},
            "paths": {"/list": {"get": op}}}


@pytest.mark.parametrize("anon_body,security,expected", [
    ({"items": ["a", "b"]}, None, "high"),          # the same data without credentials: exposure
    ({"items": []}, None, "medium"),                # answers anonymously with other data: undocumented or a bug
    ({"items": []}, [{}, {"s": []}], None),         # documented as allowed anonymously: no finding
])
def test_st01_anonymous_answers_are_rated_by_what_they_return(anon_body, security, expected):
    s = None
    try:
        doc = _spec(security)
        s = _server({"/spec.json": lambda a: (200, doc),
                     "/list": lambda a: (200, {"items": ["a", "b"]} if a else anon_body)})
        base = f"http://127.0.0.1:{s.server_port}"
        checks, _ = api_tests.run_api_tests(SafeHttpClient(), base + "/spec.json", base,
                                            {"Cookie": "session=s3cret-value"})
        sev = [f.severity for c in checks if c.check_id == "api_auth" for f in c.findings]
        assert sev == ([expected] if expected else [])
    finally:
        if s:
            s.shutdown()


def test_st02_targets_declares_403():
    assert "403" in document()["paths"]["/api/projects/{project_id}/targets"]["get"]["responses"]


def test_st03_development_server_banner_has_no_versions():
    import app as app_module
    from werkzeug.serving import WSGIRequestHandler
    saved = WSGIRequestHandler.server_version, WSGIRequestHandler.sys_version
    try:
        app_module._quiet_dev_server()
        h = WSGIRequestHandler.__new__(WSGIRequestHandler)
        assert h.version_string().strip() == "WebCheck"
    finally:
        WSGIRequestHandler.server_version, WSGIRequestHandler.sys_version = saved


def test_st04_crawl_groups_pages_by_kind():
    from webcheck.browser.child import PER_PATTERN, _pattern
    a = _pattern("http://h/websites/57c5bd89-26e6-401f-8327-9e38962476ab")
    b = _pattern("http://h/websites/663f4a10-11d9-4382-a5d7-c1c9803938c2")
    assert a == b == "/websites/{id}?" and PER_PATTERN == 2
    assert _pattern("http://h/?scan=e2147388d56a49748e409d04b66c8273") == _pattern("http://h/?scan=2382f38675")
    assert _pattern("http://h/projects/7") != _pattern("http://h/websites/7")


def test_webchecks_api_engine_against_webchecks_own_api(db, tmp_path):
    """WebCheck tests WebCheck's own API through its document, signed in: no contract or auth findings."""
    from werkzeug.serving import make_server

    from test_auth import PASSWORD, make_app
    from test_review_round2 import client_for
    app = make_app(db, tmp_path)
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        c = client_for(app, "ana@example.com")
        pid = c.post("/api/projects", json={"name": "Self"}).get_json()["project"]["id"]
        wid = c.post("/api/websites", json={"url": base + "/x", "project_id": pid}).get_json()["website"]["id"]
        s = requests.Session()
        s.trust_env = False
        tok = re.search(r'name="csrf_token" value="([^"]+)"', s.get(base + "/login").text).group(1)
        s.post(base + "/login", data={"csrf_token": tok, "email": "ana@example.com", "password": PASSWORD})
        cookie = s.cookies.get("session")
        assert cookie
        checks, log = api_tests.run_api_tests(SafeHttpClient(), base + "/api/openapi.json", base,
                                              {"Cookie": f"session={cookie}"},
                                              examples={"project_id": pid, "website_id": wid})
        by = {ch.check_id: ch for ch in checks}
        problems = [f"{f.issue_type}: {f.description}" for ch in checks for f in ch.findings]
        assert by["api_spec"].status == "passed" and len(log["requests"]) >= 25, by["api_spec"].summary
        assert not by["api_contract"].findings and not by["api_auth"].findings, problems
        assert all(r["method"] in ("GET", "HEAD", "OPTIONS") for r in log["requests"])
    finally:
        server.shutdown()
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()



def test_st05_duplicate_titles_respect_canonical_urls():
    """/login and /login?next=… are one page (same canonical URL): not a duplicate; two real pages are."""
    from scanner.crawler import CrawlResult, Page
    from scanner.seo_checker import check_titles

    def pg(url, canonical):
        return Page(url=url, final_url=url, depth=0, status_code=200, elapsed_ms=1, content_type="text/html",
                    headers={}, is_html=True, title="Sign in", has_title_tag=True, canonical=canonical)
    one = CrawlResult(start_url="http://h/", base_host="h", pages=[pg("http://h/login", "http://h/login"),
                                                    pg("http://h/login?next=/x", "http://h/login")])
    two = CrawlResult(start_url="http://h/", base_host="h", pages=[pg("http://h/login", None), pg("http://h/signin", None)])
    assert not [f for f in check_titles(one).findings if f.issue_type == "Duplicate page title"]
    assert [f for f in check_titles(two).findings if f.issue_type == "Duplicate page title"]


def test_st05_webcheck_pages_declare_their_canonical_url(db, tmp_path):
    from test_auth import make_app
    app = make_app(db, tmp_path)
    try:
        html = app.test_client().get("/login?next=/overview").get_data(as_text=True)
        assert '<link rel="canonical" href="/login">' in html       # relative: no Host header in it (SR-10)
        evil = app.test_client().get("/login", headers={"Host": "evil.example"}).get_data(as_text=True)
        assert "evil.example" not in evil
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_st06_project_page_fits_a_phone(db, tmp_path):
    """Self-test round 2: the test-login table made the project page 70 px wider than a phone screen."""
    from test_auth import make_app
    from test_review_round2 import client_for
    app = make_app(db, tmp_path)
    try:
        c = client_for(app, "ana@example.com")
        pid = c.post("/api/projects", json={"name": "P"}).get_json()["project"]["id"]
        c.post(f"/api/projects/{pid}/credentials", json={"name": "a long credential name for the table",
                                                        "kind": "bearer_token", "fields": {"origin": "https://a.example",
                                                                                       "token": "abcdefgh"}})
        html = c.get(f"/projects/{pid}").get_data(as_text=True)
        for table_id in ("credentialsTable",):
            i = html.index(f'id="{table_id}"')
            assert html.rfind('<div class="table-responsive">', 0, i) > html.rfind("</div>", 0, i), table_id
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_sr05_every_json_get_route_is_in_the_api_document(db, tmp_path):
    """Review SR-05: the document must not drift from the routes (each GET /api route described or excluded)."""
    from test_auth import make_app
    from webcheck.openapi import NOT_DESCRIBED
    app = make_app(db, tmp_path)
    try:
        doc = app.test_client().get("/api/openapi.json").get_json()
        routes = {r.rule.replace("<", "{").replace(">", "}") for r in app.url_map.iter_rules()
                  if "GET" in r.methods and r.rule.startswith("/api/")}
        missing = routes - set(doc["paths"]) - set(NOT_DESCRIBED)
        stale = set(doc["paths"]) - routes - {"/healthz"}
        assert not missing and not stale, (missing, stale)
        assert doc["components"]["securitySchemes"]["session"]["name"] == app.config["SESSION_COOKIE_NAME"]
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_stored_times_come_back_in_utc_whatever_the_database_time_zone(db):
    """Self-test round 6 (manual): the websites page showed 17:08 "UTC" for a scan made at 14:08 UTC because
    the PostgreSQL server ran in Asia/Riyadh. Sessions are pinned to UTC."""
    from sqlalchemy import text
    from sqlalchemy.engine import make_url

    from webcheck.db import Database
    name = make_url(db.url).database
    with db.engine.begin() as c:
        c.execute(text(f'alter database "{name}" set timezone = \'Asia/Riyadh\''))
    fresh = Database(db.url, pool_size=1)
    try:
        with fresh.engine.connect() as c:
            assert c.execute(text("show timezone")).scalar() == "UTC"
            assert c.execute(text("select now()")).scalar().utcoffset().total_seconds() == 0
    finally:
        fresh.engine.dispose()
        with db.engine.begin() as c:
            c.execute(text(f'alter database "{name}" reset timezone'))
