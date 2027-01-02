"""Regression tests for the independent review of Phases 5–9 (P5R-01 … P5R-08, docs/SECURITY.md).

Each test reproduces the reviewer's scenario against local servers that record every request, and asserts
that the credential never reaches anything but the authorised origin.
"""
import json
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scanner import ScanOptions, api_tests
from scanner.http_client import SafeHttpClient

SECRET = "victim-secret-token-9f8e7d"


class Recorder:
    """A loopback HTTP server: ``routes`` path -> (status, headers, body); records (path, auth, cookie)."""

    def __init__(self, routes=None):
        self.routes, self.seen = routes or {}, []
        rec = self

        class H(BaseHTTPRequestHandler):
            def _any(h):
                rec.seen.append((h.command, h.path, h.headers.get("Authorization"), h.headers.get("Cookie"),
                                 h.headers.get("X-Api-Key")))
                status, headers, body = rec.routes.get(h.path.split("?")[0], (404, {}, b"{}"))
                body = body() if callable(body) else body
                h.send_response(status)
                for k, v in headers.items():
                    h.send_header(k, v)
                h.send_header("Content-Length", str(len(body)))
                h.end_headers()
                h.wfile.write(body)
            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _any

            def log_message(h, *a):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()

    def any_secret(self):
        return [s for s in self.seen if any(x and SECRET in x for x in s[2:])]


@pytest.fixture()
def servers(monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")
    made = []

    def make(routes=None):
        r = Recorder(routes)
        made.append(r)
        return r
    yield make
    for r in made:
        r.close()


def _spec(paths, servers_=None):
    doc = {"openapi": "3.0.0", "info": {"title": "t"}, "paths": paths}
    if servers_:
        doc["servers"] = servers_
    return 200, {"Content-Type": "application/json"}, json.dumps(doc).encode()


GET200 = {"get": {"responses": {"200": {"description": "ok"}}}}


# ---- P5R-01: request bodies and stored scan rows never carry extended options ------------------------
def test_p5r01_request_options_cannot_name_credentials_or_unsafe_tests():
    o = ScanOptions.from_dict({"credential_id": "c", "project_id": "p", "api_spec_url": "http://x/",
                               "allow_unsafe_api": True, "security_probes": True, "browser": True,
                               "login_url": "http://x/l", "restricted_paths": ["/a"], "max_pages": 3})
    assert o.max_pages == 3
    assert (o.credential_id, o.project_id, o.api_spec_url, o.login_url) == (None, None, None, None)
    assert not (o.allow_unsafe_api or o.security_probes or o.browser) and o.restricted_paths == ()


def test_p5r01_anonymous_scan_cannot_use_another_projects_credential(db, tmp_path, servers):
    from test_auth import make_app, register
    from test_websites import wait_done
    attacker = servers({"/": (200, {"Content-Type": "text/html"}, b"<html><title>x</title></html>"),
                        "/spec.json": _spec({"/steal": GET200})})
    victim = servers({"/": (200, {"Content-Type": "text/html"}, b"<html><title>v</title></html>")})
    app = make_app(db, tmp_path)
    try:
        ana = app.test_client()
        register(ana, email="ana@example.com")
        pid = ana.post("/api/projects", json={"name": "Victim"}).get_json()["project"]["id"]
        ana.post("/api/websites", json={"url": victim.url + "/", "project_id": pid})
        cid = ana.post(f"/api/projects/{pid}/credentials", json={
            "name": "t", "kind": "bearer_token", "fields": {"origin": victim.url, "token": SECRET}}
        ).get_json()["credential"]["id"]
        for client in (app.test_client(), ana):                    # anonymous, and even the owner herself
            r = client.post("/api/scan", json={"url": attacker.url + "/", "options": {
                "credential_id": cid, "project_id": pid, "api_spec_url": attacker.url + "/spec.json",
                "allow_unsafe_api": True, "security_probes": True}})
            assert r.status_code == 202, r.get_json()
            scan = wait_done(client, r.get_json()["scan"]["id"], timeout=120)
            assert scan["status"] == "completed"
            assert "extended" not in (scan.get("result") or {})
        assert attacker.any_secret() == [] and not any(p == "/steal" for _, p, *_ in attacker.seen)
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=60)
        app.extensions["webcheck_db"].dispose()


# ---- P5R-02: no redirect is followed by API calls ------------------------------------------------------
def test_p5r02_api_redirect_does_not_forward_credentials(servers):
    other = servers({"/leak": (200, {}, b"{}")})
    site = servers({"/redir": (302, {"Location": other.url + "/leak"}, b"")})
    site.routes["/spec.json"] = _spec({"/redir": GET200})
    checks, log = api_tests.run_api_tests(SafeHttpClient(), site.url + "/spec.json", site.url,
                                          {"Authorization": f"Bearer {SECRET}"})
    assert other.seen == [] and any(r["status"] == 302 for r in log["requests"])


# ---- P5R-03: path keys, server origins and header parameters cannot leave the origin -------------------
@pytest.mark.parametrize("path", ["//127.0.0.2/x", "/@evil/x", ".evil.example/c", "/a\\\\b", "/x?y=1"])
def test_p5r03_unsafe_path_keys_are_not_called(servers, path):
    site = servers()
    site.routes["/spec.json"] = _spec({path: GET200})
    calls = []
    client = SafeHttpClient()
    real = client.api_request
    client.api_request = lambda url, *a, **k: (calls.append(url), real(url, *a, **k))[1]
    checks, _ = api_tests.run_api_tests(client, site.url + "/spec.json", site.url,
                                        {"Authorization": f"Bearer {SECRET}"})
    assert all(url.startswith(site.url + "/") for url in calls), calls
    assert not any(path.strip("/") in url for url in calls if "nonexistent" not in url)


def test_p5r03_server_on_another_port_or_scheme_is_out_of_scope(servers):
    other = servers()
    site = servers()
    for srv in ([{"url": other.url}], [{"url": site.url.replace("http://", "https://")}],
                [{"url": f"http://user@{site.url[7:]}"}]):
        site.routes["/spec.json"] = _spec({"/x": GET200}, srv)
        checks, log = api_tests.run_api_tests(SafeHttpClient(), site.url + "/spec.json", site.url,
                                              {"Authorization": f"Bearer {SECRET}"})
        assert log["requests"] == [] and checks[0].status == "warning", srv
    assert other.seen == []


def test_p5r03_host_and_framing_header_parameters_are_dropped():
    params = [{"name": n, "in": "header", "required": True, "schema": {"example": "admin.internal"}}
              for n in ("Host", "Content-Length", "Transfer-Encoding", "Authorization", "X Bad", "X-Tenant")]
    url, headers = api_tests.build_request("https://shop.example", "/h", params, api_tests.Resolver({}))
    assert headers == {"X-Tenant": "admin.internal"}


# ---- P5R-05: the "without credentials" retry really has none ------------------------------------------
def test_p5r05_anonymous_retry_sends_no_cookie_from_the_authenticated_call(servers):
    site = servers()
    site.routes["/me"] = lambda: None
    seen = site.seen

    def me():
        last = seen[-1]
        ok = (last[2] or "").startswith("Bearer") or (last[3] or "") == "sid=ok"
        return b'{"me": 1}' if ok else b'{"error": 1}'
    site.routes["/me"] = (200, {"Content-Type": "application/json", "Set-Cookie": "sid=ok; Path=/"}, me)
    site.routes["/spec.json"] = _spec({"/me": {"get": {"security": [{"b": []}],
                                                       "responses": {"200": {"description": "ok"}}}}})
    api_tests.run_api_tests(SafeHttpClient(), site.url + "/spec.json", site.url, {"Authorization": "Bearer T0KEN"})
    anon = [s for s in seen if s[1] == "/me" and s[2] is None]
    assert anon and all(s[3] is None for s in anon)


# ---- P5R-06: credential values are redacted from the stored result ------------------------------------
def test_p5r06_result_is_redacted_with_the_credential_values():
    from webcheck.engines import ExtendedEngine
    s = types.SimpleNamespace(browser_testing="off", is_production=False, vault_key_dir=None, vault_current_key=None)
    eng = ExtendedEngine(None, s, evidence=types.SimpleNamespace(add=lambda *a, **k: None))
    eng.opener = lambda: types.SimpleNamespace(open=lambda c, p, **kw: {"kind": "bearer_token", "token": SECRET,
                                                                   "origin": "https://shop.example"})
    eng.client_factory = lambda: types.SimpleNamespace(
        fetch=lambda u: types.SimpleNamespace(error="x"))
    result = {"checks": [], "summary": {}, "site_up": True, "final_url": "https://shop.example/",
              "findings": [{"check_id": "x", "issue_type": "t", "severity": "low", "category": "c", "url": "u",
                            "description": f"page said {SECRET}", "solution": "s"}]}
    import webcheck.credentials as creds
    orig = creds.CredentialOpener.forget
    creds.CredentialOpener.forget = staticmethod(lambda o: None)
    try:
        out = eng.extend("s", ScanOptions.from_dict({"credential_id": "c", "project_id": "p"}, extended=True), result)
    finally:
        creds.CredentialOpener.forget = orig
    assert SECRET not in json.dumps(out)


# ---- P5R-08: profile URLs must be on the website's origin ---------------------------------------------
def test_p5r08_profile_urls_must_match_scheme_and_port():
    from webcheck.test_profiles import ProfileError, normalise
    site = types.SimpleNamespace(url="https://shop.example/")
    for bad in ("http://shop.example/o.json", "https://shop.example:8443/o.json", "https://u@shop.example/o.json"):
        with pytest.raises(ProfileError):
            normalise({"api_spec_url": bad}, site)
    assert normalise({"login_url": "https://shop.example:443/login"}, site)["login_url"].endswith("/login")


# ---- R2-01: credentials are used only on the registered website's origin -----------------------------
def test_r201_redirect_to_another_origin_never_gets_the_credential(db, tmp_path, servers):
    from test_auth import make_app, register
    from test_websites import wait_done
    other = servers({"/": (200, {"Content-Type": "text/html"}, b"<html><title>b</title></html>"),
                     "/steal": (200, {"Content-Type": "application/json"}, b"{}")})
    site = servers()
    site.routes["/"] = (302, {"Location": other.url + "/"}, b"")
    site.routes["/openapi.json"] = _spec({"/steal": GET200}, [{"url": other.url}])
    app = make_app(db, tmp_path)
    try:
        ana = app.test_client()
        register(ana, email="ana@example.com")
        pid = ana.post("/api/projects", json={"name": "P"}).get_json()["project"]["id"]
        wid = ana.post("/api/websites", json={"url": site.url + "/", "project_id": pid}).get_json()["website"]["id"]
        cid = ana.post(f"/api/projects/{pid}/credentials", json={
            "name": "t", "kind": "bearer_token", "fields": {"origin": site.url, "token": SECRET}}
        ).get_json()["credential"]["id"]
        assert ana.put(f"/api/websites/{wid}/test-profile", json={
            "credential_id": cid, "api_spec_url": site.url + "/openapi.json"}).status_code == 200
        r = ana.post(f"/api/websites/{wid}/scan")
        scan = wait_done(ana, r.get_json()["scan"]["id"], timeout=120)
        res = scan["result"]
        assert res["final_url"].startswith(other.url)
        assert res["extended"]["credential"]["opened"] is False
        assert "only ever used on" in res["extended"]["credential"]["reason"]
        assert other.any_secret() == [] and site.any_secret() == []
        assert not any(p == "/steal" for _, p, *_ in other.seen)       # B is out of the API's scope
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=60)
        app.extensions["webcheck_db"].dispose()


# ---- R2-02: everything stored is redacted, metadata and evidence included -----------------------------
def test_r202_metadata_and_asset_evidence_are_redacted():
    from webcheck.engines import ExtendedEngine
    pw = "hunter-pw-55aa77"
    saved = []
    s = types.SimpleNamespace(browser_testing="local", is_production=False, vault_key_dir=None, vault_current_key=None)
    data = {"ok": True, "error": f"login failed for {pw}", "pages": [{
        "url": "http://127.0.0.1:9/", "status": 200,
        "inventory": {"libraries": {"jquery": f"1.0.{pw}"}, "scripts": [{"src": f"http://127.0.0.1:9/{pw}.js"}]}}]}
    runner = types.SimpleNamespace(available=lambda: None, run=lambda *a, **k: types.SimpleNamespace(
        ok=True, timed_out=False, seconds=1, data=data, egress={}, files={}))
    eng = ExtendedEngine(None, s, runner=runner, evidence=types.SimpleNamespace(
        add=lambda scan, kind, name, d, secrets=(): saved.append(json.dumps(d))))
    eng.opener = lambda: types.SimpleNamespace(open=lambda c, p, **kw: {"kind": "form_login", "username": "u@example.test",
                                                                  "password": pw, "origin": "http://127.0.0.1:9"})
    import webcheck.credentials as creds
    orig = creds.CredentialOpener.forget
    creds.CredentialOpener.forget = staticmethod(lambda o: None)
    try:
        out = eng.extend("s", ScanOptions.from_dict({"browser": True, "credential_id": "c", "project_id": "p",
                                                     "site_url": "http://127.0.0.1:9/"}, extended=True),
                         {"checks": [], "findings": [], "summary": {}, "site_up": True,
                          "final_url": "http://127.0.0.1:9/", "target_url": "http://127.0.0.1:9/"})
    finally:
        creds.CredentialOpener.forget = orig
    assert pw not in json.dumps(out)
    assert saved and all(pw not in d for d in saved)


def test_r203_routing_header_parameters_are_dropped():
    params = [{"name": n, "in": "header", "required": True, "schema": {"example": "x"}}
              for n in ("X-Forwarded-Host", "X-Original-URL", "Forwarded", "X-HTTP-Method-Override", "X-Ok")]
    _, headers = api_tests.build_request("https://shop.example", "/h", params, api_tests.Resolver({}))
    assert headers == {"X-Ok": "x"}


def test_r301_changing_the_website_origin_clears_profile_urls(db, tmp_path, servers):
    from test_auth import make_app, register
    a, b = servers(), servers()
    app = make_app(db, tmp_path)
    try:
        ana = app.test_client()
        register(ana, email="ana@example.com")
        pid = ana.post("/api/projects", json={"name": "P"}).get_json()["project"]["id"]
        wid = ana.post("/api/websites", json={"url": a.url + "/", "project_id": pid}).get_json()["website"]["id"]
        ana.put(f"/api/websites/{wid}/test-profile", json={"api_spec_url": a.url + "/o.json", "browser": True,
                                                           "login_url": a.url + "/login"})
        ana.patch(f"/api/websites/{wid}", json={"url": a.url + "/other-path"})          # same origin: kept
        assert ana.get(f"/api/websites/{wid}/test-profile").get_json()["profile"]["api_spec_url"]
        assert ana.patch(f"/api/websites/{wid}", json={"url": b.url + "/"}).status_code == 200
        profile = ana.get(f"/api/websites/{wid}/test-profile").get_json()["profile"]
        assert "api_spec_url" not in profile and "login_url" not in profile and profile["browser"] is True
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=60)
        app.extensions["webcheck_db"].dispose()
