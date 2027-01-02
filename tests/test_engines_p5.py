"""Phases 5–8: extended scan engines against the synthetic demo application (no browser here; see
tests/e2e/test_engines_browser.py for the isolated-browser parts).

Everything runs against ``demo/demo_app.py`` served on loopback, with planted flaws, so each assertion is
about a real request and a real response.
"""
import importlib.util
import os
import threading
import types

import pytest
from werkzeug.serving import make_server

from scanner import ScanOptions, run_scan
from scanner import api_tests, assets, browser_checks, catalogue
from scanner.http_client import SafeHttpClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_demo():
    spec = importlib.util.spec_from_file_location("webcheck_demo_app", os.path.join(ROOT, "demo", "demo_app.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def demo():
    os.environ.setdefault("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")
    mod = _load_demo()
    server = make_server("127.0.0.1", 0, mod.app, threaded=True)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield types.SimpleNamespace(url=f"http://127.0.0.1:{server.server_port}", mod=mod)
    server.shutdown()


@pytest.fixture(autouse=True)
def _dev_hosts(monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")


def _by_id(result_or_checks):
    checks = result_or_checks["checks"] if isinstance(result_or_checks, dict) else \
        [c.to_dict() for c in result_or_checks]
    return {c["check_id"]: c for c in checks}


def _findings(checks, check_id):
    return [f for c in checks if c.check_id == check_id for f in c.findings]


# ==== safe-methods rule =============================================================================
def test_client_refuses_data_changing_methods_unless_authorised(demo):
    c = SafeHttpClient()
    for m in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(ValueError, match="explicit authorisation"):
            c.api_request(demo.url + "/api/items", m)
        with pytest.raises(ValueError):
            c.fetch(demo.url + "/api/items", method=m)
    before = len(demo.mod.ITEMS)
    r = c.api_request(demo.url + "/api/items", "OPTIONS")
    assert r.error is None and len(demo.mod.ITEMS) == before


def test_api_request_keeps_ssrf_rules():
    c = SafeHttpClient()
    for url in ("http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://[::1]:9/"):
        r = c.api_request(url, "GET")
        assert r.error_kind == "blocked", (url, r.error)


# ==== HTTP security checks ==========================================================================
def test_security_probes_find_the_planted_flaws(demo):
    res = run_scan(demo.url + "/", ScanOptions.from_dict({"max_pages": 10, "security_probes": True,
                                                         "request_interval": 0}, extended=True))
    by = _by_id(res)
    assert by["xss_indicators"]["status"] == "failed" and by["xss_indicators"]["automation"] == "partial"
    assert by["sqli_indicators"]["status"] == "failed"
    assert by["information_disclosure"]["status"] in ("warning", "failed")      # banner (+ error page after bad input)
    assert by["open_redirect"]["status"] == "failed"                            # /go?next= (round 4)
    assert by["transport_security"]["status"] == "skipped"          # plain HTTP: the "https" check reports it
    assert by["https"]["status"] == "failed"
    xss = [f for f in res["findings"] if f["check_id"] == "xss_indicators"]
    assert xss and "/search" in xss[0]["url"] and "No script was executed" in xss[0]["description"]
    sqli = [f for f in res["findings"] if f["check_id"] == "sqli_indicators"]
    assert any("sqlite3" in f["evidence"].lower() or "syntax" in f["evidence"].lower() for f in sqli)


def test_security_probes_are_off_unless_asked(demo):
    res = run_scan(demo.url + "/", ScanOptions.from_dict({"max_pages": 3, "request_interval": 0}))
    assert "xss_indicators" not in _by_id(res)


def test_cors_reflection_and_cookie_flags_are_reported():
    from scanner.security_extra import CORS_PROBE_ORIGIN, check_cookies, check_cors
    hdrs = {"Set-Cookie": "sid=abc; Path=/, theme=dark; Path=/; HttpOnly; SameSite=Lax; Secure"}
    found = {f.issue_type for f in check_cookies("https://shop.example/", hdrs).findings}
    assert {"Cookie missing Secure", "Cookie missing HttpOnly", "Cookie missing SameSite"} <= found

    class Fake:
        def api_request(self, url, method, extra_headers=None, **_):
            assert extra_headers == {"Origin": CORS_PROBE_ORIGIN}
            return types.SimpleNamespace(error=None, headers={"Access-Control-Allow-Origin": CORS_PROBE_ORIGIN,
                                                              "Access-Control-Allow-Credentials": "true"})
    f = check_cors(Fake(), "https://shop.example/").findings
    assert f and f[0].severity == "high"


# ==== API engine =====================================================================================
def test_api_engine_finds_contract_auth_error_and_speed_problems_without_changing_data(demo):
    before = list(demo.mod.ITEMS)
    checks, log = api_tests.run_api_tests(SafeHttpClient(), demo.url + "/api/openapi.json", demo.url)
    by = {c.check_id: c for c in checks}
    assert by["api_spec"].status == "passed" and "6 operation" in by["api_spec"].summary
    mismatch = _findings(checks, "api_contract")
    assert any("price" in f.description and "expected number" in f.description for f in mismatch)
    assert any("/private/orders" in f.description for f in _findings(checks, "api_auth"))
    assert any("not-a-number" in f.url for f in _findings(checks, "api_errors"))
    assert _findings(checks, "api_performance")
    assert demo.mod.ITEMS == before                                   # the POST was never sent
    assert log["skipped_unsafe"] == 1 and all(r["method"] in ("GET", "HEAD", "OPTIONS") for r in log["requests"])
    assert "1 data-changing operation(s) not run" in by["api_contract"].summary
    # final verification pass: every documented operation is listed as tested or not executed, with a reason
    assert len(log["operations"]) == 6                                 # each operation exactly once
    ops = {o["operation"]: o for o in log["operations"]}
    assert len(ops) == 6 and sum(o["executed"] for o in ops.values()) == 5
    assert [o["reason"] for o in ops.values() if not o["executed"]] == ["data-changing; not authorised for this website"]
    assert "5 of 6 documented operation(s) called" in by["api_contract"].summary


def test_unsafe_api_operations_run_only_when_allowed(demo):
    before = len(demo.mod.ITEMS)
    _, log = api_tests.run_api_tests(SafeHttpClient(), demo.url + "/api/openapi.json", demo.url,
                                     allow_unsafe=True)
    assert any(r["method"] == "POST" for r in log["requests"])
    assert len(demo.mod.ITEMS) == before + 1
    del demo.mod.ITEMS[before:]


def test_api_server_outside_the_website_is_never_called(demo):
    checks, log = api_tests.run_api_tests(SafeHttpClient(), demo.url + "/api/openapi.json", "http://other.example")
    assert checks[0].status == "warning" and "not tested" in checks[0].findings[0].description
    assert log["requests"] == []


def test_api_spec_errors_are_reported(demo):
    checks, _ = api_tests.run_api_tests(SafeHttpClient(), demo.url + "/products", demo.url)
    assert checks[0].status == "failed" and "not valid JSON" in checks[0].findings[0].description


def test_schema_validator():
    doc = {"components": {"schemas": {"A": {"type": "object", "required": ["n"],
                                            "properties": {"n": {"type": "integer"}, "k": {"enum": ["x", "y"]}}}}}}
    r = api_tests.Resolver(doc)
    ref = {"$ref": "#/components/schemas/A"}
    assert api_tests.validate({"n": 1, "k": "x"}, ref, r) == []
    errs = api_tests.validate({"n": "1", "k": "z"}, ref, r)
    assert any("expected integer" in e for e in errs) and any("not one of" in e for e in errs)
    assert api_tests.validate({}, ref, r) == ["$: missing required property 'n'"]
    assert api_tests.validate([{"n": True}], {"type": "array", "items": ref}, r) == ["$[0].n: expected integer, got bool"]


# ==== asset audit ====================================================================================
def test_asset_audit_versions_sri_and_licences():
    inv = {"scripts": [{"src": "https://cdn.example.net/jquery-3.4.1.min.js", "integrity": None},
                       {"src": "https://shop.example/app.js"},
                       {"src": "https://cdn.example.net/lodash@4.17.21/lodash.min.js", "integrity": "sha384-x"}],
           "styles": [{"src": "https://fonts.example.org/css", "integrity": None}],
           "libraries": {"moment": "2.29.1"}, "resources": ["https://tracker.example.com/p.gif"]}
    checks, data = assets.audit("https://shop.example/", [inv])
    by = {c.check_id: c for c in checks}
    vuln = {f.issue_type for f in by["vulnerable_components"].findings}
    assert "Vulnerable jquery 3.4.1" in vuln and "Vulnerable moment 2.29.1" in vuln
    assert not any("lodash" in v for v in vuln)                         # 4.17.21 is fixed
    sri = [f for f in by["third_party_assets"].findings if "integrity" in f.issue_type]
    assert len(sri) == 2 and data["third_party_hosts"].keys() == {"cdn.example.net", "fonts.example.org",
                                                                  "tracker.example.com"}
    assert all(":" in f.issue_type for f in by["licences"].findings)


def test_asset_audit_from_html_without_a_browser():
    inv = assets.inventory_from_html('<script src="/js/jquery-1.8.3.min.js"></script>'
                                     '<link rel="stylesheet" href="https://cdn.example.net/bootstrap@3.3.7/b.css">',
                                     "https://shop.example/")
    checks, data = assets.audit("https://shop.example/", [inv])
    issues = {f.issue_type for c in checks for f in c.findings}
    assert "Vulnerable jquery 1.8.3" in issues and "Vulnerable bootstrap 3.3.7" in issues


# ==== browser result interpretation (synthetic run data) ============================================
RUN = {"pages": [{"url": "https://s.example/", "final_url": "https://s.example/", "status": 200,
                  "page_errors": ["ReferenceError: x is not defined"], "console": [{"type": "error", "text": "boom"}],
                  "failed_requests": [{"url": "https://s.example/a.js", "error": "net::ERR_FAILED"}],
                  "http_errors": [{"url": "https://s.example/i.png", "status": 404}],
                  "inventory": {"forms": [{"action": "http://s.example/pay", "method": "post",
                                           "inputs": [{"name": "card", "type": "text", "hasLabel": False}],
                                           "hidden_names": []},
                                          {"action": "https://s.example/x", "method": "post", "inputs": [],
                                           "hidden_names": ["csrf_token"]}]}},
                 {"url": "https://s.example/out", "egress_refused": True, "status": 403}],
       "login": {"ok": True}, "cookies": [{"name": "sessionid", "domain": "s.example", "secure": False,
                                           "httpOnly": False, "sameSite": "None"}],
       "restricted": [{"path": "/admin", "status": 200, "final_url": "https://s.example/admin", "text": "Admin"},
                      {"path": "/staff", "status": 200, "final_url": "https://s.example/login",
                       "password_field": True}]}


def test_browser_results_become_findings():
    nav = browser_checks.navigation(RUN)
    assert [f.severity for f in nav.findings] == ["info"]               # refused egress is not a site failure
    assert {f.issue_type for f in browser_checks.console(RUN).findings} == {"Uncaught JavaScript error",
                                                                            "Console errors"}
    assert len(browser_checks.network(RUN).findings) == 2
    forms, csrf = browser_checks.forms(RUN)
    assert {"Form submits over plain HTTP", "Form fields without labels"} <= {f.issue_type for f in forms.findings}
    assert len(csrf.findings) == 1 and csrf.findings[0].severity == "medium"
    auth = {c.check_id: c for c in browser_checks.authentication(RUN, "https://s.example/", "form_login")}
    assert auth["authentication"].status == "passed"
    assert len(auth["session_security"].findings) == 3
    (ac,) = browser_checks.access_control(RUN, "https://s.example/", "https://s.example/login")
    assert [f.url for f in ac.findings] == ["https://s.example/admin"]      # /staff redirected to sign-in


def test_browser_results_are_treated_as_untrusted():
    junk = {"pages": ["x", {"url": 5, "inventory": {"forms": ["bad", {"inputs": "no"}]}}], "cookies": "x",
            "restricted": [1, {"path": "/a", "status": "200"}]}
    browser_checks.navigation(junk), browser_checks.console(junk), browser_checks.network(junk)
    browser_checks.forms(junk)
    (ac,) = browser_checks.access_control(junk, "https://s.example/", None)
    assert [f.issue_type for f in ac.findings] == ["Restricted pages could not be checked"]     # never "passed"
    assert ac.status == "warning"


# ==== catalogue ======================================================================================
def test_catalogue_labels_and_wording():
    assert catalogue.describe("csrf_indicators")["automation"] == "partial"
    assert catalogue.describe("file_upload")["automation"] == "manual"
    cov = catalogue.coverage([{"check_id": "cors", "status": "passed"}])
    assert any(c["check_id"] == "file_upload" and c["status"] == "manual" for c in cov)
    assert "ISTQB principles and OWASP security guidance" in catalogue.__doc__
    assert "not certified" in catalogue.__doc__


# ==== engine gates ===================================================================================
def _engine(**settings):
    from webcheck.engines import ExtendedEngine
    s = types.SimpleNamespace(browser_testing="off", is_production=False, vault_key_dir=None,
                              vault_current_key=None)
    s.__dict__.update(settings)
    saved = []
    ev = types.SimpleNamespace(add=lambda *a, **k: saved.append((a, k)))
    return ExtendedEngine(None, s, evidence=ev, runner=types.SimpleNamespace(
        available=lambda: None, run=lambda *a, **k: pytest.fail("the browser must not run"))), saved


def test_browser_is_skipped_and_recorded_when_off_or_for_real_targets(demo):
    for settings, target, reason in (({}, demo.url + "/", "turned off"),
                                     ({"browser_testing": "local"}, "https://shop.example/", "limited to local test targets"),
                                     ({"browser_testing": "local", "is_production": True}, demo.url + "/",
                                      "limited to local test targets")):
        eng, _ = _engine(**settings)
        eng.client_factory = lambda: types.SimpleNamespace(fetch=lambda u: types.SimpleNamespace(error="x"))
        result = {"checks": [], "findings": [], "summary": {}, "site_up": True, "final_url": target}
        out = eng.extend("s1", ScanOptions.from_dict({"browser": True}, extended=True), result)
        assert out["extended"]["browser"]["ran"] is False and reason in out["extended"]["browser"]["reason"]
        assert _by_id(out)["browser_navigation"]["status"] == "skipped"
        assert "ISTQB" in out["methodology"] and "not certified" in out["methodology"]


def test_engine_merges_api_and_asset_checks_and_recomputes_the_summary(demo):
    eng, saved = _engine()
    opts = ScanOptions.from_dict({"max_pages": 3, "security_probes": True, "request_interval": 0,
                                  "api_spec_url": demo.url + "/api/openapi.json"}, extended=True)
    result = run_scan(demo.url + "/", opts)
    high_before = result["summary"]["severity_counts"]["high"]
    out = eng.extend("s1", opts, result)
    by = _by_id(out)
    assert {"api_contract", "api_auth", "vulnerable_components", "licences"} <= set(by)
    assert out["summary"]["severity_counts"]["high"] > high_before
    assert out["summary"]["failed_checks"] == sum(1 for c in out["checks"] if c["status"] == "failed")
    kinds = [a[1] for a, _ in saved]
    assert kinds.count("json") == 2                                     # API exchange + asset inventory
    assert any(c["check_id"] == "file_upload" for c in out["coverage"])


def test_cancelled_or_unreachable_scans_are_not_extended():
    eng, _ = _engine()
    for result in ({"cancelled": True}, {"site_up": False, "site_reachable": False}):
        assert eng.extend("s", ScanOptions.from_dict({"security_probes": True}, extended=True), dict(result)) == result


def test_profile_normalisation():
    from webcheck.test_profiles import ProfileError, normalise
    site = types.SimpleNamespace(url="https://shop.example/")
    p = normalise({"browser": True, "restricted_paths": ["/admin"], "api_spec_url": "https://shop.example/o.json"},
                  site)
    assert p == {"browser": True, "restricted_paths": ["/admin"], "api_spec_url": "https://shop.example/o.json",
                 "security_probes": True}
    for bad, msg in (({"api_spec_url": "https://evil.example/o.json"}, "own origin"),
                     ({"login_url": "file:///etc/passwd"}, "http"),
                     ({"allow_unsafe_api": True}, "confirm_unsafe"),
                     ({"restricted_paths": ["admin"]}, "starting with"),
                     ({"browser": "yes"}, "true or false"), ({"extra": 1}, "Unknown"),
                     ({"credential_id": "nope"}, "valid id")):
        with pytest.raises(ProfileError, match=msg):
            normalise(bad, site)
    assert normalise({"allow_unsafe_api": True, "confirm_unsafe": True}, site)["allow_unsafe_api"] is True


def test_options_from_dict_bounds_new_fields():
    o = ScanOptions.from_dict({"browser": "true", "restricted_paths": ["/a", "b", 3] + ["/x"] * 30,
                               "api_spec_url": "x" * 5000, "allow_unsafe_api": 1}, extended=True)
    assert o.browser is False and o.allow_unsafe_api is False and o.api_spec_url is None
    assert o.restricted_paths[0] == "/a" and len(o.restricted_paths) == 20


def test_embedded_workers_never_open_credentials_in_production():
    from webcheck import vault
    from webcheck.engines import ExtendedEngine
    s = types.SimpleNamespace(is_production=True, vault_key_dir="/nonexistent", vault_current_key=None)
    with pytest.raises(vault.VaultUnavailable, match="separate scan workers"):
        ExtendedEngine(None, s, embedded=True, evidence=object()).opener()


def test_the_sign_in_page_is_inspected_too():
    """Self-test round 3: a signed-in crawl never revisits the sign-in page, so its form went unchecked."""
    data = {"pages": [], "login": {"ok": True, "page_url": "http://s.example/login", "inventory": {"forms": [
        {"action": "http://s.example/login", "method": "post", "hidden_names": [],
         "inputs": [{"name": "password", "type": "password", "hasLabel": True}]}]}}}
    forms, csrf = browser_checks.forms(data)
    assert any(f.issue_type == "Password field on a page without HTTPS" for f in forms.findings)
    assert csrf.findings and csrf.findings[0].url == "http://s.example/login"
