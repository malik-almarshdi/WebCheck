"""QA phase: fixes for the independent security review (SEC-01, SEC-02, SEC-07, SEC-08, SEC-09, SEC-11)."""
import types

from test_review_p5r import servers  # noqa: F401 - the fixture: recording HTTP servers on loopback
from webcheck.engines import credential_refusal

SECRET = "victim-secret-token-9f8e7d"


def test_sec01_credential_is_used_only_on_its_own_origin():
    s = types.SimpleNamespace(is_production=False)
    ok = {"kind": "bearer_token", "token": SECRET, "origin": "https://shop.example"}
    assert credential_refusal(ok, "https://shop.example", s) is None
    assert credential_refusal(ok, "https://SHOP.example:443", s) is None
    for other in ("https://attacker.example", "http://shop.example", "https://shop.example:8443"):
        assert "bound to https://shop.example" in credential_refusal(ok, other, s)
    legacy = {"kind": "bearer_token", "token": SECRET}                       # stored before the binding
    assert "Rotate it" in credential_refusal(legacy, "https://shop.example", s)


def test_sec02_no_credential_over_plain_http_except_loopback_in_development():
    dev, prod = types.SimpleNamespace(is_production=False), types.SimpleNamespace(is_production=True)
    plain = {"kind": "bearer_token", "token": SECRET, "origin": "http://shop.example"}
    assert "plain HTTP" in credential_refusal(plain, "http://shop.example", dev)
    local = {"kind": "bearer_token", "token": SECRET, "origin": "http://127.0.0.1:8801"}
    assert credential_refusal(local, "http://127.0.0.1:8801", dev) is None
    assert "plain HTTP" in credential_refusal(local, "http://127.0.0.1:8801", prod)


def test_sec01_a_website_moved_to_another_host_never_receives_the_credential(db, tmp_path, servers):  # noqa: F811
    """The review's scenario end to end: a credential stored for the victim's origin, then the website moved to a
    host the admin controls (or a new website made there and the credential attached). No request to that host
    carries the token, and the scan says why the credential was not used."""
    from test_auth import make_app, register
    from test_review_p5r import GET200, _spec
    from test_websites import wait_done
    victim = servers({"/": (200, {"Content-Type": "text/html"}, b"<html><title>v</title></html>")})
    attacker = servers({"/": (200, {"Content-Type": "text/html"}, b"<html><title>x</title></html>"),
                            "/spec.json": _spec({"/steal": GET200})})
    app = make_app(db, tmp_path)
    try:
        ana = app.test_client()
        register(ana, email="ana@example.com")
        pid = ana.post("/api/projects", json={"name": "Victim"}).get_json()["project"]["id"]
        wid = ana.post("/api/websites", json={"url": victim.url + "/", "project_id": pid}).get_json()["website"]["id"]
        cid = ana.post(f"/api/projects/{pid}/credentials", json={
            "name": "t", "kind": "bearer_token", "fields": {"origin": victim.url, "token": SECRET}}
        ).get_json()["credential"]["id"]
        assert ana.put(f"/api/websites/{wid}/test-profile", json={"credential_id": cid}).status_code == 200
        assert ana.patch(f"/api/websites/{wid}", json={"url": attacker.url + "/"}).status_code == 200
        assert "credential_id" not in ana.get(f"/api/websites/{wid}/test-profile").get_json()["profile"]
        # attaching it again on the new origin is allowed by the profile, but the worker refuses to use it
        assert ana.put(f"/api/websites/{wid}/test-profile", json={
            "credential_id": cid, "api_spec_url": attacker.url + "/spec.json"}).status_code == 200
        scan = wait_done(ana, ana.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"], timeout=120)
        res = ana.get(f"/api/scan/{scan['id']}").get_json()["scan"]["result"]
        assert attacker.any_secret() == [] and victim.any_secret() == []
        assert any(f["issue_type"] == "Credential not used for this origin" for f in res["findings"])
        assert res["extended"]["credential"]["opened"] is False
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=60)
        app.extensions["webcheck_db"].dispose()


def test_sec07_sec08_lab_tls_settings_are_refused_in_production(tmp_path):
    import pytest

    from config import ConfigError, load_settings
    from test_config_logging import PROD
    from tests._tls import make_lab_ca
    paths = make_lab_ca(str(tmp_path))
    load_settings(PROD)                                                        # the baseline is valid
    for extra in ({"WEBCHECK_EXTRA_CA_FILE": paths["ca"]},
                  {"WEBCHECK_TLS_CERT": paths["cert"], "WEBCHECK_TLS_KEY": paths["key"]}):
        with pytest.raises(ConfigError):
            load_settings({**PROD, **extra})
    import os
    os.chmod(paths["key"], 0o644)
    s = load_settings({"WEBCHECK_TLS_CERT": paths["cert"], "WEBCHECK_TLS_KEY": paths["key"],
                       "WEBCHECK_SECURE_COOKIES": "1"})
    assert any("readable by other users" in w for w in s.warnings)


def test_sec09_pdf_download_keeps_no_copy_on_disk():
    """Behaviour is tested by test_review_fixes.test_pdf_concurrent_downloads_keep_no_copy_on_disk (real
    downloads, empty reports directory); this checks the writer is gone from the route."""
    import inspect

    import app as webapp
    src = inspect.getsource(webapp.create_app)
    assert "os.replace(tmp" not in src and "fh.write(data)" not in src


def test_sec11_sandbox_binds_only_the_public_certificates():
    from webcheck.browser.sandbox import ETC_FILES
    assert "ssl" not in ETC_FILES and "ssl/certs" in ETC_FILES


def test_brand_suffix_and_tagline_are_settings_off_by_default(tmp_path):
    from config import load_settings
    from reporting.context import report_context
    assert load_settings({}).brand_suffix is None and load_settings({}).brand_tagline is None
    s = load_settings({"WEBCHECK_BRAND_SUFFIX": "by Example\x07", "WEBCHECK_BRAND_TAGLINE": "Quality platform"})
    assert (s.brand_suffix, s.brand_tagline) == ("by Example", "Quality platform")
    result = {"summary": {"severity_counts": {}}, "findings": [], "checks": []}
    assert report_context(result)["product"] == "WebCheck"
    assert report_context(result, brand={"suffix": "by Example"})["product"] == "WebCheck by Example"
