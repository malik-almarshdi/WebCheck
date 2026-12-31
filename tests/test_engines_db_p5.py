"""Phase 5: the demonstration workflow through the real app, queue, worker and database (no browser).

Project → website (the synthetic demo app on loopback) → credential in the vault → test profile → scan →
results with API, security and asset checks → evidence → audit. Also: who may change a profile, credentials
of another project, the confirmation for data-changing API tests, and no secret in stored results.
"""
import json
import threading

import pytest
from sqlalchemy import text
from werkzeug.serving import make_server

from test_auth import make_app
from test_engines_p5 import _load_demo
from test_review_round2 import team
from test_websites import wait_done

TOKEN = "demo-bearer-7a1c9e5f"


@pytest.fixture()
def demo():
    mod = _load_demo()
    server = make_server("127.0.0.1", 0, mod.app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", mod
    server.shutdown()


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=60)
    a.extensions["webcheck_db"].dispose()


def test_demo_workflow_end_to_end(app, db, demo):
    url, mod = demo
    pid, wid, c = team(app, db, url, **{"tess@example.com": "tester"})
    ana, tess = c["ana@example.com"], c["tess@example.com"]
    r = ana.post(f"/api/projects/{pid}/credentials",
                 json={"name": "API token", "kind": "bearer_token", "fields": {"origin": url, "token": TOKEN}})
    assert r.status_code == 201, r.get_json()
    cid = r.get_json()["credential"]["id"]
    profile = {"credential_id": cid, "api_spec_url": url + "/api/openapi.json", "security_probes": True,
               "browser": True}
    assert tess.put(f"/api/websites/{wid}/test-profile", json=profile).status_code == 403   # testers cannot
    r = ana.put(f"/api/websites/{wid}/test-profile", json=profile)
    assert r.status_code == 200 and r.get_json()["profile"]["credential_id"] == cid
    assert tess.get(f"/api/websites/{wid}/test-profile").get_json()["profile"]["api_spec_url"].endswith("openapi.json")

    items_before = list(mod.ITEMS)
    r = tess.post(f"/api/websites/{wid}/scan")                # testers may start scans with the saved profile
    assert r.status_code == 202, r.get_json()
    scan = wait_done(tess, r.get_json()["scan"]["id"], timeout=180)
    assert scan["status"] == "completed", scan
    res = tess.get(f"/api/scan/{scan['id']}").get_json()["scan"]["result"]
    by = {ch["check_id"]: ch for ch in res["checks"]}
    for cid_ in ("api_contract", "api_auth", "api_errors", "xss_indicators", "sqli_indicators",
                 "vulnerable_components", "browser_navigation"):
        assert cid_ in by, cid_
    assert by["browser_navigation"]["status"] == "skipped"                      # gate is off by default
    assert res["extended"]["credential"] == {"kind": "bearer_token", "opened": True}
    assert res["extended"]["api"]["skipped_unsafe"] == 1 and mod.ITEMS == items_before
    assert "ISTQB" in res["methodology"]

    ev = tess.get(f"/api/scan/{scan['id']}/evidence").get_json()["evidence"]
    names = {e["name"] for e in ev}
    assert "API requests and responses - no credential values" in names
    exchange = next(e for e in ev if e["name"].startswith("API requests"))
    body = tess.get(exchange["download_url"]).get_data()
    log = json.loads(body)
    assert log["requests"] and all(r["method"] in ("GET", "HEAD", "OPTIONS") for r in log["requests"])
    assert any(r["authenticated"] for r in log["requests"]) and any(not r["authenticated"] for r in log["requests"])

    with db.session() as s:                                     # the token is nowhere in stored data
        blob = s.scalar(text("SELECT result::text FROM scans WHERE id = :i"), {"i": scan["id"]})
        assert TOKEN not in blob
        assert s.scalar(text("SELECT count(*) FROM evidence WHERE position(convert_to(:t, 'UTF8') in data) > 0"),
                        {"t": TOKEN}) == 0
        assert s.scalar(text("SELECT count(*) FROM audit_events WHERE action = 'website.test_profile'")) == 1
        assert s.scalar(text("SELECT last_used_at IS NOT NULL FROM credentials WHERE id = :i"), {"i": cid})

    # the dashboard and both reports show it
    page = tess.get(f"/websites/{wid}").get_data(as_text=True)
    for text_ in ("Latest scan: test coverage", "Findings and review", "Retest", "API requests and responses",
                  "ISTQB principles and OWASP security guidance", "Partial"):
        assert text_ in page, text_
    assert "Save test profile" not in page                       # testers see the profile read-only
    report = tess.get(f"/scans/{scan['id']}/report")
    assert report.status_code == 200
    html = report.get_data(as_text=True)
    for text_ in ("Executive summary", "Test coverage", "Protected operation answers without credentials",
                  "Limitations", "not certified"):
        assert text_ in html, text_
    pdf = tess.get(f"/api/scan/{scan['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")

    # review → fix → retest
    from webcheck.store import fingerprint
    auth_f = next(f for f in res["findings"] if f["check_id"] == "api_auth")
    fp = fingerprint(auth_f)
    other = next(f for f in res["findings"] if f["check_id"] == "sqli_indicators")
    assert tess.put(f"/api/websites/{wid}/reviews/{fp}", json={"status": "fixed"}).status_code == 200
    r = tess.put(f"/api/websites/{wid}/reviews/{fingerprint(other)}", json={"status": "false_positive"})
    assert r.status_code == 400 and "need a reason" in r.get_json()["error"]
    assert tess.put(f"/api/websites/{wid}/reviews/{fingerprint(other)}",
                    json={"status": "fixed"}).status_code == 200            # marked fixed but not fixed
    mod.FIXES["private_orders"] = True
    try:
        r = tess.post(f"/api/websites/{wid}/scan")
        second = wait_done(tess, r.get_json()["scan"]["id"], timeout=180)
    finally:
        mod.FIXES["private_orders"] = False
    ch = tess.get(f"/api/websites/{wid}/scans/{second['id']}/changes").get_json()["changes"]
    assert any(i["fingerprint"] == fp for i in ch["resolved"])
    page = tess.get(f"/websites/{wid}").get_data(as_text=True)
    assert "Fix verified" in page and "Reopened" in page
    html = tess.get(f"/scans/{second['id']}/report").get_data(as_text=True)
    assert "1 fix(es) verified" in html and "1 reopened" in html


def test_profile_rejects_other_projects_credentials_and_unconfirmed_unsafe_tests(app, db, demo):
    url, _ = demo
    pid, wid, c = team(app, db, url)
    ana = c["ana@example.com"]
    other = ana.post("/api/projects", json={"name": "Other"}).get_json()["project"]["id"]
    cid = ana.post(f"/api/projects/{other}/credentials",
                   json={"name": "x", "kind": "bearer_token", "fields": {"origin": url, "token": TOKEN}}).get_json()["credential"]["id"]
    r = ana.put(f"/api/websites/{wid}/test-profile", json={"credential_id": cid})
    assert r.status_code == 400 and "not in this website's project" in r.get_json()["error"]
    r = ana.put(f"/api/websites/{wid}/test-profile", json={"allow_unsafe_api": True})
    assert r.status_code == 400 and "confirm_unsafe" in r.get_json()["error"]
    r = ana.put(f"/api/websites/{wid}/test-profile", json={"allow_unsafe_api": True, "confirm_unsafe": True})
    assert r.status_code == 200
    with db.session() as s:
        details = s.scalar(text("SELECT details FROM audit_events WHERE action = 'website.test_profile'"))
        assert details["unsafe_api_enabled"] is True
    outsider = app.test_client()
    from test_auth import register
    register(outsider, email="eve@example.com")
    assert outsider.put(f"/api/websites/{wid}/test-profile", json={}).status_code == 404
    assert outsider.get(f"/api/websites/{wid}/test-profile").status_code == 404


def test_a_credential_is_only_opened_for_its_own_project(app, db, demo):
    from webcheck import vault
    from webcheck.credentials import CredentialOpener
    url, _ = demo
    pid, wid, c = team(app, db, url)
    ana = c["ana@example.com"]
    cid = ana.post(f"/api/projects/{pid}/credentials",
                   json={"name": "x", "kind": "bearer_token", "fields": {"origin": url, "token": TOKEN}}).get_json()["credential"]["id"]
    key_dir = app.config["WEBCHECK_SETTINGS"].vault_key_dir
    keys = vault.load_keys(key_dir, private=True, production=False)
    worker_db = app.extensions["webcheck_worker_store"].db
    opener = CredentialOpener(worker_db, keys)
    import uuid
    with pytest.raises(LookupError):
        opener.open(cid, uuid.uuid4())
    opened = opener.open(cid, pid)
    assert opened["token"] == TOKEN
    CredentialOpener.forget(opened)
