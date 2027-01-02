"""Production readiness: the target owner's authorisation for real-site browser testing (migration 0025).

The repository owner's conditions, enforced in code and checked when every browser run starts:
explicit authorisation recorded and approved by an independent platform administrator; exact origin and scope;
production egress rules with exactly that scope; intrusive probes only when separately authorised.
"""
from __future__ import annotations

import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from scanner import ScanOptions
from webcheck.browser_authorizations import (RunCheck, _decide_run, origin_of_url, validate_scope)
from webcheck.egress import TargetError

NOW = datetime(2027, 1, 15, tzinfo=timezone.utc)


# ---- validation --------------------------------------------------------------------------------------------
def test_origin_is_scheme_host_and_non_default_port():
    assert origin_of_url("HTTPS://Shop.Example.com:443/path?q") == "https://shop.example.com"
    assert origin_of_url("http://shop.example.com:8080/") == "http://shop.example.com:8080"
    assert origin_of_url("ftp://shop.example.com/") is None and origin_of_url("not a url") is None


@pytest.mark.parametrize("scope,message", [
    ([], "Give the host names"),
    (["other.example.com"], "must include the website's own host"),
    (["shop.example.com", "*.com"], "not a host name"),
    (["shop.example.com", "exa mple.com"], "not a host name"),
    (["shop.example.com"] + [f"h{i}.example.com" for i in range(10)], "At most 10"),
])
def test_scope_is_narrow(scope, message):
    with pytest.raises(TargetError, match=message):
        validate_scope(scope, "shop.example.com")


def test_scope_is_normalised():
    assert validate_scope("Shop.Example.com, *.cdn.example.com shop.example.com", "shop.example.com") == \
        ["shop.example.com", "*.cdn.example.com"]


# ---- the run decision (what the worker checks when a run starts) ---------------------------------------------
SITE = types.SimpleNamespace(id="w1", project_id="p1", url="https://shop.example.com/")


def auth(status="approved", origin="https://shop.example.com", scope=("shop.example.com",),
         expires=NOW + timedelta(days=5), intrusive=False, third_party="block"):
    return types.SimpleNamespace(id="a1", status=status, origin=origin, scope=list(scope), third_party=third_party,
                                 project_id="p1", decided_at=NOW - timedelta(days=1),
                                 intrusive_allowed=intrusive, expires_at=expires if status == "approved" else None,
                                 requested_at=NOW)


@pytest.mark.parametrize("rows,why", [
    ([], "No authorisation from the target's owner"),
    ([auth(status="pending")], "waiting for a platform administrator"),
    ([auth(status="rejected")], "No authorisation"),
    ([auth(status="revoked")], "was revoked"),
    ([auth(expires=NOW - timedelta(seconds=1))], "has expired"),
    ([auth(origin="https://old.example.com")], "address changed"),
    ([auth(origin="http://shop.example.com")], "address changed"),                 # scheme is part of the origin
    ([auth(scope=("cdn.example.com",))], "does not include the website's own host"),
])
def test_runs_are_refused_without_a_matching_active_authorisation(rows, why):
    r = _decide_run(SITE, rows, "https://shop.example.com/", NOW)
    assert not r.allowed and why in r.reason


def test_a_scan_of_another_address_is_refused():
    r = _decide_run(SITE, [auth()], "https://evil.example.net/", NOW)
    assert not r.allowed and "registered address" in r.reason


def test_an_active_authorisation_gives_exactly_its_scope_and_flags():
    r = _decide_run(SITE, [auth(scope=("shop.example.com", "*.cdn.example.com"), intrusive=True, third_party="public")],
                    "https://shop.example.com/", NOW)
    assert r.allowed and r.scope == ("shop.example.com", "*.cdn.example.com")
    assert r.intrusive_allowed is True and r.third_party == "public" and r.authorization_id == "a1"


# ---- configuration -----------------------------------------------------------------------------------------
def test_authorized_mode_is_the_only_browser_mode_allowed_in_production():
    from test_config_logging import PROD

    from config import ConfigError, load_settings
    assert load_settings({**PROD, "WEBCHECK_BROWSER_TESTING": "authorized"}).browser_testing == "authorized"
    with pytest.raises(ConfigError, match="not allowed in production"):
        load_settings({**PROD, "WEBCHECK_BROWSER_TESTING": "local"})
    with pytest.raises(ConfigError, match="must be 'off', 'local'"):
        load_settings({"WEBCHECK_BROWSER_TESTING": "on"})
    with pytest.raises(ConfigError, match="ALLOW_HOST_ROOT=1 is refused in production"):        # FR-06
        load_settings({**PROD, "WEBCHECK_BROWSER_TESTING": "authorized", "WEBCHECK_BROWSER_ALLOW_HOST_ROOT": "1"})


# ---- the engine gate: enforcement when the run starts ----------------------------------------------------------
def _engine(monkeypatch, run_check: RunCheck, is_production=False):
    from webcheck import browser_authorizations as ba
    from webcheck.engines import ExtendedEngine
    calls = {"check": [], "run": []}

    def fake_check(db, website_id, site_url, scan_id=None, now=None):
        calls["check"].append((website_id, site_url, scan_id))
        return run_check
    monkeypatch.setattr(ba, "check_run", fake_check)

    def run(job, policy, secret_input=None):
        calls["run"].append((job, policy))
        return types.SimpleNamespace(ok=True, timed_out=False, seconds=1.0, egress=[], data={"pages": []}, files={})
    s = types.SimpleNamespace(browser_testing="authorized", is_production=is_production, vault_key_dir=None,
                              vault_current_key=None, extra_ca_file=None)
    ev = types.SimpleNamespace(add=lambda *a, **k: None)
    return ExtendedEngine(None, s, evidence=ev, runner=types.SimpleNamespace(available=lambda: None, run=run)), calls


def _extend(eng, url="https://shop.example.com/", probes=True):
    eng.client_factory = lambda: types.SimpleNamespace(fetch=lambda u: types.SimpleNamespace(error="x"))
    result = {"checks": [], "findings": [], "summary": {}, "site_up": True, "final_url": url}
    opts = ScanOptions.from_dict({"browser": True, "security_probes": probes, "site_url": url}, extended=True)
    import dataclasses
    return eng.extend("scan-1", dataclasses.replace(opts, website_id="w1"), result)


def test_no_authorisation_no_browser_run(monkeypatch):
    eng, calls = _engine(monkeypatch, RunCheck(False, "No authorisation from the target's owner is recorded"))
    out = _extend(eng)
    assert calls["check"] == [("w1", "https://shop.example.com/", "scan-1")]          # checked at run time
    assert calls["run"] == [] and out["extended"]["browser"]["ran"] is False
    assert "No authorisation" in out["extended"]["browser"]["reason"]
    assert {c["check_id"]: c for c in out["checks"]}["browser_navigation"]["status"] == "skipped"


@pytest.mark.parametrize("intrusive", [False, True])
def test_authorised_run_uses_exactly_the_registered_scope_in_production(monkeypatch, intrusive):
    eng, calls = _engine(monkeypatch, RunCheck(True, "authorised", "a1", ("shop.example.com", "*.cdn.example.com"),
                                               "block", intrusive, "2027-02-01T00:00:00+00:00"), is_production=True)
    out = _extend(eng)
    [(job, policy)] = calls["run"]
    assert policy.scope == ("shop.example.com", "*.cdn.example.com") and policy.production is True
    assert policy.dev_loopback == {} and policy.third_party == "block"
    assert job["probe_inputs"] is intrusive                     # condition 4: intrusive probes only if authorised
    meta = out["extended"]["browser"]
    assert meta["authorization"]["id"] == "a1" and meta["intrusive_probes"] is intrusive and meta["mode"] == "authorized"


def test_production_egress_refuses_hosts_outside_the_registered_scope():
    from webcheck.browser.proxy import EgressPolicy
    p = EgressPolicy(scope=("shop.example.com",), third_party="block", production=True)
    assert not p.decide("evil.example.net", 443, ["93.184.215.14"]).allowed
    assert not p.decide("shop.example.com", 443, ["10.0.0.5"]).allowed          # private without an approval
    assert not p.decide("shop.example.com", 443, ["169.254.169.254"]).allowed
    assert p.decide("shop.example.com", 443, ["93.184.215.14"]).allowed


# ---- the workflow (PostgreSQL) -------------------------------------------------------------------------------
@pytest.fixture()
def app(db, tmp_path):
    from test_auth import make_app
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def _setup(app, db, site, monkeypatch):
    import webcheck.__main__ as cli
    from test_projects_roles import client_for, team
    pid, wid, clients = team(app, site, "admin", "viewer")
    sec = client_for(app, "sec@example.com")
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["grant-admin", "sec@example.com"]) == 0
    assert cli.main(["grant-admin", "ana@example.com"]) == 0          # a platform admin who is also the owner
    host = site.split("//", 1)[1].split(":")[0]
    good = {"website_id": wid, "scope": [host], "owner_name": "Dana Lee, shop owner",
            "owner_contact": "dana@shop.example.test", "evidence_ref": "Signed letter, ticket SEC-42",
            "reason": "Signed-in browser checks of the shop", "days": 30}
    return pid, wid, clients, sec, good


def test_request_approve_check_revoke(app, db, site, monkeypatch):
    from webcheck.browser_authorizations import check_run
    from webcheck.models import AuditEvent
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    base = f"/api/projects/{pid}/browser-authorizations"
    assert c["admin"].post(base, json=good).status_code == 403                 # owners only
    assert c["viewer"].get(base).status_code == 403
    for bad, msg in (({"scope": ["other.example.com"]}, "own host"), ({"days": 91}, "1 to 90"),
                     ({"evidence_ref": ""}, "written authorisation"), ({"third_party": "all"}, "third_party")):
        r = c["owner"].post(base, json={**good, **bad})
        assert r.status_code == 400 and msg in r.get_json()["error"], r.get_json()
    r = c["owner"].post(base, json=good)
    assert r.status_code == 201 and r.get_json()["authorization"]["status"] == "pending"
    aid = r.get_json()["authorization"]["id"]
    db_app = app.extensions["webcheck_db"]
    url = site + "/"
    assert not check_run(db_app, wid, url, "s0").allowed                         # pending grants nothing
    r = c["owner"].post(f"/api/admin/browser-authorizations/{aid}/approve")      # the requester, a platform admin
    assert r.status_code == 403
    assert c["admin"].post(f"/api/admin/browser-authorizations/{aid}/approve").status_code == 403
    r = sec.post(f"/api/admin/browser-authorizations/{aid}/approve", json={"note": "letter checked"})
    a = r.get_json()["authorization"]
    assert r.status_code == 200 and a["status"] == "approved"
    assert timedelta(days=29) < datetime.fromisoformat(a["expires_at"]) - datetime.now(timezone.utc) <= timedelta(days=30)
    assert sec.post(f"/api/admin/browser-authorizations/{aid}/approve").status_code == 409
    ok = check_run(db_app, wid, url, "s1")
    assert ok.allowed and ok.authorization_id == aid and ok.intrusive_allowed is False
    assert not check_run(db_app, wid, "https://elsewhere.example.net/", "s2").allowed
    with db.session() as s:                                                     # every decision is audited
        runs = s.execute(select(AuditEvent.outcome, AuditEvent.details).where(AuditEvent.action == "browser.run")
                         .order_by(AuditEvent.id)).all()
    assert [o for o, _ in runs] == ["failure", "success", "failure"] and runs[1][1]["scan_id"] == "s1"
    with db.session() as s:                                                     # expiry is enforced
        s.execute(text("update browser_authorizations set expires_at = now() - interval '1 second'"))
    assert "expired" in check_run(db_app, wid, url).reason
    assert c["owner"].get(base).get_json()["authorizations"][0]["status"] == "expired"
    with db.session() as s:
        s.execute(text("update browser_authorizations set expires_at = now() + interval '1 day'"))
    assert c["admin"].post(f"/api/browser-authorizations/{aid}/revoke").status_code == 403
    assert c["owner"].post(f"/api/browser-authorizations/{aid}/revoke").status_code == 200
    assert "revoked" in check_run(db_app, wid, url).reason
    from test_projects_roles import _actions
    assert {"browser_auth.request", "browser_auth.approve", "browser_auth.revoke"} <= {x for x, _ in _actions(db)}


def test_a_current_member_cannot_approve(app, db, site, monkeypatch):
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    import webcheck.__main__ as cli
    assert cli.main(["grant-admin", "admin@example.com"]) == 0                   # a project admin, platform admin
    aid = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    r = c["admin"].post(f"/api/admin/browser-authorizations/{aid}/approve")
    assert r.status_code == 403 and "Members and former members" in r.get_json()["error"]


def test_moving_the_website_revokes_its_authorisations(app, db, site, monkeypatch):
    from webcheck.browser_authorizations import check_run
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    aid = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    assert sec.post(f"/api/admin/browser-authorizations/{aid}/approve").status_code == 200
    port = int(site.rsplit(":", 1)[1])
    moved = f"http://127.0.0.1:{port + 1}/"
    assert c["owner"].patch(f"/api/websites/{wid}", json={"url": moved}).status_code == 200
    with db.session() as s:
        assert s.scalar(text("select status from browser_authorizations where id = :i"), {"i": aid}) == "revoked"
    assert not check_run(app.extensions["webcheck_db"], wid, moved).allowed


def test_authorisations_are_private_to_the_project(app, db, site, monkeypatch):
    from test_projects_roles import client_for
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    aid = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    eve = client_for(app, "eve@example.com")
    assert eve.get(f"/api/projects/{pid}/browser-authorizations").status_code == 404
    assert eve.post(f"/api/projects/{pid}/browser-authorizations", json=good).status_code == 404
    assert eve.post(f"/api/browser-authorizations/{aid}/revoke").status_code == 404
    assert eve.get("/api/admin/browser-authorizations").status_code == 403
    assert len(sec.get("/api/admin/browser-authorizations?status=pending").get_json()["authorizations"]) == 1
    page = c["owner"].get(f"/projects/{pid}").get_data(as_text=True)
    assert "Browser testing authorisation" in page and "Dana Lee" in page
    assert "Browser testing authorisation" not in c["viewer"].get(f"/projects/{pid}").get_data(as_text=True)


def test_database_refuses_an_approval_without_expiry_or_approver(db):
    from sqlalchemy.exc import IntegrityError
    with db.session() as s:
        pid = s.scalar(text("insert into projects (name) values ('p') returning id"))
        wid = s.scalar(text("insert into websites (project_id, name, url, normalized_url) values "
                            "(:p, 'w', 'https://w.example/', 'w.example') returning id"), {"p": pid})
    for status, extra in (("approved", ""), ("pending", ", 91")):
        with pytest.raises(IntegrityError):
            with db.session() as s:
                s.execute(text("insert into browser_authorizations (project_id, website_id, origin, scope, owner_name, "
                               "owner_contact, evidence_ref, reason, status, requested_days) values (:p, :w, "
                               "'https://w.example', '[\"w.example\"]', 'n', 'c', 'e', 'r', :st, "
                               + (extra[2:] if extra else "1") + ")"), {"p": pid, "w": wid, "st": status})


def test_worker_role_can_read_but_not_write_authorisations(db, worker_role_url):
    from sqlalchemy import create_engine
    eng = create_engine(worker_role_url.replace("postgresql://", "postgresql+psycopg://"))
    try:
        with eng.connect() as c:
            assert c.execute(text("select has_table_privilege(current_user, 'browser_authorizations', 'SELECT'), "
                                  "has_table_privilege(current_user, 'browser_authorizations', 'INSERT'), "
                                  "has_table_privilege(current_user, 'browser_authorizations', 'UPDATE')")).one() \
                == (True, False, False)
    finally:
        eng.dispose()


# ---- review NR-03: the rules the first tests did not pin down ------------------------------------------------
def _member_id(client, pid, email):
    return next(m["user_id"] for m in client.get(f"/api/projects/{pid}/members").get_json()["members"]
                if m["email"] == email)


def test_a_former_member_cannot_approve(app, db, site, monkeypatch):
    import webcheck.__main__ as cli
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    aid = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    gone = _member_id(c["owner"], pid, "viewer@example.com")
    assert c["owner"].delete(f"/api/projects/{pid}/members/{gone}").status_code == 200       # leaves the project
    assert cli.main(["grant-admin", "viewer@example.com"]) == 0                               # then a platform admin
    r = c["viewer"].post(f"/api/admin/browser-authorizations/{aid}/approve")
    assert r.status_code == 403 and "former members" in r.get_json()["error"], r.get_json()


def test_the_requester_must_still_be_an_owner_at_approval(app, db, site, monkeypatch):
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    admin = _member_id(c["owner"], pid, "admin@example.com")
    assert c["owner"].patch(f"/api/projects/{pid}/members/{admin}", json={"role": "owner"}).status_code == 200
    aid = c["admin"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    assert c["owner"].patch(f"/api/projects/{pid}/members/{admin}", json={"role": "tester"}).status_code == 200
    r = sec.post(f"/api/admin/browser-authorizations/{aid}/approve")
    assert r.status_code == 409 and "no longer an owner" in r.get_json()["error"]


def test_approval_refuses_a_website_that_moved_since_the_request(app, db, site, monkeypatch):
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    aid = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    with db.session() as s:                          # moved without the app (which would revoke the request)
        s.execute(text("update websites set url = 'https://moved.example/' where id = :w"), {"w": wid})
    r = sec.post(f"/api/admin/browser-authorizations/{aid}/approve")
    assert r.status_code == 409 and "address changed" in r.get_json()["error"]


def test_moving_a_website_audits_each_revocation(app, db, site, monkeypatch):
    from webcheck.models import AuditEvent
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    aid = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good).get_json()["authorization"]["id"]
    port = int(site.rsplit(":", 1)[1])
    assert c["owner"].patch(f"/api/websites/{wid}", json={"url": f"http://127.0.0.1:{port + 2}/"}).status_code == 200
    with db.session() as s:
        ids = s.scalars(select(AuditEvent.target_id).where(AuditEvent.action == "browser_auth.revoke")).all()
    assert ids == [aid]                                                                         # review NR-05


def test_a_record_of_another_project_does_not_count():
    other = auth()
    other.project_id = "p-other"
    assert not _decide_run(SITE, [other], "https://shop.example.com/", NOW).allowed            # review NR-05
    mine = auth()
    mine.project_id = "p1"
    assert _decide_run(SITE, [mine], "https://shop.example.com/", NOW).allowed


def test_the_newest_approval_decides():
    old = auth(scope=("shop.example.com", "*.example.com"), intrusive=True, expires=NOW + timedelta(days=60))
    old.decided_at, old.id = NOW - timedelta(days=10), "old"
    new = auth(intrusive=False, expires=NOW + timedelta(days=5))
    new.decided_at, new.id = NOW - timedelta(days=1), "new"
    r = _decide_run(SITE, [old, new], "https://shop.example.com/", NOW)                      # review NR-07
    assert r.authorization_id == "new" and r.intrusive_allowed is False and r.scope == ("shop.example.com",)


@pytest.mark.parametrize("scope", [["shop.example.com", "*.com"], ["shop.example.com", "*.other.com"],
                                   ["shop.example.com", "*.co.uk"]])
def test_wildcards_stay_inside_the_website_domain(scope):
    with pytest.raises(TargetError):                                                           # review NR-04
        validate_scope(scope, "shop.example.com")
    with pytest.raises(TargetError, match="own domain"):
        validate_scope(["me.github.io", "*.github.io"], "me.github.io")
    assert validate_scope(["shop.example.co.uk", "*.example.co.uk"], "shop.example.co.uk")


@pytest.mark.parametrize("intrusive", [False, True])
def test_browser_saw_urls_are_not_probed_without_intrusive_authorisation(monkeypatch, intrusive):
    """Review NR-03/NR-01: the app's own GET calls with query parameters (seen only by the browser) are re-probed
    only when intrusive testing was authorised."""
    import dataclasses
    eng, calls = _engine(monkeypatch, RunCheck(True, "authorised", "a1", ("shop.example.com",), "block",
                                               intrusive, None))
    sent = []

    def answer(u, *a, **k):
        sent.append(u)
        return types.SimpleNamespace(error="x", status_code=None, headers={}, body=b"", is_html=False, final_url=u)
    eng.client_factory = lambda: types.SimpleNamespace(fetch=answer, api_request=answer)

    def run(job, policy, secret_input=None):
        return types.SimpleNamespace(ok=True, timed_out=False, seconds=1.0, egress=[], files={}, data={
            "pages": [], "api_calls": [{"method": "GET", "url": "https://shop.example.com/rest/search?q=x"}]})
    eng._runner = types.SimpleNamespace(available=lambda: None, run=run)
    result = {"checks": [], "findings": [], "summary": {}, "site_up": True, "final_url": "https://shop.example.com/"}
    opts = ScanOptions.from_dict({"browser": True, "security_probes": True,
                                  "site_url": "https://shop.example.com/"}, extended=True)
    eng.extend("s", dataclasses.replace(opts, website_id="w1"), result)
    assert bool([u for u in sent if "/rest/search" in u]) is intrusive, sent


# ---- review NR-01: the scan's HTTP probes follow the same condition ------------------------------------------
def test_worker_withholds_http_probes_without_intrusive_authorisation(monkeypatch):
    from webcheck import browser_authorizations as ba
    from webcheck import worker as wmod
    site = types.SimpleNamespace(id="w1", url="https://shop.example.com/", project_id="p1",
                                 test_profile={"security_probes": True, "rate_limit_probe": True,
                                               "login_url": "https://shop.example.com/login"})

    class S:
        def __enter__(self):
            return types.SimpleNamespace(get=lambda model, wid: site)

        def __exit__(self, *a):
            return False
    for mode, allowed, withheld in (("authorized", False, True), ("authorized", True, False), ("off", False, False)):
        monkeypatch.setattr(ba, "intrusive_allowed", lambda db, wid, url, now=None, _a=allowed: _a)
        w = wmod.WorkerPool.__new__(wmod.WorkerPool)
        w.db = types.SimpleNamespace(session=lambda: S())
        w.engine = types.SimpleNamespace(settings=types.SimpleNamespace(browser_testing=mode))
        row = types.SimpleNamespace(id="s1", options={}, website_id="w1")
        opts = w._options(row)
        assert opts.security_probes is True and (opts.probes_withheld is not None) is withheld, (mode, allowed)


def test_withheld_probes_are_reported_skipped_and_not_sent(site, monkeypatch):
    from scanner import run_scan
    opts = ScanOptions.from_dict({"max_pages": 2, "security_probes": True, "request_interval": 0}, extended=True)
    import dataclasses
    import scanner.security_extra as se
    sent = []
    for name in ("check_db_errors", "check_cors", "check_error_handling", "check_exposed_files", "check_open_redirect",
                 "check_reflection", "check_boolean_sqli"):
        real = getattr(se, name)
        monkeypatch.setattr(se, name, lambda *a, _n=name, _r=real, **k: sent.append(_n) or _r(*a, **k))
    out = run_scan(site + "/", dataclasses.replace(opts, probes_withheld="Not run: needs the owner's authorisation"))
    assert sent == []                                                             # nothing was sent
    ids = [c["check_id"] for c in out["checks"]]
    for cid in ("open_redirect", "xss_indicators", "sqli_indicators", "sqli_boolean", "exposed_files", "cors"):
        [c] = [c for c in out["checks"] if c["check_id"] == cid]                  # exactly once: not also run
        assert c["status"] == "skipped" and "owner's authorisation" in c["summary"], cid
    assert ids.count("information_disclosure") == 1                               # the passive checks still run


# ---- re-review RV-03: the remaining protections, each with a failing-when-removed test ------------------------
@pytest.mark.parametrize("withheld", [None, "Not run: needs the owner's authorisation"])
def test_rate_limit_probe_is_withheld_without_intrusive_authorisation(monkeypatch, withheld):
    import dataclasses

    import scanner.security_extra as se
    from webcheck.engines import ExtendedEngine
    calls = []
    monkeypatch.setattr(se, "check_login_rate_limit", lambda client, url, **k: calls.append(url) or __import__(
        "scanner.findings", fromlist=["CheckResult"]).CheckResult("login_rate_limit", "x", "Security", "passed", "ok", []))
    s = types.SimpleNamespace(browser_testing="authorized", is_production=False, vault_key_dir=None,
                              vault_current_key=None, extra_ca_file=None)
    eng = ExtendedEngine(None, s, evidence=types.SimpleNamespace(add=lambda *a, **k: None))
    eng.client_factory = lambda: types.SimpleNamespace(fetch=lambda u: types.SimpleNamespace(error="x"))
    result = {"checks": [], "findings": [], "summary": {}, "site_up": True, "final_url": "https://shop.example.com/"}
    opts = ScanOptions.from_dict({"rate_limit_probe": True, "security_probes": True,
                                  "login_url": "https://shop.example.com/login",
                                  "site_url": "https://shop.example.com/"}, extended=True)
    out = eng.extend("s", dataclasses.replace(opts, probes_withheld=withheld), result)
    rl = [c for c in out["checks"] if c["check_id"] == "login_rate_limit"]
    if withheld:
        assert calls == [] and rl and rl[0]["status"] == "skipped" and "owner's authorisation" in rl[0]["summary"]
    else:
        assert calls == ["https://shop.example.com/login"]


def test_worker_withholds_probes_when_the_authorisation_check_fails(monkeypatch):
    from webcheck import browser_authorizations as ba
    from webcheck import worker as wmod
    site = types.SimpleNamespace(id="w1", url="https://shop.example.com/", project_id="p1",
                                 test_profile={"security_probes": True})

    class S:
        def __enter__(self):
            return types.SimpleNamespace(get=lambda model, wid: site)

        def __exit__(self, *a):
            return False

    def broken(*a, **k):
        raise RuntimeError("database unavailable")
    monkeypatch.setattr(ba, "intrusive_allowed", broken)
    w = wmod.WorkerPool.__new__(wmod.WorkerPool)
    w.db = types.SimpleNamespace(session=lambda: S())
    w.engine = types.SimpleNamespace(settings=types.SimpleNamespace(browser_testing="authorized"))
    opts = w._options(types.SimpleNamespace(id="s1", options={}, website_id="w1"))
    assert opts.probes_withheld is not None                                            # fails closed


def test_a_refusal_for_a_missing_website_is_audited(db):
    from webcheck.browser_authorizations import check_run
    from webcheck.models import AuditEvent
    gone = "00000000-0000-4000-8000-0000000000aa"
    r = check_run(db, gone, "https://shop.example.com/", "scan-x")
    assert not r.allowed
    with db.session() as s:
        row = s.execute(select(AuditEvent.outcome, AuditEvent.target_id, AuditEvent.details)
                        .where(AuditEvent.action == "browser.run")).one()
    assert row[0] == "failure" and row[1] == gone and row[2]["scan_id"] == "scan-x"


def test_approval_rechecks_the_scope_with_current_rules(app, db, site, monkeypatch):
    """Review IR-08: a pending request whose scope the current rules refuse (recorded under older ones, here
    written directly) cannot be approved."""
    from webcheck.models import BrowserAuthorization
    pid, wid, c, sec, good = _setup(app, db, site, monkeypatch)
    r = c["owner"].post(f"/api/projects/{pid}/browser-authorizations", json=good)
    aid = r.get_json()["authorization"]["id"]
    host = good["scope"][0]
    with db.session() as s:
        row = s.get(BrowserAuthorization, uuid.UUID(aid))
        row.scope = [host, "*.co.il"]
    r = sec.post(f"/api/admin/browser-authorizations/{aid}/approve")
    assert r.status_code == 409 and "Wildcards are not allowed" in r.get_json()["error"], r.get_json()
    with db.session() as s:
        assert s.get(BrowserAuthorization, uuid.UUID(aid)).status == "pending"
