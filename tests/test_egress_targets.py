"""P0 (F-04, F-05): default-deny egress policy and internal-target approvals.

The parametrised "never reachable" list is the probe suite that the browser workers'
egress proxy must also pass from inside a worker before browser testing starts (P3 gate).
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from webcheck.egress import (MAX_APPROVAL_DAYS, TargetError, decide, never_allowed, validate_request)

NOW = datetime(2027, 1, 15, tzinfo=timezone.utc)


def target(status="approved", host="staging.saha.example", networks=("10.20.30.0/24",), ports=(443,),
           expires=NOW + timedelta(days=10)):
    return SimpleNamespace(id="t1", status=status, hostname=host, networks=list(networks), ports=list(ports),
                           expires_at=expires)


APPROVED = [target()]


# ---- never reachable, even with an approval that tries to cover them ---------------------------
NEVER = [
    ("http://169.254.169.254/latest/meta-data/", ["169.254.169.254"]),          # AWS/GCP/Azure metadata
    ("http://metadata.google.internal/", ["8.8.8.8"]),                         # metadata by name
    ("http://instance-data.ec2.internal/", ["203.0.113.5"]),
    ("http://100.100.100.200/", ["100.100.100.200"]),                          # Alibaba metadata
    ("http://[fd00:ec2::254]/", ["fd00:ec2::254"]),                            # AWS IPv6 metadata
    ("http://x.example/", ["64:ff9b::a9fe:a9fe"]),                             # NAT64 form of metadata
    ("http://x.example/", ["::ffff:169.254.169.254"]),                         # IPv4-mapped metadata
    ("http://x.example/", ["2002:a9fe:a9fe::1"]),                              # 6to4 form of metadata
    ("http://127.0.0.1/", ["127.0.0.1"]),
    ("http://x.example/", ["127.0.0.53"]),
    ("http://[::1]/", ["::1"]),
    ("http://x.example/", ["fe80::1%eth0"]),
    ("http://x.example/", ["0.0.0.0"]),
    ("http://x.example/", ["224.0.0.1"]),
    ("http://x.example/", ["255.255.255.255"]),
    ("http://x.example/", ["93.184.216.34", "169.254.169.254"]),             # one bad address is enough
]


@pytest.mark.parametrize("url,addrs", NEVER)
def test_never_reachable_even_when_approved(url, addrs):
    everything = [target(host=(url.split("/")[2].strip("[]")), networks=("10.0.0.0/24",), ports=(80, 443))]
    # approvals that (wrongly) cover these ranges are still refused: NEVER_ALLOWED wins
    everything.append(SimpleNamespace(id="bad", status="approved", hostname=url.split("/")[2].strip("[]"),
                                      networks=["169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/0", "::/0"],
                                      ports=[80, 443], expires_at=NOW + timedelta(days=1)))
    d = decide(url, addrs, everything, now=NOW)
    assert not d.allowed and d.kind == "blocked", d


@pytest.mark.parametrize("addr", ["169.254.169.254", "64:ff9b::a9fe:a9fe", "::ffff:127.0.0.1", "fd00:ec2::254",
                                  "fe80::1%2", "not-an-ip"])
def test_never_allowed_addresses(addr):
    assert never_allowed(addr)


# ---- unapproved internal destinations ----------------------------------------------------------
@pytest.mark.parametrize("url,addrs,targets,why", [
    ("https://staging.saha.example/", ["10.20.30.5"], [], "no approval"),
    ("https://staging.saha.example/", ["10.20.30.5"], [target(status="pending")], "pending"),
    ("https://staging.saha.example/", ["10.20.30.5"], [target(status="rejected")], "rejected"),
    ("https://staging.saha.example/", ["10.20.30.5"], [target(status="revoked")], "revoked"),
    ("https://staging.saha.example/", ["10.20.30.5"], [target(expires=NOW - timedelta(seconds=1))], "expired"),
    ("https://staging.saha.example:8443/", ["10.20.30.5"], APPROVED, "port not approved"),
    ("http://staging.saha.example/", ["10.20.30.5"], APPROVED, "port 80 not approved"),
    ("https://staging.saha.example/", ["10.20.31.5"], APPROVED, "outside the approved network (rebinding)"),
    ("https://staging.saha.example/", ["10.20.30.5", "10.99.0.1"], APPROVED, "one address outside"),
    ("https://staging.saha.example/", ["10.20.30.5", "93.184.216.34"], APPROVED, "public address mixed in"),
    ("https://staging.saha.example.evil.test/", ["10.20.30.5"], APPROVED, "suffix trick"),
    ("https://evil.staging.saha.example/", ["10.20.30.5"], APPROVED, "subdomain not approved"),
    ("https://10.20.30.5/", ["10.20.30.5"], APPROVED, "IP literal is not the approved name"),
    ("https://internal.corp.example/", ["192.168.1.10"], APPROVED, "other internal host"),
    ("https://user:pw@staging.saha.example/", ["10.20.30.5"], APPROVED, "credentials"),
    ("gopher://staging.saha.example/", ["10.20.30.5"], APPROVED, "scheme"),
    ("https://staging.saha.example/", [], APPROVED, "did not resolve"),
])
def test_internal_destinations_are_denied_by_default(url, addrs, targets, why):
    d = decide(url, addrs, targets, now=NOW)
    assert not d.allowed, why


def test_approved_internal_target_is_allowed_only_as_approved():
    d = decide("https://Staging.Saha.Example./login", ["10.20.30.5"], APPROVED, now=NOW)
    assert d.allowed and d.kind == "approved_internal" and d.target_id == "t1"


def test_another_matching_approval_can_still_allow():
    two = [target(networks=("10.1.1.0/24",)), target(networks=("10.20.30.0/24",))]
    assert decide("https://staging.saha.example/", ["10.20.30.5"], two, now=NOW).allowed


def test_public_sites_follow_the_scanner_rules_unchanged():
    assert decide("https://example.com/", ["93.184.216.34"], now=NOW).kind == "public"
    assert not decide("https://example.com:22/", ["93.184.216.34"], now=NOW).allowed
    assert not decide("https://printer.local/", ["93.184.216.34"], now=NOW).allowed
    assert not decide("https://intranet/", ["93.184.216.34"], now=NOW).allowed


def test_development_bypass_has_no_effect(monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1,staging.saha.example")
    assert not decide("http://127.0.0.1/", ["127.0.0.1"], now=NOW).allowed
    assert not decide("https://staging.saha.example/", ["10.20.30.5"], now=NOW).allowed


# ---- what may be requested -----------------------------------------------------------------------
GOOD = dict(hostname="staging.saha.example", networks=["10.20.30.0/26"], ports=[443],
            reason="Regression tests of the staging portal", days=30)


@pytest.mark.parametrize("change,message", [
    ({"hostname": "*.saha.example"}, "exact"),
    ({"hostname": "10.20.30.5"}, "not an IP"),
    ({"hostname": "intranet"}, "fully qualified"),
    ({"hostname": "metadata.google.internal"}, "never"),
    ({"hostname": "staging.saha.example:443"}, "exact"),
    ({"networks": ["10.0.0.0/8"]}, "too wide"),
    ({"networks": ["10.20.30.0/23"]}, "too wide"),
    ({"networks": ["93.184.216.0/24"]}, "not a private"),
    ({"networks": ["169.254.169.0/24"]}, "not a private"),
    ({"networks": ["10.20.30.1/24"]}, "not a valid network"),
    ({"networks": []}, "networks"),
    ({"networks": ["fd00::/48"]}, "too wide"),
    ({"ports": []}, "ports"),
    ({"ports": [True]}, "ports"),
    ({"ports": [70000]}, "ports"),
    ({"reason": "test"}, "10 to 1000"),
    ({"days": MAX_APPROVAL_DAYS + 1}, "days"),
    ({"days": 0}, "days"),
])
def test_requests_are_narrow(change, message):
    with pytest.raises(TargetError) as exc:
        validate_request(**{**GOOD, **change})
    assert message.lower() in str(exc.value).lower()


def test_valid_request_is_normalised():
    host, nets, ports, reason, days = validate_request(**{**GOOD, "hostname": "Staging.Saha.Example.",
                                                          "networks": ["10.20.30.0/26", "fd12:3456:789a:1::/64"],
                                                          "ports": [443, 443, 8443]})
    assert host == "staging.saha.example" and ports == [443, 8443] and len(nets) == 2


# ---- approvals workflow (PostgreSQL) --------------------------------------------------------------
@pytest.fixture()
def app(db, tmp_path):
    from test_auth import make_app
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def _setup(app, db, monkeypatch):
    import webcheck.__main__ as cli
    from test_projects_roles import client_for
    ana = client_for(app, "ana@example.com")                 # project owner (and admin role)
    pid = ana.post("/api/projects", json={"name": "Portal"}).get_json()["project"]["id"]
    tester = client_for(app, "tester@example.com")
    ana.post(f"/api/projects/{pid}/members", json={"email": "tester@example.com", "role": "tester"})
    sec = client_for(app, "sec@example.com")
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["grant-admin", "sec@example.com"]) == 0
    assert cli.main(["grant-admin", "ana@example.com"]) == 0  # an admin who also requests
    return pid, ana, tester, sec


def test_request_approve_expire_revoke(app, db, monkeypatch):
    pid, ana, tester, sec = _setup(app, db, monkeypatch)
    assert tester.post(f"/api/projects/{pid}/targets", json=GOOD).status_code == 403
    r = ana.post(f"/api/projects/{pid}/targets", json=GOOD)
    assert r.status_code == 201 and r.get_json()["target"]["status"] == "pending"
    tid = r.get_json()["target"]["id"]
    targets = app.extensions["webcheck_targets"]
    assert targets.approved_for(pid) == []                                  # pending grants nothing
    assert tester.post(f"/api/admin/targets/{tid}/approve").status_code == 403
    r = ana.post(f"/api/admin/targets/{tid}/approve")                      # requester, though an admin
    assert r.status_code == 403 and "other than the requester" in r.get_json()["error"]
    r = sec.post(f"/api/admin/targets/{tid}/approve", json={"note": "change ticket CHG-1"})
    t = r.get_json()["target"]
    assert r.status_code == 200 and t["status"] == "approved"
    expires = datetime.fromisoformat(t["expires_at"])
    assert timedelta(days=29) < expires - datetime.now(timezone.utc) <= timedelta(days=30)
    assert sec.post(f"/api/admin/targets/{tid}/approve").status_code == 409        # decided once
    [row] = targets.approved_for(pid)
    assert decide("https://staging.saha.example/", ["10.20.30.7"], [row]).allowed
    assert ana.get(f"/api/projects/{pid}/targets").get_json()["targets"][0]["status"] == "approved"
    assert tester.get(f"/api/projects/{pid}/targets").status_code == 403           # review R-14: admins only
    with db.session() as s:                                                         # expiry is enforced
        s.execute(text("update internal_targets set expires_at = now() - interval '1 second'"))
    assert targets.approved_for(pid) == []
    assert ana.get(f"/api/projects/{pid}/targets").get_json()["targets"][0]["status"] == "expired"
    assert tester.post(f"/api/targets/{tid}/revoke").status_code == 403
    assert ana.post(f"/api/targets/{tid}/revoke").status_code == 200
    from test_projects_roles import _actions
    acts = [a for a, _ in _actions(db)]
    assert {"target.request", "target.approve", "target.revoke"} <= set(acts)


def test_targets_are_private_to_the_project(app, db, monkeypatch):
    pid, ana, _, sec = _setup(app, db, monkeypatch)
    from test_projects_roles import client_for
    eve = client_for(app, "eve@example.com")
    tid = ana.post(f"/api/projects/{pid}/targets", json=GOOD).get_json()["target"]["id"]
    assert eve.get(f"/api/projects/{pid}/targets").status_code == 404
    assert eve.post(f"/api/projects/{pid}/targets", json=GOOD).status_code == 404
    assert eve.post(f"/api/targets/{tid}/revoke").status_code == 404
    assert eve.get("/api/admin/targets").status_code == 403
    assert len(sec.get("/api/admin/targets?status=pending").get_json()["targets"]) == 1


def test_database_refuses_an_approval_without_expiry_or_approver(db):
    from sqlalchemy.exc import IntegrityError
    with db.session() as s:
        pid = s.scalar(text("insert into projects (name) values ('p') returning id"))
    with pytest.raises(IntegrityError):
        with db.session() as s:
            s.execute(text("insert into internal_targets (project_id, hostname, networks, ports, reason, status, "
                           "requested_days) values (:p, 'h.example', '[]', '[443]', 'r', 'approved', 1)"), {"p": pid})
