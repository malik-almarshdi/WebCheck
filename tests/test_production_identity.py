"""Production readiness: SEC-03, SEC-04, SEC-05, SEC-10, SEC-12, MFA, password recovery, single sign-on.

Every test exercises the behaviour through the routes or the service it protects (PostgreSQL), except the
ID-token checks, which are pure functions.
"""
import base64
import email.policy
import json
import re
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, text, update

from _monitor import AUTH
from test_auth import PASSWORD, invite, login, make_app, register, token
from webcheck.identity import totp_at
from webcheck.models import AuditEvent, PasswordReset, ProjectInvitation, ProjectMember, Scan, User


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def _client(app, email):
    c = app.test_client()
    assert register(c, email=email).status_code == 302
    return c


def _actions(db, action):
    with db.session() as s:
        return s.scalars(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)).all()


def _team(app, owner_email="ana@example.com"):
    ana = _client(app, owner_email)
    pid = ana.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
    return ana, pid


# ---------------------------------------------------------------------------------------------- SEC-04
def test_inviting_answers_the_same_whether_or_not_an_account_exists(app, db):
    ana, pid = _team(app)
    _client(app, "bob@example.com")
    with_account = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"})
    without = ana.post(f"/api/projects/{pid}/members", json={"email": "ghost@example.com", "role": "viewer"})
    assert with_account.status_code == without.status_code == 202
    a, b = with_account.get_json(), without.get_json()
    assert set(a) == set(b) and set(a["invitation"]) == set(b["invitation"])
    assert a["notice"].replace("bob", "X").split(":")[0] == b["notice"].replace("ghost", "X").split(":")[0]
    with db.session() as s:                              # nobody is a member until they accept
        assert s.scalar(select(ProjectMember.user_id).join(User, User.id == ProjectMember.user_id)
                        .where(User.email == "bob@example.com", ProjectMember.project_id == pid)) is None
        stored = s.scalars(select(ProjectInvitation.token_hash).where(ProjectInvitation.project_id == pid)).all()
    tok = urlsplit(a["invitation"]["link"]).path.rsplit("/", 1)[1]
    assert tok not in stored and all(re.fullmatch(r"[0-9a-f]{64}", h) for h in stored)   # only hashes


def test_only_the_invited_address_can_accept(app, db):
    ana, pid = _team(app)
    r = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "tester"})
    path = urlsplit(r.get_json()["invitation"]["link"]).path
    eve = _client(app, "eve@example.com")
    assert eve.post(path, data={"csrf_token": token(eve, path)}).status_code == 403
    bob = _client(app, "bob@example.com")
    assert bob.post(path, data={"csrf_token": token(bob, path)}).status_code == 302
    assert any(p["id"] == pid for p in bob.get("/api/projects").get_json()["projects"])
    assert bob.post(path, data={"csrf_token": token(bob, path)}).status_code == 404      # used: gone
    assert [e.outcome for e in _actions(db, "member.invite_accept")] == ["success"]


def test_invitation_creates_the_account_even_with_registration_closed(db, tmp_path):
    app = make_app(db, tmp_path, WEBCHECK_REGISTRATION="closed")
    try:
        app.extensions["webcheck_auth"].register("ana@example.com", PASSWORD, client="setup")
        ana = app.test_client()
        assert login(ana).status_code == 302
        pid = ana.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
        assert app.test_client().get("/register").status_code == 404
        link = ana.post(f"/api/projects/{pid}/members", json={"email": "new@example.com", "role": "viewer"}
                        ).get_json()["invitation"]["link"]
        c, path = app.test_client(), urlsplit(link).path
        r = c.post(path, data={"csrf_token": token(c, path), "password": PASSWORD, "password_confirm": PASSWORD})
        assert r.status_code == 302 and r.headers["Location"].endswith(f"/projects/{pid}")
        assert c.get(f"/api/projects/{pid}").status_code == 200
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_withdrawn_and_expired_invitations_cannot_be_used(app, db):
    ana, pid = _team(app)
    bob = _client(app, "bob@example.com")
    first = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"}).get_json()
    assert ana.delete(f"/api/projects/{pid}/invitations/{first['invitation']['id']}").status_code == 200
    path = urlsplit(first["invitation"]["link"]).path
    assert bob.post(path, data={"csrf_token": token(bob, path)}).status_code == 404
    second = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"}).get_json()
    with db.session() as s:
        s.execute(update(ProjectInvitation).where(ProjectInvitation.id == uuid.UUID(second["invitation"]["id"]))
                  .values(expires_at=text("now() - interval '1 minute'")))
    path = urlsplit(second["invitation"]["link"]).path
    assert bob.get(path).status_code == 404 and "expired" in bob.get(path).get_data(as_text=True)


def test_a_viewer_cannot_invite(app, db):
    ana, pid = _team(app)
    _client(app, "val@example.com")
    invite(app, ana, pid, "val@example.com", "viewer")
    val = app.test_client()
    login(val, email="val@example.com")
    assert val.post(f"/api/projects/{pid}/members", json={"email": "x@example.com", "role": "viewer"}).status_code == 403


# ---------------------------------------------------------------------------------------------- SEC-05
def test_a_stranger_cannot_lock_the_owner_out_of_a_known_browser(app, db):
    owner = app.test_client()
    assert register(owner, email="ana@example.com").status_code == 302
    owner.post("/logout", data={"csrf_token": token(owner, "/")})
    assert login(owner).status_code == 302                       # this browser now has the device cookie
    device = owner.get_cookie("wc_device")
    assert device is not None and device.http_only
    owner.post("/logout", data={"csrf_token": token(owner, "/")})
    from webcheck.auth import MAX_FAILED
    stranger = app.test_client()
    for _ in range(MAX_FAILED):
        login(stranger, password="wrong-password-123")
    assert login(app.test_client()).status_code == 429           # locked for new browsers
    assert login(owner).status_code == 302                       # not for the owner's browser
    forged = app.test_client()                                    # a copied cookie for another address fails
    forged.set_cookie("wc_device", device.value)
    assert app.extensions["webcheck_auth"].device_key("bob@example.com", device.value) is None


# ------------------------------------------------------------------------------------------------- MFA
def _enable_mfa(app, c):
    page = c.get("/account/security").get_data(as_text=True)          # one visit: its key and its form token
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    secret = re.search(r'<code class="d-block[^"]*">([A-Z2-7]+)</code>', page).group(1)
    step = int(time.time() // 30)
    _enable_mfa.step = step              # the exact step used: a caller must not recompute it (a 30 s boundary may pass)
    r = c.post("/account/mfa/enable", data={"csrf_token": csrf, "password": PASSWORD, "code": totp_at(secret, step)})
    codes = re.findall(r"\b[0-9a-f]{6}-[0-9a-f]{6}\b", r.get_data(as_text=True))
    assert r.status_code == 200 and len(codes) == 10
    return secret, codes


def test_mfa_sign_in_needs_a_fresh_code_each_time(app, db):
    c = _client(app, "ana@example.com")
    secret, codes = _enable_mfa(app, c)
    with db.session() as s:
        blob = s.scalar(select(User.mfa_secret).where(User.email == "ana@example.com"))
    assert secret.encode() not in blob                           # stored encrypted
    b = app.test_client()
    r = login(b)
    assert r.status_code == 302 and r.headers["Location"].endswith("/login/mfa")
    assert b.get("/api/projects").status_code in (302, 401)       # not signed in yet
    step = _enable_mfa.step
    used = totp_at(secret, step)                                  # the step used to turn MFA on: refused
    assert b.post("/login/mfa", data={"csrf_token": token(b, "/login/mfa"), "code": used}).status_code == 401
    good = totp_at(secret, step + 1)
    assert b.post("/login/mfa", data={"csrf_token": token(b, "/login/mfa"), "code": good}).status_code == 302
    assert b.get("/api/projects").status_code == 200
    again = app.test_client()                                     # the same code cannot be replayed
    login(again)
    assert again.post("/login/mfa", data={"csrf_token": token(again, "/login/mfa"), "code": good}).status_code == 401
    assert again.post("/login/mfa", data={"csrf_token": token(again, "/login/mfa"),
                                          "code": codes[0]}).status_code == 302     # a recovery code, once
    once = app.test_client()
    login(once)
    assert once.post("/login/mfa", data={"csrf_token": token(once, "/login/mfa"),
                                         "code": codes[0]}).status_code == 401


def test_wrong_mfa_codes_lock_the_second_step(app, db):
    c = _client(app, "ana@example.com")
    secret, _ = _enable_mfa(app, c)
    b = app.test_client()
    login(b)
    from webcheck.auth import MFA_MAX_FAILED
    for _ in range(MFA_MAX_FAILED):
        assert b.post("/login/mfa", data={"csrf_token": token(b, "/login/mfa"), "code": "000000"}).status_code == 401
    r = b.post("/login/mfa", data={"csrf_token": token(b, "/login/mfa"),
                                   "code": totp_at(secret, int(time.time() // 30) + 1)})
    assert r.status_code == 429


def test_required_mfa_blocks_everything_until_it_is_set_up(db, tmp_path):
    app = make_app(db, tmp_path, WEBCHECK_REQUIRE_MFA="all")
    try:
        c = _client(app, "ana@example.com")
        assert c.get("/api/projects").status_code == 403
        assert c.get("/projects").headers["Location"].endswith("/account/security")
        _enable_mfa(app, c)
        assert c.get("/api/projects").status_code == 200
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_an_administrator_can_reset_a_lost_second_factor(app, db, monkeypatch):
    import webcheck.__main__ as cli
    sec = _client(app, "sec@example.com")
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["grant-admin", "sec@example.com"]) == 0
    bob = _client(app, "bob@example.com")
    _enable_mfa(app, bob)
    with db.session() as s:
        bid = s.scalar(select(User.id).where(User.email == "bob@example.com"))
    assert bob.post(f"/api/admin/users/{bid}/mfa-reset").status_code == 403
    assert sec.post(f"/api/admin/users/{bid}/mfa-reset").status_code == 200
    assert bob.get("/api/projects").status_code in (302, 401)      # signed out everywhere
    r = login(app.test_client(), email="bob@example.com")
    assert r.status_code == 302 and not r.headers["Location"].endswith("/login/mfa")
    assert [e.action for e in _actions(db, "admin.mfa_reset")] == ["admin.mfa_reset"]


# -------------------------------------------------------------------------------------- password reset
def test_forgot_password_answers_the_same_and_reset_links_are_single_use(db, tmp_path):
    mail = tmp_path / "mail"
    app = make_app(db, tmp_path, WEBCHECK_MAIL_BACKEND="file", WEBCHECK_MAIL_DIR=str(mail),
                   WEBCHECK_PUBLIC_URL="https://webcheck.example.test")
    try:
        ana = _client(app, "ana@example.com")
        c = app.test_client()
        known = c.post("/forgot", data={"csrf_token": token(c, "/forgot"), "email": "ana@example.com"})
        unknown = c.post("/forgot", data={"csrf_token": token(c, "/forgot"), "email": "nobody@example.com"})
        assert known.status_code == unknown.status_code == 200
        strip = lambda r: re.sub(r'name="csrf_token" value="[^"]+"', "", r.get_data(as_text=True))  # noqa: E731
        assert strip(known) == strip(unknown)
        app.extensions["webcheck_identity"].last_mail_thread.join(10)      # FR-05: sent in the background
        messages = list(mail.glob("*.eml"))
        assert len(messages) == 1                                 # only the real account got a message
        body = email.message_from_bytes(messages[0].read_bytes(), policy=email.policy.default).get_content()
        link = re.search(r"https://webcheck\.example\.test(/reset/[\w-]+)", body).group(1)
        assert c.get(link).status_code == 200
        new = PASSWORD + "-2"
        assert c.post(link, data={"csrf_token": token(c, link), "password": new,
                                  "password_confirm": new}).status_code == 302
        assert ana.get("/api/projects").status_code in (302, 401)    # the old session ended
        assert login(app.test_client(), password=new).status_code == 302
        assert c.post(link, data={"csrf_token": token(c, link), "password": new + "x",
                                  "password_confirm": new + "x"}).status_code == 404   # used
        with db.session() as s:
            assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in s.scalars(select(PasswordReset.token_hash)))
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_password_change_signs_out_other_sessions(app, db):
    a = _client(app, "ana@example.com")
    b = app.test_client()
    login(b)
    new = PASSWORD + "-changed"
    r = a.post("/account/password", data={"csrf_token": token(a, "/account/password"), "password": PASSWORD,
                                          "new_password": new, "new_password_confirm": new})
    assert r.status_code == 302
    assert a.get("/api/projects").status_code == 200 and b.get("/api/projects").status_code in (302, 401)
    bad = a.post("/account/password", data={"csrf_token": token(a, "/account/password"), "password": "wrong",
                                            "new_password": new + "1", "new_password_confirm": new + "1"})
    assert bad.status_code == 400


# ------------------------------------------------------------------------------------- SEC-03 / SEC-10
def _scan_with_evidence(app, db, pid, signed_in: bool):
    ana = app.test_client()
    login(ana)
    url = f"http://127.0.0.1:9/{uuid.uuid4().hex[:8]}"
    wid = ana.post("/api/websites", json={"url": url, "project_id": pid}).get_json()["website"]["id"]
    sid = uuid.uuid4().hex
    with db.session() as s:
        s.add(Scan(id=sid, website_id=uuid.UUID(wid), url=url, status="completed",
                   options={"credential_id": str(uuid.uuid4())} if signed_in else {}))
    from webcheck.evidence import EvidenceWriter
    eid = EvidenceWriter(db).add(sid, "text", "page", "hello")
    return sid, eid


def test_signed_in_evidence_is_for_testers_and_above_and_every_download_is_audited(app, db):
    ana, pid = _team(app)
    for address, role in (("val@example.com", "viewer"), ("tom@example.com", "tester")):
        _client(app, address)
        invite(app, ana, pid, address, role)
    val, tom = app.test_client(), app.test_client()
    login(val, email="val@example.com")
    login(tom, email="tom@example.com")
    sid, eid = _scan_with_evidence(app, db, pid, signed_in=True)
    assert val.get(f"/api/scan/{sid}/evidence").status_code == 403
    assert val.get(f"/api/evidence/{eid}/download").status_code == 403
    assert tom.get(f"/api/evidence/{eid}/download").status_code == 200
    sid2, eid2 = _scan_with_evidence(app, db, pid, signed_in=False)
    assert val.get(f"/api/evidence/{eid2}/download").status_code == 200         # anonymous scan: viewers too
    events = _actions(db, "evidence.download")
    assert [(e.outcome, e.target_id) for e in events] == [("denied", str(eid)), ("success", str(eid)),
                                                           ("success", str(eid2))]
    assert events[1].details["scan_id"] == sid and events[1].details["signed_in"] is True


def test_every_credential_use_is_audited(app, db, monkeypatch):
    from webcheck import vault
    from webcheck.credentials import CredentialOpener
    ana, pid = _team(app)
    cid = ana.post(f"/api/projects/{pid}/credentials",
                   json={"name": "x", "kind": "bearer_token",
                         "fields": {"origin": "https://shop.example.test", "token": "tok-1234567890"}}
                   ).get_json()["credential"]["id"]
    keys = vault.load_keys(app.config["WEBCHECK_SETTINGS"].vault_key_dir, private=True, production=False)
    opener = CredentialOpener(app.extensions["webcheck_worker_store"].db, keys)
    CredentialOpener.forget(opener.open(cid, pid, scan_id="scan-1"))
    with pytest.raises(LookupError):
        opener.open(cid, uuid.uuid4(), scan_id="scan-2")
    events = _actions(db, "credential.use")
    assert [(e.outcome, e.details.get("scan_id")) for e in events] == [("success", "scan-1"), ("failure", "scan-2")]
    assert "tok-1234567890" not in json.dumps([e.details for e in events])


# ---------------------------------------------------------------------------------------------- SEC-12
def test_public_health_is_minimal_and_details_need_the_token(app, db):
    c = app.test_client()
    assert c.get("/healthz").get_json() == {"ok": True, "status": "ok"}
    assert c.get("/healthz/details").status_code == 401
    assert c.get("/healthz/details", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert "version" in c.get("/healthz/details", headers=AUTH).get_json()
    assert c.get("/metrics").status_code == 401
    m = c.get("/metrics", headers=AUTH)
    assert m.status_code == 200 and m.mimetype == "text/plain"
    body = m.get_data(as_text=True)
    for name in ("webcheck_up 1", "webcheck_db_up 1", "webcheck_workers_live", "webcheck_queue_queued",
                 'webcheck_scans_finished_last_hour{status="failed"}'):
        assert name in body


def test_api_description_needs_sign_in_when_sign_in_is_required(db, tmp_path):
    app = make_app(db, tmp_path, WEBCHECK_REQUIRE_LOGIN="1")
    try:
        assert app.test_client().get("/api/openapi.json").status_code == 401
        c = _client(app, "ana@example.com")
        assert c.get("/api/openapi.json").status_code == 200
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


# ------------------------------------------------------------------------------------- single sign-on
def _rsa_issuer():
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = key.public_key().public_numbers()

    def b64(i):
        return base64.urlsafe_b64encode(i.to_bytes((i.bit_length() + 7) // 8, "big")).decode().rstrip("=")
    return key, {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "n": b64(n.n), "e": b64(n.e)}]}


def _jwt(key, claims, alg="RS256", kid="k1"):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    head = enc({"alg": alg, "kid": kid, "typ": "JWT"})
    body = enc(claims)
    sig = key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()) if alg == "RS256" else b""
    return f"{head}.{body}." + base64.urlsafe_b64encode(sig).decode().rstrip("=")


ISS, CLIENT = "https://idp.example.test", "webcheck-client"


def _claims(**kw):
    now = int(time.time())
    return {"iss": ISS, "aud": CLIENT, "sub": "u-1", "exp": now + 300, "iat": now, "nonce": "n1",
            "email": "ana@example.com", "email_verified": True, **kw}


def test_id_token_validation_refuses_every_forgery():
    from webcheck.oidc import OidcError, validate_id_token
    key, jwks = _rsa_issuer()
    assert validate_id_token(_jwt(key, _claims()), jwks, ISS, CLIENT, "n1")["sub"] == "u-1"
    other, _ = _rsa_issuer()
    bad = [_jwt(other, _claims()),                                   # signed by someone else
           _jwt(key, _claims(), alg="none"),                         # unsigned
           _jwt(key, _claims(), alg="HS256"),                        # shared-secret algorithm
           _jwt(key, _claims(iss="https://evil.example.test")),
           _jwt(key, _claims(aud="someone-else")),
           _jwt(key, _claims(aud=[CLIENT, "x"], azp="x")),
           _jwt(key, _claims(exp=int(time.time()) - 3600)),
           _jwt(key, _claims(nonce="other")),
           _jwt(key, _claims(sub="")),
           _jwt(key, _claims(), kid="unknown")]
    for t in bad:
        with pytest.raises(OidcError):
            validate_id_token(t, jwks, ISS, CLIENT, "n1")


class _FakeIdP:
    """The provider's three endpoints, served to WebCheck's OIDC client instead of HTTP."""

    def __init__(self, key, jwks, claims):
        self.key, self.jwks, self.claims, self.codes = key, jwks, claims, {}

    class _R:
        def __init__(self, status, body):
            self.status_code, self._body = status, body

        def json(self):
            return self._body

    def get(self, url, **kw):
        if url.endswith("/.well-known/openid-configuration"):
            return self._R(200, {"issuer": ISS, "authorization_endpoint": ISS + "/authorize",
                                 "token_endpoint": ISS + "/token", "jwks_uri": ISS + "/jwks"})
        if url == ISS + "/jwks":
            return self._R(200, self.jwks)
        return self._R(404, {})

    def post(self, url, data=None, auth=None, **kw):
        if url != ISS + "/token" or auth != (CLIENT, "client-secret-for-tests") or data["code"] not in self.codes:
            return self._R(400, {})
        nonce = self.codes.pop(data["code"])
        return self._R(200, {"id_token": _jwt(self.key, {**self.claims, "nonce": nonce})})


def _sso_app(db, tmp_path, claims, **env):
    app = make_app(db, tmp_path, WEBCHECK_OIDC_ISSUER=ISS, WEBCHECK_OIDC_CLIENT_ID=CLIENT,
                   WEBCHECK_OIDC_CLIENT_SECRET="client-secret-for-tests",
                   WEBCHECK_PUBLIC_URL="https://webcheck.example.test", **env)
    key, jwks = _rsa_issuer()
    idp = _FakeIdP(key, jwks, claims)
    app.extensions["webcheck_oidc"].http = idp
    return app, idp


def _sso(app, idp, c=None):
    c = c or app.test_client()
    start = c.get("/auth/oidc/start")
    q = parse_qs(urlsplit(start.headers["Location"]).query)
    assert q["code_challenge_method"] == ["S256"] and q["redirect_uri"] == ["https://webcheck.example.test/auth/oidc/callback"]
    idp.codes["code-1"] = q["nonce"][0]
    return c, c.get(f"/auth/oidc/callback?code=code-1&state={q['state'][0]}")


def test_sso_signs_in_an_existing_account_and_refuses_unknown_people(db, tmp_path):
    now = int(time.time())
    app, idp = _sso_app(db, tmp_path, {"iss": ISS, "aud": CLIENT, "sub": "u-1", "exp": now + 300, "iat": now,
                                       "email": "ana@example.com", "email_verified": True})
    try:
        c, r = _sso(app, idp)
        assert r.status_code == 302 and "notice=sso_no_account" in r.headers["Location"]   # no account yet
        _client(app, "ana@example.com")
        c, r = _sso(app, idp)
        assert "notice=sso_unverified" in r.headers["Location"]       # FR-02: address never confirmed
        with db.session() as s:
            s.execute(update(User).where(User.email == "ana@example.com").values(email_verified_at=text("now()")))
        c, r = _sso(app, idp)
        assert r.status_code == 302 and "/login" not in r.headers["Location"]
        assert c.get("/api/projects").status_code == 200
        bad_state = app.test_client()
        start = bad_state.get("/auth/oidc/start")
        assert "/login" in bad_state.get("/auth/oidc/callback?code=x&state=forged").headers["Location"]
        assert start.status_code == 302
        idp.claims["email_verified"] = False
        _c, r = _sso(app, idp)
        assert "notice=sso_failed" in r.headers["Location"]
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_sso_auto_create_is_limited_to_the_allowed_domains(db, tmp_path):
    now = int(time.time())
    app, idp = _sso_app(db, tmp_path, {"iss": ISS, "aud": CLIENT, "sub": "u-9", "exp": now + 300, "iat": now,
                                       "email": "new@corp.example.test", "email_verified": True, "amr": ["mfa"]},
                        WEBCHECK_OIDC_AUTO_CREATE="1", WEBCHECK_OIDC_ALLOWED_DOMAINS="corp.example.test",
                        WEBCHECK_REQUIRE_MFA="all")
    try:
        c, r = _sso(app, idp)
        assert r.status_code == 302 and c.get("/api/projects").status_code == 200   # provider MFA counts
        idp.claims.update(email="x@elsewhere.example.test", sub="u-10")
        _c, r = _sso(app, idp)
        assert "notice=sso_failed" in r.headers["Location"]
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


# --------------------------------------------------------------------------------------------- config
def test_identity_settings_are_validated():
    from config import ConfigError, load_settings
    base = {"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "k" * 40}
    assert load_settings(base).require_mfa == "admins"                       # production default
    for bad in ({"WEBCHECK_MAIL_BACKEND": "file", "WEBCHECK_MAIL_DIR": "/tmp/x",
                 "WEBCHECK_PUBLIC_URL": "https://a.example"},
                {"WEBCHECK_MAIL_BACKEND": "smtp", "WEBCHECK_SMTP_HOST": "m", "WEBCHECK_MAIL_FROM": "a@b.c",
                 "WEBCHECK_SMTP_TLS": "none", "WEBCHECK_PUBLIC_URL": "https://a.example"},
                {"WEBCHECK_PUBLIC_URL": "http://a.example"},
                {"WEBCHECK_MONITORING_TOKEN": "short"},
                {"WEBCHECK_OIDC_ISSUER": "https://idp.example"},
                {"WEBCHECK_OIDC_AUTO_CREATE": "1"},
                {"WEBCHECK_PASSWORD_LOGIN": "0"}):
        with pytest.raises(ConfigError):
            load_settings({**base, **bad})


def test_secrets_can_come_from_files(tmp_path):
    from config import ConfigError, apply_secret_files
    f = tmp_path / "secret"
    f.write_text("s" * 40 + "\n")
    env = {"WEBCHECK_SECRET_KEY_FILE": str(f)}
    assert apply_secret_files(env) == ["WEBCHECK_SECRET_KEY"] and env["WEBCHECK_SECRET_KEY"] == "s" * 40
    assert apply_secret_files(env) == []                       # a second load in the same process is fine
    for bad in ({"WEBCHECK_SECRET_KEY_FILE": str(f), "WEBCHECK_SECRET_KEY": "x"},
                {"WEBCHECK_SECRET_KEY_FILE": str(tmp_path / "missing")}):
        with pytest.raises(ConfigError):
            apply_secret_files(bad)


# ------------------------------------------------------------------- independent review of PR #11
def test_fr01_sso_without_provider_mfa_still_needs_the_local_second_factor(db, tmp_path):
    now = int(time.time())
    app, idp = _sso_app(db, tmp_path, {"iss": ISS, "aud": CLIENT, "sub": "u-1", "exp": now + 300, "iat": now,
                                       "email": "ana@example.com", "email_verified": True})
    try:
        c = _client(app, "ana@example.com")
        secret, _ = _enable_mfa(app, c)
        with db.session() as s:                            # a confirmed address, so single sign-on may link
            s.execute(update(User).where(User.email == "ana@example.com").values(email_verified_at=text("now()")))
        b, r = _sso(app, idp)
        assert r.headers["Location"].endswith("/login/mfa")
        assert b.get("/api/projects").status_code in (302, 401)
        ok = b.post("/login/mfa", data={"csrf_token": token(b, "/login/mfa"),
                                        "code": totp_at(secret, int(time.time() // 30) + 1)})
        assert ok.status_code == 302 and b.get("/api/projects").status_code == 200
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_fr01_a_session_without_the_second_factor_is_ended(app, db):
    c = _client(app, "ana@example.com")
    _enable_mfa(app, c)
    with c.session_transaction() as sess:                  # a session from before the rule, or forged state
        sess["mfa_ok"] = False
    assert c.get("/api/projects").status_code == 401
    assert c.get("/api/projects").status_code in (302, 401)            # and it stays ended


def test_fr02_sso_does_not_take_over_an_account_someone_else_created(db, tmp_path):
    """The reviewer's scenario: a manager creates the invited person's account through a shown link, then the real
    person signs in with single sign-on: no link to the squatted account."""
    now = int(time.time())
    app, idp = _sso_app(db, tmp_path, {"iss": ISS, "aud": CLIENT, "sub": "bob-1", "exp": now + 300, "iat": now,
                                       "email": "bob@example.com", "email_verified": True})
    try:
        ana, pid = _team(app)
        link = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"}
                        ).get_json()["invitation"]["link"]
        squat, path = app.test_client(), urlsplit(link).path
        assert squat.post(path, data={"csrf_token": token(squat, path), "password": PASSWORD,
                                      "password_confirm": PASSWORD}).status_code == 302
        _c, r = _sso(app, idp)
        assert "notice=sso_unverified" in r.headers["Location"]
        from webcheck.models import OidcIdentity
        with db.session() as s:
            assert s.scalar(select(OidcIdentity.user_id)) is None
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_fr02_a_signed_in_owner_can_link_single_sign_on(db, tmp_path):
    now = int(time.time())
    app, idp = _sso_app(db, tmp_path, {"iss": ISS, "aud": CLIENT, "sub": "ana-1", "exp": now + 300, "iat": now,
                                       "email": "ana@example.com", "email_verified": True})
    try:
        c = _client(app, "ana@example.com")
        start = c.get("/auth/oidc/start?link=1")
        q = parse_qs(urlsplit(start.headers["Location"]).query)
        idp.codes["code-1"] = q["nonce"][0]
        r = c.get(f"/auth/oidc/callback?code=code-1&state={q['state'][0]}")
        assert "notice=sso_linked" in r.headers["Location"]
        _b, r = _sso(app, idp)                              # now single sign-on signs her in
        assert r.status_code == 302 and "notice" not in r.headers["Location"]
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()


def test_fr04_turning_on_mfa_needs_the_password(app, db):
    c = _client(app, "ana@example.com")
    page = c.get("/account/security").get_data(as_text=True)
    secret = re.search(r'<code class="d-block[^"]*">([A-Z2-7]+)</code>', page).group(1)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    r = c.post("/account/mfa/enable", data={"csrf_token": csrf, "password": "not-the-password",
                                            "code": totp_at(secret, int(time.time() // 30))})
    assert r.status_code == 400
    with db.session() as s:
        assert s.scalar(select(User.mfa_enabled_at).where(User.email == "ana@example.com")) is None


def test_fr08_viewers_get_signed_in_results_without_evidence(app, db):
    ana, pid = _team(app)
    for address, role in (("val@example.com", "viewer"), ("tom@example.com", "tester")):
        _client(app, address)
        invite(app, ana, pid, address, role)
    sid, _eid = _scan_with_evidence(app, db, pid, signed_in=True)
    secret_snippet = "own UserId=17; neighbour UserId=16 private data"
    with db.session() as s:
        s.execute(update(Scan).where(Scan.id == sid).values(result={
            "findings": [{"issue_type": "IDOR", "severity": "high", "evidence": secret_snippet,
                          "locations": [{"page": "https://x.example/p", "snippet": secret_snippet}]}],
            "extended": {"api": {"requests": 3, "operations": [{"operation": "GET /secret"}]}}}))
    val, tom = app.test_client(), app.test_client()
    login(val, email="val@example.com")
    login(tom, email="tom@example.com")
    v = val.get(f"/api/scan/{sid}").get_data(as_text=True)
    assert secret_snippet not in v and "/secret" not in v and "IDOR" in v
    assert secret_snippet in tom.get(f"/api/scan/{sid}").get_data(as_text=True)


def test_fr10_definer_functions_are_not_public_and_not_for_workers(db):
    with db.session() as s:
        rows = s.execute(text("SELECT proname, proacl::text FROM pg_proc WHERE proname IN "
                              "('webcheck_invitation_lookup', 'webcheck_accept_invitation', 'webcheck_scan_metrics')")).all()
    assert len(rows) == 3
    for name, acl in rows:
        entries = (acl or "").strip("{}").split(",")
        assert acl and not any(e.startswith("=") for e in entries), (name, acl)     # no PUBLIC entry ("=X/…")
        assert not any(e.startswith("webcheck_worker=") for e in entries), (name, acl)


def test_fr12_an_invitation_dies_with_the_inviters_authority(app, db):
    ana, pid = _team(app)
    _client(app, "zed@example.com")
    invite(app, ana, pid, "zed@example.com", "owner")         # a second owner
    zed = app.test_client()
    login(zed, email="zed@example.com")
    link = zed.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"}
                    ).get_json()["invitation"]["link"]
    with db.session() as s:
        zid = s.scalar(select(User.id).where(User.email == "zed@example.com"))
    assert ana.patch(f"/api/projects/{pid}/members/{zid}", json={"role": "viewer"}).status_code == 200
    bob = _client(app, "bob@example.com")
    path = urlsplit(link).path
    assert bob.post(path, data={"csrf_token": token(bob, path)}).status_code == 400


def test_fr15_sign_out_everywhere_ends_the_known_device_allowance(app, db):
    owner = app.test_client()
    register(owner, email="ana@example.com")
    owner.post("/logout", data={"csrf_token": token(owner, "/")})
    login(owner)
    device = owner.get_cookie("wc_device").value
    auth = app.extensions["webcheck_auth"]
    assert auth.device_key("ana@example.com", device)
    with db.session() as s:
        uid = s.scalar(select(User.id).where(User.email == "ana@example.com"))
    auth.sign_out_everywhere(uid)
    assert auth.device_key("ana@example.com", device) is None


def test_fr16_the_sign_in_page_shows_only_known_notices(app):
    page = app.test_client().get("/login?notice=evil&notice_text=Call+us+at+evil").get_data(as_text=True)
    assert "evil" not in page
    assert "Password changed" in app.test_client().get("/login?notice=reset_done").get_data(as_text=True)


def test_fr02_an_emailed_invitation_confirms_the_address_under_the_app_role(db, tmp_path, app_role_url):
    """Re-review of FR-02: the invitee is not a member yet, so row-level security hides the invitation row from the
    app role; whether it was e-mailed must come from the definer lookup. Runs as the production app role."""
    mail = tmp_path / "mail"
    app = make_app(db, tmp_path, WEBCHECK_DATABASE_URL=app_role_url, WEBCHECK_MAIL_BACKEND="file",
                   WEBCHECK_MAIL_DIR=str(mail), WEBCHECK_PUBLIC_URL="https://webcheck.example.test")
    try:
        ana, pid = _team(app)
        bob = _client(app, "bob@example.com")
        inv = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"}).get_json()
        assert inv["invitation"]["sent"] is True
        import email
        body = email.message_from_bytes(next(mail.glob("*.eml")).read_bytes(),
                                        policy=email.policy.default).get_content()
        path = re.search(r"https://webcheck\.example\.test(/invitations/[\w-]+)", body).group(1)
        assert app.extensions["webcheck_identity"].invitation_emailed(path.rsplit("/", 1)[1])
        assert bob.post(path, data={"csrf_token": token(bob, path)}).status_code == 302
        with db.session() as s:
            assert s.scalar(select(User.email_verified_at).where(User.email == "bob@example.com")) is not None
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()
