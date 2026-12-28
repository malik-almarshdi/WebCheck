"""P0 (F-06): server-side sessions. Reproduces the readiness-review finding: a session cookie
copied before sign-out was still accepted after it. Every test here copies the cookie into a
second client (as an attacker who stole it would) and checks what the server does with it."""
import pytest
from sqlalchemy import select, text, update

from test_auth import PASSWORD, login, logout, make_app, register, signed_in
from webcheck.models import User, UserSession


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


COOKIE = "session"          # testing config: not HTTPS, so not __Host- prefixed


def stolen_copy(app, victim):
    """A new client holding a copy of the victim's session cookie."""
    cookie = victim.get_cookie(COOKIE)
    assert cookie is not None
    thief = app.test_client()
    thief.set_cookie(COOKIE, cookie.value)
    return thief


def api_ok(client) -> bool:
    return client.get("/api/websites").status_code == 200


def test_copied_cookie_stops_working_after_sign_out(app):
    victim = app.test_client()
    register(victim)
    thief = stolen_copy(app, victim)
    assert api_ok(thief), "the copy works while the session is live (precondition)"
    logout(victim)
    assert not signed_in(victim)
    assert thief.get("/api/websites").status_code == 401, "copied cookie still accepted after sign-out"
    assert thief.get("/websites").status_code == 302


def test_copied_cookie_stops_working_after_sign_out_everywhere(app):
    register(app.test_client())
    laptop, phone = app.test_client(), app.test_client()
    login(laptop)
    login(phone)
    thief = stolen_copy(app, phone)
    logout(laptop, everywhere="1")
    assert not api_ok(phone) and not api_ok(thief)


def test_deactivation_ends_sessions_at_once(app, db, monkeypatch):
    import webcheck.__main__ as cli
    victim = app.test_client()
    register(victim)
    thief = stolen_copy(app, victim)
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", db.url)
    assert cli.main(["deactivate-user", "ana@example.com"]) == 0
    assert not api_ok(victim) and not api_ok(thief)
    assert cli.main(["activate-user", "ana@example.com"]) == 0
    assert not api_ok(thief), "reactivation must not revive old sessions"
    login(c := app.test_client())
    assert api_ok(c)
    with db.session() as s:
        reasons = set(s.scalars(select(UserSession.revoked_reason).where(UserSession.revoked_at.is_not(None))))
    assert "deactivated" in reasons


def test_idle_sessions_end(app, db):
    c = app.test_client()
    register(c)
    with db.session() as s:
        s.execute(update(UserSession).values(last_seen_at=text("now() - interval '25 hours'")))
    assert c.get("/api/websites").status_code == 401


def test_a_user_can_list_and_end_their_other_sessions(app, db):
    register(app.test_client())
    laptop, phone = app.test_client(), app.test_client()
    login(laptop)
    login(phone)
    sessions = laptop.get("/api/account/sessions").get_json()["sessions"]
    assert len(sessions) == 3 and sum(s["current"] for s in sessions) == 1     # register + 2 sign-ins
    other = next(s for s in sessions if not s["current"])
    assert laptop.post(f"/api/account/sessions/{other['id']}/revoke").get_json()["ok"]
    still = [s["id"] for s in laptop.get("/api/account/sessions").get_json()["sessions"]]
    assert other["id"] not in still
    bob = app.test_client()
    register(bob, email="bob@example.com")
    mine = laptop.get("/api/account/sessions").get_json()["sessions"][0]["id"]
    assert bob.post(f"/api/account/sessions/{mine}/revoke").status_code == 404     # not his
    assert api_ok(laptop)


def test_only_a_hash_of_the_token_is_stored(app, db):
    c = app.test_client()
    register(c)
    with c.session_transaction() as s:
        token = s["st"]
    with db.session() as s:
        hashes = list(s.scalars(select(UserSession.token_hash)))
    assert token not in hashes and len(hashes) == 1 and len(hashes[0]) == 64


def test_pre_p0_cookies_are_not_accepted(app, db):
    """A cookie signed before the upgrade (uid + auth_v, no server token) means signed out."""
    register(app.test_client())
    with db.session() as s:
        uid = str(s.scalar(select(User.id)))
    c = app.test_client()
    c.get("/")
    with c.session_transaction() as s:
        s.update({"uid": uid, "auth_v": 1, "auth_t": 2_000_000_000})
    assert c.get("/api/websites").status_code == 401


def test_token_for_another_user_is_refused(app, db):
    ana, bob = app.test_client(), app.test_client()
    register(ana)
    register(bob, email="bob@example.com")
    with bob.session_transaction() as s:
        bob_token = s["st"]
    with ana.session_transaction() as s:
        s["st"] = bob_token                          # uid says Ana, token is Bob's: refused
    assert ana.get("/api/websites").status_code == 401


def test_sign_out_is_audited(app, db):
    c = app.test_client()
    register(c)
    logout(c)
    from test_projects_roles import _actions
    assert ("auth.logout", "success") in _actions(db)
    assert PASSWORD                                   # (imported for symmetry with test_auth helpers)
