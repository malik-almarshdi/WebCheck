"""Phase 4: the credential vault. Sealed by the web app with public keys, opened only by workers.

Covers the cryptography (binding to the row, tampering), the key files (permissions, development keys,
the web app never reading private keys), the write-only API with server-side roles, storage without
plaintext, rotation and re-keying, opening by the worker role only, row-level security, log scrubbing and
the configuration gates.
"""
import json
import logging
import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

import log_safety
from config import ConfigError, load_settings
from test_auth import make_app
from test_review_round2 import client_for, team
from webcheck import vault
from webcheck.credentials import CredentialOpener, rekey

PASSWORD = "Pw-very-secret-7731"


@pytest.fixture()
def key_dir(tmp_path):
    d = tmp_path / "vault"
    vault.generate_key(str(d), key_id="k-20260101", dev=True)
    return str(d)


@pytest.fixture()
def app(db, tmp_path, key_dir):
    a = make_app(db, tmp_path, WEBCHECK_VAULT_KEY_DIR=key_dir)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def _form(**extra):
    return {"name": "Staging admin", "kind": "form_login",
            "fields": {"origin": "https://staging.example.test", "username": "qa-admin@example.test",
                       "password": PASSWORD, **extra}}


# ==== cryptography ======================================================================================
def test_seal_and_open_round_trip_and_every_tamper_fails(key_dir):
    keys = vault.load_keys(key_dir, private=True, production=False)
    kid, pub = keys.current_public()
    cid, pid = uuid.uuid4(), uuid.uuid4()
    ad = vault.aad(cid, pid, "form_login", kid, 1)
    eph, nonce, ct = vault.seal(pub, b'{"password": "x"}', ad)
    assert vault.unseal(keys.private[kid], eph, nonce, ct, ad) == b'{"password": "x"}'
    flipped = bytes([ct[0] ^ 1]) + ct[1:]
    for args in ((eph, nonce, flipped, ad), (eph, bytes(12), ct, ad), (bytes(32), nonce, ct, ad),
                 (eph, nonce, ct, vault.aad(cid, uuid.uuid4(), "form_login", kid, 1)),     # another project
                 (eph, nonce, ct, vault.aad(uuid.uuid4(), pid, "form_login", kid, 1)),     # another row
                 (eph, nonce, ct, vault.aad(cid, pid, "form_login", kid, 2)),              # replayed version
                 (eph, nonce, ct, vault.aad(cid, pid, "bearer_token", kid, 1))):           # another kind
        with pytest.raises(vault.VaultError):
            vault.unseal(keys.private[kid], *args)
    other = vault.load_keys(_new_dir(key_dir, "k-other"), private=True, production=False)
    with pytest.raises(vault.VaultError):
        vault.unseal(other.private["k-other"], eph, nonce, ct, ad)
    assert repr(vault.Secret("hunter22")) == "Secret('***')" and vault.Secret("hunter22") == "hunter22"


def _new_dir(base, kid):
    d = os.path.join(os.path.dirname(base), kid)
    vault.generate_key(d, key_id=kid, dev=True)
    return d


# ==== key files =========================================================================================
def test_key_files_are_checked(key_dir):
    key = os.path.join(key_dir, "k-20260101.key")
    assert oct(os.stat(key).st_mode & 0o777) == "0o600"
    os.chmod(key, 0o640)
    with pytest.raises(vault.VaultUnavailable, match="owner only"):
        vault.load_keys(key_dir, private=True, production=False)
    os.chmod(key, 0o600)
    with pytest.raises(vault.VaultUnavailable, match="development vault keys"):
        vault.load_keys(key_dir, private=False, production=True)
    with pytest.raises(vault.VaultUnavailable, match="not configured"):
        vault.load_keys(None, private=False, production=False)
    with pytest.raises(vault.VaultError):
        vault.generate_key(key_dir, key_id="k-20260101")                       # never overwrite a key


def test_the_web_app_never_reads_a_private_key(key_dir):
    with open(os.path.join(key_dir, "k-20260101.key"), "w") as f:
        f.write("not even json")                                              # would fail if read
    keys = vault.load_keys(key_dir, private=False, production=False)
    assert keys.private == {} and keys.current == "k-20260101"


def test_a_private_key_must_match_its_public_file(key_dir, tmp_path):
    other = _new_dir(key_dir, "k-x")
    os.replace(os.path.join(other, "k-x.key"), os.path.join(key_dir, "k-20260101.key.tmp"))
    data = json.load(open(os.path.join(key_dir, "k-20260101.key.tmp")))
    data["key_id"] = "k-20260101"
    with open(os.path.join(key_dir, "k-20260101.key"), "w") as f:
        json.dump(data, f)
    os.chmod(os.path.join(key_dir, "k-20260101.key"), 0o600)
    with pytest.raises(vault.VaultUnavailable, match="does not match"):
        vault.load_keys(key_dir, private=True, production=False)


def test_origin_is_normalised():
    assert vault.normalize_origin("HTTPS://App.Example:443/login?x=1") == "https://app.example"
    assert vault.normalize_origin("http://127.0.0.1:5000/") == "http://127.0.0.1:5000"
    assert vault.validate_payload("bearer_token", {"origin": "https://a.example/path", "token": "t"})["origin"] == \
        "https://a.example"


@pytest.mark.parametrize("kind,fields,ok", [
    ("form_login", {"origin": "https://a.example", "username": "u", "password": "p"}, True),
    ("form_login", {"username": "u", "password": "p", "login_url": "https://a.example/login"}, True),   # derived
    ("form_login", {"username": "u", "password": "p"}, False),                    # SEC-01: no origin
    ("form_login", {"origin": "https://a.example", "username": "u", "password": "p",
                    "login_url": "https://b.example/login"}, False),              # sign-in page elsewhere
    ("bearer_token", {"token": "t"}, False),                                      # SEC-01: no origin
    ("bearer_token", {"origin": "ftp://a.example", "token": "t"}, False),
    ("bearer_token", {"origin": "https://user:pw@a.example", "token": "t"}, False),
    ("form_login", {"username": "u"}, False),
    ("form_login", {"username": "u", "password": "p", "login_url": "javascript:alert(1)"}, False),
    ("form_login", {"username": "u", "password": "p", "extra": "x"}, False),
    ("header", {"origin": "https://a.example", "name": "X-API-Key", "value": "v"}, True),
    ("header", {"name": "X-Bad Header", "value": "v"}, False),
    ("bearer_token", {"token": "t" * 5000}, False),
    ("nope", {}, False),
])
def test_payload_validation(kind, fields, ok):
    if ok:
        assert vault.validate_payload(kind, fields)
    else:
        with pytest.raises(vault.VaultError):
            vault.validate_payload(kind, fields)


# ==== the API: write-only, server-side roles ============================================================
def test_credentials_are_write_only_with_server_side_roles(app, db, site):
    pid, _, c = team(app, db, site, **{"val@example.com": "viewer", "ted@example.com": "tester",
                                       "adam@example.com": "admin"})
    base = f"/api/projects/{pid}/credentials"
    assert client_for(app, "eve@example.com").get(base).status_code == 404
    assert c["ted@example.com"].post(base, json=_form()).status_code == 403
    r = c["adam@example.com"].post(base, json=_form(login_url="https://staging.example.test/login"))
    assert r.status_code == 201, r.get_json()
    cred = r.get_json()["credential"]
    assert PASSWORD not in r.get_data(as_text=True) and "qa-admin" not in r.get_data(as_text=True)
    assert cred["fields"] == ["login_url", "origin", "password", "username"] and cred["version"] == 1
    assert c["val@example.com"].get(base).status_code == 403                    # viewers do not see them
    listed = c["ted@example.com"].get(base)
    assert listed.status_code == 200 and PASSWORD not in listed.get_data(as_text=True)
    assert c["adam@example.com"].post(base, json=_form()).status_code == 400    # duplicate name
    url = f"{base}/{cred['id']}"
    r = c["adam@example.com"].put(url + "/secret", json={"fields": {"origin": "https://staging.example.test",
                                                                     "username": "rotated-user-2", "password": "N3w-Secret-99"}})
    assert r.status_code == 200 and r.get_json()["credential"]["version"] == 2
    assert c["ted@example.com"].put(url + "/secret", json={"fields": {"username": "x", "password": "y"}}).status_code == 403
    assert c["adam@example.com"].patch(url, json={"name": "Renamed"}).get_json()["credential"]["name"] == "Renamed"
    with db.session() as s:
        row = s.execute(text("select * from credentials")).mappings().one()
        dump = json.dumps({k: (v.hex() if isinstance(v, bytes) else str(v)) for k, v in row.items()})
        details = " ".join(str(d) for d in s.scalars(text("select details from audit_events where action like 'credential.%'")))
    # (long, distinctive values: "u2" is 7532 in hex, which random ciphertext or an id contains by chance)
    for plain in ("N3w-Secret-99", PASSWORD, "rotated-user-2", "qa-admin"):
        assert plain not in dump and plain.encode().hex() not in dump and plain not in details
    assert c["adam@example.com"].delete(url).status_code == 200
    with db.session() as s:
        assert s.scalar(text("select count(*) from credentials")) == 0
        actions = list(s.scalars(text("select action from audit_events where action like 'credential.%' order by id")))
    assert actions == ["credential.create", "credential.rotate", "credential.rename", "credential.delete"]


def test_without_a_configured_vault_the_api_says_so(db, tmp_path, site):
    a = make_app(db, tmp_path, WEBCHECK_VAULT_KEY_DIR="")
    try:
        pid, _, c = team(a, db, site)
        r = c["ana@example.com"].post(f"/api/projects/{pid}/credentials", json=_form())
        assert r.status_code == 503 and "not configured" in r.get_json()["error"]
    finally:
        a.extensions["webcheck_jobs"].shutdown(timeout=30)
        a.extensions["webcheck_db"].dispose()


# ==== opening: workers only, bound to the project ======================================================
def test_only_a_worker_key_ring_opens_and_only_within_the_project(app, db, site, key_dir, worker_role_url, caplog):
    from webcheck.db import Database
    pid, _, c = team(app, db, site)
    cid = c["ana@example.com"].post(f"/api/projects/{pid}/credentials", json=_form()).get_json()["credential"]["id"]
    with pytest.raises(vault.VaultUnavailable):
        CredentialOpener(db, vault.load_keys(key_dir, private=False, production=False))
    worker_db = Database(worker_role_url)
    try:
        opener = CredentialOpener(worker_db, vault.load_keys(key_dir, private=True, production=False))
        with pytest.raises(LookupError):
            opener.open(cid, uuid.uuid4())                                   # another project's id
        opened = opener.open(cid, pid)
        assert opened["password"] == PASSWORD and "Pw-very" not in repr(opened)
        with caplog.at_level(logging.INFO):
            logging.getLogger("webcheck.test").info("login with %s", str.__str__(opened["password"]))
        assert log_safety.scrub_text(f"typed {PASSWORD}") == "typed [redacted]"
        CredentialOpener.forget(opened)
        assert log_safety.scrub_text(f"typed {PASSWORD}") == f"typed {PASSWORD}"
    finally:
        worker_db.dispose()
    with db.session() as s:
        assert s.scalar(text("select last_used_at is not null from credentials where id = :i"), {"i": cid})


def test_a_ciphertext_moved_to_another_row_does_not_open(app, db, site, key_dir):
    pid, _, c = team(app, db, site)
    base = f"/api/projects/{pid}/credentials"
    a = c["ana@example.com"].post(base, json=_form()).get_json()["credential"]["id"]
    b = c["ana@example.com"].post(base, json={**_form(), "name": "Other"}).get_json()["credential"]["id"]
    with db.engine.begin() as conn:                                        # an attacker with SQL copies A into B
        conn.execute(text("update credentials t set ephemeral_public = s.ephemeral_public, nonce = s.nonce, "
                          "ciphertext = s.ciphertext from credentials s where s.id = :a and t.id = :b"), {"a": a, "b": b})
    opener = CredentialOpener(db, vault.load_keys(key_dir, private=True, production=False))
    assert opener.open(a, pid)["password"] == PASSWORD
    with pytest.raises(vault.VaultError):
        opener.open(b, pid)


def test_rekey_reseals_to_the_new_key_so_the_old_one_can_be_destroyed(app, db, site, key_dir):
    pid, _, c = team(app, db, site)
    cid = c["ana@example.com"].post(f"/api/projects/{pid}/credentials", json=_form()).get_json()["credential"]["id"]
    vault.generate_key(key_dir, key_id="k-20270101", dev=True)            # newer: becomes current
    keys = vault.load_keys(key_dir, private=True, production=False)
    assert keys.current == "k-20270101"
    assert rekey(db, keys) == {"resealed": 1, "without_private_key": 0, "current_key": "k-20270101"}
    os.unlink(os.path.join(key_dir, "k-20260101.key"))                     # retire the old private key
    os.unlink(os.path.join(key_dir, "k-20260101.pub"))
    keys = vault.load_keys(key_dir, private=True, production=False)
    assert CredentialOpener(db, keys).open(cid, pid)["password"] == PASSWORD
    with db.session() as s:
        assert s.execute(text("select key_id, version from credentials")).one() == ("k-20270101", 2)


def test_the_app_role_sees_only_its_projects_credentials(app, db, site, app_role_url):
    pid, _, c = team(app, db, site)
    c["ana@example.com"].post(f"/api/projects/{pid}/credentials", json=_form())
    eve = client_for(app, "eve@example.com")
    epid = eve.post("/api/projects", json={"name": "Eve"}).get_json()["project"]["id"]
    eve.post(f"/api/projects/{epid}/credentials", json={**_form(), "name": "Eve's"})
    eng = create_engine(make_url(app_role_url).set(drivername="postgresql+psycopg"))
    try:
        with eng.begin() as conn:
            conn.execute(text("select set_config('webcheck.user_id', :u, true)"),
                         {"u": str(conn.scalar(text("select id from users where email = 'ana@example.com'")))})
            assert list(conn.scalars(text("select name from credentials"))) == ["Staging admin"]
    finally:
        eng.dispose()


# ==== command line and configuration ===================================================================
def test_vault_keygen_command(tmp_path):
    import subprocess
    import sys
    d = tmp_path / "keys"
    r = subprocess.run([sys.executable, "-m", "webcheck", "vault-keygen", "--dev", str(d)], capture_output=True,
                       text=True, cwd=os.path.dirname(os.path.dirname(__file__)),
                       env={k: v for k, v in os.environ.items() if k != "WEBCHECK_DATABASE_URL"})
    assert r.returncode == 0, r.stderr
    keys = list(d.iterdir())
    assert len(keys) == 2 and {p.suffix for p in keys} == {".key", ".pub"}
    assert [oct(p.stat().st_mode & 0o777) for p in keys if p.suffix == ".key"] == ["0o600"]


def test_configuration_gates():
    base = {"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "x" * 48}
    with pytest.raises(ConfigError, match="must be 'off', 'local'"):
        load_settings({"WEBCHECK_BROWSER_TESTING": "on"})
    with pytest.raises(ConfigError, match="not allowed in production"):
        load_settings({**base, "WEBCHECK_BROWSER_TESTING": "local"})
    with pytest.raises(ConfigError, match="inside the application's directory"):
        load_settings({**base, "WEBCHECK_VAULT_KEY_DIR": os.path.join(os.path.dirname(os.path.dirname(__file__)), "keys")})
    assert load_settings({}).browser_testing == "off"
