"""P0 hardening: password hashing (F-07), sign-in by default (F-12), CSP (F-14),
development bypass limited to loopback (F-16) and serialised migrations (F-18)."""
import os
import re
import socket
from pathlib import Path

import pytest
from sqlalchemy import select, text, update

from scanner import url_safety
from scanner.url_safety import UnsafeURLError, destination_allowed, validate_url

ROOT = Path(__file__).resolve().parents[1]


# ---- F-07 password hashing --------------------------------------------------------------------
def test_new_passwords_use_the_owasp_equivalent_scrypt_parameters():
    from webcheck.auth import PASSWORD_METHOD, hash_password, needs_rehash
    h = hash_password("a-long-enough-password")
    assert h.startswith("scrypt:32768:8:3$") and PASSWORD_METHOD == "scrypt:32768:8:3"
    assert not needs_rehash(h) and needs_rehash("scrypt:32768:8:1$salt$hash") and needs_rehash("pbkdf2:sha256:1$a$b")


def test_older_hashes_are_upgraded_at_sign_in(db, tmp_path):
    from werkzeug.security import generate_password_hash

    from test_auth import PASSWORD, login, make_app, register, signed_in
    from webcheck.models import User
    app = make_app(db, tmp_path)
    register(app.test_client())
    with db.session() as s:                               # as stored by M1 (Werkzeug's default scrypt)
        s.execute(update(User).values(password_hash=generate_password_hash(PASSWORD, method="scrypt:32768:8:1")))
    login(c := app.test_client())
    assert signed_in(c)
    with db.session() as s:
        assert s.scalar(select(User.password_hash)).startswith("scrypt:32768:8:3$")
    app.extensions["webcheck_jobs"].shutdown(timeout=10)
    app.extensions["webcheck_db"].dispose()


# ---- F-12 sign-in required by default in production -----------------------------------------
PROD = {"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "x" * 40}


def test_production_with_accounts_requires_sign_in_by_default():
    from config import load_settings
    url = "postgresql://u:p@127.0.0.1/db"
    assert load_settings({**PROD, "WEBCHECK_DATABASE_URL": url}).require_login is True
    off = load_settings({**PROD, "WEBCHECK_DATABASE_URL": url, "WEBCHECK_REQUIRE_LOGIN": "0"})
    assert off.require_login is False and any("WEBCHECK_REQUIRE_LOGIN=0" in w for w in off.warnings)
    assert load_settings({**PROD}).require_login is False                 # public scanner mode: no accounts
    assert load_settings({"WEBCHECK_DATABASE_URL": url}).require_login is False   # development


# ---- F-14 CSP without 'unsafe-inline' -----------------------------------------------------------
def test_csp_allows_no_inline_styles_or_scripts(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "style-src 'self';" in csp and "object-src 'none'" in csp


def test_templates_and_scripts_contain_no_inline_styles_or_handlers():
    offenders = []
    for path in list((ROOT / "templates").rglob("*.html")) + list((ROOT / "static" / "js").glob("*.js")):
        src = path.read_text(encoding="utf-8")
        if re.search(r"""\sstyle\s*=\s*["']""", src) or re.search(r"<style[\s>]", src) or \
                re.search(r"""\son[a-z]+\s*=\s*["']""", src) or \
                (path.suffix == ".html" and re.search(r"<script>(?!\s*</script>)", src)):
            offenders.append(path.name)
    assert offenders == [], f"inline styles, handlers or scripts would be blocked by the CSP: {offenders}"


# ---- F-16 the development bypass reaches loopback only ------------------------------------------
@pytest.fixture()
def fake_dns(monkeypatch):
    table = {}
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        if host in table:
            return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                    for ip in table[host]]
        return real(host, port, *a, **kw)
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return table


@pytest.mark.parametrize("addr", ["10.0.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "fd00::1"])
def test_bypassed_hosts_still_cannot_reach_internal_networks(fake_dns, monkeypatch, addr):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1,dev.example.test")
    fake_dns["dev.example.test"] = [addr]
    with pytest.raises(UnsafeURLError):
        validate_url("http://dev.example.test:8080/")
    assert not destination_allowed("dev.example.test", addr)


def test_bypass_still_reaches_loopback_for_the_tests(fake_dns, monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1,dev.example.test")
    fake_dns["dev.example.test"] = ["127.0.0.1"]
    assert validate_url("http://dev.example.test:5555/").addresses == ("127.0.0.1",)
    assert destination_allowed("127.0.0.1", "127.0.0.1")


def test_bypass_is_ignored_in_production_even_if_the_startup_check_were_skipped(monkeypatch):
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1")
    monkeypatch.setenv("WEBCHECK_ENV", "production")
    assert url_safety._dev_allowed_hosts() == set()
    with pytest.raises(UnsafeURLError):
        validate_url("http://127.0.0.1:5555/")


# ---- F-18 concurrent migrations -----------------------------------------------------------------
def test_two_migrations_at_once_take_turns(database_url):
    from webcheck.db import Database
    db = Database(database_url, pool_size=1)
    try:
        with db.engine.begin() as c:
            c.execute(text("DROP SCHEMA public CASCADE"))
            c.execute(text("CREATE SCHEMA public"))
        # three separate processes, as in a rolling deploy (Alembic's context is per process)
        import subprocess
        import sys
        env = {**os.environ, "WEBCHECK_DATABASE_URL": database_url}
        procs = [subprocess.Popen([sys.executable, "-m", "webcheck", "migrate"], cwd=ROOT, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for _ in range(3)]
        outputs = [p.communicate(timeout=180)[0] for p in procs]
        assert [p.returncode for p in procs] == [0, 0, 0], outputs
        from alembic.script import ScriptDirectory

        from webcheck.db import alembic_config
        head = ScriptDirectory.from_config(alembic_config(database_url)).get_current_head()
        with db.engine.connect() as c:
            assert list(c.scalars(text("select version_num from alembic_version"))) == [head]
    finally:
        db.dispose()
    assert os.environ.get("WEBCHECK_DEV_ALLOW_HOSTS") == "127.0.0.1"            # suite setting untouched
