"""Helper for deploy/scripts/drill.sh (the backup-and-restore drill): fill a drill database through the real app
(in-process, no network: the Flask test client) and check a restored copy. Synthetic data only.

    python deploy/scripts/drill_helper.py populate APP_URL
    python deploy/scripts/drill_helper.py check APP_URL OWNER_URL

APP_URL is the application role's URL of the database, OWNER_URL the owner's. Refuses database names that do not
start with webcheck_demo_drill.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit
import secrets
import sys
import tempfile

# app.py builds a (database-less) app at import; the scanner reads the loopback test switch from the environment
# (as tests/conftest.py sets it): the drill's website is a loopback address that is never scanned
os.environ.update(WEBCHECK_LOG_LEVEL="WARNING", WEBCHECK_DEV_ALLOW_HOSTS="127.0.0.1", WEBCHECK_ENV="testing")
os.environ.setdefault("WEBCHECK_SECRET_KEY", secrets.token_hex(32))
os.environ.pop("WEBCHECK_DATABASE_URL", None)
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.environ.get("WEBCHECK_APP_DIR", os.path.dirname(os.path.dirname(HERE))))

PASSWORD = "drill-" + secrets.token_hex(8)
USERS = ("ana@drill.example", "bob@drill.example", "cy@drill.example", "dee@drill.example")


def _guard(url: str) -> None:
    from sqlalchemy.engine import make_url
    name = make_url(url).database or ""
    if not name.startswith("webcheck_demo_drill"):
        raise SystemExit(f"refusing database {name!r}: drill databases are named webcheck_demo_drill*")


def _app(url: str):
    from app import create_app
    from config import load_settings
    from webcheck.vault import generate_key
    keys = tempfile.mkdtemp(prefix="drill-vault-")
    generate_key(keys, key_id="drill-dev", dev=True)
    return create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_SECRET_KEY": secrets.token_hex(32),
                                     "WEBCHECK_DATABASE_URL": url, "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1",
                                     "WEBCHECK_VAULT_KEY_DIR": keys, "WEBCHECK_EMBEDDED_WORKERS": "0",
                                     "WEBCHECK_LOG_LEVEL": "WARNING"}),
                      start_background=False)


def _client(app, email: str):
    c = app.test_client()
    html = c.get("/register").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    r = c.post("/register", data={"csrf_token": token, "email": email, "password": PASSWORD,
                                  "password_confirm": PASSWORD})
    assert r.status_code == 302, (email, r.status_code)
    return c


def populate(app_url: str) -> int:
    _guard(app_url)
    app = _app(app_url)
    try:
        c = {e: _client(app, e) for e in USERS}
        ana = c["ana@drill.example"]
        pid = ana.post("/api/projects", json={"name": "Drill"}).get_json()["project"]["id"]
        r = ana.post("/api/websites", json={"url": "http://127.0.0.1/", "project_id": pid})
        assert r.status_code in (200, 201), r.get_data(as_text=True)
        wid = r.get_json()["website"]["id"]
        for email, role in (("bob@drill.example", "viewer"), ("cy@drill.example", "tester")):
            # members join by invitation (SEC-04): the manager invites, the person accepts with the link
            r = ana.post(f"/api/projects/{pid}/members", json={"email": email, "role": role})
            assert r.status_code == 202, r.get_data(as_text=True)
            path = urlsplit(r.get_json()["invitation"]["link"]).path
            page = c[email].get(path).get_data(as_text=True)
            token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
            assert c[email].post(path, data={"csrf_token": token}).status_code == 302
        members = ana.get(f"/api/projects/{pid}/members").get_json()
        cy = next(m for m in members.get("members", []) if m.get("email") == "cy@drill.example")
        member_id = cy.get("user_id") or cy.get("id")
        assert ana.patch(f"/api/projects/{pid}/members/{member_id}", json={"role": "viewer"}).status_code == 200
        assert ana.post(f"/api/projects/{pid}/targets", json={
            "hostname": "stg.drill.example", "networks": ["10.1.2.0/26"], "ports": [443],
            "reason": "drill: staging regression tests", "days": 7}).status_code == 201
        assert ana.post(f"/api/projects/{pid}/browser-authorizations", json={       # migration 0025
            "website_id": wid, "scope": ["127.0.0.1"], "owner_name": "Drill owner",
            "owner_contact": "owner@drill.example", "evidence_ref": "drill", "reason": "drill: restore check",
            "days": 1}).status_code == 201
        dee = c["dee@drill.example"]
        assert dee.post("/api/projects", json={"name": "Dee's own"}).status_code in (200, 201)
    finally:
        app.extensions["webcheck_jobs"].shutdown(timeout=30)
        app.extensions["webcheck_db"].dispose()
    print(f"populated: {len(USERS)} users, 2 projects, 1 website, 2 members (+1 role change), 1 internal target, "
          "1 browser testing authorisation")
    return 0


def check(app_url: str, owner_url: str) -> int:
    """The restored copy still isolates projects for the app role, keeps the audit trail append-only and has the
    membership history (the same checks as tests/test_restore_drill.py)."""
    _guard(app_url)
    _guard(owner_url)
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import DBAPIError
    driver = lambda u: make_url(u).set(drivername="postgresql+psycopg")       # noqa: E731
    owner = create_engine(driver(owner_url))
    app_eng = create_engine(driver(app_url))
    results = []
    try:
        with owner.connect() as c:
            ids = dict(c.execute(text("select email, id from users")).all())
            events = c.execute(text("select event from project_membership_events order by id")).scalars().all()
            bauths = c.scalar(text("select count(*) from browser_authorizations"))
        with app_eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(ids["dee@drill.example"])})
            outsider = (c.scalar(text("select count(*) from websites")), c.scalar(text("select count(*) from internal_targets")),
                        c.scalar(text("select count(*) from browser_authorizations")))
        with app_eng.begin() as c:
            c.execute(text("select set_config('webcheck.user_id', :u, true)"), {"u": str(ids["ana@drill.example"])})
            owner_sees = c.scalar(text("select count(*) from websites"))
        results.append(("row-level security: an outsider sees no websites, targets or browser authorisations",
                        outsider == (0, 0, 0)))
        results.append(("row-level security: the project owner sees her website", owner_sees == 1))
        results.append(("browser testing authorisation restored (migration 0025)", bauths == 1))
        try:
            with app_eng.begin() as c:
                c.execute(text("delete from audit_events"))
            append_only = False
        except DBAPIError:
            append_only = True
        results.append(("audit trail is append-only for the app role", append_only))
        results.append(("membership history survived (adds and the role change)",
                        "role_change" in events and events.count("add") >= 3))
    finally:
        owner.dispose()
        app_eng.dispose()
    for name, ok in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in results) else 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "populate":
        raise SystemExit(populate(sys.argv[2]))
    if len(sys.argv) == 4 and sys.argv[1] == "check":
        raise SystemExit(check(sys.argv[2], sys.argv[3]))
    print(__doc__, file=sys.stderr)
    raise SystemExit(2)
