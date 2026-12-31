import os as _os

# FR-06: browser runs refuse the host's real root. Development workspaces that run the test suite as root without
# user namespaces opt out here; CI runs as an ordinary user, where the guard is fully active.
if _os.geteuid() == 0:
    _os.environ.setdefault("WEBCHECK_BROWSER_ALLOW_HOST_ROOT", "1")

from _monitor import MONITORING_TOKEN  # noqa: E402,I001
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Allow the local fixture site (127.0.0.1) ONLY for the test-suite.
os.environ["WEBCHECK_DEV_ALLOW_HOSTS"] = "127.0.0.1"

import fixture_site  # noqa: E402


@pytest.fixture(scope="session")
def site():
    server = fixture_site.start(0)
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="session")
def scan_result(site):
    from scanner import ScanOptions, prepare_url, run_scan
    return run_scan(prepare_url(site + "/"), ScanOptions.from_dict({"max_pages": 20, "max_depth": 3}))


@pytest.fixture()
def client(tmp_path):
    from app import create_app
    app = create_app()
    app.config["TESTING"] = True
    app.config["REPORTS_DIR"] = str(tmp_path / "reports")  # keep the project's reports/ folder clean
    return app.test_client()


# ---- PostgreSQL (M1) ---------------------------------------------------------------------
# Database tests use WEBCHECK_TEST_DATABASE_URL and are skipped without it, unless
# WEBCHECK_DB_REQUIRED=1 (CI), where a missing database fails the run instead.
# Safety: the database name must end in "_test"; its tables are emptied between tests.


def _test_db_url():
    url = os.environ.get("WEBCHECK_TEST_DATABASE_URL")
    if not url:
        if os.environ.get("WEBCHECK_DB_REQUIRED") == "1":
            pytest.fail("WEBCHECK_DB_REQUIRED=1 but WEBCHECK_TEST_DATABASE_URL is not set")
        pytest.skip("PostgreSQL tests need WEBCHECK_TEST_DATABASE_URL")
    from sqlalchemy.engine import make_url
    name = make_url(url).database or ""
    if not name.endswith("_test"):
        pytest.fail(f"refusing to use database {name!r}: test database names must end in '_test'")
    return url


@pytest.fixture(scope="session")
def database_url():
    """A migrated, empty test database (schema rebuilt once per test session)."""
    url = _test_db_url()
    from sqlalchemy import text

    from webcheck.db import Database, upgrade
    db = Database(url, pool_size=1)
    with db.engine.begin() as c:          # rebuild from scratch: proves the migrations run on an empty database
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    db.dispose()
    upgrade(url)
    return url


@pytest.fixture()
def db(database_url):
    from sqlalchemy import text

    from webcheck.db import Database
    from webcheck.models import Base
    database = Database(database_url)
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with database.engine.begin() as c:
        # the test role owns audit_events, the only role the append-only trigger lets purge it (R-06)
        c.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    yield database
    from webcheck.worker import stop_all
    stop_all(timeout=30)                  # no embedded scan worker may outlive its test and claim the next one's
    database.dispose()


@pytest.fixture()
def db_app(db, tmp_path):
    """The real app with persistence on (no background thread: tests call maintenance.tick())."""
    from app import create_app
    from config import load_settings
    app = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_MONITORING_TOKEN": MONITORING_TOKEN,
                                    "WEBCHECK_DATABASE_URL": db.url}), start_background=False)
    app.config["TESTING"] = True
    app.config["REPORTS_DIR"] = str(tmp_path / "reports")
    yield app
    app.extensions["webcheck_jobs"].shutdown(timeout=30)
    app.extensions["webcheck_db"].dispose()


@pytest.fixture()
def app_role_url(db):
    """URL of a separate application role with the production grants (review R-06).

    Set WEBCHECK_TEST_APP_DATABASE_URL (same database, another LOGIN role). If the role is
    missing and the test role may create roles (CI's superuser), it is created here.
    """
    from sqlalchemy import text
    from sqlalchemy.engine import make_url

    from webcheck.db_roles import apply_app_role_grants
    raw = os.environ.get("WEBCHECK_TEST_APP_DATABASE_URL")
    if not raw:
        if os.environ.get("WEBCHECK_DB_REQUIRED") == "1":
            pytest.fail("WEBCHECK_DB_REQUIRED=1 but WEBCHECK_TEST_APP_DATABASE_URL is not set")
        pytest.skip("needs WEBCHECK_TEST_APP_DATABASE_URL (a separate application role)")
    app_url = make_url(raw).set(database=make_url(db.url).database)
    role = app_url.username
    with db.engine.begin() as c:
        if not c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}):
            if c.scalar(text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user")):
                password = (app_url.password or "").replace("'", "''")     # test-only credential
                c.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"))
    apply_app_role_grants(db.engine, role)
    return app_url.render_as_string(hide_password=False)


@pytest.fixture()
def worker_role_url(db, app_role_url):
    """URL of a separate scan-worker role, registered as a system role for row-level security (P1).

    Set WEBCHECK_TEST_WORKER_DATABASE_URL (same database, another LOGIN role); created here if the
    test role may create roles (CI).
    """
    from sqlalchemy import text
    from sqlalchemy.engine import make_url

    from webcheck.db_roles import apply_worker_role_grants
    raw = os.environ.get("WEBCHECK_TEST_WORKER_DATABASE_URL")
    if not raw:
        if os.environ.get("WEBCHECK_DB_REQUIRED") == "1":
            pytest.fail("WEBCHECK_DB_REQUIRED=1 but WEBCHECK_TEST_WORKER_DATABASE_URL is not set")
        pytest.skip("needs WEBCHECK_TEST_WORKER_DATABASE_URL (a separate worker role)")
    url = make_url(raw).set(database=make_url(db.url).database)
    with db.engine.begin() as c:
        if not c.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": url.username}):
            if c.scalar(text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user")):
                password = (url.password or "").replace("'", "''")     # test-only credential
                c.execute(text(f"CREATE ROLE \"{url.username}\" LOGIN PASSWORD '{password}'"))
    apply_worker_role_grants(db.engine, url.username)
    return url.render_as_string(hide_password=False)
