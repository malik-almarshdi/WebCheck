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
        c.execute(text("SET LOCAL webcheck.audit_purge = 'on'"))     # audit_events is append-only otherwise
        c.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    yield database
    database.dispose()


@pytest.fixture()
def db_app(db, tmp_path):
    """The real app with persistence on (no background thread: tests call maintenance.tick())."""
    from app import create_app
    from config import load_settings
    app = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1",
                                    "WEBCHECK_DATABASE_URL": db.url}), start_background=False)
    app.config["TESTING"] = True
    app.config["REPORTS_DIR"] = str(tmp_path / "reports")
    yield app
    app.extensions["webcheck_jobs"].shutdown(timeout=30)
    app.extensions["webcheck_db"].dispose()
