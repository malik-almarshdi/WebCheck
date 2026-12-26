"""M1.1: database configuration, migrations and schema constraints (PostgreSQL)."""
import io
import logging

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from config import ConfigError, load_settings
from webcheck.db import Database, DatabaseError, alembic_config, normalise_url, upgrade
from webcheck.models import Base, Finding, Scan


# ---- configuration (no database needed) --------------------------------------------------
def test_database_is_optional_and_off_by_default():
    assert load_settings({}).database_url is None


@pytest.mark.parametrize("url", ["mysql://u:p@h/db", "sqlite:///x.db", "not a url", "http://h/db"])
def test_non_postgres_urls_are_rejected(url):
    with pytest.raises(ConfigError, match="WEBCHECK_DATABASE_URL must be a PostgreSQL URL"):
        load_settings({"WEBCHECK_DATABASE_URL": url})


def test_postgres_url_forms_use_psycopg3():
    assert normalise_url("postgres://u:p@h/db").startswith("postgresql+psycopg://u:p@h/db")
    assert normalise_url("postgresql://u:p@h:5433/db") == "postgresql+psycopg://u:p@h:5433/db"


def test_database_password_is_never_in_settings_repr():
    s = load_settings({"WEBCHECK_DATABASE_URL": "postgresql://u:SuperSecretPw@h/db"})
    assert s.database_url and "SuperSecretPw" not in repr(s)


def test_without_a_database_the_app_runs_in_memory_and_says_so(monkeypatch):
    import app as app_module
    from logging_config import configure_logging
    buf = io.StringIO()
    configure_logging("INFO", "json", stream=buf)
    monkeypatch.setattr(app_module, "configure_logging", lambda *a, **k: None)
    try:
        app = app_module.create_app(load_settings({"WEBCHECK_ENV": "testing"}))
    finally:
        configure_logging("INFO", "text")
    assert "webcheck_store" not in app.extensions and "persistence_disabled" in buf.getvalue()
    assert load_settings({"WEBCHECK_ENV": "production", "WEBCHECK_SECRET_KEY": "k" * 40}).warnings == ()


def test_database_url_password_is_redacted_in_logs():
    from log_safety import scrub_text
    assert "pw123secret" not in scrub_text("connecting to postgresql://webcheck:pw123secret@db.internal:5432/app")


# ---- migrations -----------------------------------------------------------------------------
def test_migrations_reach_head_on_an_empty_database(db):
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory
    head = ScriptDirectory.from_config(alembic_config(db.url)).get_current_head()
    with db.engine.connect() as c:
        assert MigrationContext.configure(c).get_current_revision() == head
    db.check_schema()                                    # does not raise


def test_models_and_migrations_match(db):
    """Autogenerate finds nothing to change: every model change has a migration."""
    from alembic.autogenerate import compare_metadata
    from alembic.runtime.migration import MigrationContext
    with db.engine.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata)
    assert diff == []


def test_downgrade_to_base_and_upgrade_again(database_url):
    from alembic import command
    cfg = alembic_config(database_url)
    command.downgrade(cfg, "base")
    database = Database(database_url)
    try:
        assert set(inspect(database.engine).get_table_names()) <= {"alembic_version"}
        with pytest.raises(DatabaseError, match="python -m webcheck migrate"):
            database.check_schema()
    finally:
        upgrade(database_url)                            # leave the test database migrated
    database.check_schema()
    database.dispose()


def test_app_refuses_to_start_on_an_unmigrated_database(database_url):
    from alembic import command

    from app import create_app
    command.downgrade(alembic_config(database_url), "base")
    try:
        with pytest.raises(DatabaseError, match="expected"):
            create_app(load_settings({"WEBCHECK_DATABASE_URL": database_url}), start_background=False)
    finally:
        upgrade(database_url)


def test_app_refuses_to_start_when_the_database_is_unreachable():
    from app import create_app
    with pytest.raises(DatabaseError, match="cannot connect"):
        create_app(load_settings({"WEBCHECK_DATABASE_URL": "postgresql://u:p@127.0.0.1:1/nothing_test"}),
                   start_background=False)


def test_migrate_command_runs_and_never_prints_the_password(database_url, monkeypatch, capsys):
    import webcheck.__main__ as cli
    monkeypatch.setenv("WEBCHECK_DATABASE_URL", database_url)
    assert cli.main(["migrate"]) == 0
    assert cli.main(["current"]) == 0
    out = capsys.readouterr()
    from sqlalchemy.engine import make_url
    pw = make_url(database_url).password
    assert not pw or pw not in out.out + out.err


# ---- constraints ----------------------------------------------------------------------------
def _scan(**kw):
    return Scan(**{"id": "a" * 32, "url": "https://example.com/", "status": "queued", **kw})


def test_invalid_status_and_severity_are_rejected(db):
    with pytest.raises(IntegrityError):
        with db.session() as s:
            s.add(_scan(status="exploded"))
    with db.session() as s:
        s.add(_scan())
    with pytest.raises(IntegrityError):
        with db.session() as s:
            s.add(Finding(scan_id="a" * 32, position=0, fingerprint="f" * 64, check_id="x", issue_type="x",
                          category="SEO", severity="catastrophic", url="u", description="d", solution="s"))


def test_deleting_a_scan_deletes_its_findings(db):
    with db.session() as s:
        s.add(_scan())
        s.flush()
        s.add(Finding(scan_id="a" * 32, position=0, fingerprint="f" * 64, check_id="x", issue_type="x",
                      category="SEO", severity="low", url="u", description="d", solution="s"))
    with db.engine.begin() as c:
        c.execute(text("DELETE FROM scans"))
        assert c.scalar(text("SELECT count(*) FROM findings")) == 0


def test_json_columns_round_trip_unicode(db):
    data = {"summary": {"title": "مرحبا بالعالم", "emoji": "✓"}, "n": [1, 2.5, None, True]}
    with db.session() as s:
        s.add(_scan(result=data))
    with db.session() as s:
        assert s.get(Scan, "a" * 32).result == data


def test_sql_echo_never_logs_the_password(database_url):
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    lg = logging.getLogger("sqlalchemy.engine")
    lg.addHandler(h)
    try:
        d = Database(database_url, echo=True)
        d.ping()
        d.dispose()
    finally:
        lg.removeHandler(h)
    from sqlalchemy.engine import make_url
    pw = make_url(database_url).password
    assert not pw or pw not in buf.getvalue()
