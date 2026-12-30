"""Alembic environment. The URL comes from the caller or WEBCHECK_DATABASE_URL, never from a file."""
from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool, text

from webcheck.db import normalise_url
from webcheck.models import Base

config = context.config
if config.config_file_name and not config.attributes.get("skip_logging_config"):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _url() -> str:
    url = config.attributes.get("database_url") or os.environ.get("WEBCHECK_DATABASE_URL")
    if not url:
        raise SystemExit("Set WEBCHECK_DATABASE_URL to run migrations.")
    return normalise_url(url)


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, compare_type=True)
    # Refuse before any SQL is written, not part-way through (a redirected partial script would look whole).
    mctx = context.get_context()
    plan_fn = getattr(mctx, "_migrations_fn", None)
    if plan_fn is not None:
        heads = mctx._start_from_rev and mctx._start_from_rev.split(",") or ()
        steps = list(plan_fn(tuple(heads), mctx))
        if any(not getattr(st, "is_upgrade", True) and hasattr(st, "revision")
               and hasattr(getattr(st.revision, "module", None), "downgrade_refusal") for st in steps):
            from webcheck.migration_preflight import DowngradeRefused
            raise DowngradeRefused("Offline (--sql) downgrades through a migration that checks for data loss are "
                                   "not supported: run the downgrade online after a backup.")
    with context.begin_transaction():
        context.run_migrations()


# P0 (F-18): two instances running "python -m webcheck migrate" at once (e.g. a rolling deploy) take turns:
# a session-level advisory lock serialises them, and the second sees the first one's work.
MIGRATION_LOCK_KEY = 0x5745424348454B           # "WEBCHEK"


def run_migrations_online() -> None:
    engine = create_engine(_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        connection.execute(text("SELECT pg_advisory_lock(:k)"), {"k": MIGRATION_LOCK_KEY})
        connection.commit()
        try:
            context.configure(connection=connection, target_metadata=target_metadata, compare_type=True,
                              transaction_per_migration=True)
            # Review N-05 / Q-01: every downgrade step's refusal check runs before the first step, so a
            # refused downgrade changes nothing, whichever migration it starts from.
            mctx = context.get_context()
            plan_fn = getattr(mctx, "_migrations_fn", None)
            if plan_fn is not None:
                from webcheck.migration_preflight import check_steps
                steps = list(plan_fn(mctx.get_current_heads(), mctx))
                if any(not getattr(st, "is_upgrade", True) and hasattr(st, "revision") for st in steps):
                    check_steps(connection, steps, context.get_revision_argument())
                    mctx.opts["_webcheck_preflight_done"] = True
                connection.rollback()
            with context.begin_transaction():
                context.run_migrations()
        finally:
            connection.rollback()
            connection.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": MIGRATION_LOCK_KEY})
            connection.commit()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
