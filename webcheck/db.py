"""Database engine and sessions (SQLAlchemy 2 + psycopg 3).

One ``Database`` per app. Code opens short transactions with::

    with db.session() as s:      # commits on success, rolls back on error
        ...

Sessions are never shared between threads, so scan workers and web
requests each use their own.
"""
from __future__ import annotations

import contextvars
import logging
import os
import weakref
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker

log = logging.getLogger("webcheck.db")
ROOT = Path(__file__).resolve().parents[1]
LOCK_TIMEOUT_MS = 10_000
STATEMENT_TIMEOUT_MS = 60_000      # no single application query may run longer (migrations use their own engine)

_databases: "weakref.WeakSet[Database]" = weakref.WeakSet()


def _after_fork_in_child() -> None:
    """A forked worker (e.g. gunicorn --preload) must never reuse its parent's database sockets."""
    for database in list(_databases):
        database.engine.dispose(close=False)     # forget inherited connections without closing the parent's


if hasattr(os, "register_at_fork"):              # not on Windows (no fork there)
    os.register_at_fork(after_in_child=_after_fork_in_child)


# ---- who the database should think is asking (row-level security, P1 / F-11) -------------------
# Set per request by webcheck/auth.py; applied at the start of every transaction with set_config(...,
# true), so it can never leak into another transaction on the same pooled connection.
_actor: "contextvars.ContextVar[dict | None]" = contextvars.ContextVar("webcheck_db_actor", default=None)


def set_actor(user_id=None, owner_session: str | None = None, platform_admin: bool = False):
    """Make later sessions in this context act for this user (or anonymous browser session)."""
    return _actor.set({"user_id": str(user_id) if user_id else "", "owner_session": owner_session or "",
                       "platform_admin": "on" if platform_admin else ""})


def reset_actor(token=None) -> None:
    if token is not None:
        _actor.reset(token)
    else:
        _actor.set(None)


def current_actor() -> dict | None:
    return _actor.get()


@contextmanager
def acting_as(user_id=None, owner_session: str | None = None, platform_admin: bool = False):
    token = set_actor(user_id, owner_session, platform_admin)
    try:
        yield
    finally:
        _actor.reset(token)


_SET_ACTOR = text("SELECT set_config('webcheck.user_id', :u, true), set_config('webcheck.owner_session', :o, true), "
                  "set_config('webcheck.platform_admin', :p, true)")


def apply_actor(session, user_id=None, owner_session: str | None = None, platform_admin: bool = False) -> None:
    """Change the actor inside an open transaction (e.g. right after creating the user's account)."""
    session.execute(_SET_ACTOR, {"u": str(user_id) if user_id else "", "o": owner_session or "",
                                 "p": "on" if platform_admin else ""})


class DatabaseError(RuntimeError):
    """The database is unreachable or its schema is not at the expected version."""


def normalise_url(url: str) -> str:
    """Accept postgres:// and postgresql:// and use the psycopg 3 driver."""
    u = make_url(url)
    if u.drivername in ("postgres", "postgresql", "postgresql+psycopg"):
        return u.set(drivername="postgresql+psycopg").render_as_string(hide_password=False)
    raise ValueError("WEBCHECK_DATABASE_URL must be a PostgreSQL URL (postgresql://user:password@host/dbname).")


def alembic_config(url: str):
    from alembic.config import Config
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.attributes["database_url"] = normalise_url(url)
    return cfg


def upgrade(url: str, revision: str = "head") -> None:
    """Apply migrations (``python -m webcheck migrate``)."""
    from alembic import command
    command.upgrade(alembic_config(url), revision)


class Database:
    def __init__(self, url: str, *, pool_size: int = 5, echo: bool = False):
        self.url = normalise_url(url)
        self.engine: Engine = create_engine(
            self.url, pool_size=pool_size, max_overflow=5, pool_pre_ping=True, pool_recycle=1800, echo=echo,
            # lock_timeout / statement_timeout: a lock conflict or a runaway query raises instead of
            # hanging a worker or request forever
            connect_args={"connect_timeout": 10, "application_name": "webcheck",
                          # search_path pinned (final review Q-14): no schema, database or role setting can put
                          # another schema (e.g. one named after the role, or a view that bypasses RLS) first
                          "options": f"-c lock_timeout={LOCK_TIMEOUT_MS} -c statement_timeout={STATEMENT_TIMEOUT_MS} "
                                     r"-c search_path=public,pg_temp "
                                     # self-test: pages print stored times with a "UTC" label; a server or
                                     # database time zone other than UTC made them show local time as UTC
                                     r"-c TimeZone=UTC"})
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)
        _databases.add(self)

    @contextmanager
    def session(self) -> Iterator[Session]:
        s = self._sessions()
        try:
            actor = _actor.get()
            if actor is not None:                    # row-level security context for this transaction only
                s.execute(_SET_ACTOR, {"u": actor["user_id"], "o": actor["owner_session"], "p": actor["platform_admin"]})
            yield s
            s.commit()
        except BaseException:
            s.rollback()
            raise
        finally:
            s.close()

    def ping(self) -> bool:
        try:
            with self.engine.connect() as c:
                c.execute(text("select 1"))
            return True
        except Exception:
            return False

    def check_schema(self) -> None:
        """Fail fast when migrations have not been applied (instead of failing on the first request)."""
        from alembic.runtime.migration import MigrationContext
        from alembic.script import ScriptDirectory
        head = ScriptDirectory.from_config(alembic_config(self.url)).get_current_head()
        try:
            with self.engine.connect() as c:
                current = MigrationContext.configure(c).get_current_revision()
        except Exception as exc:
            raise DatabaseError(f"cannot connect to the database ({exc.__class__.__name__}).") from None
        if current != head:
            raise DatabaseError(f"database schema is at revision {current or 'none'}, expected {head}. "
                                "Run: python -m webcheck migrate")

    def rls_risk(self) -> str | None:
        """Why row-level security would not apply to this connection, or None (P1 / F-11)."""
        from webcheck.db_roles import rls_risk
        with self.engine.connect() as c:
            return rls_risk(c)

    def audit_tamper_risk(self) -> str | None:
        """Why this connection could alter audit events, or None (review R-06; webcheck/db_roles.py)."""
        from webcheck.db_roles import audit_tamper_risk
        with self.engine.connect() as c:
            return audit_tamper_risk(c)

    def privilege_problems(self, kind: str) -> list[str]:
        """The connected role against the complete privilege policy (webcheck/db_policy.py)."""
        from webcheck.db_policy import privilege_problems
        with self.engine.connect() as c:
            return privilege_problems(c, kind)

    def dispose(self) -> None:
        self.engine.dispose()
