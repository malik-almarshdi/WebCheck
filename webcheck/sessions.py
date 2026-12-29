"""Server-side sessions (P0, finding F-06).

Before P0 the signed cookie *was* the session: signing out cleared the
browser's copy, but a copy taken earlier stayed valid until it expired
(reproduced in the readiness review). Now the cookie carries a random
256-bit token and the server keeps the session row:

* only ``sha256(token)`` is stored;
* a session ends ABSOLUTE_LIFETIME after sign-in, or after IDLE_TIMEOUT
  without use, whichever comes first;
* sign-out revokes the row, so a copied cookie is refused on its next use;
  "sign out everywhere", account deactivation and a platform administrator
  can revoke every session of a user;
* ``last_seen_at`` is written at most every TOUCH_EVERY, not on each request;
* expired and revoked rows are deleted after PURGE_AFTER (maintenance task).
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, or_, select, update

from webcheck.models import User, UserSession

log = logging.getLogger("webcheck.sessions")

ABSOLUTE_LIFETIME = timedelta(days=7)
IDLE_TIMEOUT = timedelta(hours=24)
TOUCH_EVERY = timedelta(minutes=5)
PURGE_AFTER = timedelta(days=30)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SessionStore:
    def __init__(self, db, audit=None):
        self.db = db
        self.audit = audit

    def create(self, user_id, client: str | None = None, user_agent: str | None = None) -> str:
        """Start a session; returns the token for the cookie (never stored in clear)."""
        token = secrets.token_urlsafe(32)
        now = _now()
        with self.db.session() as s:
            s.add(UserSession(token_hash=token_hash(token), user_id=user_id, created_at=now, last_seen_at=now,
                              expires_at=now + ABSOLUTE_LIFETIME, client=(client or "")[:64] or None,
                              user_agent=(user_agent or "")[:200] or None))
        return token

    def load(self, token) -> tuple[User, UserSession] | None:
        """The active user for this token, or None (unknown, revoked, expired, idle or deactivated)."""
        if not isinstance(token, str) or not 20 <= len(token) <= 100:
            return None
        now = _now()
        with self.db.session() as s:
            row = s.execute(select(User, UserSession).join(UserSession, UserSession.user_id == User.id)
                            .where(UserSession.token_hash == token_hash(token))).first()
            if row is None:
                return None
            user, sess = row
            if sess.revoked_at is not None or not user.is_active:
                return None
            if sess.expires_at <= now or sess.last_seen_at + IDLE_TIMEOUT <= now:
                s.execute(update(UserSession).where(UserSession.id == sess.id, UserSession.revoked_at.is_(None))
                          .values(revoked_at=now, revoked_reason="expired"))
                return None
            if now - sess.last_seen_at >= TOUCH_EVERY:
                s.execute(update(UserSession).where(UserSession.id == sess.id).values(last_seen_at=now))
        return user, sess

    def revoke(self, token, reason: str = "logout") -> bool:
        if not isinstance(token, str):
            return False
        with self.db.session() as s:
            res = s.execute(update(UserSession).where(UserSession.token_hash == token_hash(token),
                                                      UserSession.revoked_at.is_(None))
                            .values(revoked_at=_now(), revoked_reason=reason))
            return bool(res.rowcount)

    def revoke_id(self, user_id, session_id, reason: str = "revoked") -> bool:
        """Revoke one of ``user_id``'s own sessions by its public id."""
        try:
            sid = uuid.UUID(str(session_id))
        except ValueError:
            return False
        with self.db.session() as s:
            res = s.execute(update(UserSession).where(UserSession.id == sid, UserSession.user_id == user_id,
                                                      UserSession.revoked_at.is_(None))
                            .values(revoked_at=_now(), revoked_reason=reason))
            return bool(res.rowcount)

    def revoke_all(self, user_id, reason: str, session=None) -> int:
        stmt = (update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
                .values(revoked_at=_now(), revoked_reason=reason))
        if session is not None:
            return session.execute(stmt).rowcount or 0
        with self.db.session() as s:
            return s.execute(stmt).rowcount or 0

    def active_for(self, user_id) -> list[UserSession]:
        now = _now()
        with self.db.session() as s:
            return list(s.scalars(select(UserSession).where(
                UserSession.user_id == user_id, UserSession.revoked_at.is_(None), UserSession.expires_at > now,
                UserSession.last_seen_at > now - IDLE_TIMEOUT).order_by(UserSession.last_seen_at.desc())))

    def purge(self) -> int:
        cutoff = _now() - PURGE_AFTER
        with self.db.session() as s:
            res = s.execute(delete(UserSession).where(or_(UserSession.expires_at < cutoff,
                                                          UserSession.revoked_at < cutoff)))
            return res.rowcount or 0


def session_public(sess: UserSession, current_id=None) -> dict:
    return {"id": str(sess.id), "created_at": sess.created_at.isoformat(), "last_seen_at": sess.last_seen_at.isoformat(),
            "expires_at": sess.expires_at.isoformat(), "client": sess.client, "user_agent": sess.user_agent,
            "current": sess.id == current_id}
