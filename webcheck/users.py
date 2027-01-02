"""Account administration for platform administrators (Phase 2).

Platform administrators (``users.is_platform_admin``) may list accounts, deactivate and reactivate them
(deactivation ends every session at once) and clear an address's sign-in lockout. Granting or removing
platform administrator rights stays on the command line (``python -m webcheck grant-admin``): no web
request can create an administrator, so a stolen administrator session cannot make more of them.

Every action is checked on the server (``platform_allows``), refused for one's own account where it
would lock the administrator out, and audited.
"""
from __future__ import annotations

import uuid

from sqlalchemy import func, or_, select

from webcheck.models import User
from webcheck.policy import Forbidden, platform_allows


class UserAdminError(ValueError):
    pass


def _uuid(value):
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


class UserAdminService:
    def __init__(self, db, audit, auth):
        self.db, self.audit, self.auth = db, audit, auth

    @staticmethod
    def _require(actor):
        if not platform_allows(actor, "user.manage"):
            raise Forbidden("Only platform administrators can manage accounts.")

    def list(self, actor, query: str = "", limit: int = 100, offset: int = 0) -> dict:
        self._require(actor)
        limit, offset = min(max(int(limit), 1), 200), max(int(offset), 0)
        stmt = select(User)
        q = (query or "").strip().lower()
        if q:
            stmt = stmt.where(or_(func.lower(User.email).contains(q, autoescape=True)))
        total = None
        with self.db.session() as s:
            total = s.scalar(select(func.count()).select_from(stmt.subquery()))
            rows = s.scalars(stmt.order_by(func.lower(User.email)).limit(limit).offset(offset)).all()
        return {"total": total, "users": [self._public(u) for u in rows]}

    def _public(self, u: User) -> dict:
        return {"id": str(u.id), "email": u.email, "active": u.is_active, "platform_admin": u.is_platform_admin,
                "mfa": u.mfa_enabled_at is not None,
                "created_at": u.created_at.isoformat() if u.created_at else None,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
                "failed_logins": u.failed_logins,
                "sign_in_locked": self.auth.failures.locked(u.email)}

    def _target(self, actor, user_id) -> User:
        self._require(actor)
        uid = _uuid(user_id)
        with self.db.session() as s:
            user = s.get(User, uid) if uid else None
        if user is None:
            raise LookupError("user not found")
        return user

    def set_active(self, actor, user_id, active: bool, client: str | None = None) -> dict:
        user = self._target(actor, user_id)
        if not active and user.id == actor.id:
            raise UserAdminError("You cannot deactivate your own account.")
        revoked = self.auth.set_active(user.id, active, actor_id=actor.id, client=client)
        with self.db.session() as s:
            user = s.get(User, user.id)
        return {"user": self._public(user), "sessions_revoked": revoked}

    def unlock(self, actor, user_id, client: str | None = None) -> dict:
        """Clear the recorded failures (attempts in flight keep counting until they finish), audited in the
        same transaction (reviews P1A-01, P1A-02)."""
        user = self._target(actor, user_id)

        def record(s, before, after):
            self.audit.record(s, actor_id=actor.id, actor_email=actor.email, action="auth.unlock",
                              target_type="user", target_id=str(user.id), client=client,
                              details={"before": before, "after": after, "account_exists": True, "via": "web"})
        result = self.auth.failures.reset(user.email, record=record)
        if result is None:
            raise UserAdminError("A sign-in held this account for more than 2 seconds; nothing was changed. Try again.")
        before, after, pending = result
        return {"user": self._public(user), "cleared": before - after, "in_progress": pending}
