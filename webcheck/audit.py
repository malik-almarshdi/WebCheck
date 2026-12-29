"""Security audit trail (P0, finding F-03).

What is recorded: sign-in and sign-out (including failures and lockouts),
session revocation, account changes, project and membership changes, website
changes, scan starts and cancellations, internal-target requests and
decisions, and refused actions (authorisation failures).

How:

* ``record(session, ...)`` adds the event to the caller's transaction, so a
  change and its audit event are saved together or not at all.
* ``record_now(...)`` saves an event in its own transaction (sign-in, refusals).
  It never raises: a failing audit write is logged as an error and the request
  carries on, except where the caller needs the guarantee and uses ``record``.
* The client address and request id come from the Flask request when there is one.
* Details never hold passwords, tokens, cookies or credentials. URLs are
  stored with secrets redacted (log_safety.redact_url), and every string is
  capped in length.
* The table is append-only (migration 0009).
"""
from __future__ import annotations

import logging
import re
import uuid

from sqlalchemy import select

from log_safety import redact_url
from webcheck.models import AuditEvent

log = logging.getLogger("webcheck.audit")

MAX_STRING = 500
# whole words of a key (split on "_", "-", "." and case changes), not substrings: review R-07
SENSITIVE_WORDS = frozenset({"password", "passwd", "secret", "token", "cookie", "credential", "credentials",
                             "authorization", "session", "apikey", "key", "otp", "totp"})
_KEY_WORDS = re.compile(r"[A-Za-z][a-z0-9]*|[0-9]+")


def _sensitive(key: str) -> bool:
    words = {w.lower() for w in _KEY_WORDS.findall(key or "")}
    return bool(words & SENSITIVE_WORDS)


def _request_context() -> tuple[str | None, str | None]:
    try:
        from flask import g, has_request_context, request
    except ImportError:                                       # pragma: no cover
        return None, None
    if not has_request_context():
        return None, None
    return (request.remote_addr or None), g.get("request_id")


def _signed_in_email(actor_id) -> str | None:
    """The signed-in user's e-mail when they are the actor (a snapshot: e-mails can change later)."""
    try:
        from flask import g, has_request_context
        user = g.get("user") if has_request_context() else None
    except ImportError:                                       # pragma: no cover
        return None
    return user.email if user is not None and str(user.id) == str(actor_id) else None


def _clean(value, key: str = ""):
    """Copy of ``value`` that is safe to store: no secrets, URLs redacted, bounded size."""
    if _sensitive(key):
        return "[redacted]"
    if isinstance(value, dict):
        return {str(k)[:64]: _clean(v, str(k)) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [_clean(v, key) for v in list(value)[:50]]
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, str):
        if key.lower().endswith("url") or value.startswith(("http://", "https://")):
            value = redact_url(value)
        return value[:MAX_STRING]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:MAX_STRING]


class AuditLog:
    def __init__(self, db):
        self.db = db

    def _event(self, *, action: str, actor_id=None, actor_email=None, outcome: str = "success",
               project_id=None, target_type=None, target_id=None, details=None, client=None) -> AuditEvent:
        req_client, request_id = _request_context()
        if actor_email is None and actor_id is not None:
            actor_email = _signed_in_email(actor_id)
        return AuditEvent(action=action[:64], actor_id=actor_id, actor_email=(actor_email or None),
                          outcome=outcome, project_id=project_id, target_type=target_type,
                          target_id=str(target_id)[:100] if target_id is not None else None,
                          client=(client or req_client or None) and str(client or req_client)[:64],
                          request_id=request_id, details=_clean(details or {}))

    def record(self, session, **kw) -> None:
        """Add an event to ``session``'s transaction (saved with the change it describes)."""
        session.add(self._event(**kw))

    def record_now(self, **kw) -> bool:
        """Save an event in its own transaction. Returns False (and logs an error) if it could not be saved."""
        try:
            with self.db.session() as s:
                s.add(self._event(**kw))
            return True
        except Exception:
            log.exception("could not write audit event", extra={"event": "audit_write_failed",
                                                                "action": kw.get("action")})
            return False

    def list(self, *, project_id=None, actor_id=None, limit: int = 100, before_id: int | None = None) -> list[AuditEvent]:
        q = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(max(1, min(limit, 500)))
        if project_id is not None:
            q = q.where(AuditEvent.project_id == project_id)
        if actor_id is not None:
            q = q.where(AuditEvent.actor_id == actor_id)
        if before_id is not None:
            q = q.where(AuditEvent.id < before_id)
        with self.db.session() as s:
            return list(s.scalars(q))


def audit_public(e: AuditEvent) -> dict:
    return {"id": e.id, "at": e.at.isoformat() if e.at else None, "action": e.action, "outcome": e.outcome,
            "actor_id": str(e.actor_id) if e.actor_id else None, "actor_email": e.actor_email,
            "project_id": str(e.project_id) if e.project_id else None, "target_type": e.target_type,
            "target_id": e.target_id, "client": e.client, "request_id": e.request_id, "details": e.details}
