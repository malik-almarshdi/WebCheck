"""Identity for production: invitations (SEC-04), password recovery, TOTP second factor (MFA).

Tokens: 32 random bytes (URL-safe), sent or shown once; only their SHA-256 is stored, so a database copy
cannot be used to accept an invitation or reset a password. Every outcome is in the audit trail without the
token.

* Invitations. Adding a member always creates an invitation and answers the same way whether or not an
  account exists for the address, so it no longer reveals which addresses have accounts (SEC-04). The
  invitation is accepted by whoever holds the link *and* signs in with (or creates an account for) that
  address. Creating an account through an invitation works even when public registration is closed, and
  proves the address: only the mailbox's owner (or whoever the manager handed the link to) has the token.
* Password recovery. "Forgot password" answers the same for every address. A reset signs out every
  session of the account. Without e-mail (decision D-8), an administrator issues a one-time link instead.
* TOTP (RFC 6238, SHA-1, 6 digits, 30 s, one step of clock drift either way). The shared secret is stored
  encrypted (AES-256-GCM, key derived with HKDF from the secret key and bound to the account id). A code is
  accepted once only (the last accepted time step is stored and moved forward atomically). Ten single-use
  recovery codes are shown once and stored as SHA-256 hashes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import func, select, text, update

from webcheck.models import MfaRecoveryCode, PasswordReset, Project, ProjectInvitation, ProjectMember, User
from webcheck.policy import PROJECT_ROLES, require

log = logging.getLogger("webcheck.identity")

INVITATION_DAYS = 7
RESET_MINUTES = 60
RESETS_PER_ADDRESS_PER_HOUR = 3
RESETS_PER_IP_PER_HOUR = 20
INVITES_PER_PROJECT_PER_HOUR = 50
TOTP_STEP, TOTP_DIGITS, TOTP_DRIFT = 30, 6, 1
RECOVERY_CODES = 10


class IdentityError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def new_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, token_hash(token)


def token_hash(token: str) -> str:
    return hashlib.sha256(str(token or "").encode()).hexdigest()


def _email(value) -> str:
    return " ".join(str(value or "").split())


# ---------------------------------------------------------------------------------------------------- TOTP
def totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    pad = "=" * (-len(secret) % 8)
    return base64.b32decode(secret.upper() + pad)


def totp_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return str(code).zfill(TOTP_DIGITS)


def totp_match(secret: str, code: str, now: float | None = None) -> int | None:
    """The time step ``code`` belongs to (within the allowed drift), or None."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != TOTP_DIGITS:
        return None
    step = int((time.time() if now is None else now) // TOTP_STEP)
    for s in range(step - TOTP_DRIFT, step + TOTP_DRIFT + 1):
        if hmac.compare_digest(totp_at(secret, s), code):
            return s
    return None


def provisioning_uri(secret: str, email: str, issuer: str = "WebCheck") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


class SecretBox:
    """AES-256-GCM for second-factor secrets; the key is derived from the application secret key."""

    def __init__(self, secret_key: str):
        self._aead = AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=b"webcheck-mfa",
                                 info=b"webcheck totp secret v1").derive(secret_key.encode()))

    def seal(self, user_id, secret: str) -> bytes:
        nonce = secrets.token_bytes(12)
        return b"\x01" + nonce + self._aead.encrypt(nonce, secret.encode(), str(user_id).encode())

    def open(self, user_id, blob: bytes) -> str:
        if not blob or blob[:1] != b"\x01":
            raise IdentityError("unknown second-factor format", 500)
        return self._aead.decrypt(blob[1:13], blob[13:], str(user_id).encode()).decode()


# -------------------------------------------------------------------------------------------- the service
class IdentityService:
    def __init__(self, db, settings, audit=None, mailer=None, auth=None):
        from webcheck.ratelimit import SharedRateLimiter
        self.db, self.settings, self.audit, self.mailer, self.auth = db, settings, audit, mailer, auth
        self.box = SecretBox(settings.secret_key)
        secret = settings.secret_key
        self.reset_by_address = SharedRateLimiter(db, secret, "reset-address", RESETS_PER_ADDRESS_PER_HOUR, 3600)
        self.reset_by_ip = SharedRateLimiter(db, secret, "reset-ip", RESETS_PER_IP_PER_HOUR, 3600)
        self.invites = SharedRateLimiter(db, secret, "invite-project", INVITES_PER_PROJECT_PER_HOUR, 3600)

    def _audit(self, **kw) -> None:
        if self.audit is not None:
            self.audit.record_now(**kw)

    @property
    def mail_enabled(self) -> bool:
        return bool(self.mailer is not None and self.mailer.enabled)

    def _link(self, path: str) -> str:
        base = self.settings.public_url or ""
        return base + path

    # ---- invitations (SEC-04) ------------------------------------------------------------------------
    def invite(self, actor_id, project_id, email, role) -> dict:
        """Invite ``email`` to the project with ``role``. Same answer whether or not an account exists.
        Returns the invitation, plus the link when it was not e-mailed (shown once to the inviter)."""
        from webcheck.auth import validate_email
        from webcheck.projects import ProjectError
        projects = self._projects()
        found = projects.get(actor_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.members.manage")
        project = found[0]
        if project.personal_owner_id is not None:
            raise ProjectError("A personal project cannot be shared. Create a project for your team.")
        if role not in PROJECT_ROLES:
            raise ProjectError(f"Role must be one of: {', '.join(PROJECT_ROLES)}.")
        if role == "owner" and found[1] != "owner":
            raise ProjectError("Only an owner can invite another owner.")
        try:
            email = validate_email(_email(email))
        except Exception as exc:                          # AuthError: invalid address
            raise ProjectError(str(exc)) from None
        if not self.invites.hit(str(project.id)):
            raise ProjectError("Too many invitations for this project in the last hour. Try again later.")
        token, digest = new_token()
        with self.db.session() as s:
            projects._require_locked(s, project.id, actor_id, "project.members.manage",
                                     projects._locked_members(s, project.id))
            # already a member: the manager can see the member list anyway, so saying so reveals nothing new
            member = s.scalar(select(ProjectMember.user_id).join(User, User.id == ProjectMember.user_id)
                              .where(ProjectMember.project_id == project.id,
                                     func.lower(User.email) == email.lower()))
            if member is not None:
                raise ProjectError("This person is already a member. Change their role instead.")
            s.execute(update(ProjectInvitation).where(
                ProjectInvitation.project_id == project.id, func.lower(ProjectInvitation.email) == email.lower(),
                ProjectInvitation.accepted_at.is_(None), ProjectInvitation.revoked_at.is_(None))
                .values(revoked_at=func.now()))                    # a new invitation replaces an open one
            inv = ProjectInvitation(project_id=project.id, email=email, role=role, token_hash=digest,
                                    invited_by=actor_id, expires_at=_now() + timedelta(days=INVITATION_DAYS))
            s.add(inv)
            s.flush()
            inv_id = inv.id
            projects._record(s, actor_id=actor_id, action="member.invite", project_id=project.id,
                             target_type="invitation", target_id=str(inv_id), details={"role": role})
        link = self._link(f"/invitations/{token}")
        sent = False
        if self.mail_enabled:
            try:
                self.mailer.send(email, f"You are invited to {project.name} on WebCheck",
                                 f"You have been invited to the project \"{project.name}\" on WebCheck as {role}.\n\n"
                                 f"Accept the invitation (valid for {INVITATION_DAYS} days):\n{link}\n\n"
                                 "If you did not expect this message, you can ignore it.\n")
                sent = True
                with self.db.session() as s:
                    s.execute(update(ProjectInvitation).where(ProjectInvitation.id == inv_id).values(emailed=True))
            except Exception:                             # noqa: BLE001 - the link is then shown to the inviter
                log.warning("invitation e-mail not sent", extra={"event": "invite_mail_failed"})
        out = {"id": str(inv_id), "email": email, "role": role, "sent": sent,
               "expires_in_days": INVITATION_DAYS}
        if not sent:
            out["link"] = link if self.settings.public_url else f"/invitations/{token}"
        return out

    def invitations(self, actor_id, project_id) -> list[dict]:
        projects = self._projects()
        found = projects.get(actor_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.members.manage")
        with self.db.session() as s:
            rows = s.scalars(select(ProjectInvitation).where(
                ProjectInvitation.project_id == found[0].id, ProjectInvitation.accepted_at.is_(None),
                ProjectInvitation.revoked_at.is_(None)).order_by(ProjectInvitation.created_at)).all()
            now = _now()
            return [{"id": str(r.id), "email": r.email, "role": r.role, "created_at": r.created_at.isoformat(),
                     "expires_at": r.expires_at.isoformat(), "expired": r.expires_at <= now} for r in rows]

    def revoke_invitation(self, actor_id, project_id, invitation_id) -> bool:
        projects = self._projects()
        found = projects.get(actor_id, project_id)
        if found is None:
            raise LookupError("project not found")
        require(found[1], "project.members.manage")
        try:
            iid = uuid.UUID(str(invitation_id))
        except ValueError:
            return False
        with self.db.session() as s:
            n = s.execute(update(ProjectInvitation).where(
                ProjectInvitation.id == iid, ProjectInvitation.project_id == found[0].id,
                ProjectInvitation.accepted_at.is_(None), ProjectInvitation.revoked_at.is_(None))
                .values(revoked_at=func.now())).rowcount
            if n:
                projects._record(s, actor_id=actor_id, action="member.invite_revoke", project_id=found[0].id,
                                 target_type="invitation", target_id=str(iid))
        return bool(n)

    def lookup_invitation(self, token: str) -> dict | None:
        with self.db.session() as s:
            row = s.execute(text("SELECT * FROM webcheck_invitation_lookup(:h)"), {"h": token_hash(token)}).first()
        if row is None:
            return None
        return {"id": str(row.invitation_id), "project_id": str(row.project_id), "project_name": row.project_name,
                "email": row.email, "role": row.role, "state": row.state, "emailed": bool(row.emailed)}

    def account_exists(self, email: str) -> bool:
        with self.db.session() as s:
            return s.scalar(select(User.id).where(func.lower(User.email) == _email(email).lower())) is not None

    def accept_invitation(self, user, token: str) -> str | None:
        """Accept as the signed-in ``user`` (their address must be the invited one). Returns the project id."""
        from webcheck.db import acting_as
        with acting_as(user.id), self.db.session() as s:
            pid = s.scalar(text("SELECT webcheck_accept_invitation(:h)"), {"h": token_hash(token)})
        self._audit(actor_id=user.id, actor_email=user.email, action="member.invite_accept",
                    outcome="success" if pid else "failure", project_id=pid, target_type="invitation")
        return str(pid) if pid else None

    def _projects(self):
        from flask import current_app
        return current_app.extensions["webcheck_projects"]

    # ---- password recovery ---------------------------------------------------------------------------
    def request_reset(self, email: str, client: str) -> None:
        """Self-service: always the same answer. E-mails a link when the account exists and e-mail works."""
        email = _email(email).lower()
        if not self.reset_by_ip.hit(client) or not self.reset_by_address.hit(email):
            self._audit(action="auth.reset_request", outcome="denied", details={"reason": "rate_limited"},
                        client=client)
            return
        with self.db.session() as s:
            user = s.scalar(select(User).where(func.lower(User.email) == email, User.is_active.is_(True)))
        if user is None or not self.mail_enabled:
            self._audit(action="auth.reset_request", outcome="failure",
                        details={"reason": "unknown_account" if user is None else "no_mail"}, client=client)
            return
        token = self._new_reset(user.id, None)
        body = (f"A password reset was requested for your WebCheck account.\n\n"
                f"Choose a new password (valid for {RESET_MINUTES} minutes, once):\n{self._link('/reset/' + token)}\n\n"
                "If you did not ask for this, ignore this message; your password stays the same.\n")
        self._send_later(user.email, "Reset your WebCheck password", body)
        self._audit(actor_id=user.id, actor_email=user.email, action="auth.reset_request", client=client)

    def _send_later(self, to: str, subject: str, body: str) -> None:
        """FR-05: the mail server's latency must not show in the answer (which would tell whether the address
        has an account): the message is sent from a background thread."""
        import threading

        def send():
            try:
                self.mailer.send(to, subject, body)
            except Exception:                             # noqa: BLE001 - nothing to tell the requester
                log.warning("reset e-mail not sent", extra={"event": "reset_mail_failed"})
        t = threading.Thread(target=send, name="webcheck-mail", daemon=True)
        t.start()
        self.last_mail_thread = t

    def issue_reset(self, admin, user_id) -> str:
        """An administrator's one-time reset link for an account (no e-mail needed). Shown once."""
        if not getattr(admin, "is_platform_admin", False):
            from webcheck.policy import Forbidden
            raise Forbidden("Only platform administrators can issue reset links.")
        uid = uuid.UUID(str(user_id))
        with self.db.session() as s:
            user = s.get(User, uid)
            if user is None:
                raise LookupError("account not found")
        token = self._new_reset(uid, admin.id)
        self._audit(actor_id=admin.id, action="admin.reset_issue", target_type="user", target_id=str(uid))
        return self._link("/reset/" + token) if self.settings.public_url else "/reset/" + token

    def _new_reset(self, user_id, issued_by) -> str:
        token, digest = new_token()
        with self.db.session() as s:
            s.execute(update(PasswordReset).where(PasswordReset.user_id == user_id, PasswordReset.used_at.is_(None))
                      .values(used_at=func.now()))                 # only the newest link works
            s.add(PasswordReset(user_id=user_id, token_hash=digest, issued_by=issued_by,
                                expires_at=_now() + timedelta(minutes=RESET_MINUTES)))
        return token

    def reset_valid(self, token: str) -> bool:
        with self.db.session() as s:
            return s.scalar(select(PasswordReset.id).where(
                PasswordReset.token_hash == token_hash(token), PasswordReset.used_at.is_(None),
                PasswordReset.expires_at > func.now())) is not None

    def mark_verified(self, user_id) -> None:
        """FR-02: the address of this account is proven (an e-mailed token was used, or the identity provider
        verified it)."""
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user_id, User.email_verified_at.is_(None))
                      .values(email_verified_at=func.now()))

    def invitation_emailed(self, token: str) -> bool:
        """Through the definer lookup: the invitee is not a member yet, so row-level security hides the row from a
        plain query (re-review of FR-02)."""
        inv = self.lookup_invitation(token)
        return bool(inv and inv.get("emailed"))

    def reset_password(self, token: str, password: str, client: str) -> User:
        from webcheck.auth import AuthError, hash_password, validate_password
        with self.db.session() as s:
            row = s.execute(update(PasswordReset).where(
                PasswordReset.token_hash == token_hash(token), PasswordReset.used_at.is_(None),
                PasswordReset.expires_at > func.now()).values(used_at=func.now())
                .returning(PasswordReset.user_id, PasswordReset.issued_by)).first()     # single use, atomically
            if row is None:
                raise AuthError("This reset link is invalid, used or expired. Ask for a new one.", 404)
            user = s.get(User, row.user_id)
            try:
                validate_password(password, user.email)
            except AuthError:
                s.rollback()                                    # the link stays usable for a valid password
                raise
            values = dict(password_hash=hash_password(password), password_changed_at=func.now(), failed_logins=0,
                          locked_until=None, session_version=User.session_version + 1)
            if row.issued_by is None:                          # self-service: the link was e-mailed to the address
                values["email_verified_at"] = func.coalesce(User.email_verified_at, func.now())
            s.execute(update(User).where(User.id == user.id).values(**values))
            email, uid = user.email, user.id
        if self.auth is not None:
            self.auth.sign_out_everywhere(uid, reason="password_reset")
        self._audit(actor_id=uid, actor_email=email, action="auth.password_reset", client=client)
        with self.db.session() as s:
            return s.get(User, uid)

    # ---- TOTP ----------------------------------------------------------------------------------------
    def mfa_enabled(self, user) -> bool:
        return getattr(user, "mfa_enabled_at", None) is not None

    def mfa_required(self, user) -> bool:
        policy = self.settings.require_mfa
        return policy == "all" or (policy == "admins" and bool(getattr(user, "is_platform_admin", False)))

    def enable_mfa(self, user, secret: str, code: str) -> list[str]:
        """Turn on the second factor after the user proved their app has ``secret``. Returns the recovery
        codes (shown once)."""
        step = totp_match(secret, code)
        if step is None:
            raise IdentityError("That code is not right. Check the time on your device and try again.")
        codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(RECOVERY_CODES)]
        with self.db.session() as s:
            n = s.execute(update(User).where(User.id == user.id, User.mfa_enabled_at.is_(None)).values(
                mfa_secret=self.box.seal(user.id, secret), mfa_enabled_at=func.now(), mfa_last_step=step)).rowcount
            if not n:
                raise IdentityError("Two-step sign-in is already on.")
            s.execute(MfaRecoveryCode.__table__.delete().where(MfaRecoveryCode.user_id == user.id))
            s.add_all([MfaRecoveryCode(user_id=user.id, code_hash=token_hash(c)) for c in codes])
        self._audit(actor_id=user.id, actor_email=user.email, action="auth.mfa_enable")
        return codes

    def disable_mfa(self, user, actor=None) -> None:
        """Turn the second factor off (the user after re-authenticating, or a platform administrator for an
        account that lost its device; both audited)."""
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user.id).values(mfa_secret=None, mfa_enabled_at=None,
                                                                    mfa_last_step=None))
            s.execute(MfaRecoveryCode.__table__.delete().where(MfaRecoveryCode.user_id == user.id))
        self._audit(actor_id=(actor or user).id, action="auth.mfa_disable" if actor is None else "admin.mfa_reset",
                    target_type="user", target_id=str(user.id))
        if actor is not None and self.auth is not None:
            self.auth.sign_out_everywhere(user.id, reason="mfa_reset")

    def verify_mfa(self, user_id, code: str, client: str) -> bool:
        """A TOTP code (each accepted once) or an unused recovery code. Failures count toward the sign-in
        lockout of the account's address (the caller passes them on)."""
        with self.db.session() as s:
            row = s.execute(select(User.id, User.email, User.mfa_secret, User.mfa_last_step)
                            .where(User.id == user_id, User.is_active.is_(True))).first()
            if row is None or row.mfa_secret is None:
                return False
            secret = self.box.open(row.id, row.mfa_secret)
            step = totp_match(secret, code)
            ok = False
            if step is not None:
                # atomically move the last step forward: the same code (or an older one) is refused
                ok = bool(s.execute(update(User).where(
                    User.id == row.id, (User.mfa_last_step.is_(None)) | (User.mfa_last_step < step))
                    .values(mfa_last_step=step)).rowcount)
            else:
                cleaned = str(code or "").strip().lower()
                ok = bool(cleaned) and bool(s.execute(update(MfaRecoveryCode).where(
                    MfaRecoveryCode.user_id == row.id, MfaRecoveryCode.code_hash == token_hash(cleaned),
                    MfaRecoveryCode.used_at.is_(None)).values(used_at=func.now())).rowcount)
                if ok:
                    self._audit(actor_id=row.id, actor_email=row.email, action="auth.mfa_recovery_code",
                                client=client)
        self._audit(actor_id=row.id, actor_email=row.email, action="auth.mfa_verify",
                    outcome="success" if ok else "failure", client=client)
        return ok

    def recovery_codes_left(self, user_id) -> int:
        with self.db.session() as s:
            return int(s.scalar(select(func.count()).select_from(MfaRecoveryCode).where(
                MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.used_at.is_(None))) or 0)

    def project_name(self, project_id) -> str | None:
        with self.db.session() as s:
            return s.scalar(select(Project.name).where(Project.id == project_id))
