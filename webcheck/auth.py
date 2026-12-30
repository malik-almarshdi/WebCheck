"""Accounts, sign-in and request authorisation (M1.3).

Security decisions:

* Passwords: Werkzeug's scrypt hash (salted, memory-hard), never logged or
  stored in clear. Parameters N=2^15, r=8, p=3 (P0, F-07): one of the OWASP
  Password Storage Cheat Sheet's equivalent scrypt settings, with the same
  32 MiB per hash as before and three times the work. Older hashes are
  upgraded at the next successful sign-in. Policy: 10–128 characters, not the e-mail address, not one
  of the most common passwords.
* Sessions (P0, F-06): kept on the server (webcheck/sessions.py). The signed,
  HttpOnly, SameSite=Lax cookie (Secure and ``__Host-`` prefixed in
  production) carries only a random token; the server stores its hash.
  Sign-in clears the old cookie session first (no session fixation). A
  session ends 7 days after sign-in or after 24 hours unused. Sign-out
  revokes it on the server, so a copied cookie stops working at once;
  "sign out everywhere" and deactivation revoke every session of the user.
* Guessing: limits shared by every process through PostgreSQL
  (webcheck/ratelimit.py): an e-mail address is refused while it has
  MAX_FAILED failed sign-ins in the last LOCK_MINUTES (an exact count; each
  attempt is reserved before the password is checked, so concurrent requests
  cannot exceed it; refused attempts do not extend it), each client IP may try LOGIN_ATTEMPTS_PER_10_MIN
  times, and register REGISTRATIONS_PER_HOUR times.
* No user enumeration through sign-in: unknown e-mail and wrong password give
  the same answer and cost the same (one hash check), and the lockout counts
  failures per e-mail address whether or not an account exists, so a locked
  "ghost" address answers exactly like a locked real one. (Registration still
  says when an address is taken; it is rate limited, and production closes
  registration by default.)
* CSRF: every HTML form carries a per-session token (checked here), on top of
  the app's Origin check and SameSite cookies. JSON endpoints rely on the
  Origin check plus the JSON content type, as in v1.1.
"""
from __future__ import annotations

import hmac
import logging
import re
import secrets
import unicodedata
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import (Blueprint, abort, current_app, g, jsonify, redirect, render_template, request, session,
                   url_for)
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from webcheck.models import Scan, User

log = logging.getLogger("webcheck.auth")

MIN_PASSWORD, MAX_PASSWORD = 10, 128
MAX_FAILED = 10
_NO_USER = uuid.UUID(int=0)                    # never a real account id (uuid4)
LOCK_MINUTES = 15
LOGIN_ATTEMPTS_PER_10_MIN = 30
REGISTRATIONS_PER_HOUR = 10
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})+$")
COMMON_PASSWORDS = frozenset({
    "password", "password1", "password12", "password123", "1234567890", "12345678910", "qwertyuiop",
    "qwerty1234", "1q2w3e4r5t", "iloveyou12", "letmein123", "welcome123", "admin12345", "abc1234567",
    "passw0rd12", "changeme12", "0987654321", "1111111111", "aaaaaaaaaa", "password!1",
})
PASSWORD_METHOD = "scrypt:32768:8:3"        # OWASP-equivalent to N=2^17,r=8,p=1 at a quarter of the memory
_DUMMY_HASH = generate_password_hash("not-a-real-password-" + secrets.token_hex(8), method=PASSWORD_METHOD)


def hash_password(password: str) -> str:
    return generate_password_hash(password, method=PASSWORD_METHOD)


def needs_rehash(stored: str) -> bool:
    return not (stored or "").startswith(PASSWORD_METHOD + "$")
GENERIC_LOGIN_ERROR = "Incorrect e-mail address or password."


class AuthError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalise_email(email: str) -> str:
    return (email or "").strip()


def validate_email(email: str) -> str:
    email = normalise_email(email)
    if len(email) > 254 or not EMAIL_RE.match(email):
        raise AuthError("Enter a valid e-mail address.")
    return email


def validate_password(password: str, email: str = "") -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise AuthError(f"Use at least {MIN_PASSWORD} characters for your password.")
    if len(password) > MAX_PASSWORD:
        raise AuthError(f"Use at most {MAX_PASSWORD} characters for your password.")
    if password.lower() in COMMON_PASSWORDS or len(set(password)) < 4:
        raise AuthError("This password is too easy to guess. Choose a less common one.")
    if email and password.lower() == email.lower():
        raise AuthError("Your password must not be your e-mail address.")


class AuthService:
    def __init__(self, db, secret: str = "", audit=None):
        from webcheck.ratelimit import FailureLock, SharedRateLimiter
        self.db = db
        self.audit = audit                                  # webcheck.audit.AuditLog (optional)
        from webcheck.sessions import SessionStore
        self.sessions = SessionStore(db, audit)
        self.limiter = SharedRateLimiter(db, secret, "login-ip", LOGIN_ATTEMPTS_PER_10_MIN, 600)
        # issue #5: exact count, reserved before the password check ("login-lock": the old approximate
        # "login-fail" rows are not read, and the maintenance purge removes them)
        self.failures = FailureLock(db, secret, "login-lock", MAX_FAILED, LOCK_MINUTES * 60)
        self.registrations = SharedRateLimiter(db, secret, "register-ip", REGISTRATIONS_PER_HOUR, 3600)

    def register(self, email: str, password: str, client: str = "unknown") -> User:
        if not self.registrations.hit(client):              # every attempt counts: bounds e-mail probing too
            log.warning("registration rate limited", extra={"event": "register_rate_limited", "client": client})
            self._audit_now(action="account.register", outcome="denied", details={"reason": "rate_limited"},
                            client=client)
            raise AuthError("Too many sign-up attempts. Please try again later.", 429)
        email = validate_email(email)
        validate_password(password, email)
        user = User(email=email, password_hash=hash_password(password))
        from webcheck.projects import ProjectService
        try:
            with self.db.session() as s:
                s.add(user)
                s.flush()
                from webcheck.db import apply_actor
                apply_actor(s, user_id=user.id)                         # RLS: this transaction acts for the new user
                ProjectService(self.db).ensure_personal(s, user.id)     # every account has a personal project
                if self.audit is not None:
                    self.audit.record(s, actor_id=user.id, actor_email=user.email, action="account.register",
                                      target_type="user", target_id=user.id, client=client,
                                      details={"via": "cli" if client == "cli" else "web"})
        except IntegrityError:
            raise AuthError("An account with this e-mail address already exists.") from None
        log.info("account created", extra={"event": "user_registered", "user_id": str(user.id)})
        return user

    def _audit_now(self, **kw) -> None:
        if self.audit is not None:
            self.audit.record_now(**kw)

    def authenticate(self, email: str, password: str, client: str) -> User:
        if not self.limiter.hit(client):
            log.warning("sign-in rate limited", extra={"event": "login_rate_limited", "client": client})
            self._audit_now(action="auth.login", outcome="denied", details={"reason": "rate_limited"}, client=client)
            raise AuthError("Too many sign-in attempts. Please wait a few minutes and try again.", 429)
        email = normalise_email(email)
        # Reserve this attempt *before* checking the password (issue #5): at most MAX_FAILED checks per
        # address can start in any LOCK_MINUTES, even when many arrive at once. Exactly one outcome
        # follows: fail() records it, succeed() clears the recorded failures and this attempt only
        # (attempts still in flight stay counted). Same path whether or not the account exists.
        reservation = self.failures.reserve(email)
        if reservation is None:
            log.warning("sign-in to locked address", extra={"event": "login_locked", "client": client})
            self._audit_now(action="auth.login", outcome="denied", details={"reason": "locked"}, client=client)
            raise AuthError(f"Too many failed sign-ins for this e-mail address. "
                            f"Try again in {LOCK_MINUTES} minutes.", 429)
        with self.db.session() as s:
            user = s.scalar(select(User).where(func.lower(User.email) == email.lower()))
        if user is None:
            check_password_hash(_DUMMY_HASH, password or "")           # same cost as a real check
            self.failures.fail(reservation)
            self._touch_failures(None)                                  # same statements as a real one (I5-09)
            log.info("sign-in failed", extra={"event": "login_failed", "reason": "unknown", "client": client})
            # the attempted e-mail is not stored: it may be a mistyped password or a stranger's address
            self._audit_now(action="auth.login", outcome="failure", details={"reason": "unknown_account"},
                            client=client)
            raise AuthError(GENERIC_LOGIN_ERROR, 401)
        password_ok = check_password_hash(user.password_hash, password or "")
        if not password_ok or not user.is_active:
            self.failures.fail(reservation)
            self._record_failure(user.id, client)
            self._audit_now(actor_id=user.id, actor_email=user.email, action="auth.login", outcome="failure",
                            details={"reason": "password" if not password_ok else "inactive"}, client=client)
            raise AuthError(GENERIC_LOGIN_ERROR, 401)
        self.failures.succeed(reservation)
        values = {"failed_logins": 0, "locked_until": None, "last_login_at": _now()}
        if needs_rehash(user.password_hash):                 # upgrade older, cheaper hashes (F-07)
            values["password_hash"] = hash_password(password)
            log.info("password hash upgraded", extra={"event": "password_rehashed", "user_id": str(user.id)})
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user.id).values(**values))
        log.info("signed in", extra={"event": "login", "user_id": str(user.id), "client": client})
        self._audit_now(actor_id=user.id, actor_email=user.email, action="auth.login", client=client)
        return user

    def _touch_failures(self, user_id) -> None:
        """The per-account failure count, for information only (the lockout is the shared limiter). For an
        unknown address the same UPDATE runs against an id that cannot exist, so both paths run the same
        statements (review I5-09)."""
        with self.db.session() as s:
            s.execute(update(User).where(User.id == (user_id or _NO_USER))
                      .values(failed_logins=User.failed_logins + 1))

    def _record_failure(self, user_id, client: str) -> None:
        self._touch_failures(user_id)
        log.info("sign-in failed", extra={"event": "login_failed", "reason": "password",
                                          "user_id": str(user_id), "client": client})

    def sign_out_everywhere(self, user_id, reason: str = "logout_everywhere") -> int:
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user_id).values(session_version=User.session_version + 1))
            return self.sessions.revoke_all(user_id, reason, session=s)

    def set_active(self, user_id, active: bool, actor_id=None, client: str | None = None) -> int:
        """Deactivate (revoking every session at once) or reactivate an account. Audited."""
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user_id).values(is_active=active))
            revoked = 0 if active else self.sessions.revoke_all(user_id, "deactivated", session=s)
            if self.audit is not None:
                self.audit.record(s, actor_id=actor_id, action="account.activate" if active else "account.deactivate",
                                  target_type="user", target_id=user_id, client=client,
                                  details={"sessions_revoked": revoked})
        return revoked

    def claim_session_scans(self, owner_session: str, user_id) -> int:
        """Scans this browser ran anonymously just before signing in become the user's."""
        with self.db.session() as s:
            res = s.execute(update(Scan).where(Scan.owner_session == owner_session, Scan.user_id.is_(None))
                            .values(user_id=user_id))
            return res.rowcount or 0


# ---- CSRF tokens for HTML forms -------------------------------------------------------------
def csrf_token() -> str:
    tok = session.get("csrf")
    if not tok:
        tok = session["csrf"] = secrets.token_urlsafe(32)
    return tok


def check_csrf() -> None:
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent, expected):
        log.warning("form without a valid CSRF token", extra={"event": "csrf_token_invalid"})
        abort(400, description="Your form expired. Reload the page and try again.")


# ---- request helpers --------------------------------------------------------------------------
def current_user() -> User | None:
    return g.get("user")


def login_required(view):
    """Pages redirect to the sign-in page; /api/ routes answer 401 JSON."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Sign in to continue."}), 401
            return redirect(url_for("auth.login", next=request.full_path if request.query_string else request.path))
        return view(*args, **kwargs)
    return wrapped


def _safe_next(target: str | None) -> str:
    """Only same-site relative paths are followed after sign-in.

    Refused: anything not starting with a single "/", backslashes, and any
    whitespace or control character. Browsers strip tabs and newlines from
    URLs, so "/\t/evil.example" would otherwise become "//evil.example".
    """
    from urllib.parse import urlsplit
    if (not target or not target.startswith("/") or target.startswith("//") or "\\" in target
            or any(ch.isspace() or unicodedata.category(ch)[0] in "CZ" for ch in target)):
        return url_for("overview.page")
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return url_for("overview.page")
    return target


def _start_session(user: User) -> None:
    old_sid = session.get("sid")
    service: AuthService = current_app.extensions["webcheck_auth"]
    token = service.sessions.create(user.id, request.remote_addr, request.headers.get("User-Agent"))
    session.clear()                                  # new session: prevents session fixation
    session["uid"] = str(user.id)
    session["st"] = token                            # server-side session token (webcheck/sessions.py)
    session["sid"] = uuid.uuid4().hex
    session.permanent = True
    if old_sid:
        from webcheck.db import acting_as
        with acting_as(user.id, old_sid):                # RLS: the anonymous session's scans, now the user's
            service.claim_session_scans(old_sid, user.id)
    from webcheck.db import set_actor
    set_actor(user.id, session["sid"], bool(user.is_platform_admin))


def create_blueprint(settings) -> Blueprint:
    bp = Blueprint("auth", __name__)

    def client() -> str:
        return request.remote_addr or "unknown"

    @bp.before_app_request
    def load_user():
        from webcheck.db import set_actor
        g.user = None
        g.session_id = None
        set_actor(None, session.get("sid"))          # RLS: anonymous unless a valid session says otherwise
        if session.get("uid") or session.get("st"):
            found = current_app.extensions["webcheck_auth"].sessions.load(session.get("st"))
            if found is None or str(found[0].id) != session.get("uid"):
                log.info("session ended", extra={"event": "session_rejected"})
                session.clear()                      # revoked, expired, idle, deactivated or pre-P0 cookie
            else:
                g.user, g.session_id = found[0], found[1].id
                set_actor(g.user.id, session.get("sid"), bool(g.user.is_platform_admin))

    @bp.teardown_app_request
    def forget_actor(exc=None):
        from webcheck.db import reset_actor
        reset_actor()

    @bp.app_context_processor
    def inject_auth():
        return {"current_user": current_user(), "csrf_token": csrf_token, "platform_enabled": True,
                "registration_open": settings.registration_open}

    @bp.route("/register", methods=["GET", "POST"])
    def register():
        if not settings.registration_open:
            abort(404)
        if current_user():
            return redirect(url_for("overview.page"))
        error, email, status = None, "", 400
        if request.method == "POST":
            check_csrf()
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            if password != request.form.get("password_confirm", ""):
                error = "The two passwords do not match."
            else:
                try:
                    user = current_app.extensions["webcheck_auth"].register(email, password, client())
                    _start_session(user)
                    return redirect(url_for("overview.page"))
                except AuthError as exc:
                    error, status = str(exc), exc.status
        return render_template("auth/register.html", error=error, email=email,
                               min_password=MIN_PASSWORD), (status if error else 200)

    @bp.route("/login", methods=["GET", "POST"])
    def login():
        if current_user():
            return redirect(_safe_next(request.args.get("next")))
        error, email, status = None, "", 401
        if request.method == "POST":
            check_csrf()
            email = request.form.get("email", "")
            try:
                user = current_app.extensions["webcheck_auth"].authenticate(
                    email, request.form.get("password", ""), client())
                _start_session(user)
                return redirect(_safe_next(request.form.get("next") or request.args.get("next")))
            except AuthError as exc:
                error, status = str(exc), exc.status
        return render_template("auth/login.html", error=error, email=email,
                               next=request.args.get("next", "")), (status if error else 200)

    @bp.post("/logout")
    def logout():
        check_csrf()
        user = current_user()
        service: AuthService = current_app.extensions["webcheck_auth"]
        everywhere = user is not None and request.form.get("everywhere") == "1"
        if everywhere:
            service.sign_out_everywhere(user.id)
        service.sessions.revoke(session.get("st"), "logout")      # a copied cookie stops working now
        session.clear()
        if user is not None:
            log.info("signed out", extra={"event": "logout", "user_id": str(user.id)})
            service._audit_now(actor_id=user.id, actor_email=user.email,
                               action="auth.logout_everywhere" if everywhere else "auth.logout")
        return redirect(url_for("auth.login"))

    @bp.get("/api/account/sessions")
    @login_required
    def api_sessions():
        from webcheck.sessions import session_public
        rows = current_app.extensions["webcheck_auth"].sessions.active_for(current_user().id)
        return jsonify({"ok": True, "sessions": [session_public(r, g.get("session_id")) for r in rows]})

    @bp.post("/api/account/sessions/<session_id>/revoke")
    @login_required
    def api_revoke_session(session_id):
        service: AuthService = current_app.extensions["webcheck_auth"]
        if not service.sessions.revoke_id(current_user().id, session_id):
            return jsonify({"ok": False, "error": "Session not found."}), 404
        service._audit_now(actor_id=current_user().id, action="auth.session_revoke", target_type="session",
                           target_id=session_id)
        return jsonify({"ok": True})

    return bp
