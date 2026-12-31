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

import base64
import hashlib
import hmac
import logging
import time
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
MFA_MAX_FAILED = 5
MFA_MAX_FAILED_PER_DAY = 20          # FR-11: a long-window cap on second-factor guessing
REAUTH_MAX_FAILED = 5                # FR-14: password/code re-checks on the account pages
NOTICES = {                          # FR-16: the only messages a URL can put on a page
    "sso_unavailable": "Single sign-on is not available right now.",
    "sso_failed": "Single sign-on did not sign you in. Try again, or ask an administrator.",
    "sso_no_account": "There is no WebCheck account for this address. Ask a project manager to invite you.",
    "sso_unverified": "An account with this address exists but its address was never confirmed, so single "
                      "sign-on cannot be linked to it automatically. Sign in with its password and link single "
                      "sign-on under Account security, or ask an administrator.",
    "sso_linked": "Single sign-on is now linked to this account.",
    "password_changed": "Password changed. Other sessions were signed out.",
    "reset_done": "Password changed. Sign in with the new one.",
    "setup_expired": "The setup expired. Start again.",
    "code_wrong": "That code or password is not right.",
    "mfa_policy": "Your organisation requires two-step sign-in for this account.",
    "too_many": f"Too many wrong attempts. Try again in {15} minutes.",
}
DEVICE_COOKIE = "wc_device"
DEVICE_DAYS = 365
MFA_PENDING_SECONDS = 300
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
        # second factor: wrong codes lock the account's second step for a while (production readiness)
        self.mfa_failures = FailureLock(db, secret, "mfa-lock", MFA_MAX_FAILED, LOCK_MINUTES * 60)
        self.mfa_failures_day = FailureLock(db, secret, "mfa-lock-day", MFA_MAX_FAILED_PER_DAY, 86400)
        self.reauth_failures = FailureLock(db, secret, "reauth-lock", REAUTH_MAX_FAILED, LOCK_MINUTES * 60)
        self._secret = (secret or "webcheck").encode()

    # SEC-05: a browser that has signed in to an address before carries a signed "known device" cookie for
    # that address. Its attempts are counted against its own budget, so a stranger who exhausts the address's
    # budget (locking it from new devices) cannot lock its owner out of the browsers they already use.
    # Stateless: the cookie is an HMAC of the address and a random nonce under the secret key; it proves only
    # that this browser signed in before (it is never a credential).
    # FR-15: the signature covers the account's session_version, so "sign out everywhere", a password reset or
    # an administrator's sign-out also ends every known-device allowance.
    def device_cookie(self, email: str, version: int | None = None) -> str:
        nonce = secrets.token_urlsafe(12)
        return f"{nonce}.{self._device_sig(email, nonce, self._version_of(email) if version is None else version)}"

    def _version_of(self, email: str) -> int:
        with self.db.session() as s:            # the same query for unknown addresses (version 0)
            return int(s.scalar(select(User.session_version).where(
                func.lower(User.email) == normalise_email(email).lower())) or 0)

    def _device_sig(self, email: str, nonce: str, version: int) -> str:
        return hmac.new(self._secret, f"device|{normalise_email(email).lower()}|{nonce}|{version}".encode(),
                        hashlib.sha256).hexdigest()[:32]

    def device_key(self, email: str, cookie: str | None) -> str | None:
        nonce, _, sig = str(cookie or "").partition(".")
        if not nonce or len(nonce) > 40 or not sig:
            return None
        if not hmac.compare_digest(sig, self._device_sig(email, nonce, self._version_of(email))):
            return None
        return f"device:{nonce}:{normalise_email(email).lower()}"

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

    def authenticate(self, email: str, password: str, client: str, device: str | None = None) -> User:
        if not self.limiter.hit(client):
            log.warning("sign-in rate limited", extra={"event": "login_rate_limited", "client": client})
            self._audit_now(action="auth.login", outcome="denied", details={"reason": "rate_limited"}, client=client)
            raise AuthError("Too many sign-in attempts. Please wait a few minutes and try again.", 429)
        email = normalise_email(email)
        # Reserve this attempt *before* checking the password (issue #5): at most MAX_FAILED checks per
        # address can start in any LOCK_MINUTES, even when many arrive at once. Exactly one outcome
        # follows: fail() records it, succeed() clears the recorded failures and this attempt only
        # (attempts still in flight stay counted). Same path whether or not the account exists.
        reservation = self.failures.reserve(self.device_key(email, device) or email)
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


def _start_session(user: User, mfa_ok: bool = False) -> None:
    old_sid = session.get("sid")
    service: AuthService = current_app.extensions["webcheck_auth"]
    token = service.sessions.create(user.id, request.remote_addr, request.headers.get("User-Agent"))
    session.clear()                                  # new session: prevents session fixation
    session["uid"] = str(user.id)
    session["st"] = token                            # server-side session token (webcheck/sessions.py)
    session["sid"] = uuid.uuid4().hex
    session["mfa_ok"] = bool(mfa_ok)                 # FR-01: the second factor was used for this session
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

    def identity():
        return current_app.extensions["webcheck_identity"]

    def _project_url(pid):
        return f"/projects/{pid}" if pid else url_for("overview.page")

    def finish_login(user, target, mfa_ok=False):
        """Start the session and remember this browser for the address (SEC-05 known-device cookie)."""
        _start_session(user, mfa_ok=mfa_ok)
        resp = redirect(_safe_next(target))
        resp.set_cookie(DEVICE_COOKIE, current_app.extensions["webcheck_auth"].device_cookie(user.email),
                        max_age=DEVICE_DAYS * 86400, secure=settings.secure_cookies, httponly=True, samesite="Lax",
                        path="/")
        return resp

    MFA_EXEMPT = {"auth.account_security", "auth.mfa_enable", "auth.logout", "auth.login", "auth.login_mfa",
                  "static", "health", "health_details", "metrics"}

    @bp.before_app_request
    def require_second_factor():
        """WEBCHECK_REQUIRE_MFA: an account that must use two-step sign-in and has not set it up can only set
        it up (or sign out) until it has."""
        user = g.get("user")
        if user is None or request.endpoint in MFA_EXEMPT:
            return None
        ident = current_app.extensions.get("webcheck_identity")
        if ident is None or session.get("mfa_ok"):
            return None
        if ident.mfa_enabled(user):
            # FR-01: an account with a second factor needs it in every session, whatever the way in (single
            # sign-on without the provider's MFA, a session from before this rule): sign in again
            current_app.extensions["webcheck_auth"].sessions.revoke(session.get("st"), "mfa_missing")
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "Sign in again with your second factor."}), 401
            return redirect(url_for("auth.login"))
        if not ident.mfa_required(user):
            return None
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Set up two-step sign-in first (Account → Security)."}), 403
        return redirect(url_for("auth.account_security"))

    @bp.route("/login", methods=["GET", "POST"])
    def login():
        if current_user():
            return redirect(_safe_next(request.args.get("next")))
        error, email, status = None, "", 401
        if request.method == "POST":
            check_csrf()
            if not settings.password_login:
                abort(404)
            email = request.form.get("email", "")
            target = request.form.get("next") or request.args.get("next")
            try:
                user = current_app.extensions["webcheck_auth"].authenticate(
                    email, request.form.get("password", ""), client(), device=request.cookies.get(DEVICE_COOKIE))
                if identity().mfa_enabled(user):
                    session.clear()
                    session["mfa"] = {"uid": str(user.id), "exp": int(time.time()) + MFA_PENDING_SECONDS,
                                      "next": _safe_next(target)}
                    return redirect(url_for("auth.login_mfa"))
                return finish_login(user, target)
            except AuthError as exc:
                error, status = str(exc), exc.status
        return render_template("auth/login.html", error=error, email=email, next=request.args.get("next", ""),
                               password_login=settings.password_login, notice=NOTICES.get(request.args.get("notice", "")),
                               oidc_label=settings.oidc_label if settings.oidc_issuer else None), \
            (status if error else 200)

    @bp.route("/login/mfa", methods=["GET", "POST"])
    def login_mfa():
        pending = session.get("mfa") or {}
        if not pending or pending.get("exp", 0) < time.time():
            session.pop("mfa", None)
            return redirect(url_for("auth.login"))
        error, status = None, 200
        if request.method == "POST":
            check_csrf()
            service: AuthService = current_app.extensions["webcheck_auth"]
            reservation = service.mfa_failures.reserve(pending["uid"])
            day = service.mfa_failures_day.reserve(pending["uid"]) if reservation is not None else None
            if reservation is not None and day is None:
                service.mfa_failures.fail(reservation)
                reservation = None
            if reservation is None:
                error, status = "Too many wrong codes. Try again later, or ask an administrator.", 429
            elif identity().verify_mfa(uuid.UUID(pending["uid"]), request.form.get("code", ""), client()):
                service.mfa_failures.succeed(reservation)
                service.mfa_failures_day.succeed(day)
                with service.db.session() as s:
                    user = s.get(User, uuid.UUID(pending["uid"]))
                if user is None or not user.is_active:
                    session.clear()
                    return redirect(url_for("auth.login"))
                return finish_login(user, pending.get("next"), mfa_ok=True)
            else:
                service.mfa_failures.fail(reservation)
                service.mfa_failures_day.fail(day)
                error, status = "That code is not right.", 401
        return render_template("auth/form.html", icon="bi-shield-lock", eyebrow="Two-step sign-in",
                               heading="Enter your code", intro="Enter the 6-digit code from your authenticator "
                               "app, or one of your recovery codes.", error=error, action=url_for("auth.login_mfa"),
                               fields=[{"name": "code", "label": "Code", "autocomplete": "one-time-code",
                                        "inputmode": "numeric", "max": 20}], button="Continue"), status

    # ---- single sign-on (OpenID Connect, decision D-1) ---------------------------------------------------
    @bp.get("/auth/oidc/start")
    def oidc_start():
        oidc = current_app.extensions.get("webcheck_oidc")
        if oidc is None:
            abort(404)
        from webcheck.oidc import OidcError, pkce_pair
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        verifier, challenge = pkce_pair()
        try:
            url = oidc.authorization_url(state, nonce, challenge)
        except (OidcError, OSError, ValueError) as exc:
            log.warning("single sign-on unavailable", extra={"event": "oidc_unavailable",
                                                             "error": exc.__class__.__name__})
            return redirect(url_for("auth.login", notice="sso_unavailable"))
        user = current_user()
        link = request.args.get("link") == "1" and user is not None      # FR-02: link to the signed-in account
        session["oidc"] = {"state": state, "nonce": nonce, "verifier": verifier,
                           "next": "/account/security" if link else _safe_next(request.args.get("next")),
                           "exp": int(time.time()) + 600, "link_uid": str(user.id) if link else None}
        return redirect(url)

    @bp.get("/auth/oidc/callback")
    def oidc_callback():
        oidc = current_app.extensions.get("webcheck_oidc")
        pending = session.pop("oidc", None) or {}
        if oidc is None:
            abort(404)
        from webcheck.oidc import OidcError, link_account
        service: AuthService = current_app.extensions["webcheck_auth"]
        try:
            if not pending or pending.get("exp", 0) < time.time():
                raise OidcError("The sign-in took too long. Try again.")
            if not hmac.compare_digest(str(request.args.get("state", "")), pending["state"]):
                raise OidcError("The sign-in could not be verified (state). Try again.")
            if request.args.get("error"):
                raise OidcError("The identity provider did not sign you in.")
            ident = oidc.exchange(request.args.get("code", ""), pending["verifier"], pending["nonce"])
            link_to = None
            if pending.get("link_uid"):
                link_to = current_user()
                if link_to is None or str(link_to.id) != pending["link_uid"]:
                    raise OidcError("Sign in again, then link single sign-on.", "sso_failed")
            user, how = link_account(service.db, service, settings, ident, client(), audit=service.audit,
                                     link_to=link_to)
            if how == "linked_now":
                return redirect(url_for("auth.account_security", notice="sso_linked"))
        except (OidcError, OSError, ValueError, KeyError) as exc:
            msg = str(exc) if isinstance(exc, OidcError) else "Single sign-on failed."
            service._audit_now(action="auth.sso_login", outcome="failure", client=client(),
                               details={"reason": msg[:120]})
            code = getattr(exc, "code", None) or "sso_failed"
            return redirect(url_for("auth.login", notice=code if code in NOTICES else "sso_failed"))
        if ident.get("mfa"):                              # the provider did the second factor
            return finish_login(user, pending.get("next"), mfa_ok=True)
        if identity().mfa_enabled(user):                  # FR-01: then WebCheck's own second step
            session.clear()
            session["mfa"] = {"uid": str(user.id), "exp": int(time.time()) + MFA_PENDING_SECONDS,
                              "next": pending.get("next")}
            return redirect(url_for("auth.login_mfa"))
        return finish_login(user, pending.get("next"))

    # ---- account security: second factor and password ------------------------------------------------
    def reauthenticate(user, password: str, code: str | None = None) -> bool:
        """FR-14: the current password (and a second-factor code when asked) for a sensitive account change,
        with its own lock per account so a session holder cannot guess the password through these pages."""
        service: AuthService = current_app.extensions["webcheck_auth"]
        reservation = service.reauth_failures.reserve(str(user.id))
        if reservation is None:
            return False
        with service.db.session() as s:
            row = s.get(User, user.id)
            ok = row is not None and check_password_hash(row.password_hash, password or "")
        if ok and code is not None:
            ok = identity().verify_mfa(user.id, code, client())
        (service.reauth_failures.succeed if ok else service.reauth_failures.fail)(reservation)
        return ok

    def security_page(notice=None, error=None, status=200):
        user, ident = current_user(), identity()
        links = [{"href": url_for("auth.password_change"), "text": "Change your password"}]
        if settings.oidc_issuer:
            links.append({"href": url_for("auth.oidc_start", link="1"), "text": "Link single sign-on to this account"})
        if ident.mfa_enabled(user):
            return render_template("auth/form.html", icon="bi-shield-check", eyebrow="Account security",
                                   heading="Two-step sign-in is on", notice=notice, error=error,
                                   intro=f"{ident.recovery_codes_left(user.id)} recovery code(s) left. To turn it "
                                         "off, confirm your password and a current code.",
                                   action=url_for("auth.mfa_disable"), button="Turn off two-step sign-in",
                                   fields=[{"name": "password", "label": "Password", "type": "password",
                                            "autocomplete": "current-password", "max": 128},
                                           {"name": "code", "label": "Code", "inputmode": "numeric", "max": 20}],
                                   links=links), status
        from webcheck.identity import provisioning_uri, totp_secret
        secret = totp_secret()
        session["mfa_setup"] = base64.b64encode(ident.box.seal(user.id, secret)).decode()
        required = ident.mfa_required(user)
        return render_template("auth/form.html", icon="bi-shield-lock", eyebrow="Account security",
                               heading="Set up two-step sign-in", notice=notice, error=error,
                               intro=("Your organisation requires two-step sign-in for this account. " if required
                                      else "") + "Add the key to an authenticator app, then enter your password "
                                                 "and the code it shows.",
                               secret=secret, otpauth=provisioning_uri(secret, user.email),
                               action=url_for("auth.mfa_enable"), button="Turn on",
                               fields=[{"name": "password", "label": "Your password", "type": "password",
                                        "autocomplete": "current-password", "max": 128},
                                       {"name": "code", "label": "Code from the app", "inputmode": "numeric",
                                        "autocomplete": "one-time-code", "max": 6}],
                               links=links), status

    @bp.get("/account/security")
    @login_required
    def account_security():
        return security_page(notice=NOTICES.get(request.args.get("notice", "")))

    @bp.post("/account/mfa/enable")
    @login_required
    def mfa_enable():
        check_csrf()
        from webcheck.identity import IdentityError
        user, ident = current_user(), identity()
        blob = session.pop("mfa_setup", None)
        if not blob:
            return security_page(error=NOTICES["setup_expired"], status=400)
        # FR-04: a stolen session alone cannot attach the thief's authenticator (and lock the owner out)
        if not reauthenticate(user, request.form.get("password", "")):
            return security_page(error=NOTICES["code_wrong"], status=400)
        try:
            secret = ident.box.open(user.id, base64.b64decode(blob))
            codes = ident.enable_mfa(user, secret, request.form.get("code", ""))
        except IdentityError as exc:
            return security_page(error=str(exc), status=400)
        current_app.extensions["webcheck_auth"].sign_out_everywhere(user.id, reason="mfa_enabled")
        _start_session(user, mfa_ok=True)                  # other sessions end; this one continues
        return render_template("auth/form.html", icon="bi-shield-check", eyebrow="Account security",
                               heading="Two-step sign-in is on", intro="Other sessions of this account were "
                               "signed out.", codes=codes, links=[{"href": url_for("overview.page"),
                                                                    "text": "Continue"}])

    @bp.post("/account/mfa/disable")
    @login_required
    def mfa_disable():
        check_csrf()
        user, ident = current_user(), identity()
        if ident.mfa_required(user):
            return security_page(error=NOTICES["mfa_policy"], status=400)
        if not reauthenticate(user, request.form.get("password", ""), request.form.get("code", "")):
            return security_page(error=NOTICES["code_wrong"], status=400)
        ident.disable_mfa(user)
        current_app.extensions["webcheck_auth"].sign_out_everywhere(user.id, reason="mfa_disabled")   # FR-14
        _start_session(user)
        return redirect(url_for("auth.account_security"))

    @bp.route("/account/password", methods=["GET", "POST"])
    @login_required
    def password_change():
        error = None
        user = current_user()
        if request.method == "POST":
            check_csrf()
            service: AuthService = current_app.extensions["webcheck_auth"]
            new = request.form.get("new_password", "")
            try:
                if not reauthenticate(user, request.form.get("password", "")):
                    raise AuthError("Your current password is not right (or too many attempts: wait 15 minutes).")
                if new != request.form.get("new_password_confirm", ""):
                    raise AuthError("The two new passwords do not match.")
                validate_password(new, user.email)
                with service.db.session() as s:
                    s.execute(update(User).where(User.id == user.id).values(
                        password_hash=hash_password(new), password_changed_at=func.now()))
                mfa_ok = bool(session.get("mfa_ok"))
                service.sign_out_everywhere(user.id, reason="password_change")
                service._audit_now(actor_id=user.id, actor_email=user.email, action="auth.password_change")
                _start_session(user, mfa_ok=mfa_ok)
                return redirect(url_for("auth.account_security", notice="password_changed"))
            except AuthError as exc:
                error = str(exc)
        return render_template("auth/form.html", icon="bi-key", eyebrow="Account security",
                               heading="Change your password", intro="Every other session of this account is "
                               "signed out afterwards.", error=error, action=url_for("auth.password_change"),
                               button="Change password",
                               fields=[{"name": "password", "label": "Current password", "type": "password",
                                        "autocomplete": "current-password", "max": 128},
                                       {"name": "new_password", "label": "New password", "type": "password",
                                        "autocomplete": "new-password", "max": 128},
                                       {"name": "new_password_confirm", "label": "New password again",
                                        "type": "password", "autocomplete": "new-password", "max": 128}]), \
            (400 if error else 200)

    # ---- password recovery -------------------------------------------------------------------------
    @bp.route("/forgot", methods=["GET", "POST"])
    def forgot():
        notice = None
        if request.method == "POST":
            check_csrf()
            identity().request_reset(request.form.get("email", ""), client())
            notice = ("If an account exists for that address and e-mail is set up, a reset link is on its way. "
                      if identity().mail_enabled else
                      "E-mail is not set up here: ask a WebCheck administrator for a reset link. ")
        return render_template("auth/form.html", icon="bi-key", eyebrow="Password", heading="Forgot your password?",
                               intro="Enter your e-mail address.", notice=notice, action=url_for("auth.forgot"),
                               button="Send reset link",
                               fields=[{"name": "email", "label": "E-mail address", "type": "email",
                                        "autocomplete": "username"}],
                               links=[{"href": url_for("auth.login"), "text": "Back to sign in"}])

    @bp.route("/reset/<token>", methods=["GET", "POST"])
    def reset(token):
        ident = identity()
        error, status = None, 200
        if request.method == "POST":
            check_csrf()
            if request.form.get("password", "") != request.form.get("password_confirm", ""):
                error, status = "The two passwords do not match.", 400
            else:
                try:
                    ident.reset_password(token, request.form.get("password", ""), client())
                    session.clear()
                    return redirect(url_for("auth.login", notice="reset_done"))
                except AuthError as exc:
                    error, status = str(exc), exc.status
        elif not ident.reset_valid(token):
            error, status = "This reset link is invalid, used or expired. Ask for a new one.", 404
        resp = render_template("auth/form.html", icon="bi-key", eyebrow="Password", heading="Choose a new password",
                               intro="Every session of the account is signed out afterwards.", error=error,
                               action=url_for("auth.reset", token=token), button="Set password",
                               fields=[{"name": "password", "label": "New password", "type": "password",
                                        "autocomplete": "new-password", "max": 128},
                                       {"name": "password_confirm", "label": "New password again",
                                        "type": "password", "autocomplete": "new-password", "max": 128}])
        return resp, status

    # ---- invitations (SEC-04) ------------------------------------------------------------------------
    @bp.route("/invitations/<token>", methods=["GET", "POST"])
    def invitation(token):
        ident = identity()
        inv = ident.lookup_invitation(token)
        page = {"icon": "bi-people", "eyebrow": "Invitation"}
        if inv is None or inv["state"] != "open":
            state = (inv or {}).get("state", "invalid")
            return render_template("auth/form.html", heading="This invitation cannot be used",
                                   intro=f"It is {state}. Ask the project's manager for a new one.", **page), 404
        user = current_user()
        intro = f"You are invited to \u201c{inv['project_name']}\u201d as {inv['role']} ({inv['email']})."
        if user is not None:
            if user.email.lower() != inv["email"].lower():
                return render_template("auth/form.html", heading="Signed in with another address",
                                       intro=intro + f" You are signed in as {user.email}. Sign out and sign in "
                                       "with the invited address.", **page), 403
            if request.method == "POST":
                check_csrf()
                emailed = ident.invitation_emailed(token)
                pid = ident.accept_invitation(user, token)
                if pid:
                    if emailed:
                        ident.mark_verified(user.id)          # FR-02: the e-mailed link proves the address
                    return redirect(_project_url(pid))
                return render_template("auth/form.html", heading="This invitation cannot be used",
                                       intro="It expired or was withdrawn.", **page), 400
            return render_template("auth/form.html", heading="Join the project", intro=intro,
                                   action=url_for("auth.invitation", token=token), button="Accept", **page)
        if not settings.password_login:
            # FR-13: single sign-on only: no password account is created here; sign in, then accept
            return render_template("auth/form.html", heading="Sign in to accept", intro=intro, **page,
                                   links=[{"href": url_for("auth.oidc_start", next=f"/invitations/{token}"),
                                           "text": f"Sign in with {settings.oidc_label}"}])
        if ident.account_exists(inv["email"]):
            return render_template("auth/form.html", heading="Sign in to accept", intro=intro, **page,
                                   links=[{"href": url_for("auth.login", next=f"/invitations/{token}"),
                                           "text": "Sign in with the invited address"}])
        # no account yet: create it here (works with public registration closed; the token proves the address)
        error, status = None, 200
        if request.method == "POST":
            check_csrf()
            password = request.form.get("password", "")
            if password != request.form.get("password_confirm", ""):
                error, status = "The two passwords do not match.", 400
            else:
                try:
                    emailed = ident.invitation_emailed(token)
                    created = current_app.extensions["webcheck_auth"].register(inv["email"], password, client())
                    _start_session(created)
                    pid = ident.accept_invitation(created, token)
                    if pid and emailed:
                        ident.mark_verified(created.id)       # FR-02: only an e-mailed link proves the address
                    return redirect(_project_url(pid))
                except AuthError as exc:
                    error, status = str(exc), exc.status
        return render_template("auth/form.html", heading="Create your account", intro=intro, error=error,
                               action=url_for("auth.invitation", token=token), button="Create account and join",
                               fields=[{"name": "email", "label": "E-mail address", "value": inv["email"],
                                        "readonly": True, "autocomplete": "username"},
                                       {"name": "password", "label": "Password", "type": "password",
                                        "autocomplete": "new-password", "max": 128},
                                       {"name": "password_confirm", "label": "Password again", "type": "password",
                                        "autocomplete": "new-password", "max": 128}], **page), status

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
