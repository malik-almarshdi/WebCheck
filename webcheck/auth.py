"""Accounts, sign-in and request authorisation (M1.3).

Security decisions:

* Passwords: Werkzeug's scrypt hash (salted, memory-hard); never logged or
  stored in clear. Policy: 10–128 characters, not the e-mail address, not one
  of the most common passwords.
* Sessions: Flask's signed, HttpOnly, SameSite=Lax cookie (Secure in
  production). Sign-in clears the old session first (no session fixation).
  The cookie carries ``users.session_version``; bumping it signs out every
  session of that user.
* Guessing: an account is locked for LOCK_MINUTES after MAX_FAILED wrong
  passwords (stored in the database, so it holds across processes), and each
  client IP may try at most LOGIN_ATTEMPTS_PER_10_MIN times.
* No user enumeration: unknown e-mail and wrong password give the same
  message, and an unknown e-mail still costs one hash verification.
* CSRF: every HTML form carries a per-session token (checked here), on top of
  the app's Origin check and SameSite cookies. JSON endpoints rely on the
  Origin check plus the JSON content type, as in v1.1.
"""
from __future__ import annotations

import hmac
import logging
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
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
LOCK_MINUTES = 15
LOGIN_ATTEMPTS_PER_10_MIN = 30
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})+$")
COMMON_PASSWORDS = frozenset({
    "password", "password1", "password12", "password123", "1234567890", "12345678910", "qwertyuiop",
    "qwerty1234", "1q2w3e4r5t", "iloveyou12", "letmein123", "welcome123", "admin12345", "abc1234567",
    "passw0rd12", "changeme12", "0987654321", "1111111111", "aaaaaaaaaa", "password!1",
})
_DUMMY_HASH = generate_password_hash("not-a-real-password-" + secrets.token_hex(8))
GENERIC_LOGIN_ERROR = "Incorrect e-mail address or password."


class AuthError(ValueError):
    pass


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


class _AttemptLimiter:
    """Sliding-window limit on sign-in attempts per client (in memory, per process)."""

    def __init__(self, limit: int, window: float = 600):
        self.limit, self.window = limit, window
        self._hits: "defaultdict[str, deque]" = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:                     # bound memory
                for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                    del self._hits[k]
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


class AuthService:
    def __init__(self, db):
        self.db = db
        self.limiter = _AttemptLimiter(LOGIN_ATTEMPTS_PER_10_MIN)

    def register(self, email: str, password: str) -> User:
        email = validate_email(email)
        validate_password(password, email)
        user = User(email=email, password_hash=generate_password_hash(password))
        try:
            with self.db.session() as s:
                s.add(user)
        except IntegrityError:
            raise AuthError("An account with this e-mail address already exists.") from None
        log.info("account created", extra={"event": "user_registered", "user_id": str(user.id)})
        return user

    def authenticate(self, email: str, password: str, client: str) -> User:
        if not self.limiter.hit(client):
            log.warning("sign-in rate limited", extra={"event": "login_rate_limited", "client": client})
            raise AuthError("Too many sign-in attempts. Please wait a few minutes and try again.")
        email = normalise_email(email)
        with self.db.session() as s:
            user = s.scalar(select(User).where(func.lower(User.email) == email.lower()))
        if user is None:
            check_password_hash(_DUMMY_HASH, password or "")           # same cost as a real check
            log.info("sign-in failed", extra={"event": "login_failed", "reason": "unknown", "client": client})
            raise AuthError(GENERIC_LOGIN_ERROR)
        if user.locked_until and user.locked_until > _now():
            log.warning("sign-in to locked account", extra={"event": "login_locked", "user_id": str(user.id)})
            raise AuthError(f"This account is temporarily locked after too many failed sign-ins. "
                            f"Try again in {LOCK_MINUTES} minutes.")
        if not check_password_hash(user.password_hash, password or "") or not user.is_active:
            self._record_failure(user.id, client)          # committed before the error is raised
            raise AuthError(GENERIC_LOGIN_ERROR)
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user.id).values(
                failed_logins=0, locked_until=None, last_login_at=_now()))
        log.info("signed in", extra={"event": "login", "user_id": str(user.id), "client": client})
        return user

    def _record_failure(self, user_id, client: str) -> None:
        """Count a wrong password atomically (safe under concurrent attempts) and lock at MAX_FAILED."""
        with self.db.session() as s:
            failed = s.scalar(update(User).where(User.id == user_id)
                              .values(failed_logins=User.failed_logins + 1).returning(User.failed_logins))
            if failed is not None and failed >= MAX_FAILED:
                s.execute(update(User).where(User.id == user_id).values(
                    failed_logins=0, locked_until=_now() + timedelta(minutes=LOCK_MINUTES)))
                log.warning("account locked", extra={"event": "account_locked", "user_id": str(user_id)})
        log.info("sign-in failed", extra={"event": "login_failed", "reason": "password",
                                          "user_id": str(user_id), "client": client})

    def load(self, user_id: str, version: int) -> User | None:
        try:
            uid = uuid.UUID(str(user_id))
        except ValueError:
            return None
        with self.db.session() as s:
            user = s.get(User, uid)
        if user is None or not user.is_active or user.session_version != version:
            return None
        return user

    def sign_out_everywhere(self, user_id) -> None:
        with self.db.session() as s:
            s.execute(update(User).where(User.id == user_id).values(session_version=User.session_version + 1))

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
    """Only same-site relative paths (no //host, no scheme) are followed after sign-in."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("overview.page")


def _start_session(user: User) -> None:
    old_sid = session.get("sid")
    session.clear()                                  # new session: prevents session fixation
    session["uid"] = str(user.id)
    session["auth_v"] = user.session_version
    session["sid"] = uuid.uuid4().hex
    session.permanent = True
    service: AuthService = current_app.extensions["webcheck_auth"]
    if old_sid:
        service.claim_session_scans(old_sid, user.id)


def create_blueprint(settings) -> Blueprint:
    bp = Blueprint("auth", __name__)

    def client() -> str:
        return request.remote_addr or "unknown"

    @bp.before_app_request
    def load_user():
        g.user = None
        uid = session.get("uid")
        if uid:
            user = current_app.extensions["webcheck_auth"].load(uid, session.get("auth_v"))
            if user is None:
                session.clear()                      # deleted, deactivated or signed out everywhere
            else:
                g.user = user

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
        error, email = None, ""
        if request.method == "POST":
            check_csrf()
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            if password != request.form.get("password_confirm", ""):
                error = "The two passwords do not match."
            else:
                try:
                    user = current_app.extensions["webcheck_auth"].register(email, password)
                    _start_session(user)
                    return redirect(url_for("overview.page"))
                except AuthError as exc:
                    error = str(exc)
        return render_template("auth/register.html", error=error, email=email,
                               min_password=MIN_PASSWORD), (400 if error else 200)

    @bp.route("/login", methods=["GET", "POST"])
    def login():
        if current_user():
            return redirect(_safe_next(request.args.get("next")))
        error, email = None, ""
        if request.method == "POST":
            check_csrf()
            email = request.form.get("email", "")
            try:
                user = current_app.extensions["webcheck_auth"].authenticate(
                    email, request.form.get("password", ""), client())
                _start_session(user)
                return redirect(_safe_next(request.form.get("next") or request.args.get("next")))
            except AuthError as exc:
                error = str(exc)
        return render_template("auth/login.html", error=error, email=email,
                               next=request.args.get("next", "")), (401 if error else 200)

    @bp.post("/logout")
    def logout():
        check_csrf()
        user = current_user()
        if user is not None and request.form.get("everywhere") == "1":
            current_app.extensions["webcheck_auth"].sign_out_everywhere(user.id)
        session.clear()
        if user is not None:
            log.info("signed out", extra={"event": "logout", "user_id": str(user.id)})
        return redirect(url_for("auth.login"))

    return bp
