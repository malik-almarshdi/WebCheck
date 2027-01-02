"""Command line: ``python -m webcheck migrate`` applies database migrations.

Commands:
    migrate [revision]   upgrade to ``revision`` (default: head)
    current              print the database's current revision
    create-user EMAIL    create an account (for closed registration). The password is
                         read from WEBCHECK_NEW_USER_PASSWORD or asked for without echo;
                         it is never taken from the command line (shell history).
    grant-admin EMAIL    make an account a platform administrator (approves internal
                         targets, sees the full audit log). Audited.
    revoke-admin EMAIL   remove platform administrator rights. Audited.
    worker [--threads N] run scan workers (default 3 threads) until SIGTERM: the separate
                         service that works the durable scan queue (docs/WORKER_ARCHITECTURE.md).
    grant-worker-role ROLE  (owner's URL) the scan workers' role: least-privilege grants, and listed as
                         a system role that row-level security lets see every project's rows.
    grant-app-role ROLE  (run with the owner/migration role's URL) give the application's
                         database role what it needs, with only INSERT and SELECT on
                         audit_events. migrate re-applies it when WEBCHECK_APP_DB_ROLE is set.
    verify-db            (read-only) check the schema revision, row-level security, policies,
                         append-only triggers, definer functions and roles; run after every
                         restore (docs/OPERATIONS.md). Also checks WEBCHECK_APP_DB_ROLE and
                         WEBCHECK_WORKER_DB_ROLE when set. Exit status 1 if anything failed.
    deactivate-user EMAIL  stop an account from signing in and end all its sessions now. Audited.
    audit-export --state FILE --out FILE [--settle-seconds 60] [--gap-hours 24] [--limit N]   (owner's URL) the audit
                         events not exported yet as JSON Lines with a SHA-256 chain, for a SIEM or an archive;
                         --verify FILE checks an export's chain (docs/ADMIN_GUIDE.md, "Audit trail").
    activate-user EMAIL    allow a deactivated account to sign in again. Audited.
    vault-keygen [--dev] [DIR]  create a credential-vault key pair in DIR (default WEBCHECK_VAULT_KEY_DIR):
                         <id>.key (private, 0600: scan workers only) and <id>.pub (web app and workers).
                         --dev marks it as a development key, which production refuses. Needs no database.
    vault-rekey          (owner's URL, on a host with the private keys) re-seal every credential to the
                         current vault key; afterwards the old private key can be destroyed.
    unlock-signin EMAIL    clear an address's sign-in lockout (failures and attempts in flight) at once.
                         Needs WEBCHECK_SECRET_KEY (the web app's: the stored keys are HMACs with it).
                         Prints the count before and after. Audited.
    browser-manifest write|verify PATH [--browsers-path DIR]  (SEC-06) record, or check, the Playwright version
                         and the SHA-256 of every file of the Chromium builds it launches. verify exits 1 on any
                         difference. Workers with WEBCHECK_BROWSER_MANIFEST=PATH refuse browser runs that do not
                         match. Needs no database.
    browser-manifest compare A B   two manifests recorded by independent builds must be identical (docs/IMAGE_BUILD.md)
    browser-manifest check-expected PATH [--lock FILE]   the manifest records the Playwright pinned in
                         requirements-worker-lock.txt and the Chromium revisions that Playwright expects

The database URL comes from WEBCHECK_DATABASE_URL and is never printed.
"""
from __future__ import annotations

import os
import sys


def main(argv: list[str]) -> int:
    from config import ConfigError, apply_secret_files
    try:
        filled = apply_secret_files(os.environ)    # WEBCHECK_*_FILE secrets for every command
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    for base in filled:                            # applied once: load_settings() (worker, vault-rekey) applies the
        os.environ.pop(base + "_FILE", None)       # files again and would refuse "both X and X_FILE are set"
    if argv and argv[0] == "vault-keygen":
        return _vault_keygen(argv[1:])
    if argv and argv[0] == "browser-manifest":
        from webcheck.browser.pin import cli as browser_manifest
        return browser_manifest(argv[1:])
    if argv[:2] == ["audit-export", "--verify"]:      # checks a file: needs no database
        from webcheck.audit_export import cli as audit_export
        return audit_export(None, argv[1:])
    url = os.environ.get("WEBCHECK_DATABASE_URL")
    if not url:
        print("Set WEBCHECK_DATABASE_URL first.", file=sys.stderr)
        return 2
    cmd = argv[0] if argv else "migrate"
    from alembic import command

    from webcheck.db import alembic_config
    cfg = alembic_config(url)
    if cmd == "migrate":
        command.upgrade(cfg, argv[1] if len(argv) > 1 else "head")
        if os.environ.get("WEBCHECK_APP_DB_ROLE") and _grant_app_role(url, [os.environ["WEBCHECK_APP_DB_ROLE"]]):
            return 2
        if os.environ.get("WEBCHECK_WORKER_DB_ROLE"):
            return _grant_app_role(url, [os.environ["WEBCHECK_WORKER_DB_ROLE"]], worker=True)
        return 0
    if cmd == "worker":
        threads = 3
        if len(argv) >= 3 and argv[1] == "--threads":
            try:
                threads = max(1, min(32, int(argv[2])))
            except ValueError:
                print("Usage: python -m webcheck worker [--threads N]", file=sys.stderr)
                return 2
        from webcheck.worker import main as worker_main
        return worker_main(threads)
    if cmd == "grant-app-role":
        return _grant_app_role(url, argv[1:])
    if cmd == "grant-worker-role":
        return _grant_app_role(url, argv[1:], worker=True)
    if cmd == "verify-db":
        from webcheck.db_verify import main as verify_main
        return verify_main(url, os.environ.get("WEBCHECK_APP_DB_ROLE"), os.environ.get("WEBCHECK_WORKER_DB_ROLE"),
                           print_fingerprints="--print-fingerprints" in argv[1:])
    if cmd == "current":
        command.current(cfg)
        return 0
    if cmd == "create-user":
        return _create_user(url, argv[1:])
    if cmd == "audit-export":
        from webcheck.audit_export import cli as audit_export
        from webcheck.db import Database
        return audit_export(Database(url, pool_size=1), argv[1:])
    if cmd in ("grant-admin", "revoke-admin"):
        return _set_admin(url, argv[1:], cmd == "grant-admin")
    if cmd in ("deactivate-user", "activate-user"):
        return _set_active(url, argv[1:], cmd == "activate-user")
    if cmd == "unlock-signin":
        return _unlock_signin(url, argv[1:])
    if cmd == "vault-rekey":
        return _vault_rekey(url)
    print(__doc__, file=sys.stderr)
    return 2


def _create_user(url: str, args: list[str]) -> int:
    import getpass

    from webcheck.auth import AuthError, AuthService
    from webcheck.db import Database
    if len(args) != 1:
        print("Usage: python -m webcheck create-user EMAIL", file=sys.stderr)
        return 2
    password = os.environ.get("WEBCHECK_NEW_USER_PASSWORD")
    if password is None:
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            print("The two passwords do not match.", file=sys.stderr)
            return 2
    db = Database(url, pool_size=1)
    try:
        from webcheck.audit import AuditLog
        service = AuthService(db, audit=AuditLog(db))
        service.registrations.limit = 10**9            # an operator at the console is not rate limited
        user = service.register(args[0], password, client="cli")
    except AuthError as exc:
        print(f"Not created: {exc}", file=sys.stderr)
        return 2
    finally:
        db.dispose()
    print(f"Created account {user.email}.")
    return 0


def _set_admin(url: str, args: list[str], value: bool) -> int:
    from sqlalchemy import func, select

    from webcheck.audit import AuditLog
    from webcheck.db import Database
    from webcheck.models import User
    if len(args) != 1:
        print("Usage: python -m webcheck grant-admin|revoke-admin EMAIL", file=sys.stderr)
        return 2
    db = Database(url, pool_size=1)
    try:
        with db.session() as s:
            user = s.scalar(select(User).where(func.lower(User.email) == args[0].strip().lower()))
            if user is None:
                print("No account with this e-mail address.", file=sys.stderr)
                return 2
            user.is_platform_admin = value
            AuditLog(db).record(s, action="admin.grant" if value else "admin.revoke", target_type="user",
                                target_id=user.id, client="cli", details={"email": user.email})
    finally:
        db.dispose()
    print(f"{args[0].strip()} is {'now' if value else 'no longer'} a platform administrator.")
    return 0


def _grant_app_role(url: str, args: list[str], worker: bool = False) -> int:
    from webcheck.db import Database
    from webcheck.db_roles import apply_app_role_grants, apply_worker_role_grants
    if len(args) != 1:
        print(f"Usage: python -m webcheck {'grant-worker-role' if worker else 'grant-app-role'} ROLE", file=sys.stderr)
        return 2
    db = Database(url, pool_size=1)
    try:
        (apply_worker_role_grants if worker else apply_app_role_grants)(db.engine, args[0])
        # Final verification (Low): check the result against the complete policy, so a grant step that
        # could not take effect (e.g. the migration role owns neither the database nor schema public, and
        # PostgreSQL only warns) is reported here instead of as a start-up refusal later.
        from webcheck.db_policy import privilege_problems
        with db.engine.connect() as c:
            problems = privilege_problems(c, "worker" if worker else "app", args[0])
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    finally:
        db.dispose()
    if problems:
        print(f"Grants applied, but role {args[0]} still breaks the privilege policy, so WebCheck will refuse "
              "to start with it in production:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        print("Fix these as the database or schema owner (for example: REVOKE CREATE ON SCHEMA public FROM "
              "PUBLIC; REVOKE TEMPORARY ON DATABASE <db> FROM PUBLIC), then run this again.", file=sys.stderr)
        return 1
    print(f"Granted {'scan-worker' if worker else 'application'} access to role {args[0]} "
          "(audit_events: INSERT and SELECT only); it meets the privilege policy.")
    return 0


def _set_active(url: str, args: list[str], value: bool) -> int:
    from sqlalchemy import func, select

    from webcheck.audit import AuditLog
    from webcheck.auth import AuthService
    from webcheck.db import Database
    from webcheck.models import User
    if len(args) != 1:
        print("Usage: python -m webcheck deactivate-user|activate-user EMAIL", file=sys.stderr)
        return 2
    db = Database(url, pool_size=1)
    try:
        with db.session() as s:
            uid = s.scalar(select(User.id).where(func.lower(User.email) == args[0].strip().lower()))
        if uid is None:
            print("No account with this e-mail address.", file=sys.stderr)
            return 2
        revoked = AuthService(db, audit=AuditLog(db)).set_active(uid, value, client="cli")
    finally:
        db.dispose()
    print(f"{args[0].strip()} is {'active' if value else 'deactivated'}"
          + ("" if value else f"; {revoked} session(s) ended") + ".")
    return 0


def _vault_keygen(args: list[str]) -> int:
    from webcheck import vault
    dev = "--dev" in args
    rest = [a for a in args if a != "--dev"]
    key_dir = rest[0] if rest else os.environ.get("WEBCHECK_VAULT_KEY_DIR")
    if not key_dir or len(rest) > 1:
        print("Usage: python -m webcheck vault-keygen [--dev] [DIR]  (or set WEBCHECK_VAULT_KEY_DIR)", file=sys.stderr)
        return 2
    try:
        kid = vault.generate_key(key_dir, dev=dev)
    except vault.VaultError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Created vault key {kid}{' (development only)' if dev else ''}: {kid}.key is private (scan workers "
          f"only, mode 600), {kid}.pub goes to the web app. It is now the newest, so the current key.")
    return 0


def _vault_rekey(url: str) -> int:
    from config import load_settings
    from webcheck import vault
    from webcheck.credentials import rekey
    from webcheck.db import Database
    settings = load_settings()
    try:
        keys = vault.load_keys(settings.vault_key_dir, private=True, production=settings.is_production,
                               current=settings.vault_current_key)
    except vault.VaultUnavailable as exc:
        print(str(exc), file=sys.stderr)
        return 2
    db = Database(url, pool_size=1)
    try:
        out = rekey(db, keys)
    finally:
        db.dispose()
    print(f"Re-sealed {out['resealed']} credential(s) to vault key {out['current_key']}"
          + (f"; {out['without_private_key']} could not be opened (their private key is not here)."
             if out["without_private_key"] else "."))
    return 0 if not out["without_private_key"] else 1


def _unlock_signin(url: str, args: list[str]) -> int:
    from sqlalchemy import func, select

    from webcheck import auth
    from webcheck.audit import AuditLog
    from webcheck.db import Database
    from webcheck.models import User
    from webcheck.ratelimit import FailureLock
    if len(args) != 1:
        print("Usage: python -m webcheck unlock-signin EMAIL", file=sys.stderr)
        return 2
    secret = os.environ.get("WEBCHECK_SECRET_KEY", "")
    if not secret:
        print("Set WEBCHECK_SECRET_KEY to the web app's secret key first (the lockout's keys are HMACs "
              "with it; with another key nothing would match).", file=sys.stderr)
        return 2
    email = auth.normalise_email(args[0])
    db = Database(url, pool_size=1)
    try:
        lock = FailureLock(db, secret, "login-lock", auth.MAX_FAILED, auth.LOCK_MINUTES * 60)
        with db.session() as s:
            uid = s.scalar(select(User.id).where(func.lower(User.email) == email.lower()))
        audit = AuditLog(db)

        def record(s, before, after):                  # same transaction as the reset (review P1A-02)
            audit.record(s, action="auth.unlock", target_type="user" if uid else None,
                         target_id=str(uid) if uid else None, client="cli",
                         details={"before": before, "after": after, "account_exists": uid is not None})
        result = lock.reset(email, record=record)
    finally:
        db.dispose()
    if result is None:
        print("Another sign-in held this address for more than 2 s; nothing was changed. Run it again.",
              file=sys.stderr)
        return 1
    before, after, _ = result
    print(f"{email}: {before - after} recorded failed sign-in(s) cleared"
          + (f"; {after} sign-in(s) still in progress count until they finish (seconds) or the window "
             f"passes." if after else "."))
    if before == 0:
        print("Nothing was recorded for this address under this secret key. If the user is still refused, "
              "check that WEBCHECK_SECRET_KEY is the web app's.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
