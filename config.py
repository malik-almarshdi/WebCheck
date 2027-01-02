"""Validated application settings.

All configuration comes from environment variables and is checked once, at
start-up. In production an unsafe or incomplete configuration stops the app
with a clear message instead of starting in an insecure state.

``WEBCHECK_ENV`` selects the profile:

* ``development`` (default) – same behaviour as v1.0: a random secret key is
  generated if none is set (with a warning), cookies are not marked Secure.
* ``testing`` – like development; used by the test-suite.
* ``production`` – requires ``WEBCHECK_SECRET_KEY`` (32+ characters), refuses
  ``FLASK_DEBUG=1`` and the test-only ``WEBCHECK_DEV_ALLOW_HOSTS``, marks
  cookies Secure, sends HSTS and logs as JSON by default.
"""
from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field

ENVIRONMENTS = ("development", "testing", "production")
LOG_FORMATS = ("text", "json")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
MIN_SECRET_LENGTH = 32
MAX_PROXY_HOPS = 5


class ConfigError(ValueError):
    """Raised when the environment does not form a valid configuration."""


@dataclass(frozen=True)
class Settings:
    env: str = "development"
    secret_key: str = field(default="", repr=False)       # never printed
    secret_key_generated: bool = False
    secure_cookies: bool = False
    trust_proxy_hops: int = 0
    trust_proxy_proto_hops: int = 0      # X-Forwarded-Proto values to trust (default: trust_proxy_hops)
    trust_proxy_host_hops: int = 0       # X-Forwarded-Host values to trust (default: trust_proxy_hops)
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 5000
    log_level: str = "INFO"
    log_format: str = "text"
    dev_allow_hosts: tuple = ()
    database_url: str | None = field(default=None, repr=False)   # contains a password: never printed
    registration_open: bool = True     # WEBCHECK_REGISTRATION=open|closed; closed by default in production
    require_login: bool = False        # WEBCHECK_REQUIRE_LOGIN; on by default in production with a database
    embedded_workers: int = 3          # WEBCHECK_EMBEDDED_WORKERS: scan worker threads inside each web process
    max_active_scans: int = 13         # WEBCHECK_MAX_ACTIVE_SCANS: queued + running scans, server-wide
    worker_database_url: str | None = field(default=None, repr=False)   # embedded workers' role (RLS system)
    vault_key_dir: str | None = None   # WEBCHECK_VAULT_KEY_DIR: credential vault key files (Phase 4)
    vault_current_key: str | None = None   # WEBCHECK_VAULT_CURRENT_KEY (default: the newest key id)
    # WEBCHECK_BROWSER_TESTING: off | local (synthetic fixtures; never production) | authorized (real websites,
    # each with an approved authorisation from its owner, checked when every run starts: browser_authorizations)
    browser_testing: str = "off"
    org_name: str | None = None        # WEBCHECK_ORG_NAME: "Prepared for …" on reports (branding is configurable)
    # WEBCHECK_BRAND_SUFFIX ("by …") and WEBCHECK_BRAND_TAGLINE: shown beside the WebCheck name in the app and the
    # reports, off by default. A company name here is a presentation setting, not a statement of adoption.
    brand_suffix: str | None = None
    brand_tagline: str | None = None
    # ---- production readiness: monitoring, e-mail, identity --------------------------------------------
    monitoring_token: str | None = field(default=None, repr=False)   # WEBCHECK_MONITORING_TOKEN (SEC-12)
    public_url: str | None = None          # WEBCHECK_PUBLIC_URL: the https:// address used in e-mailed links
    mail_backend: str = "none"             # none | smtp | file (file: development only)
    mail_from: str | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = field(default=None, repr=False)
    smtp_tls: str = "starttls"             # starttls | tls | none (none refused in production)
    mail_dir: str | None = None            # file backend: one .eml per message
    require_mfa: str = "off"               # off | admins | all (production default: admins)
    password_login: bool = True            # WEBCHECK_PASSWORD_LOGIN=0 when single sign-on is mandatory
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = field(default=None, repr=False)
    oidc_allowed_domains: tuple = ()
    oidc_auto_create: bool = False
    oidc_label: str = "Single sign-on"
    extra_ca_file: str | None = None   # WEBCHECK_EXTRA_CA_FILE: one more CA trusted when scanning (never "verify off")
    tls_cert: str | None = None        # WEBCHECK_TLS_CERT / WEBCHECK_TLS_KEY: the development server serves HTTPS
    tls_key: str | None = field(default=None, repr=False)
    warnings: tuple = field(default_factory=tuple)   # non-fatal findings, logged at start-up

    @property
    def is_production(self) -> bool:
        return self.env == "production"


def _db_needs_tls(url: str) -> bool:
    from urllib.parse import parse_qs, urlsplit
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    local = host in ("", "localhost", "127.0.0.1", "::1") or host.startswith("/")
    return not local and "sslmode" not in parse_qs(parts.query)


def _flag(environ, name: str, default: bool = False) -> bool:
    raw = environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be 1/0 or true/false, not {raw!r}.")


def _int(environ, name: str, default: int, lo: int, hi: int) -> int:
    raw = environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, not {raw!r}.") from None
    if not lo <= value <= hi:
        raise ConfigError(f"{name} must be between {lo} and {hi}, not {value}.")
    return value


def _proxy_hops(environ) -> int:
    """WEBCHECK_TRUST_PROXY: number of trusted reverse proxies in front of the app.

    ``1``/``true`` keeps the v1.0 meaning (exactly one proxy); ``0``/unset means
    none; ``2``–``5`` for chains such as load balancer + nginx.
    """
    raw = (environ.get("WEBCHECK_TRUST_PROXY") or "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return 0
    if raw in ("true", "yes", "on"):
        return 1
    try:
        hops = int(raw)
    except ValueError:
        raise ConfigError(f"WEBCHECK_TRUST_PROXY must be 0–{MAX_PROXY_HOPS} or true/false, not {raw!r}.") from None
    if not 0 <= hops <= MAX_PROXY_HOPS:
        raise ConfigError(f"WEBCHECK_TRUST_PROXY must be between 0 and {MAX_PROXY_HOPS}, not {hops}.")
    return hops


def _proxy_part_hops(environ, name: str, hops: int) -> int:
    """WEBCHECK_TRUST_PROXY_PROTO / _HOST: how many X-Forwarded-Proto / X-Forwarded-Host values to trust, when
    the proxies do not all add one (docs/CONFIGURATION.md). Google Cloud's external HTTPS load balancer appends
    two X-Forwarded-For entries (the client, then itself) but sends one X-Forwarded-Proto, and passes a client's
    own X-Forwarded-Host through: there, WEBCHECK_TRUST_PROXY=2, _PROTO=1, _HOST=0. Unset: the same as
    WEBCHECK_TRUST_PROXY (unchanged behaviour)."""
    raw = (environ.get(name) or "").strip()
    if raw == "":
        return hops
    if not hops:
        raise ConfigError(f"{name} is set but WEBCHECK_TRUST_PROXY is 0: set the number of trusted proxies first.")
    if not re.fullmatch(r"[0-9]+", raw) or not 0 <= int(raw) <= hops:   # ASCII only: '²'.isdigit() (GR-16)
        raise ConfigError(f"{name} must be a whole number from 0 to WEBCHECK_TRUST_PROXY ({hops}), not {raw!r}.")
    return int(raw)


FILE_SUFFIX = "_FILE"
# settings whose own name ends in _FILE: they hold a path, not a secret to read (review FR-19)
PATH_SETTINGS = frozenset({"WEBCHECK_EXTRA_CA_FILE"})
MAX_SECRET_FILE_BYTES = 64 * 1024


def apply_secret_files(environ) -> list[str]:
    """Production secret management: ``WEBCHECK_X_FILE=/run/secrets/x`` sets ``WEBCHECK_X`` from that file
    (Docker/Kubernetes secrets, systemd credentials), so secrets need not be in the environment or in a
    compose file. Setting both is refused (ambiguous); the file must be readable, at most 64 KiB, and one
    trailing newline is removed. Applied to ``environ`` in place, so modules that read the environment
    directly see the value too. Returns the names that were filled in (never their values)."""
    filled = []
    for key in sorted(k for k in list(environ) if k.startswith("WEBCHECK_") and k.endswith(FILE_SUFFIX)
                      and k not in PATH_SETTINGS):
        base = key[: -len(FILE_SUFFIX)]
        path = (environ.get(key) or "").strip()
        if not path:
            continue
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_SECRET_FILE_BYTES + 1)
        except OSError as exc:
            raise ConfigError(f"{key}: cannot read {path} ({exc.strerror or exc}).") from None
        if len(data) > MAX_SECRET_FILE_BYTES:
            raise ConfigError(f"{key}: {path} is larger than {MAX_SECRET_FILE_BYTES} bytes.")
        try:
            value = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError(f"{key}: {path} is not UTF-8 text.") from None
        value = value[:-1] if value.endswith("\n") else value
        value = value[:-1] if value.endswith("\r") else value
        if not value:
            raise ConfigError(f"{key}: {path} is empty.")
        if environ.get(base):
            if environ[base] == value:                 # applied before in this process: settings load again
                continue
            raise ConfigError(f"Both {base} and {key} are set; set only one.")
        environ[base] = value
        filled.append(base)
    return filled


def load_settings(environ=None) -> Settings:
    """Build and validate Settings from ``environ`` (default: os.environ)."""
    environ = os.environ if environ is None else environ
    apply_secret_files(environ)
    warnings: list[str] = []

    env = (environ.get("WEBCHECK_ENV") or "development").strip().lower()
    if env not in ENVIRONMENTS:
        raise ConfigError(f"WEBCHECK_ENV must be one of {', '.join(ENVIRONMENTS)}, not {env!r}.")
    production = env == "production"

    secret = environ.get("WEBCHECK_SECRET_KEY") or ""
    generated = False
    if secret:
        if len(secret) < MIN_SECRET_LENGTH:
            msg = f"WEBCHECK_SECRET_KEY is shorter than {MIN_SECRET_LENGTH} characters."
            if production:
                raise ConfigError(msg + " Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\"")
            warnings.append(msg)
    else:
        if production:
            raise ConfigError("WEBCHECK_SECRET_KEY is required in production (32+ random characters). "
                              "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\"")
        secret = secrets.token_hex(32)
        generated = True
        warnings.append("WEBCHECK_SECRET_KEY is not set: using a random key, so sessions end when the app restarts.")

    debug = _flag(environ, "FLASK_DEBUG")
    if debug and production:
        raise ConfigError("FLASK_DEBUG=1 is not allowed in production (it enables the interactive debugger).")

    dev_hosts = tuple(h.strip().lower() for h in (environ.get("WEBCHECK_DEV_ALLOW_HOSTS") or "").split(",") if h.strip())
    if dev_hosts and production:
        raise ConfigError("WEBCHECK_DEV_ALLOW_HOSTS is a testing switch that bypasses SSRF protection and is not "
                          "allowed in production.")
    if dev_hosts:
        warnings.append(f"WEBCHECK_DEV_ALLOW_HOSTS is set ({', '.join(dev_hosts)}): SSRF protection is bypassed "
                        "for these hosts (loopback addresses only). Use only for local testing.")

    secure_cookies = _flag(environ, "WEBCHECK_SECURE_COOKIES", default=production)
    if production and not secure_cookies:
        raise ConfigError("WEBCHECK_SECURE_COOKIES=0 is not allowed in production: session cookies would be sent "
                          "over plain HTTP. Serve WebCheck over HTTPS (for example behind a TLS-terminating proxy "
                          "with WEBCHECK_TRUST_PROXY=1), or use WEBCHECK_ENV=development for local testing.")

    # validated here so a bad value fails at start-up; jobs.py reads the same variable
    max_queued = _int(environ, "WEBCHECK_MAX_QUEUED_SCANS", 10, 1, 100)
    # P1 durable queue: the server-wide cap on queued + running scans (all processes together), and how
    # many worker threads each web process runs. Production runs workers as their own service
    # (python -m webcheck worker), so it defaults to none in the web processes.
    max_active_scans = _int(environ, "WEBCHECK_MAX_ACTIVE_SCANS", 3 + max_queued, 1, 1000)
    embedded_workers = _int(environ, "WEBCHECK_EMBEDDED_WORKERS", 0 if production else 3, 0, 32)

    log_format = (environ.get("WEBCHECK_LOG_FORMAT") or ("json" if production else "text")).strip().lower()
    if log_format not in LOG_FORMATS:
        raise ConfigError(f"WEBCHECK_LOG_FORMAT must be one of {', '.join(LOG_FORMATS)}, not {log_format!r}.")
    log_level = (environ.get("WEBCHECK_LOG_LEVEL") or "INFO").strip().upper()
    if log_level not in LOG_LEVELS:
        raise ConfigError(f"WEBCHECK_LOG_LEVEL must be one of {', '.join(LOG_LEVELS)}, not {log_level!r}.")

    database_url = (environ.get("WEBCHECK_DATABASE_URL") or "").strip() or None
    if database_url:
        from webcheck.db import normalise_url        # only needed when persistence is on
        try:
            normalise_url(database_url)
        except Exception:
            raise ConfigError("WEBCHECK_DATABASE_URL must be a PostgreSQL URL "
                              "(postgresql://user:password@host:5432/dbname).") from None

    registration = (environ.get("WEBCHECK_REGISTRATION") or ("closed" if production else "open")).strip().lower()
    if registration not in ("open", "closed"):
        raise ConfigError(f"WEBCHECK_REGISTRATION must be 'open' or 'closed', not {registration!r}.")
    # P0 (F-12): an internal platform needs sign-in for everything; production with accounts requires it
    require_login = _flag(environ, "WEBCHECK_REQUIRE_LOGIN", default=bool(production and database_url))
    if require_login and not database_url:
        raise ConfigError("WEBCHECK_REQUIRE_LOGIN=1 needs accounts, which need WEBCHECK_DATABASE_URL.")
    if production and database_url:                   # valid but worth a second look in production
        if registration == "open":
            warnings.append("WEBCHECK_REGISTRATION=open in production: anyone who can reach WebCheck can "
                            "create an account. Create accounts with 'python -m webcheck create-user' instead.")
        if not require_login:
            warnings.append("WEBCHECK_REQUIRE_LOGIN=0: visitors who are not signed in can use the scanner. "
                            "Remove it (sign-in is required by default in production) for an internal deployment.")
        if embedded_workers == 0:
            warnings.append("No scan workers run in this web process (WEBCHECK_EMBEDDED_WORKERS=0): run "
                            "'python -m webcheck worker' as a separate service, or scans stay queued.")
        if _db_needs_tls(database_url):
            warnings.append("The database is not on this machine and WEBCHECK_DATABASE_URL has no sslmode: "
                            "add ?sslmode=require (or verify-full) so the connection is encrypted.")

    vault_key_dir = (environ.get("WEBCHECK_VAULT_KEY_DIR") or "").strip() or None
    if vault_key_dir and production:
        here = os.path.dirname(os.path.abspath(__file__))
        if os.path.abspath(vault_key_dir).startswith(here + os.sep):
            raise ConfigError("WEBCHECK_VAULT_KEY_DIR must not be inside the application's directory in production "
                              "(keys would travel with the code).")
    browser_testing = (environ.get("WEBCHECK_BROWSER_TESTING") or "off").strip().lower()
    if browser_testing not in ("off", "local", "authorized"):
        raise ConfigError("WEBCHECK_BROWSER_TESTING must be 'off', 'local' (local synthetic fixtures, development) "
                          "or 'authorized' (real websites, each only with an approved authorisation from its "
                          "owner: docs/SECURITY.md, browser testing authorisation).")
    if production and (environ.get("WEBCHECK_BROWSER_ALLOW_HOST_ROOT") or "").strip() == "1":
        # FR-06 with real websites (authorized mode): a sandbox escape must never land on the host's real root
        raise ConfigError("WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1 is refused in production: run browser workers as a "
                          "non-root user or as root inside a user namespace (Docker userns-remap, rootless Docker, "
                          "Kubernetes user namespaces; docs/DEPLOYMENT.md, browser worker).")
    if browser_testing == "local" and production:
        raise ConfigError("WEBCHECK_BROWSER_TESTING=local runs against local synthetic fixtures only and is not "
                          "allowed in production.")

    extra_ca = (environ.get("WEBCHECK_EXTRA_CA_FILE") or "").strip() or None
    if extra_ca and production:
        # security review SEC-07: one CA trusted for every host and every credentialed scan; a lab CA whose key
        # sits on a laptop would let anyone holding it intercept production scans. A test-lab setting only.
        raise ConfigError("WEBCHECK_EXTRA_CA_FILE is a test-lab setting and is refused in production.")
    if extra_ca:
        import ssl
        try:
            ssl.create_default_context().load_verify_locations(cafile=extra_ca)
        except (OSError, ssl.SSLError, ValueError) as exc:
            raise ConfigError(f"WEBCHECK_EXTRA_CA_FILE could not be read as PEM certificates: {exc}") from None
        warnings.append(f"WEBCHECK_EXTRA_CA_FILE is set: scans also trust the certificate authority in {extra_ca}. "
                        "Certificate checking stays on; only this one CA is added.")
    tls_cert = (environ.get("WEBCHECK_TLS_CERT") or "").strip() or None
    tls_key = (environ.get("WEBCHECK_TLS_KEY") or "").strip() or None
    if (tls_cert or tls_key) and production:
        # SEC-08: these start the development server with TLS; production runs behind a real WSGI server and proxy
        raise ConfigError("WEBCHECK_TLS_CERT/WEBCHECK_TLS_KEY serve the development server and are refused in "
                          "production; terminate TLS at the production web server or proxy.")
    if bool(tls_cert) != bool(tls_key):
        raise ConfigError("Set both WEBCHECK_TLS_CERT and WEBCHECK_TLS_KEY, or neither.")
    for name, path in (("WEBCHECK_TLS_CERT", tls_cert), ("WEBCHECK_TLS_KEY", tls_key)):
        if path and not os.path.isfile(path):
            raise ConfigError(f"{name} is not a readable file.")
    if tls_key and os.path.isfile(tls_key) and os.stat(tls_key).st_mode & 0o077:
        warnings.append("WEBCHECK_TLS_KEY is readable by other users; restrict it to its owner (chmod 600).")
    if tls_cert and not secure_cookies:
        warnings.append("WEBCHECK_TLS_CERT is set but WEBCHECK_SECURE_COOKIES is off: session cookies would not be "
                        "marked Secure. Set WEBCHECK_SECURE_COOKIES=1 when serving HTTPS.")

    return Settings(
        env=env,
        secret_key=secret,
        secret_key_generated=generated,
        secure_cookies=secure_cookies,
        trust_proxy_hops=_proxy_hops(environ),
        trust_proxy_proto_hops=_proxy_part_hops(environ, "WEBCHECK_TRUST_PROXY_PROTO", _proxy_hops(environ)),
        trust_proxy_host_hops=_proxy_part_hops(environ, "WEBCHECK_TRUST_PROXY_HOST", _proxy_hops(environ)),
        debug=debug,
        host=(environ.get("WEBCHECK_HOST") or "127.0.0.1").strip(),
        port=_int(environ, "WEBCHECK_PORT", 5000, 1, 65535),
        log_level=log_level,
        log_format=log_format,
        dev_allow_hosts=dev_hosts,
        database_url=database_url,
        registration_open=registration == "open",
        require_login=require_login,
        embedded_workers=embedded_workers,
        worker_database_url=(environ.get("WEBCHECK_WORKER_DATABASE_URL") or "").strip() or None,
        max_active_scans=max_active_scans,
        vault_key_dir=vault_key_dir,
        vault_current_key=(environ.get("WEBCHECK_VAULT_CURRENT_KEY") or "").strip() or None,
        browser_testing=browser_testing,
        org_name=(re.sub(r"[\x00-\x1f\x7f]", "", environ.get("WEBCHECK_ORG_NAME") or "").strip()[:100] or None),
        brand_suffix=(re.sub(r"[\x00-\x1f\x7f]", "", environ.get("WEBCHECK_BRAND_SUFFIX") or "").strip()[:40] or None),
        brand_tagline=(re.sub(r"[\x00-\x1f\x7f]", "", environ.get("WEBCHECK_BRAND_TAGLINE") or "").strip()[:100]
                       or None),
        extra_ca_file=extra_ca,
        tls_cert=tls_cert,
        tls_key=tls_key,
        **_identity_settings(environ, production, warnings),
        warnings=tuple(warnings),
    )


MAIL_BACKENDS = ("none", "smtp", "file")
MFA_POLICIES = ("off", "admins", "all")
SMTP_TLS = ("starttls", "tls", "none")
MIN_MONITORING_TOKEN = 32


def _identity_settings(environ, production: bool, warnings: list) -> dict:
    """Monitoring, e-mail, MFA and single sign-on settings (production readiness). Validated here so a
    wrong value stops the start-up with a clear message."""
    def get(k):
        return (environ.get(k) or "").strip() or None

    out: dict = {}
    token = get("WEBCHECK_MONITORING_TOKEN")
    if token and len(token) < MIN_MONITORING_TOKEN:
        msg = f"WEBCHECK_MONITORING_TOKEN is shorter than {MIN_MONITORING_TOKEN} characters."
        if production:
            raise ConfigError(msg)
        warnings.append(msg)
    out["monitoring_token"] = token

    public_url = get("WEBCHECK_PUBLIC_URL")
    if public_url:
        public_url = public_url.rstrip("/")
        if not re.match(r"^https?://[^/\s?#]+$", public_url):
            raise ConfigError("WEBCHECK_PUBLIC_URL must be a scheme and host only, e.g. https://webcheck.example.com")
        if production and not public_url.startswith("https://"):
            raise ConfigError("WEBCHECK_PUBLIC_URL must use https:// in production.")
    out["public_url"] = public_url

    backend = (get("WEBCHECK_MAIL_BACKEND") or "none").lower()
    if backend not in MAIL_BACKENDS:
        raise ConfigError(f"WEBCHECK_MAIL_BACKEND must be one of {', '.join(MAIL_BACKENDS)}, not {backend!r}.")
    if backend == "file" and production:
        raise ConfigError("WEBCHECK_MAIL_BACKEND=file is for development only; use smtp in production.")
    smtp_tls = (get("WEBCHECK_SMTP_TLS") or "starttls").lower()
    if smtp_tls not in SMTP_TLS:
        raise ConfigError(f"WEBCHECK_SMTP_TLS must be one of {', '.join(SMTP_TLS)}, not {smtp_tls!r}.")
    if backend == "smtp":
        if not get("WEBCHECK_SMTP_HOST") or not get("WEBCHECK_MAIL_FROM"):
            raise ConfigError("WEBCHECK_MAIL_BACKEND=smtp needs WEBCHECK_SMTP_HOST and WEBCHECK_MAIL_FROM.")
        if production and smtp_tls == "none":
            raise ConfigError("WEBCHECK_SMTP_TLS=none is not allowed in production (mail carries sign-in links).")
    if backend == "file" and not get("WEBCHECK_MAIL_DIR"):
        raise ConfigError("WEBCHECK_MAIL_BACKEND=file needs WEBCHECK_MAIL_DIR.")
    if backend != "none" and not public_url:
        raise ConfigError("E-mail needs WEBCHECK_PUBLIC_URL (the address used in links).")
    out.update(mail_backend=backend, mail_from=get("WEBCHECK_MAIL_FROM"), smtp_host=get("WEBCHECK_SMTP_HOST"),
               smtp_port=_int(environ, "WEBCHECK_SMTP_PORT", 465 if smtp_tls == "tls" else 587, 1, 65535),
               smtp_user=get("WEBCHECK_SMTP_USER"), smtp_password=get("WEBCHECK_SMTP_PASSWORD"),
               smtp_tls=smtp_tls, mail_dir=get("WEBCHECK_MAIL_DIR"))

    mfa = (get("WEBCHECK_REQUIRE_MFA") or ("admins" if production else "off")).lower()
    if mfa not in MFA_POLICIES:
        raise ConfigError(f"WEBCHECK_REQUIRE_MFA must be one of {', '.join(MFA_POLICIES)}, not {mfa!r}.")
    if production and mfa == "off":
        warnings.append("WEBCHECK_REQUIRE_MFA=off: platform administrators can sign in with a password only.")
    out["require_mfa"] = mfa

    issuer = get("WEBCHECK_OIDC_ISSUER")
    client_id = get("WEBCHECK_OIDC_CLIENT_ID")
    if issuer or client_id:
        if not (issuer and client_id and get("WEBCHECK_OIDC_CLIENT_SECRET")):
            raise ConfigError("Single sign-on needs WEBCHECK_OIDC_ISSUER, WEBCHECK_OIDC_CLIENT_ID and "
                              "WEBCHECK_OIDC_CLIENT_SECRET (or its _FILE).")
        if not re.match(r"^https://[^\s?#]+$", issuer) and not (not production and issuer.startswith("http://127.")):
            raise ConfigError("WEBCHECK_OIDC_ISSUER must be an https:// URL.")
        if not public_url:
            raise ConfigError("Single sign-on needs WEBCHECK_PUBLIC_URL (for the redirect address).")
    domains = tuple(d.strip().lower().lstrip("@") for d in (get("WEBCHECK_OIDC_ALLOWED_DOMAINS") or "").split(",")
                    if d.strip())
    auto_create = _flag(environ, "WEBCHECK_OIDC_AUTO_CREATE")
    if auto_create and not domains:
        raise ConfigError("WEBCHECK_OIDC_AUTO_CREATE=1 needs WEBCHECK_OIDC_ALLOWED_DOMAINS (whose people may join).")
    password_login = _flag(environ, "WEBCHECK_PASSWORD_LOGIN", default=True)
    if not password_login and not issuer:
        raise ConfigError("WEBCHECK_PASSWORD_LOGIN=0 needs single sign-on (WEBCHECK_OIDC_ISSUER).")
    # the issuer exactly as configured: it must equal the provider's "iss" (some end with "/", review FR-19)
    out.update(oidc_issuer=issuer or None, oidc_client_id=client_id,
               oidc_client_secret=get("WEBCHECK_OIDC_CLIENT_SECRET"), oidc_allowed_domains=domains,
               oidc_auto_create=auto_create, password_login=password_login,
               oidc_label=(re.sub(r"[\x00-\x1f\x7f]", "", get("WEBCHECK_OIDC_LABEL") or "") or "Single sign-on")[:40])
    return out
