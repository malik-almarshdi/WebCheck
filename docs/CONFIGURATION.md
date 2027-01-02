# Configuration reference

Every environment variable WebCheck and its deployment files read, found by searching the code (`config.py`,
`jobs.py`, `app.py`, `webcheck/`, `scanner/`, `migrations/env.py`, `deploy/`). Settings are checked once at
start-up (`config.load_settings`); in production an unsafe or incomplete configuration stops the process with a
`WebCheck configuration error: ...` message (docs/TROUBLESHOOTING.md lists them).

**Secrets from files.** For any variable `WEBCHECK_X`, setting `WEBCHECK_X_FILE=/path` instead reads the value from
that file (`config.apply_secret_files`, used by the web app, the workers and every `python -m webcheck` command;
idempotent in the application workstream's branch, and `webcheck/__main__.py` here applies it only once):
at most 64 KiB, UTF-8, one trailing newline removed, empty files refused, and setting both `WEBCHECK_X` and
`WEBCHECK_X_FILE` is refused. This works for every `WEBCHECK_*` variable; the "_FILE" column marks where it is
the recommended form (secrets). Docker/Kubernetes secrets and systemd `LoadCredential=` are the intended sources
(deploy/).

Columns: **Default** (development); **Production** = what production enforces or what the deployment files set;
**Status**: *code* (read by the application), *deploy* (read only by files under deploy/), *test* (test suite),
*demo* (demo/ and selftest/ scripts), *planned* (named here, not read by the code yet), *uncertain* (see note).

## Core

| Variable | Default | Production | _FILE | Status | Meaning |
| --- | --- | --- | --- | --- | --- |
| `WEBCHECK_ENV` | `development` | `production` (images and units set it) | – | code | `development`, `testing` or `production`. Production enforces the rules marked below. `scanner/url_safety.py` also ignores `WEBCHECK_DEV_ALLOW_HOSTS` when it is `production`. |
| `WEBCHECK_SECRET_KEY` | random per start (warning) | **required**, 32+ characters | **yes** | code | Signs sessions and CSRF tokens; HMAC key of the sign-in lockout records (`unlock-signin` needs the same value). The web app and the workers must share it. |
| `WEBCHECK_DATABASE_URL` | unset (in-memory mode) | **required** for the platform: the *app role's* URL for the web app, the *worker role's* URL for workers, the *owner's* URL for `migrate`, `verify-db`, `vault-rekey`, backups | **yes** | code | `postgresql://user:password@host:5432/db`. Never printed. Remote databases: add `?sslmode=verify-full` (production warns without any `sslmode`). Also read by `migrations/env.py` (alembic). |
| `WEBCHECK_SECURE_COOKIES` | off | always on; `0` is **refused** | – | code | Secure, `__Host-` session cookie and HSTS. |
| `WEBCHECK_TRUST_PROXY` | `0` | `1` behind nginx (deploy/) | – | code | Number of trusted reverse proxies (0–5, or true/false). The app uses Werkzeug ProxyFix for client address, scheme and host; `deploy/gunicorn.conf.py` requires `GUNICORN_FORWARDED_ALLOW_IPS` when it is not 0. |
| `WEBCHECK_TRUST_PROXY_PROTO` | = `WEBCHECK_TRUST_PROXY` | `1` behind Google Cloud's external HTTPS load balancer | – | code | How many `X-Forwarded-Proto` values to trust (0 to `WEBCHECK_TRUST_PROXY`), when not every proxy adds one. Google's load balancer sends a single value. |
| `WEBCHECK_TRUST_PROXY_HOST` | = `WEBCHECK_TRUST_PROXY` | `0` behind Google Cloud's external HTTPS load balancer | – | code | How many `X-Forwarded-Host` values to trust (0 to `WEBCHECK_TRUST_PROXY`). Google's load balancer passes a client's own `X-Forwarded-Host` through, so it must be `0` there: otherwise a client could choose the host the app sees. |
| `WEBCHECK_HOST` / `WEBCHECK_PORT` | `127.0.0.1` / `5000` | not used (gunicorn binds, `GUNICORN_BIND`) | – | code | The development server's address (`python app.py`). |
| `FLASK_DEBUG` | `0` | `1` is **refused** | – | code | Flask's interactive debugger. |
| `WEBCHECK_LOG_FORMAT` | `text` | `json` | – | code | One JSON object per line in production. |
| `WEBCHECK_LOG_LEVEL` | `INFO` | `INFO` | – | code | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `WEBCHECK_REGISTRATION` | `open` | `closed` (default in production) | – | code | `closed`: accounts only with `python -m webcheck create-user`. `open` in production logs a warning. |
| `WEBCHECK_REQUIRE_LOGIN` | off; on in production with a database | on | – | code | Sign-in for the scanner and its API too. Needs `WEBCHECK_DATABASE_URL`. |
| `WEBCHECK_DEV_ALLOW_HOSTS` | empty | **refused** | – | code | Testing only: hosts (loopback addresses) that bypass the private-address block. |

## Scans, queue and workers

| Variable | Default | Production | _FILE | Status | Meaning |
| --- | --- | --- | --- | --- | --- |
| `WEBCHECK_EMBEDDED_WORKERS` | `3` | `0` (default in production; a warning reminds you to run workers) | – | code | Worker threads inside each web process (0–32). Do not combine >0 with gunicorn `--preload`. |
| `WEBCHECK_WORKER_DATABASE_URL` | unset | unset (workers are separate) | yes | code | The worker role's URL for *embedded* workers only. |
| `WEBCHECK_MAX_QUEUED_SCANS` | `10` | same | – | code | 1–100: scans waiting, in-memory mode; part of the default for the next. |
| `WEBCHECK_MAX_ACTIVE_SCANS` | 3 + `WEBCHECK_MAX_QUEUED_SCANS` | same | – | code | 1–1000: queued + running scans across all processes. |
| `WEBCHECK_SCANS_PER_10_MIN` | `20` | same | – | code | Scans each client address may start per 10 minutes (`jobs.py`; an invalid value falls back to 20, values below 1 become 1). |
| `WEBCHECK_WAKE_WAIT_SECONDS` | `90` | same | – | code | 0–240: how long to wait for a sleeping site (`scanner/website_checker.py`). |
| `WEBCHECK_APP_DB_ROLE` | unset | `webcheck_app` for `migrate`/`verify-db` | – | code | `migrate` re-applies this role's grants; `verify-db` checks it. |
| `WEBCHECK_WORKER_DB_ROLE` | unset | `webcheck_worker` for `migrate`/`verify-db` | – | code | The same for the worker role. |
| `WEBCHECK_NEW_USER_PASSWORD` | unset (asked without echo) | – | yes | code | `create-user` only. Prefer the prompt or a `_FILE`; never on a command line. |

## Credential vault and browser

| Variable | Default | Production | _FILE | Status | Meaning |
| --- | --- | --- | --- | --- | --- |
| `WEBCHECK_VAULT_KEY_DIR` | unset | web app: a directory of `*.pub` only; workers: `*.key` (mode 0600, owned by the worker's user) and `*.pub`; must not be inside the application directory | – | code | Credential-vault keys (`python -m webcheck vault-keygen`). Development keys are refused in production. |
| `WEBCHECK_VAULT_CURRENT_KEY` | the newest key id | as needed during rotation | – | code | Which key new credentials are sealed to. |
| `WEBCHECK_BROWSER_TESTING` | `off` | `off` or `authorized`; `local` is **refused** in production | – | code | `local`: isolated browser runs against local synthetic fixtures (development). `authorized`: real websites, each only with an approved authorisation from its owner (project page, "Browser testing authorisation"; approved by a platform administrator outside the project), checked when every run starts (docs/SECURITY.md, "Browser testing authorisation"). Browser workers also need the sandbox settings (docs/DEPLOYMENT.md, "Browser worker"). |
| `WEBCHECK_BROWSER_MANIFEST` | unset (no check) | set in the worker image and units: `/etc/webcheck/browser-manifest.json` | – | code | SEC-06: browser runs are refused unless the installed Playwright and Chromium match this manifest (`python -m webcheck browser-manifest write|verify`). Hashed once per process, re-checked by `stat` before every run. |
| `PLAYWRIGHT_BROWSERS_PATH` | `~/.cache/ms-playwright` | `/opt/pw-browsers` (worker image) | – | code (Playwright's own) | Where the browsers are; must be readable by the browser user. |
| `WEBCHECK_EXTRA_CA_FILE` | unset | **refused** | – | code | Test labs: one more CA trusted by scans and the browser. |
| `WEBCHECK_TLS_CERT` / `WEBCHECK_TLS_KEY` | unset | **refused** | – | code | The development server serves HTTPS (labs). Production terminates TLS at nginx. |

## Presentation

| Variable | Default | Status | Meaning |
| --- | --- | --- | --- |
| `WEBCHECK_ORG_NAME` | unset | code | "Prepared for <name>" on reports (100 characters, control characters removed). |
| `WEBCHECK_BRAND_SUFFIX` / `WEBCHECK_BRAND_TAGLINE` | unset | code | Text beside the WebCheck name (40 / 100 characters). |

## Monitoring

| Variable | Default | Production | _FILE | Status | Meaning |
| --- | --- | --- | --- | --- | --- |
| `WEBCHECK_MONITORING_TOKEN` | unset (only a platform-admin session can read the endpoints) | 32+ characters, for Prometheus | **yes** (`WEBCHECK_MONITORING_TOKEN_FILE` in deploy/) | code in the application workstream's branch (not yet at ca010b3) | Bearer token for `/metrics` and `/healthz/details`. docs/MONITORING.md has the contract. |

## Identity and e-mail (added by the identity workstream)

Validated at start-up by `config._identity_settings`; every value can also be given as `<NAME>_FILE`.

| Variable | Default | Production | Meaning |
| --- | --- | --- | --- |
| `WEBCHECK_PUBLIC_URL` | empty | `https://` required when set | Scheme and host only (e.g. `https://webcheck.example.com`). Used for every link in e-mail and for one-time links shown on screen, never the request's Host header. Required for e-mail and single sign-on. |
| `WEBCHECK_MAIL_BACKEND` | `none` | `file` refused | `none`: nothing is sent; invitation and reset links are shown once to the manager or administrator. `smtp`: send through the server below. `file`: write `.eml` files to `WEBCHECK_MAIL_DIR` (development). Anything but `none` needs `WEBCHECK_PUBLIC_URL`. |
| `WEBCHECK_MAIL_FROM` | empty | required with `smtp` | Sender address. |
| `WEBCHECK_SMTP_HOST` / `WEBCHECK_SMTP_PORT` | empty / `587` (`465` with `tls`) | host required with `smtp` | Mail server. |
| `WEBCHECK_SMTP_USER` / `WEBCHECK_SMTP_PASSWORD` | empty | `_FILE` recommended | Optional SMTP authentication. |
| `WEBCHECK_SMTP_TLS` | `starttls` | `none` refused | `starttls`, `tls` (implicit, port 465) or `none`. Certificates verified with the system trust store. |
| `WEBCHECK_MAIL_DIR` | empty | — | Directory for the `file` back end (created 0700; messages 0600). |
| `WEBCHECK_REQUIRE_MFA` | `off`; **`admins` in production** | `off` logs a warning | `admins`: platform administrators must use two-step sign-in (TOTP); `all`: everyone. An account that must and has not set it up can only set it up or sign out. A second factor done at the identity provider (OIDC `amr`) counts. |
| `WEBCHECK_PASSWORD_LOGIN` | on | — | `0` turns password sign-in off (single sign-on only); needs `WEBCHECK_OIDC_ISSUER`. |
| `WEBCHECK_OIDC_ISSUER` | empty | `https://` | OpenID Connect issuer (discovery at `/.well-known/openid-configuration`). Needs the next two and `WEBCHECK_PUBLIC_URL`. Register `WEBCHECK_PUBLIC_URL/auth/oidc/callback` as the redirect URI. |
| `WEBCHECK_OIDC_CLIENT_ID` / `WEBCHECK_OIDC_CLIENT_SECRET` | empty | secret via `_FILE` | Confidential client (client_secret_basic, PKCE S256). |
| `WEBCHECK_OIDC_ALLOWED_DOMAINS` | empty (any) | recommended | Comma-separated e-mail domains that may sign in with single sign-on. |
| `WEBCHECK_OIDC_AUTO_CREATE` | off | needs allowed domains | `1`: create an account (no project access) at the first single sign-on of an allowed domain. Off: only existing accounts (linked by verified e-mail) can sign in. |
| `WEBCHECK_OIDC_LABEL` | `Single sign-on` | — | The button's text on the sign-in page (40 characters). |


## Deployment files only (deploy/)

| Variable | Default | Read by | Meaning |
| --- | --- | --- | --- |
| `GUNICORN_BIND` | `0.0.0.0:8000` | `deploy/gunicorn.conf.py`, `deploy/healthcheck/web_healthcheck.py` | gunicorn's listen address. The systemd unit uses `127.0.0.1:8000`. |
| `GUNICORN_FORWARDED_ALLOW_IPS` | – (required when `WEBCHECK_TRUST_PROXY` ≠ 0; `*` refused) | `deploy/gunicorn.conf.py` | The proxy's address(es)/CIDRs gunicorn takes `X-Forwarded-Proto` from. |
| `GUNICORN_THREADS` | `4` | `deploy/gunicorn.conf.py` | Threads per gunicorn worker (1–32). |
| `GUNICORN_TIMEOUT` | `60` | `deploy/gunicorn.conf.py` | Seconds before a stuck request's worker is killed (10–600). |
| `GUNICORN_LOGLEVEL` | `info` | `deploy/gunicorn.conf.py` | gunicorn's own log level. |
| `WEB_CONCURRENCY` | 2 × CPUs + 1, at most 8 | `deploy/gunicorn.conf.py` | gunicorn worker processes (1–64). |
| `WORKER_THREADS` | `3` | worker image `CMD` | `python -m webcheck worker --threads`. |
| `WEBCHECK_APP_DIR` | `/app` (health check), the repository (scripts) | `deploy/healthcheck/worker_healthcheck.py`, `deploy/scripts/*` | Where WebCheck's code is. |
| `WEBCHECK_PYTHON` | `python3` | `deploy/scripts/backup.sh`, `restore.sh`, `drill.sh` | Python with WebCheck installed (verify-db, migrate). |
| `BACKUP_DIR`, `KEEP`, `PG_BIN`, `TEXTFILE_DIR`, `PGPASSWORD_FILE` | – | `deploy/scripts/backup.sh` (and `restore.sh`: `PG_BIN`, `PGPASSWORD_FILE`) | docs/BACKUP_RECOVERY.md. `PGPASSWORD_FILE` is read by the scripts, not by libpq. |
| `TARGET_URL` / `TARGET_URL_FILE`, `RESTORE_DB_EXISTS` | – | `deploy/scripts/restore.sh` | The owner's URL of the restore target; restore into an existing empty database. |
| `DRILL_OWNER_URL`, `DRILL_APP_URL`, `DRILL_WORKER_URL`, `KEEP_DRILL_DBS` | – | `deploy/scripts/drill.sh` | The drill's roles. |
| `BACKUP_HOST_DIR`, `TEXTFILE_HOST_DIR` | `/var/backups/webcheck`, `/var/lib/node_exporter/textfile_collector` | `deploy/docker-compose.prod.yml` (backup profile) | Host directories for backups and the textfile metric. |
| `BRIDGE`, `HOOK_CHAIN`, `WEB_PORTS`, `INTERNAL_TARGETS_V4/V6`, `DNS_RESOLVERS_V4/V6` | `wc-egress0`, `DOCKER-USER`, `80,443`, none | `deploy/egress/apply-iptables.sh` | docs/DEPLOYMENT.md, egress. |
| libpq `PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE`, `PGPASSFILE` | – | backup/restore scripts | Owner connection for `pg_dump`/`pg_restore`/`psql`. |

## Tests, demonstrations and self-test (not for deployments)

| Variable | Status | Meaning |
| --- | --- | --- |
| `WEBCHECK_TEST_DATABASE_URL`, `WEBCHECK_TEST_APP_DATABASE_URL`, `WEBCHECK_TEST_WORKER_DATABASE_URL` | test | The test suite's databases (names must end in `_test`). |
| `WEBCHECK_DB_REQUIRED`, `WEBCHECK_E2E_REQUIRED` | test | `1`: a missing database / browser fails instead of skipping. |
| `WEBCHECK_TEST_PG_BIN` | test | PostgreSQL client tools for the restore-drill test. |
| `WEBCHECK_APP_DATABASE_URL`, `WEBCHECK_OWNER_DATABASE_URL` | demo | Role URLs for `demo/run_demo.sh`, `demo/presentation.sh`, `selftest/`. |
| `WEBCHECK_DEMO_PASSWORD`, `WEBCHECK_DEMO_FIXES`, `WEBCHECK_DEMO_API_TOKEN`, `WEBCHECK_DEMO_SHOP_TLS` | demo | The synthetic demo shop. |
| `WEBCHECK_SELFTEST_URL`, `WEBCHECK_SELFTEST_CA`, `WEBCHECK_JUICESHOP_URL`, `WEBCHECK_BLIND_URL`, `WEBCHECK_BLIND_USER`, `WEBCHECK_BLIND_RESTRICTED` | demo | Self-test targets (docs/SELFTEST.md). |
| `WEBCHECK_DEBUG` | **uncertain** | Set to `0` by `demo/run_demo.sh` and `demo/presentation.sh`, but not read by the application (the debugger switch is `FLASK_DEBUG`). |
| `WEBCHECK_SETTINGS` | not a variable | A Flask config key inside the app (`app.config["WEBCHECK_SETTINGS"]`), not read from the environment. |
