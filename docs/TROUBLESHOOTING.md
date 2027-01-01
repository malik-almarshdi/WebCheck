# Troubleshooting

The messages below are quoted from the code (`config.py`, `app.py`, `webcheck/`, `deploy/`); search for the
start of yours.

## The web app does not start

The process exits with `WebCheck configuration error: <message>` (a `ConfigError` from `config.py`) or
`WebCheck database error: <message>` (`app.py`).

| Message (start) | Cause and fix |
| --- | --- |
| `WEBCHECK_SECRET_KEY is required in production` / `is shorter than 32 characters` | Set a 64-hex-character key (`python -c "import secrets; print(secrets.token_hex(32))"`), in production through `WEBCHECK_SECRET_KEY_FILE`. |
| `Both WEBCHECK_X and WEBCHECK_X_FILE are set; set only one.` | Remove one. (At commit ca010b3, `python -m webcheck worker` and `vault-rekey` printed it even when only the `_FILE` form was set, because settings were loaded twice; fixed here in `webcheck/__main__.py` and by an idempotent `apply_secret_files` in the application workstream.) |
| `WEBCHECK_X_FILE: cannot read <path> (...)` / `is larger than 65536 bytes` / `is not UTF-8 text` / `is empty` | The secret file: path, permissions (the container's uid must read it: `deploy/scripts/make-secrets.sh` sets owners), size, content. |
| `FLASK_DEBUG=1 is not allowed in production` | Remove `FLASK_DEBUG`. |
| `WEBCHECK_DEV_ALLOW_HOSTS is a testing switch ...` | Remove it in production. |
| `WEBCHECK_SECURE_COOKIES=0 is not allowed in production` | Serve over HTTPS behind the proxy (`WEBCHECK_TRUST_PROXY=1`). |
| `WEBCHECK_DATABASE_URL must be a PostgreSQL URL` | `postgresql://user:password@host:5432/db`; URL-encode special characters in the password. |
| `WEBCHECK_REQUIRE_LOGIN=1 needs accounts, which need WEBCHECK_DATABASE_URL.` | Set the database URL or remove the setting. |
| `WEBCHECK_VAULT_KEY_DIR must not be inside the application's directory in production` | Move the keys (e.g. `/run/webcheck/vault`, `/etc/webcheck/vault`). |
| `WEBCHECK_BROWSER_TESTING must be 'off', 'local' ...` / `WEBCHECK_BROWSER_TESTING=local ... is not allowed in production` | In production use `off` or `authorized`; `local` is for loopback fixtures in development (docs/CONFIGURATION.md). |
| Browser check "skipped": "No authorisation from the target's owner is recorded…", "…waiting for a platform administrator", "…has expired", "…was revoked", "…address changed…" | Expected without an active authorisation for this exact website address: record it on the project page (owner) and have a platform administrator outside the project approve it (docs/ADMIN_GUIDE.md §4). Moving a website to a new address revokes its authorisations. |
| `WEBCHECK_EXTRA_CA_FILE is a test-lab setting and is refused in production.` / `WEBCHECK_TLS_CERT/WEBCHECK_TLS_KEY serve the development server ...` | Remove them; nginx terminates TLS. |
| `WEBCHECK_TRUST_PROXY must be ...`, `... must be a whole number`, `... must be between`, `WEBCHECK_ENV must be one of`, `WEBCHECK_LOG_FORMAT/LOG_LEVEL must be one of` | A value out of range: docs/CONFIGURATION.md. |
| `cannot connect to the database (OperationalError).` | Host, port, password, `sslmode`, network policy. In Compose the web app reaches only `db` on the internal `backend` network. |
| `database schema is at revision X, expected Y. Run: python -m webcheck migrate` | Run the migrate service/job/unit (owner URL). |
| `Audit trail not protected: ...` | The app connects as the owner or a superuser: use the app role (`grant-app-role`). |
| `Row-level security does not apply: ...` | Same: the app role must not be superuser, BYPASSRLS, the owner, or a system role. |
| `The web app's database role breaks the privilege policy: ...` | Re-run `python -m webcheck grant-app-role <role>` with the owner's URL; remove extra grants/memberships; `verify-db`. |
| gunicorn: `ValueError: WEBCHECK_TRUST_PROXY is set: set GUNICORN_FORWARDED_ALLOW_IPS ...` | Set it to nginx's address (Compose: `172.31.251.10`; systemd: `127.0.0.1`). |

Warnings that do not stop the app (`event=config_warning`): random secret key, open registration in production,
anonymous scanning, `No scan workers run in this web process (WEBCHECK_EMBEDDED_WORKERS=0)` (expected: run the
worker service), remote database without `sslmode`, `requests carry X-Forwarded-For but WEBCHECK_TRUST_PROXY is 0`
(set it to the number of proxies).

## Scans stay queued

`/healthz/details` warns `Scans are queued but no scan worker is running.`; alert `WebCheckQueueBacklogNoWorkers`.

| Worker log / message | Cause and fix |
| --- | --- |
| `the worker needs WEBCHECK_DATABASE_URL` | Set the worker role's URL (`WEBCHECK_DATABASE_URL_FILE`). |
| `Audit trail not protected: ... Run the worker as its own role` | The worker connects as the owner/superuser: use `webcheck_worker`. |
| `The worker's database role has BYPASSRLS.` / `session_replication_role is ... for the worker's role` | Fix the role (`ALTER ROLE ... NOBYPASSRLS`; no `session_replication_role` setting). |
| `The worker's database role is not a system role ... Register it with: python -m webcheck grant-worker-role <role>` | Run it with the owner's URL (the migrate service does when `WEBCHECK_WORKER_DB_ROLE` is set). |
| `The worker's database role breaks the privilege policy: ...` | As for the app role, with `grant-worker-role`. |
| Container unhealthy: `unhealthy: no heartbeat from this worker in 120 s` | The worker exited or cannot write heartbeats; read its log. `unhealthy: database check failed (...)`: the health check itself cannot reach the database. |
| `This process's embedded scan workers cannot see the queue (their database role is not a worker role).` (`/healthz/details`) | Only with embedded workers: set `WEBCHECK_WORKER_DATABASE_URL` to the worker role, or run separate workers. |

Clocks more than 5 minutes apart make live scans look stale (OPERATIONS.md, clocks): run NTP everywhere.

## Browser runs refused

The runner's reason appears in the scan's browser result and the worker log (`BrowserUnavailable`):

| Message (start) | Cause and fix |
| --- | --- |
| `the installed browser does not match the manifest <path> (WEBCHECK_BROWSER_MANIFEST): <file>: SHA-256 ...` | The browser on disk changed since the manifest was written: rebuild the image / reinstall the pinned build. `python -m webcheck browser-manifest verify <path>` lists every difference. Only write a new manifest after reviewing the change. |
| `WEBCHECK_BROWSER_MANIFEST: cannot open the browser manifest ...` / `... is writable by every user` / `... is not valid JSON` | Path, or permissions (root-owned, mode 0644). |
| `Chromium <rev> is not installed in <dir>` / `no Playwright browsers at '<dir>'` | `python -m playwright install chromium` with `PLAYWRIGHT_BROWSERS_PATH`; the revision must be the one Playwright 1.63.0 expects. |
| `unshare (util-linux) is not installed` / `setpriv (util-linux) is not installed` | Install util-linux. |
| `running as root, but the browser user 'wcbrowser' does not exist` | `useradd --system --no-create-home --shell /usr/sbin/nologin wcbrowser` (the worker image has it). |
| `the browser user cannot reach '<path>' (a parent directory has no search permission for others)` | `chmod o+x` on the parents, or move the path. |
| `Unix sockets under paths the sandbox shows ...` / `the run directory base ... is inside ...` | Remove the socket / use another temporary directory. |
| `Playwright is not installed` | Install `requirements-worker-lock.txt`. |
| Run result stderr: `unshare: unshare failed: Operation not permitted` | User namespaces blocked: Docker's default seccomp (use `deploy/seccomp/webcheck-browser-worker.json`), `kernel.unprivileged_userns_clone=0`, Ubuntu's `kernel.apparmor_restrict_unprivileged_userns=1` (AppArmor profile), or systemd `RestrictNamespaces=` without `user mnt pid net`. |
| `PermissionError: [Errno 1] mount /run/webcheck-root/proc: Operation not permitted` | Parts of /proc are masked or over-mounted: Docker needs `systempaths=unconfined` (with userns-remap), systemd must not use `ProtectKernelTunables=`/`ProtectKernelLogs=` for workers. |
| `PermissionError: [Errno 1] mount /run/webcheck-run: Operation not permitted` | The temporary directory is mounted `noexec`: mount the worker's `/tmp` without noexec (docker-compose.browser.yml). |
| `setpriv: apply bounding set: Operation not permitted` | The worker lacks `CAP_SETPCAP`. |
| `FileNotFoundError: [Errno 2] mount /run: No such file or directory` | The image has no `/run` directory. |

## A signed-in browser scan looks signed out

The scan's browser result has a `login` section. Check it in this order:

| Field | Meaning and what to do |
| --- | --- |
| `ok: false` with an `error` | The sign-in itself failed (form not found, the page moved to another origin, the success marker missing). Check the login URL, the selectors and the test login. |
| `blocked_cross_origin` | While the password was in the form, requests to other origins were refused (a safeguard, not a fault). A sign-in that needs another origin (single sign-on, a CDN script loaded only after submitting) cannot complete this way. |
| `egress_unlocked: false` | The egress proxy's sign-in lock could not be lifted: the rest of the run could reach only the target origin (fails closed). Look in the worker log for the browser run's errors. |
| `storage_dropped: <n>` | That many cookies, local-storage items or IndexedDB records were not carried from the sign-in to the crawl: they held a copy of the test login's secret, or were too large (over 256 KB) or too deeply nested to check. If the site keeps its session in such an entry, the crawl is signed out. |
| `storage_wiped` | Nothing was carried from the sign-in (a secret in a database name, a state too costly to check, or an error while checking): the crawl is signed out. |

The last two are deliberate (`docs/SECURITY.md`, review SR-05, WB-27): WebCheck does not carry a possible copy of the
password into pages where nothing guards it any more. A test login whose password the site copies into its own
storage cannot be used for a signed-in crawl.

## Egress

Scans of sites on ports other than 80/443 fail with connection timeouts while the host rules are loaded: the app
allows 80, 443, 8080 and 8443, the egress rules only 80 and 443 by default. Add the ports to `@web_ports`
(`deploy/egress/webcheck-egress.nft`) or `WEB_PORTS` (`apply-iptables.sh`) if you need them. Approved internal
targets need their networks in `@internal_targets_v4/v6` too. Check drops with
`nft list table inet webcheck_egress` (counters) and the kernel log (`webcheck-egress-blocked`,
`webcheck-egress-port`).

## The CLI

| Message | Fix |
| --- | --- |
| `Set WEBCHECK_DATABASE_URL first.` | Every command except `vault-keygen` and `browser-manifest` needs it (or `_FILE`). |
| `Grants applied, but role X still breaks the privilege policy ...` | Run as the owner of the database and of schema public. |
| `Another sign-in held this address for more than 2 s; nothing was changed. Run it again.` | `unlock-signin`: retry. |
| `Nothing was recorded for this address under this secret key.` | `unlock-signin` needs the web app's `WEBCHECK_SECRET_KEY`. |
| `development vault keys are not allowed in production` / `a private vault key must be readable by its owner only (chmod 600)` / `... must be a regular file, not a link` | Production keys (`vault-keygen` without `--dev`), mode 0600; on Kubernetes copy Secret files (links) into a directory first (deploy/k8s/worker.yaml does). |
| `Refusing to downgrade to <rev>: nothing has been changed. ...` | docs/UPGRADE.md: the listed data would be lost. |
