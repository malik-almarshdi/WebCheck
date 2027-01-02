# Installation

Two ways to install WebCheck for production: Docker Compose on one host (recommended), or systemd units on a
host without containers. Kubernetes manifests are in `deploy/k8s/` (docs/DEPLOYMENT.md, Kubernetes). Read
docs/DEPLOYMENT.md for the reasons behind each step, and docs/CONFIGURATION.md for every setting.

## Requirements

* Linux x86_64 or aarch64 with cgroups (Docker 24+ with Compose v2.24+, or systemd 250+).
* PostgreSQL 16 (the `db` service, or a managed server) and its client tools of the same major version.
* A DNS name and a TLS certificate for it.
* For isolated browser runs (staging only today): unprivileged user namespaces, and with Docker, `userns-remap` or
  rootless Docker (docs/DEPLOYMENT.md, Browser worker).

## A. Docker Compose (one host)

```sh
git clone <repository> webcheck && cd webcheck            # the release tag you deploy
```

1. **Pin the base images.** Replace the all-zero placeholder digests in `deploy/Dockerfile`,
   `deploy/Dockerfile.worker` (same python digest) and `deploy/docker-compose.prod.yml` (nginx, Prometheus) with
   digests of images you reviewed.
2. **Host name.** Replace `webcheck.example.com` in `deploy/nginx/nginx.conf` (two places).
3. **Secrets** (as root; nothing is overwritten on a second run):
   ```sh
   sudo deploy/scripts/make-secrets.sh                   # or --host <managed-db-host> for a managed database
   ```
4. **TLS:** copy `fullchain.pem` and `privkey.pem` into `deploy/secrets/tls/` (owner 101, mode 0400).
5. **Vault key** (credentials for authenticated scans), on a trusted machine with WebCheck installed:
   ```sh
   python -m webcheck vault-keygen ./vault-new           # production key: no --dev
   ```
   Copy `<id>.key` and `<id>.pub` to `deploy/secrets/vault/` (owner 10002; the `.key` mode 0600) and `<id>.pub`
   to `deploy/secrets/vault-public/`. Back the key directory up separately (docs/BACKUP_RECOVERY.md).
6. **Build and start:**
   ```sh
   docker compose -f deploy/docker-compose.prod.yml build
   docker compose -f deploy/docker-compose.prod.yml run --rm --no-deps proxy nginx -t
   docker compose -f deploy/docker-compose.prod.yml up -d
   docker compose -f deploy/docker-compose.prod.yml ps        # db healthy, migrate exited 0, web/proxy/worker healthy
   ```
   The `migrate` service runs `python -m webcheck migrate && python -m webcheck verify-db` as the owner; the web
   app and workers start only after it succeeded. The worker image build prints a note if
   `deploy/browser/browser-manifest.json` is not committed: review the build and commit its manifest
   (`deploy/browser/README.md`).
7. **Egress rules for the workers** (host firewall):
   ```sh
   sudo nft -f deploy/egress/webcheck-egress.nft          # or: sudo deploy/egress/apply-iptables.sh
   ```
   Make it permanent (a unit or your firewall's include directory) and check it (docs/DEPLOYMENT.md, egress).
8. **First administrator:**
   ```sh
   docker compose -f deploy/docker-compose.prod.yml run --rm migrate python -m webcheck create-user admin@example.com
   docker compose -f deploy/docker-compose.prod.yml run --rm migrate python -m webcheck grant-admin admin@example.com
   ```
   (`create-user` asks for the password without echo; the migrate service has the owner's URL.)
9. **Backups:** schedule `docker compose -f deploy/docker-compose.prod.yml run --rm backup` nightly (systemd
   timer or cron), set `BACKUP_HOST_DIR` and `TEXTFILE_HOST_DIR`, and run the drill once
   (docs/BACKUP_RECOVERY.md).
10. **Monitoring:** `docker compose -f deploy/docker-compose.prod.yml --profile monitoring up -d prometheus`, or
    your own Prometheus on the `monitoring` network (docs/MONITORING.md).
11. **Check:** `https://<your host>/healthz` answers `{"ok": true, "status": "ok"}`; from the monitoring
    network `/healthz/details` (with the token) shows `"database": "ok"` and the workers; `https://<your host>/metrics`
    and `/healthz/details` answer 404 from outside.

More workers: `docker compose -f deploy/docker-compose.prod.yml up -d --scale worker=3`.

## B. systemd (no containers)

1. Accounts and directories:
   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin webcheck
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin webcheck-worker
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin wcbrowser       # browser workers only
   sudo mkdir -p /opt/webcheck /etc/webcheck/credentials /etc/webcheck/vault
   sudo chmod 0700 /etc/webcheck/credentials
   ```
2. Code and virtual environments (Python 3.12, hash-locked; the worker set adds Playwright):
   ```sh
   sudo git clone <repository> /opt/webcheck/app
   sudo python3.12 -m venv /opt/webcheck/venv
   sudo /opt/webcheck/venv/bin/pip install --require-hashes -r /opt/webcheck/app/requirements-worker-lock.txt
   ```
   (`requirements-lock.txt` is enough on hosts that run only the web app.)
3. Browser (worker hosts):
   ```sh
   sudo PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers /opt/webcheck/venv/bin/python -m playwright install --with-deps chromium
   cd /opt/webcheck/app && sudo PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
     /opt/webcheck/venv/bin/python -m webcheck browser-manifest write /etc/webcheck/browser-manifest.json
   ```
   Or copy a reviewed manifest and run `browser-manifest verify` instead of `write`.
4. Database: create the roles and database as in `deploy/postgres/initdb/10-webcheck-roles.sh` (or
   docs/OPERATIONS.md §1 for managed servers).
5. Credentials (root-owned, mode 0600; systemd hands them to the services): `app_database_url`,
   `worker_database_url`, `owner_database_url`, `secret_key` (one value for web and workers), `monitoring_token`
   in `/etc/webcheck/credentials/`. Settings without secrets go in `/etc/webcheck/web.env` and
   `/etc/webcheck/worker.env` (may be empty files), e.g. `WEBCHECK_REGISTRATION=closed`.
6. Vault keys: `.pub` for the web app (`WEBCHECK_VAULT_KEY_DIR` in `web.env`), `.key` + `.pub` in
   `/etc/webcheck/vault` owned by `webcheck-worker`, `.key` mode 0600 (root-owned for browser workers).
7. Units:
   ```sh
   sudo cp /opt/webcheck/app/deploy/systemd/*.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now webcheck-migrate.service webcheck-web.service webcheck-worker@1.service
   systemd-analyze security webcheck-web.service
   ```
   Browser workers additionally: `sudo mkdir -p /etc/systemd/system/webcheck-worker@.service.d && sudo cp
   /opt/webcheck/app/deploy/systemd/webcheck-worker@.service.d/browser.conf.example
   /etc/systemd/system/webcheck-worker@.service.d/browser.conf`, and `WEBCHECK_BROWSER_TESTING=authorized` in their
   environment (real websites only with the owner's approved authorisation, docs/ADMIN_GUIDE.md §4).
8. nginx on the same host, **version 1.25.1 or later** (the file uses `http2 on;`; Ubuntu 24.04 and Debian 12 ship
   older versions: use nginx.org's packages): `deploy/nginx/nginx.conf` with `server 127.0.0.1:8000` in the
   upstream, `user`/paths for your distribution; `WEBCHECK_TRUST_PROXY=1` and `GUNICORN_FORWARDED_ALLOW_IPS=127.0.0.1` are set in the web unit.
9. Egress: the bridge rules in `deploy/egress/` do not apply on a plain host (there is no `wc-egress0`). The worker
   unit's `IPAddressDeny=`/`IPAddressAllow=` lines are the host-level filter there (cgroup BPF, covering the browser
   sandboxes too); they filter addresses, not ports. Add the database server's address to `IPAddressAllow=` if it
   is remote. Port filtering per service (nftables `socket cgroupv2` rules) is planned, not provided.
10. Backups: run `deploy/scripts/backup.sh` nightly from a timer (docs/BACKUP_RECOVERY.md).

## Verify the installation

* `python -m webcheck verify-db` with the owner's URL and `WEBCHECK_APP_DB_ROLE`/`WEBCHECK_WORKER_DB_ROLE`: every
  line PASS.
* `/healthz`: `{"ok": true, "status": "ok"}`; `/healthz/details` (token): `"database": "ok"`, workers listed, no warning.
* Worker hosts with the browser: `python -m webcheck browser-manifest verify /etc/webcheck/browser-manifest.json`
  prints `OK: ...`.
* The drill (`deploy/scripts/drill.sh`) on a staging server, once.
