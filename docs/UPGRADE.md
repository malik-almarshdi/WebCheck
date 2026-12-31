# Upgrade and rollback

## Before every upgrade

1. Read the release notes (CHANGELOG.md) for migrations and new settings (docs/CONFIGURATION.md).
2. Take a backup and confirm it: `deploy/scripts/backup.sh` (docs/BACKUP_RECOVERY.md). Keep the previous images
   or virtual environment.
3. Upgrading from a version before P1 (schema below 0014): stop **every** old web instance first
   (OPERATIONS.md, "Upgrading from a version before P1").

## Upgrade

The order is always: migrate once, then the web app, then the workers.

**Docker Compose**
```sh
git pull                                      # or check out the release tag
docker compose -f deploy/docker-compose.prod.yml build
docker compose -f deploy/docker-compose.prod.yml run --rm migrate          # migrate + verify-db as the owner
docker compose -f deploy/docker-compose.prod.yml up -d web proxy
docker compose -f deploy/docker-compose.prod.yml up -d worker              # SIGTERM, up to 75 s per worker
```

**Kubernetes**
```sh
kubectl -n webcheck delete job webcheck-migrate --ignore-not-found
kubectl apply -f deploy/k8s/migrate-job.yaml && kubectl -n webcheck wait --for=condition=complete job/webcheck-migrate --timeout=15m
kubectl -n webcheck set image deployment/webcheck-web web=registry.example.com/webcheck-web@sha256:<digest>
kubectl -n webcheck set image deployment/webcheck-worker worker=registry.example.com/webcheck-worker@sha256:<digest>
```

**systemd**
```sh
sudo -u webcheck /opt/webcheck/venv/bin/pip install --require-hashes -r /opt/webcheck/app/requirements-lock.txt
sudo systemctl restart webcheck-migrate.service      # migrate + verify-db
sudo systemctl restart webcheck-web.service
sudo systemctl restart 'webcheck-worker@*.service'
```

After it: `/healthz/details` (token) shows the new version and `"database": "ok"`, workers are listed, and
`python -m webcheck verify-db` (owner URL) passes. `WebCheckVersionsMixed` fires if two versions keep running.

Browser workers: a Playwright upgrade changes `requirements-worker-lock.txt` **and** the browser build; build the
worker image, review it, replace `deploy/browser/browser-manifest.json` with the new image's manifest, and only then
roll it out. Workers with `WEBCHECK_BROWSER_MANIFEST` refuse browser runs on a mismatched build (by design).

## Rollback

Prefer rolling back the **code** and keeping the newer schema (migrations add, they rarely remove; OPERATIONS.md).
Only if the older code cannot run on the newer schema, downgrade the schema, online, as the owner, after a fresh
backup:

```sh
export WEBCHECK_DATABASE_URL=postgresql://webcheck:...@db:5432/webcheck      # owner
python -m alembic -c alembic.ini downgrade -1          # or a revision, e.g. 0022
python -m webcheck current
```

Every data-loss check on the way down runs before the first step: if any would lose data, nothing changes and
every reason is listed (`webcheck.migration_preflight.DowngradeRefused: Refusing to downgrade to ...`). Offline
(`--sql`) downgrades through such a migration are refused. Then deploy the older code (its `migrate` finds the
schema already at its head and changes nothing) and run `python -m webcheck verify-db` from the older version.

### Verified on this branch (scratch database `webcheck_demo_upgrade`, PostgreSQL 16.15)

Re-run for migration 0025 (2026-12-31 18:14 UTC, scratch database `webcheck_demo_up25`): `alembic upgrade 0024`,
a project and a website inserted; `migrate` → `0025 (head)` with the data kept; `verify-db` exit 0; `alembic
downgrade -1` (no authorisations) → `0024`; `alembic upgrade head` → `0025`; with one browser testing
authorisation recorded, `alembic downgrade -1` is **refused** (`DowngradeRefused`: the authorisations, with who
approved them, would be lost) and the database stays at `0025` with the row kept.

Re-run after migration 0024 was merged (2026-12-31 10:51 UTC): `migrate` → `0024 (head)`; `alembic downgrade -1`
→ `0023`; `alembic upgrade head` → `0024`; grants re-applied; `verify-db` exit 0. 0024's downgrade refuses
while any account has a second factor or a single sign-on link (it would remove them). The earlier run, at
head 0023:

| Step | Result |
| --- | --- |
| `python -m webcheck migrate` (empty database) | head `0023`; app and worker role grants applied and meeting the policy |
| `alembic downgrade -1` | `0023 -> 0022` ran; `current` = `0022` |
| `alembic upgrade head`, then `python -m webcheck migrate` | `0022 -> 0023`; `verify-db` 24 PASS, exit 0 |
| `alembic downgrade base`, then `migrate` | every downgrade ran on the empty database; migrated again to head; `verify-db` exit 0 |
| `create-user`, then `alembic downgrade 0008` | **refused**, nothing changed: 0016 (1 audit event records its writing role), 0015 (membership history), 0009 (audit trail); still at `0023 (head)` |
| `alembic downgrade 0023:0022 --sql` | refused: "Offline (--sql) downgrades through a migration that checks for data loss are not supported" |

### Which migrations are not reversible

Every migration (0001–0024) has a `downgrade()`; none raises "irreversible". What differs is what a downgrade does
with data:

* **Refuse when data would be lost** (`downgrade_refusal`, checked for every step before any change): 0008
  (websites without a creator, duplicate addresses), 0009 (any audit event), 0010 (any internal target), 0014
  (queued or running scans), 0015 (membership history), 0016 (audit events with their database role), 0020
  (environments, evidence, custom retention), 0021 (sealed credentials), 0022 (website test profiles), 0023
  (finding reviews). In practice, a production database with an audit trail can never be downgraded below 0016
  without deliberately exporting and deleting that data first: treat 0009, 0015 and 0016 as one-way in production.
* **Drop without asking** (their data is lost on downgrade): 0001 (scans, findings), 0002 (users), 0003 (websites),
  0004 (monitoring settings), 0005 (health scores), 0006 (notifications), 0007 (rate-limit rows), 0011 (sessions:
  everyone is signed out), 0012 (lease and cancel columns), 0018 (`projects.created_by`). Below 0009 these are
  behind the audit-trail refusal anyway.
* **Restore weaker settings** (no data loss, but a security regression while downgraded): 0013 (audit purge
  rules), 0017 (function `search_path`), 0019 (the `created_by` trigger).
