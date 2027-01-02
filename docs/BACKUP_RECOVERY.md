# Backup and recovery runbook

The procedures behind docs/OPERATIONS.md §2–§5, automated in `deploy/scripts/`. Read OPERATIONS.md §3 ("what an
older copy brings back") before any restore.

## Targets (set them; they are configuration, not facts)

| Target | Meaning | Default in this repository | Where it is set |
| --- | --- | --- | --- |
| RPO (recovery point objective) | data you accept losing | **24 h** with nightly logical dumps only; **minutes** with WAL archiving / managed PITR | the backup schedule (timer/cron) and, for PITR, the WAL archiver or the provider's retention |
| RTO (recovery time objective) | time to be serving again | **1 h** for a small database (the drill restores in seconds; production-sized timing is not measured yet) | your runbook; measure with the drill on a production-sized copy |
| Backup age alert | when a missing backup pages | **26 h** (`WebCheckBackupTooOld`) | `deploy/monitoring/webcheck-alerts.yml` |
| Retention | sets kept on disk | **14** (`KEEP`) | `deploy/scripts/backup.sh` environment; long-term retention is decision D-4 |

## What is backed up, and what is not

`deploy/scripts/backup.sh` writes one *set* per run into `BACKUP_DIR` (mode 0700):

| File | Content |
| --- | --- |
| `webcheck-<db>-<UTC stamp>.dump` | `pg_dump --format=custom`: every table, grant, row-level-security policy, trigger and function |
| `….roles.sql` | `pg_dumpall --roles-only --no-role-passwords` (roles live outside the database; passwords are re-set from the secret store) |
| `….verify.txt` | `python -m webcheck verify-db` at backup time, when `WEBCHECK_DATABASE_URL`(`_FILE`) is set; its `rows:` line is what a restore is compared with |
| `….sha256` | checksums of the above |

**Not in the backup, on purpose:** the credential vault's private keys (`WEBCHECK_VAULT_KEY_DIR/*.key`),
`WEBCHECK_SECRET_KEY`, database passwords and TLS keys. Back the vault key directory up **separately** (another
location, other people with access): a database backup without the keys cannot open stored credentials, and the
keys without the database expose nothing. Losing every copy of the current private key means every stored
credential must be entered again.

Backups contain password hashes, session-token hashes, the audit trail and every project's results: store them
encrypted (encrypted volume or object storage with server-side encryption and restricted keys), readable by as few
people as the database itself.

## Running backups

Client tools must be the server's major version (OPERATIONS.md: a newer `pg_dump` writes settings an older server
rejects); the script refuses a mismatch.

* **Docker Compose:** `docker compose -f deploy/docker-compose.prod.yml run --rm backup` (profile `backup`: the
  pinned `postgres:16` image, owner password from the `db_owner_password` secret, sets in `BACKUP_HOST_DIR`,
  metric in `TEXTFILE_HOST_DIR`). Schedule it nightly with a systemd timer or cron on the host.
* **Without containers:** as an account with a `~/.pgpass` entry for the owner role:
  ```sh
  PGHOST=db.internal PGUSER=webcheck PGDATABASE=webcheck BACKUP_DIR=/var/backups/webcheck KEEP=14 \
  TEXTFILE_DIR=/var/lib/node_exporter/textfile_collector PG_BIN=/usr/lib/postgresql/16/bin \
  WEBCHECK_DATABASE_URL_FILE=/etc/webcheck/credentials/owner_database_url WEBCHECK_PYTHON=/opt/webcheck/venv/bin/python \
  /opt/webcheck/app/deploy/scripts/backup.sh
  ```
* **Managed PostgreSQL:** also turn on the provider's automated backups with point-in-time restore; keep the
  logical dumps (they restore into any server and are what the drill proves).

Copy each set off the host (object storage with versioning or a backup service: decision D-2).

## Point-in-time recovery (PITR)

A nightly dump loses up to a day. For production, add continuous WAL archiving (OPERATIONS.md §2): the managed
provider's PITR, or for self-managed servers pgBackRest / WAL-G with an off-host repository, or `archive_command`
plus `pg_basebackup`. A PITR restore produces a new server or database at the chosen moment; then continue with
step 4 below (migrate, verify-db) exactly as for a dump. Practise it once with your tooling; nothing in this
repository automates it (planned).

## Restore

Into a **new** database, never over the live one:

1. Stop the workers (SIGTERM; they requeue unfinished scans) and stop or put the web app in maintenance.
2. Make sure the roles exist (`roles.sql`, then set passwords from the secret store).
3. Restore, migrate and verify in one step:
   ```sh
   PGHOST=... PGUSER=webcheck PG_BIN=/usr/lib/postgresql/16/bin \
   WEBCHECK_APP_DB_ROLE=webcheck_app WEBCHECK_WORKER_DB_ROLE=webcheck_worker \
   TARGET_URL_FILE=/etc/webcheck/credentials/owner_database_url_restored \
   deploy/scripts/restore.sh /var/backups/webcheck/webcheck-webcheck-20261231T020000Z.dump webcheck_restored
   ```
   It checks the checksums, refuses an existing target (or a non-empty one with `RESTORE_DB_EXISTS=1`), checks the
   client version, runs `pg_restore --exit-on-error --single-transaction` (never `--no-owner`/`--no-acl`), then
   `python -m webcheck migrate` (re-applies the role grants a dump does not carry) and `verify-db`, and compares the
   `rows:` line with the one recorded at backup time. Exit status 0 only if all of that passed.
4. Re-apply security changes made after the backup, or revoke every session (OPERATIONS.md §3).
5. Point the app's and workers' database URLs at the restored database, start the web app, check `/healthz` and
   `/healthz/details`, then the workers. Record who restored what, when and why.

## Drill

`deploy/scripts/drill.sh` runs the whole cycle against throw-away databases `webcheck_demo_drill*` on a server you
control: create, migrate, fill through the app (synthetic users, two projects, members and a role change, an
internal-target request), `backup.sh`, `restore.sh`, then on the copy: row-level security for the app role, the
append-only audit trail, membership history, and a `--no-acl` restore that verify-db must report. The automated
test `tests/test_restore_drill.py` covers the same checks on every CI push.

Recorded run (local PostgreSQL 16.15, this branch):

```
==== WebCheck backup-and-restore drill: PASSED ====   (re-run at schema 0025, after the browser authorisation change)
date (UTC):        2026-12-31T18:12:52Z
server:            PostgreSQL 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1); client 16.15; schema 0025
dump:              125372 bytes, custom format; roles file 46 lines
backup time:       0.53 s (dump, roles, verify-db, checksums)
restore time:      1.19 s (checksum, pg_restore, migrate, verify-db)
verify-db:         24 PASS, 0 FAIL on the restored copy
                   rows: users=4, projects=6, project_members=8, websites=1, scans=0, findings=0, audit_events=14,
                   project_membership_events=9, internal_targets=1, environments=0, evidence=0, credentials=0,
                   finding_reviews=0, project_invitations=2, password_resets=0, mfa_recovery_codes=0,
                   oidc_identities=0, browser_authorizations=1
row counts:        match the backup
copy checks:       PASS  row-level security: an outsider sees no websites, targets or browser authorisations
copy checks:       PASS  row-level security: the project owner sees her website
copy checks:       PASS  browser testing authorisation restored (migration 0025)
copy checks:       PASS  audit trail is append-only for the app role
copy checks:       PASS  membership history survived (adds and the role change)
--no-acl restore:  reported by verify-db (4 FAIL lines)
textfile metric:   webcheck_backup_last_success_timestamp_seconds{database="webcheck_demo_drill"} 1798740769
```

Earlier runs at schema 0024 (2026-12-31T10:47:20Z and 10:51:52Z) passed with the same checks.

Also checked by hand: `restore.sh` refuses an existing target database, a dump whose checksum does not match, and
a target name with other characters than `[a-z0-9_]`; `KEEP=2` keeps exactly two sets.

That drill used a small synthetic database: it proves the procedure and the checks, not how long a
production-sized restore takes. Run the drill (or the same steps by hand) against a copy of production after any
change to hosting or backup tooling and record it in docs/OPERATIONS.md §5.
