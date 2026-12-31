# Operations runbook

Backups, restores and the routine procedures for running WebCheck with PostgreSQL. It assumes
PostgreSQL 16 and its client tools (`pg_dump`, `pg_restore`, `psql`).

**Use the client tools of the target server's major version** (on Debian and Ubuntu,
`/usr/lib/postgresql/16/bin/`, from `postgresql-client-16`, or the tools inside the `postgres:16`
image, as CI does). A newer `pg_dump` writes settings an
older server rejects: a dump made with `pg_dump` 17 or later fails to restore into PostgreSQL 16
with `unrecognized configuration parameter "transaction_timeout"`. The CI drill hit exactly this,
because the runner's default `pg_dump` was newer than its PostgreSQL 16 service. Check with
`pg_dump --version` before backing up. Commands use the libpq environment variables (`PGHOST`, `PGUSER`, `PGDATABASE`,
`PGPASSWORD` or a `~/.pgpass` file) so that no password is typed on a command line.

**Not decided yet, and not assumed here:** where WebCheck is hosted and which backup service is used
(decision D-2), and how long backups, results and audit events are kept (D-4). The procedures
below work for a self-managed server and for a managed PostgreSQL service; fill in the schedule
and retention once D-2 and D-4 are decided.

## 1. What runs, and with which database role

| Role | Used by | Rights |
| --- | --- | --- |
| Owner (migration) role | `python -m webcheck migrate`, `grant-app-role`, `grant-worker-role`, `verify-db`, retention purges, backups and restores | Owns every table. Bypasses row-level security (PostgreSQL never applies it to owners). Never used by the web app in production. |
| Application role (`WEBCHECK_APP_DB_ROLE`) | The web app (`WEBCHECK_DATABASE_URL`) | The grants `grant-app-role` gives: only INSERT and SELECT on `audit_events`; subject to row-level security. Production refuses to start if it is a superuser, has BYPASSRLS, is (a member of) the owner, or is registered as a system role. |
| Worker role (`WEBCHECK_WORKER_DB_ROLE`) | `python -m webcheck worker`, and embedded workers when `WEBCHECK_WORKER_DATABASE_URL` is set | Least-privilege grants (`webcheck/db_roles.py`): read and write scans, findings, alerts and the queue's tables; read websites, projects and members; update only `websites.next_scan_at` and `last_scheduled_at`; add and read audit events; read only `users.id` and `is_active`; nothing on sessions. It is registered as a *system* role, which row-level security lets see every project's rows (workers run any project's scans). The worker refuses to start in production if it is not a system role, could alter the audit trail, bypasses RLS or runs with the protective triggers off. |

**Schemas and search paths.** WebCheck's database must hold only the `public` schema, with no
`ALTER DATABASE/ROLE … SET` setting for it or its roles (a preset `search_path` or `webcheck.*`
default could mislead connections): a schema searched first could shadow
its tables. WebCheck's own connections pin `search_path=public,pg_temp`, and verify-db fails on
either (review Q-14). Keep other applications' objects in their own database.

**Temporary tables and schema public.** `grant-app-role` revokes TEMPORARY on the WebCheck database, and
CREATE on schema public, from PUBLIC
(review P1-R01), which affects **every** role on that database, not only WebCheck's: a reporting or
monitoring role that needs temporary tables, or to create objects in public, there must be granted
that explicitly. The app, the workers, migrations and `pg_dump` need neither. Run the grant commands
as the owner of the database and of schema public: if the migration role owns neither, PostgreSQL only
warns, nothing is revoked, and `grant-app-role` / `grant-worker-role` exit 1 listing what is left.

**Creating the roles on a managed PostgreSQL service.** Create the app and worker roles in SQL as the
owner (`CREATE ROLE webcheck_app LOGIN PASSWORD '...'`), then run `grant-app-role` / `grant-worker-role`.
Do not create them in the provider's console: on Google Cloud SQL, console- and gcloud-created users
belong to `cloudsqlsuperuser` (CREATEROLE, CREATEDB), and WebCheck refuses to start with such a role.
On Amazon RDS (`rds_superuser`) and Azure (`azure_pg_admin`) only the admin user gets those roles;
roles created in SQL pass. `python -m webcheck verify-db` shows exactly what a role breaks.

Services: the web app (any number of instances) and the scan workers (`python -m webcheck worker
--threads N`, one or more processes; production default `WEBCHECK_EMBEDDED_WORKERS=0`). Both only
talk to PostgreSQL, which holds the queue; see docs/WORKER_ARCHITECTURE.md.

## 2. What to back up

1. **The database**, which holds everything: accounts, sessions, projects, websites, scans and
   findings, the scan queue, notifications, internal-target approvals, membership history and the
   audit trail.
2. **The roles.** Roles belong to the server, not to the database, so `pg_dump` does not include
   them. Keep their names (and how they were created) with the backup:
   `pg_dumpall --roles-only --no-role-passwords > roles.sql` (passwords are re-set from your secret
   store on restore, never kept in a backup file).
3. **Configuration and secrets**, outside the database: `WEBCHECK_SECRET_KEY` (sessions and CSRF
   tokens are signed with it), the database URLs and the environment settings. These belong in your
   secret store, not next to the dump.

Backups are sensitive: they contain password hashes, session token hashes, the audit trail and
every project's results. Encrypt them at rest, restrict who can read them as tightly as the
database itself, and record who restored what (§4, step 8).

### Logical backups (every deployment)

```sh
pg_dump --format=custom --file="webcheck-$(date -u +%Y%m%dT%H%MZ).dump"      # PGDATABASE=webcheck
pg_restore --list webcheck-*.dump > /dev/null && sha256sum webcheck-*.dump > webcheck.dump.sha256
```

Run it as the owner role. Custom format keeps the grants, row-level-security policies, triggers
and functions, and lets `pg_restore` restore in one transaction. `pg_dump` takes a consistent
snapshot while the app keeps running; it does not block scans.

### Point-in-time recovery (recommended for production)

A nightly dump can lose up to a day of results and audit events. For production, also enable
continuous WAL archiving so the database can be restored to any moment:

* **Managed PostgreSQL** (Amazon RDS, Azure Database for PostgreSQL, Google Cloud SQL and others):
  turn on automated backups with point-in-time restore. These are paid services; the cost depends
  on the provider and the retention chosen under D-4.
* **Self-managed:** an open-source tool such as pgBackRest (MIT licence) or WAL-G (Apache 2.0)
  with an off-host repository, or PostgreSQL's own `archive_command` plus `pg_basebackup`.

Keep the logical dumps as well: they restore into any server version and are what the drill below
checks.

## 3. Before restoring: what an older copy brings back

A restore returns the database to the moment of the backup. Security changes made **after** it are
undone and must be re-applied by hand from the audit trail of the old database (or your log
archive), before the restored database takes traffic:

* revoked sessions and deactivated accounts become valid again;
* removed project members regain access, and role changes are reverted;
* revoked or rejected internal-target approvals come back;
* platform-admin rights granted or removed since then are reverted.

If you cannot re-apply them reliably, revoke every session after the restore (everyone signs in
again):

```sql
UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'restore' WHERE revoked_at IS NULL;
```

Scans that were queued or running at backup time are recovered by the workers: a running scan's
lease is stale, so it is requeued (attempt counted, at most 3) or marked failed.

## 4. Restore procedure

Restore into a **new, empty database**, check it, then switch the app to it. Never restore over the
live database.

1. Stop the scan workers (SIGTERM: they stop claiming, wait up to 60 s for running scans and put any
   still unfinished back in the queue) and put
   the web app in maintenance or stop it, so nothing writes to the old database meanwhile.
2. Make sure the roles exist on the target server (from `roles.sql`, then set their passwords
   from your secret store). The grants in the dump refer to them by name.
3. Create the database and restore, as the owner role:
   ```sh
   createdb webcheck_restored
   sha256sum --check webcheck.dump.sha256
   pg_restore --version                          # must match the server's major version
   pg_restore --exit-on-error --single-transaction --dbname=webcheck_restored webcheck-YYYYMMDDTHHMMZ.dump
   ```
   Do **not** add `--no-owner` or `--no-acl`: they drop the ownership and grants the security
   model depends on (verify-db fails such a restore, step 5).
4. Bring the schema up to date and re-apply the role grants (both are safe to repeat). This step is
   required: a plain dump does not carry database-level privileges, so straight after `pg_restore`
   every role may create temporary tables again, and verify-db reports that as FAIL.
   ```sh
   export WEBCHECK_DATABASE_URL=postgresql://<owner>@<host>/webcheck_restored
   WEBCHECK_APP_DB_ROLE=webcheck_app WEBCHECK_WORKER_DB_ROLE=webcheck_worker python -m webcheck migrate
   ```
5. Check it:
   ```sh
   WEBCHECK_APP_DB_ROLE=webcheck_app WEBCHECK_WORKER_DB_ROLE=webcheck_worker python -m webcheck verify-db
   ```
   Every line must say PASS (exit status 0). It compares the policies and the protected function
   bodies with what the migrations create, so a weakened policy or a changed trigger fails. On a
   PostgreSQL major version other than 16 the policy expressions show WARN: compare `pg_policies` with
   a freshly migrated database by hand. Compare the `rows:` line with the source's, or with
   the counts recorded when the backup was taken.
6. Re-apply the security changes listed in §3, or revoke all sessions.
7. Point `WEBCHECK_DATABASE_URL` and `WEBCHECK_WORKER_DATABASE_URL` at the restored database,
   start the web app, check `/healthz` (`"database": "ok"`), then start the workers and check that
   `workers` is not empty.
8. Record the restore: who, when, which backup and why. Keep the old database until you are sure.

## 5. Restore drill

Restoring is only proven by doing it. `deploy/scripts/drill.sh` runs the whole cycle with the operators' scripts
(`deploy/scripts/backup.sh`, `restore.sh`) against throw-away `webcheck_demo_drill*` databases (docs/BACKUP_RECOVERY.md).
The drill is also automated as a test: `tests/test_restore_drill.py` runs on
every CI push. It fills a database through the app (projects, members, a role change, an
internal-target request, audit events), dumps it with `pg_dump --format=custom`, restores it with
`pg_restore --exit-on-error --single-transaction` into a new database and runs `verify-db`. It then
checks that the row counts match, that the application role still sees only its own projects in
the restored copy, that the audit trail is still append-only, that membership history survived,
and that a restore made with `--no-acl` is reported as FAIL.

Run the same steps by hand against a copy of production at least once, and again after any change
to hosting or backup tooling (the schedule follows D-4). Record each drill here.

| Date (UTC) | Who | Source | Dump size | Dump / restore time | verify-db | Row counts match |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-29 03:12 | Claude (P1 development) | Local test database after the drill test (PostgreSQL 16.15, schema 0016) | 75,881 bytes | 0.10 s / 0.12 s | 9/9 PASS | Yes (users 4, projects 5, project_members 7, websites 1, audit_events 10, project_membership_events 8, internal_targets 1) |
| 2026-12-31 10:26 | Claude (infrastructure workstream) | `deploy/scripts/drill.sh`: synthetic `webcheck_demo_drill` filled through the app (PostgreSQL 16.15, schema 0023); `backup.sh` + `restore.sh` | 98,542 bytes | 0.98 s / 2.31 s (with verify-db and migrate) | 24/24 PASS; `--no-acl` copy reported FAIL | Yes (users 4, projects 6, project_members 8, websites 1, audit_events 11, project_membership_events 9, internal_targets 1); RLS, append-only audit trail and membership history re-checked on the copy |

Since that drill, verify-db gained checks for function search paths, temporary-table rights, the
worker role's least-privilege grants and fingerprints of every policy and protected function body
(9 checks in that drill at schema 0016; 16 at 0019 with both roles set); the automated drill runs the current set on every push.

That first drill used a small test database only. It shows the procedure and the checks work; it
does not measure how long a production-sized restore takes.

## 6. Routine procedures

**Clearing a sign-in lockout early.** An address unlocks by itself 15 minutes after its tenth failure
(docs/SECURITY.md, sign-in lockout). To clear it sooner, for a user whose identity you have verified:

```sh
WEBCHECK_DATABASE_URL=... WEBCHECK_SECRET_KEY=... python -m webcheck unlock-signin user@example.com
```

Use the app role's URL and the web app's `WEBCHECK_SECRET_KEY`: the stored keys are HMACs of the
address with it, so with another key nothing matches (the command warns when it finds nothing). It
clears the recorded failures; sign-ins still in progress keep counting until they finish (seconds), so
a later outcome can never free another attempt's slot (review P1A-01). It prints what it cleared, exits
1 without changing anything if a sign-in held the address for more than 2 s (run it again), and writes
an `auth.unlock` audit event in the same transaction (before/after counts, whether an account exists;
no address), so an unlock that cannot be audited does not happen (review P1A-02). Record who asked for the unlock in your
ticketing system.

Rows from the earlier approximate counter (bucket prefix `login-fail:`, releases up to P0) are not
read and are purged by the maintenance task, so upgrading clears existing lockouts. Upgrades from
those releases already require stopping every old instance (next paragraph), so old and new counters
never run side by side (review I5-06).

**Credential vault (Phase 4).** Create a key pair on a trusted machine:
`python -m webcheck vault-keygen /etc/webcheck/vault` (production keys: no `--dev`). Put `<id>.pub` in the
web app's `WEBCHECK_VAULT_KEY_DIR` and both files in the scan workers' (the `.key` must stay mode 600 and
owned by the worker's user). Never put a `.key` file on a web server. Back the key directory up
**separately** from database backups: a database backup without the keys cannot be opened, and keys
without the database expose nothing. To rotate: create a new pair, deploy the `.pub` to the web app and
both files to the workers (the newest key id is current), run `python -m webcheck vault-rekey` with the
owner's database URL on a worker host, then remove the old `.key` everywhere and destroy its backups.

**Browser workers (Phase 3).** Isolated browser runs need, on the worker host:

* util-linux `unshare` (and `setpriv` when the worker runs as root), and unprivileged user namespaces
  enabled (`sysctl kernel.unprivileged_userns_clone=1` where it exists; on Ubuntu 24.04 also
  `kernel.apparmor_restrict_unprivileged_userns=0`, or an AppArmor profile that allows `userns` for the
  worker's Python);
* Playwright's Chromium (`python -m playwright install chromium`; set `PLAYWRIGHT_BROWSERS_PATH` if it is
  not in the default place, readable by the browser user);
* when the worker runs as root: a system account for the browser, without a shell or home
  (`useradd --system --no-create-home --shell /usr/sbin/nologin wcbrowser`), and a temporary directory
  every parent of which others may traverse (the runner refuses otherwise and says which);
* memory and CPU limits from the service manager or container (cgroups), e.g. `MemoryMax=2G` and
  `CPUQuota=200%` in systemd, or container limits: per-process address-space limits break Chromium. The
  service manager's cgroup also ends every sandbox if the worker process itself dies (`KillMode=control-group`,
  the systemd default; review P3-17);
* no Unix socket under the Python installation, its site-packages, the browsers or the `webcheck` package
  (the runner refuses to start otherwise), and no secrets there either: the sandbox can read them;
* PostgreSQL must not trust local connections on worker hosts (`trust` in `pg_hba.conf`), and secret files
  there must not be world-readable: defence in depth behind the sandbox's minimal root.

Real websites are browser-tested only with `WEBCHECK_BROWSER_TESTING=authorized` and the website owner's approved
authorisation (docs/SECURITY.md, "Browser testing authorisation").

**Upgrading from a version before P1 (schema below 0014).** Stop **every** old web app instance before
running the migration. Old instances keep running their own stale-scan recovery, which marks every
scan waiting in the new durable queue as "interrupted" (those rows have no heartbeat). Rolling
upgrades are safe again once every instance runs P1 or later (independent review, Q-06).

**Deploying a new version.** Run `python -m webcheck migrate` once (concurrent runs wait for each
other on an advisory lock), then restart the web app instances, then the workers. Send workers
SIGTERM, not SIGKILL: they stop claiming, give running scans up to 60 s to finish, put the rest
straight back in the queue (without counting an attempt; a scan whose cancel was requested is
cancelled) and exit. Another worker restarts those scans from the beginning. A killed worker's scans
are requeued only once their lease is stale (5 minutes), and that counts as an attempt.

**Stop timeout.** Give the worker service a stop timeout above 60 s (for example
`stop_grace_period: 75s` in Docker Compose, `terminationGracePeriodSeconds: 75` in Kubernetes,
`TimeoutStopSec=75` in systemd). Docker's 10 s and Kubernetes' 30 s defaults send SIGKILL before the
60 s grace ends; scans are then recovered only after 5 minutes, and lose an attempt.

**Embedded workers and pre-forking servers.** With `WEBCHECK_EMBEDDED_WORKERS` above 0, do not use a
pre-forking server's preload mode (`gunicorn --preload`): the master would start the worker threads.
Production runs no embedded workers by default.

**Clocks.** Keep worker hosts' clocks synchronised (NTP): heartbeats are written with the host's
time and compared with the database's, so a clock more than 5 minutes off makes live scans look
stale (the per-claim lease keeps the data intact, but the scan restarts).

**Scaling workers.** Start more `python -m webcheck worker` processes; each claims with
`FOR UPDATE SKIP LOCKED`, so no scan runs twice. `WEBCHECK_MAX_ACTIVE_SCANS` caps queued and
running scans across all instances.

**Health.** `/healthz` returns 503 if the database is unreachable, and lists the live `workers` and
the `queued` count; `warning` says when scans are queued but no worker is running.

**Rolling back a release.** Prefer restoring the previous version's code with the newer schema
(migrations add, they do not remove). If a schema downgrade is really needed, run
`alembic downgrade <revision>` with the owner role after a fresh backup (online only: offline `--sql`
downgrades are refused, because the data-loss checks need the database). Every check on the way down
runs before the first step: if any would lose data (audit events, internal targets, membership
history, active scans and others), nothing is changed and all the reasons are listed.

**After restoring or migrating, and monthly:** `python -m webcheck verify-db`.

**Suspected compromise of the application role.** Rotate its password and `WEBCHECK_SECRET_KEY`
(signs everyone out), revoke all sessions (§3), and review the audit trail. Each event records
`db_role` (which database role wrote it: this one the attacker cannot choose) and `context_user_id`
(the request context). Events written by the compromised role during the incident may be forged in
their `actor_id`, details and context, though not in their time or `db_role`; treat them as
claims, and check them against the web server's access logs. Row-level security
limits what a buggy query can read; it does not stop an attacker who controls the role, who can
choose its own request context.

## 7. Testing engines (Phases 5–9)

**What needs what.**

| Part | Runs in | Needs |
| --- | --- | --- |
| HTTP checks, safe probes, API tests, asset audit | Scan workers | Nothing extra (same SSRF-safe client) |
| Sign-in with a stored credential | Scan workers (`python -m webcheck worker`) | The vault's private key (`WEBCHECK_VAULT_KEY_DIR`, `*.key` mode 600). The web process never opens credentials in production |
| Isolated browser | Scan workers started as root (they drop to the `wcbrowser` user per run) | Playwright + Chromium, util-linux `unshare`/`setpriv`, unprivileged user namespaces, and `WEBCHECK_BROWSER_TESTING=local`. Only loopback targets; refused in production until real-target testing is approved |

**Website test profiles** are set on the website page (admins) or with
`PUT /api/websites/<id>/test-profile`. Scheduled scans use the profile too. Turning on data-changing API
tests needs the confirmation box (or `confirm_unsafe: true`) and appears in the audit trail as
`website.test_profile` with `unsafe_api_enabled: true`.

**Reports.** `/scans/<id>/report` (HTML, printable) and `/api/scan/<id>/report.pdf`. Set
`WEBCHECK_ORG_NAME` to print "Prepared for <name>" on them; nothing else is branded.

**Reviews and retest.** Testers mark findings on the website page; "Fixed" waits for the next scan
("Retest" runs one with the same profile), which marks the fix verified or reopened.

## 8. Demonstration (local, synthetic)

Everything below runs on one machine, on loopback, with invented data. Nothing connects to another host.

**One command** (an empty database owned by the owner role; app and worker roles as in §1):

```bash
WEBCHECK_DATABASE_URL=postgresql://webcheck:…@127.0.0.1:5432/webcheck_demo \
WEBCHECK_APP_DATABASE_URL=postgresql://webcheck_app:…@127.0.0.1:5432/webcheck_demo \
WEBCHECK_WORKER_DATABASE_URL=postgresql://webcheck_worker:…@127.0.0.1:5432/webcheck_demo \
PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers sudo -E demo/run_demo.sh
```

It migrates, grants the roles, creates a development vault key, starts the demo shop, the web app and one
worker, runs the whole workflow and leaves everything running for you to explore (Ctrl+C stops it). The same,
step by step:

```bash
# 1. PostgreSQL 16 with WebCheck's roles (see §1), then the schema
export WEBCHECK_DATABASE_URL=postgresql://webcheck:…@127.0.0.1:5432/webcheck_demo
python -m webcheck migrate
python -m webcheck vault-keygen --dev ./demo-vault            # development key: refused in production

# 2. The synthetic demo shop (prints its sign-in password)
export WEBCHECK_DEMO_PASSWORD=demo-$(python -c 'import secrets; print(secrets.token_hex(6))')
python demo/demo_app.py --port 8800 &

# 3. WebCheck: web app and one scan worker (root for the isolated browser; it drops privileges per run)
export WEBCHECK_SECRET_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')
export WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1 WEBCHECK_VAULT_KEY_DIR=./demo-vault WEBCHECK_EMBEDDED_WORKERS=0
export WEBCHECK_BROWSER_TESTING=local PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
python app.py &                                               # http://127.0.0.1:5000
sudo -E python -m webcheck worker --threads 1 &

# 4. The whole workflow over HTTP: project, website, credential, profile, scan, results, evidence, reports
python demo/walkthrough.py --webcheck http://127.0.0.1:5000 --demo http://127.0.0.1:8800 \
    --demo-password "$WEBCHECK_DEMO_PASSWORD" --out demo-output
```

Then sign in with the account in `demo-output/account.txt`, open the website page, review findings,
and retest. To see a fix verified, mark the "Protected operation answers without credentials" finding as
fixed, "deploy" the fix by restarting the demo shop with `WEBCHECK_DEMO_FIXES=private_orders`, and press
Retest: that finding shows "Fix verified"; a finding marked fixed but still present shows "Reopened".

The demo shop's planted flaws: a broken link and images, a console error and a failing script, missing
headers and a version banner, a session cookie without HttpOnly, reflected input, a SQLite syntax error
on a quote, a POST form without an anti-CSRF token, an `/admin` page any signed-in user can open, a stand-in
"jquery-3.4.1.min.js" (it only reports that version), and an API with a schema mismatch, an unenforced
security requirement, a slow endpoint and a 500 on malformed input.
