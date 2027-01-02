# Incident response

First steps for the incidents WebCheck's design anticipates. Every command below exists in this repository
(`python -m webcheck ...` is `webcheck/__main__.py`; `deploy/` scripts and files). Record every action (who, when,
what, why) in your ticketing system; WebCheck's own audit trail records the CLI actions marked *audited*.

**Always first:** preserve evidence before changing things: copy the logs of nginx, the web app and the workers
(container logs are rotated: `docker compose -f deploy/docker-compose.prod.yml logs --no-color > incident.log`),
and take a backup (`deploy/scripts/backup.sh`, or `docker compose ... run --rm backup`) so the audit trail as it
was is kept. Audit events record `db_role` (which database role wrote them: not forgeable by the app role) and
`context_user_id`; events written by a compromised role may have forged actors and details (OPERATIONS.md,
"Suspected compromise of the application role").

## 1. Leaked secret or credential

| What leaked | Contain | Rotate |
| --- | --- | --- |
| `WEBCHECK_SECRET_KEY` | Anyone holding it can forge session cookies and CSRF tokens. | New value in the `web_secret_key` **and** `worker_secret_key` secrets (or `/etc/webcheck/credentials/secret_key`), restart web and workers: every session ends. Existing sign-in lockout records no longer match (they are HMACs with the old key). |
| The app role's database password | Treat as compromise of the app role (§5 of OPERATIONS.md: it can read and change every project's rows). | `ALTER ROLE webcheck_app PASSWORD '<new>';` as an admin, update `db_app_password` and `app_database_url`, restart the web app; then revoke all sessions (below) and review the audit trail. |
| The worker role's or owner's password | Owner: full control of the schema. Worker: reads every project's scans. | `ALTER ROLE ... PASSWORD`, update the secret(s), restart the consumers; after an owner leak also run `python -m webcheck verify-db` (it compares policies and protected functions with what the migrations create). |
| `WEBCHECK_MONITORING_TOKEN` | Read access to `/metrics` and `/healthz/details` from the internal network only (nginx does not serve them). | New value in `web_monitoring_token` and `prometheus_monitoring_token`, restart web and Prometheus. |
| A stored **target** credential (a website's test account) | Revoke it at the target. | Delete it in WebCheck (website page), store the new one; it is sealed to the current vault key. |
| TLS private key | – | New certificate and key in `deploy/secrets/tls/`, `docker compose ... restart proxy`; revoke the old certificate with the CA. |

With Docker Compose, `deploy/scripts/make-secrets.sh` never overwrites: delete the file(s) to rotate, re-run it,
then apply the new database password with `ALTER ROLE` (the init script only runs on the first start of an empty
data volume).

Revoke every session (everyone signs in again), as the owner:
```sql
UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'incident' WHERE revoked_at IS NULL;
```

## 2. Vault private key compromised

A `.key` from `WEBCHECK_VAULT_KEY_DIR` (workers only) was exposed: whoever has it and a database copy can open
every credential sealed to it.

1. On a trusted machine: `python -m webcheck vault-keygen <dir>` (a new pair; the newest id becomes current).
2. Deploy `<new>.pub` to the web app's key directory and both new files to every worker (`*.key` mode 0600, owned
   by the worker's user; root-owned for browser workers).
3. On a worker host, with the owner's database URL and the key directory holding the old and new private keys:
   `python -m webcheck vault-rekey` (re-seals every credential to the current key; exit 1 lists any it could not
   open).
4. Remove the old `.key` everywhere and destroy its backups.
5. Because the old key could open the stored credentials, **also rotate those credentials at their targets**:
   re-sealing protects the future, not what may already have been read.

## 3. Compromised or misbehaving scan worker

Signs: unexpected egress (nftables counters `nft list table inet webcheck_egress`, the `webcheck-egress-blocked`
kernel log prefix), `worker_role_unsafe` or `browser_sweep` events, unexplained scan results.

1. Stop it: `docker compose -f deploy/docker-compose.prod.yml stop worker` (or `systemctl stop
   'webcheck-worker@*'`; Kubernetes: scale the Deployment to 0). Its scans are requeued and run elsewhere later.
2. Keep the container for analysis (`docker commit`/`docker export` before removing it) and its logs.
3. Assume it had: the worker database role (reads every project's scans), the vault private keys and
   `WEBCHECK_SECRET_KEY`. Rotate all three (§1, §2).
4. Check the browser build: `python -m webcheck browser-manifest verify /etc/webcheck/browser-manifest.json`
   (exit 1 lists every changed file) and rebuild the image from source rather than reusing it.
5. Check the database: `python -m webcheck verify-db` with the owner's URL and both role variables.

## 4. Data breach (database or backup copy exposed)

1. Establish what was exposed: which database or backup set, from when (the backup file names carry the time).
2. A copy contains: e-mail addresses, password hashes, session-token hashes, sealed credentials (useless without the
   vault private key, §2), scan results and evidence of every project, the audit trail.
3. Revoke all sessions (§1). Ask users to change their passwords; rotate the database role passwords.
4. If the vault key may also be exposed, follow §2 including rotating the target credentials.
5. Notify as your legal obligations require (data protection authority, customers): decision outside WebCheck.

## 5. Account takeover

1. Stop the account at once: `python -m webcheck deactivate-user user@example.com` (with `WEBCHECK_DATABASE_URL`
   set; it ends all its sessions now; *audited*).
2. If it was a platform administrator: `python -m webcheck revoke-admin user@example.com` (*audited*), then review
   what it approved (internal targets) and changed in the audit trail.
3. Review its project memberships and recent actions in the audit trail; undo unwanted changes in the app.
4. After verifying the owner's identity, let them back in: `python -m webcheck activate-user user@example.com`
   (*audited*); they set a new password.
5. A user locked out by the sign-in lockout (10 failures, 15 minutes) after an attack, once their identity is
   verified: `WEBCHECK_SECRET_KEY=<the web app's> python -m webcheck unlock-signin user@example.com` (*audited*).
6. Many accounts at once (credential stuffing): nginx already limits sign-in POSTs per address
   (`limit_req zone=signin`); lower its rate in `deploy/nginx/nginx.conf`, and block offending networks at the edge.

A user can end their own other sessions: "Sign out everywhere" (POST `/logout` with `everywhere=1`) or the
sessions list (`/api/account/sessions`).
