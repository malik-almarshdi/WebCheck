# Security policy

What WebCheck guarantees, how it is operated safely, and how security problems are reported and handled.
The detailed design, every review finding and the decisions are in `docs/SECURITY.md`.

## Reporting a vulnerability

Report suspected vulnerabilities in WebCheck privately to the security contact of the organisation that
operates the installation (**to be named before release: decision D-12**), not in a public issue. Include the
version (`/healthz/details` or the footer), the steps, and the impact. The operator sets the response time (suggested: acknowledged within 2 working days); reports are handled under `docs/INCIDENT_RESPONSE.md`. Please do not test against installations you do
not operate, and never against the websites other people scan with WebCheck.

## Supported versions

Only the latest release on the main line receives security fixes. Upgrades follow `docs/UPGRADE.md`;
database migrations are applied with `python -m webcheck migrate` and checked with `verify-db`.

## Security commitments (each enforced in code and covered by tests)

**Access.** Accounts with salted scrypt password hashes; TOTP two-step sign-in, required for platform
administrators in production by default; optional OpenID Connect single sign-on; server-side sessions
(revocable at once: sign-out, sign out everywhere, password change or reset, deactivation, administrator
action); sign-in throttling per address and per IP, with a known-device allowance so strangers cannot lock
owners out; CSRF tokens and Origin checks; project roles, deny by default, enforced in the application and by
PostgreSQL row-level security; invitations that do not reveal which addresses have accounts.

**Scanning safely.** Only public addresses on standard ports; DNS pinned against rebinding; every redirect
re-checked; private, loopback, link-local and cloud-metadata addresses never reachable (`NEVER_ALLOWED`);
internal targets only with a two-person approval for named networks, ports and a limited time; safe probes
only (no data-changing requests unless explicitly allowed per website); the browser isolated in a sandbox
behind an egress proxy with its own policy; scan, browser and request limits.

**Secrets.** Stored test logins sealed with the vault's public key (X25519 + AES-256-GCM), opened only by scan
workers, bound to the origin they were stored for, and audited at every use; vault private keys never in
the web process or the database; application secrets from files (`WEBCHECK_*_FILE`) in production; secret
values redacted from logs, evidence and reports; two-step sign-in secrets encrypted; tokens (invitations,
resets, sessions) stored as hashes only.

**Accountability.** Append-only audit trail (only the owner role may purge it) for sign-ins, account
changes, membership, credential use, evidence and report access, approvals and refused actions; membership
history written by the database itself.

**Operations.** Production refuses unsafe settings at start-up (debug, development bypasses, lab CAs, insecure
cookies, weak secrets); least-privilege database roles verified at start-up and by `verify-db`; minimal public
health endpoint, details and metrics behind a token; dependencies pinned with hashes; containers run as
non-root with read-only file systems (`deploy/`).

## Data handling

* Scan results, findings and evidence are kept per project for its retention period (365 days by default,
  configurable per project) and then deleted by the worker; audit events and membership history are kept.
* Evidence of scans that signed in is visible to testers and above only.
* Backups contain all of the above; they are encrypted and access-controlled by the operator
  (`docs/BACKUP_RECOVERY.md`). Vault private keys are backed up separately from the database.

## Known limitations

WebCheck does not claim complete vulnerability detection; measured detection and its limits are in
`docs/QA_REPORT.md`. Open items and accepted residual risks are listed in `docs/SECURITY.md` and in the
production-readiness report.
