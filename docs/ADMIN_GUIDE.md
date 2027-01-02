# Administrator manual

For platform administrators (accounts, approvals, security) and project owners or admins (projects,
members, credentials). Installation and deployment are in `docs/INSTALL.md` and `docs/DEPLOYMENT.md`; every
setting is in `docs/CONFIGURATION.md`.

## 1. Roles

| Role | Where | Can |
|---|---|---|
| Platform administrator | the whole installation | manage accounts (deactivate, activate, unlock sign-in, reset links, reset two-step sign-in, sign out everywhere); approve or reject internal-target requests (never their own, never for a project they belong to or belonged to); read the global audit trail. Granted only from the command line (`python -m webcheck grant-admin EMAIL`). |
| Owner | one project | everything an admin can, plus members and roles, rename, retention |
| Admin | one project | websites, test profiles, stored test logins (credentials), environments, internal-target requests |
| Tester | one project | start and cancel scans, review findings, open evidence of signed-in scans |
| Viewer | one project | see websites, scans, results and reports; not evidence captured while signed in (SEC-03) |

Every permission is in `webcheck/policy.py` (deny by default) and enforced twice: in the application and by
PostgreSQL row-level security.

## 2. Accounts

* **Creating accounts.** In production public registration is closed (`WEBCHECK_REGISTRATION=closed`).
  People get accounts by **invitation** to a project (section 3), through single sign-on with
  `WEBCHECK_OIDC_AUTO_CREATE=1`, or from the command line:
  `WEBCHECK_NEW_USER_PASSWORD=… python -m webcheck create-user EMAIL` (owner database URL).
* **Two-step sign-in (TOTP).** Each person turns it on under *Account → Security* (their e-mail address in the
  menu bar) with any authenticator app; they get ten single-use recovery codes. `WEBCHECK_REQUIRE_MFA` makes
  it mandatory: `admins` (production default: platform administrators) or `all`. An account that must use it
  and has not set it up can only set it up or sign out. A second factor done at the identity provider (OIDC
  `amr`) counts.
* **Lost device.** *Admin → Accounts → Reset 2-step* turns the second factor off and signs the account out
  everywhere; the person sets it up again at their next sign-in. Audited (`admin.mfa_reset`).
* **Forgotten password.** With e-mail configured, people use *Forgot your password?* on the sign-in page.
  Without e-mail, *Admin → Accounts → Reset link* creates a one-time link (valid 60 minutes, shown once) to
  give the person through a channel you trust. A reset signs out every session of the account.
* **Locked sign-in.** Ten failed sign-ins for an address in 15 minutes lock it for new browsers; browsers that
  signed in to it before keep their own allowance (SEC-05). *Unlock sign-in* (or
  `python -m webcheck unlock-signin EMAIL`) lifts the lock at once.
* **Leavers and lost laptops.** *Deactivate* ends every session at once and blocks sign-in; *Sign out* ends
  every session but keeps the account.
* **Password changes** (*Account → Security → Change your password*) sign out every other session.

## 3. Projects and members

* A project's **owner** invites people: *Projects → the project → Members → Invite* with an address and a
  role. The answer is the same whether or not the address has an account (SEC-04). With e-mail configured the
  invitation is e-mailed; otherwise the one-time link is shown once, to pass on yourself. It is valid for
  7 days; *Open invitations → Withdraw* cancels it.
* The person accepts by opening the link **and** signing in with (or creating an account for) the invited
  address. Nobody else can use it, even with the link.
* Roles change and members are removed on the same page. A project always keeps at least one owner.
* Personal projects cannot be shared; create a team project.

## 4. Websites, credentials and internal targets

* Websites are added by project admins. Only public addresses on standard web ports can be scanned
  (`scanner/url_safety.py`); private, loopback, link-local and cloud-metadata addresses are refused.
* **Stored test logins** (credentials) are sealed with the vault's public key in the web process and opened
  only by scan workers, for the origin they were stored for (SEC-01). Every use is in the audit trail
  (`credential.use`, SEC-10). Values are never shown again; rotate by entering a new secret.
* **Internal targets** (private addresses) need a request from a project admin and approval by a different
  platform administrator (two-person rule), for named networks and ports, for at most a limited number of
  days. An approval widens only the isolated browser's egress, for hosts in a browser run's scope (for example a
  public website whose pages call a private API host). A private address cannot itself be registered as a website,
  and the HTTP scanner refuses private addresses, so private websites are not scanned in this release.
* **Browser testing authorisations** (`WEBCHECK_BROWSER_TESTING=authorized`). The isolated browser tests a real
  website only with its owner's authorisation. A project **owner** records it on the project page: who authorised
  testing and how to reach them, where the written authorisation is kept (ticket, signed letter), the host names the
  browser may connect to (the website's own host first; at most 10, `*.example.com` allowed), whether other public
  hosts may load, whether intrusive probes were separately authorised, and for how many days (1–90). A **platform
  administrator who never belonged to the project** approves it on the administration page, after checking the
  written authorisation; WebCheck cannot verify the signature itself. The worker checks it when every run starts:
  expired, revoked, pending or not matching the website's current address means no browser run (the check is
  reported as skipped with the reason). On a server with `authorized`, the scan's **HTTP** probes (injection,
  reflection, redirect and file probes, the sign-in rate-limit probe) also run only under an active authorisation
  that allows intrusive testing; otherwise they are reported as skipped with that reason. If several authorisations
  are active, the most recently approved one decides. Moving a website revokes its authorisations. Owners and platform
  administrators can revoke at any time; a run that has already started finishes (at most 150 seconds). Every
  request, decision, revocation and run decision is in the audit trail (`browser_auth.*`, `browser.run`).

## 5. Audit trail

Every security-relevant action is recorded, append-only, with who, what, when, from where and the outcome:
sign-ins and failures, two-step sign-in events, password changes and resets, invitations and acceptances,
role changes, credential creation, rotation and **every use**, evidence downloads (and refusals), report
views and downloads, target requests and decisions, account administration, and refused actions
(`authz.denied`). Project owners and admins see their project's trail on the project page; platform
administrators see everything on the admin page. Audit events outlive scans (retention does not purge them).

**Shipping the trail off the system.** `python -m webcheck audit-export --state FILE --out FILE`, run with the
owner's URL, appends every event not exported yet as JSON Lines and remembers where it stopped. Schedule it (every
few minutes) and ship the output to the company's log system (a SIEM, Cloud Logging) or to a bucket with a
retention lock, so the record survives the loss or compromise of the database:

* **Complete, including late commits.** An event's id is taken when it is written, but the event becomes visible
  only when its transaction commits. Every id skipped below the export point is remembered and looked up again on
  each run, so an event from a long transaction is exported when it appears (out of id order, in chain order).
  A gap still empty after `--gap-hours` (default 24) is almost always a rolled-back transaction: it is reported
  on stderr and kept in the state file's `abandoned` list.
* **Tamper-evident, within limits.** Each line carries a SHA-256 chain over all lines before it, and
  `audit-export --verify FILE` names the first line that was changed, removed or reordered. The chain is not
  keyed, and cutting lines off the end leaves it valid. Both are caught only against a head kept elsewhere: each
  run prints the head to stderr. Ship those heads to a separate system and check with
  `--verify FILE --expect-head HEX`.
* **Crash-safe with `--out`.** The output is synced, then the state, including the file's length, is saved.
  A batch whose state was never saved is cut off and written again. A file shorter than recorded is refused, and
  so is an existing output with no state file: a lost or mistyped `--state` never erases an archive. A lock file
  next to the state allows one exporter at a time. Without `--out` (stdout), use it only to inspect.
* The output holds what the audit pages show: secrets were removed when the events were written.

## 6. Monitoring and operations

* `GET /healthz` (public): `{"ok": true, "status": "ok"}` or HTTP 503.
* `GET /healthz/details` and `GET /metrics`: queue, workers, database and Prometheus metrics, with
  `Authorization: Bearer $WEBCHECK_MONITORING_TOKEN` (or as a platform administrator). See `docs/MONITORING.md`.
* Backups, restores, upgrades and incidents: `docs/BACKUP_RECOVERY.md`, `docs/UPGRADE.md`,
  `docs/INCIDENT_RESPONSE.md`. Database privileges are checked with `python -m webcheck verify-db`.

## 7. Single sign-on (optional)

Set `WEBCHECK_OIDC_ISSUER`, `WEBCHECK_OIDC_CLIENT_ID`, `WEBCHECK_OIDC_CLIENT_SECRET` (or `_FILE`) and
`WEBCHECK_PUBLIC_URL`; register `WEBCHECK_PUBLIC_URL/auth/oidc/callback` as the redirect URI at the
provider (confidential client, authorization code flow). Optional: `WEBCHECK_OIDC_ALLOWED_DOMAINS`,
`WEBCHECK_OIDC_AUTO_CREATE=1`, `WEBCHECK_OIDC_LABEL`, and `WEBCHECK_PASSWORD_LOGIN=0` to turn password
sign-in off. Existing accounts are linked by verified e-mail address on first single sign-on.
