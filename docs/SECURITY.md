# Security model (P0)

> ⚠️ **Not production-ready for authenticated browser testing.** No browser automation exists or
> may be enabled, and no internal target may be approved or connected, until every item of the
> [browser-testing gate](#gate-before-authenticated-browser-testing) is done and independently
> tested. What is production-ready after P0: the HTTP scanner and the quality platform (accounts,
> projects and roles, audit trail, monitoring), deployed with the two database roles described below.

This describes what is in place on `feature/saha-p0-hardening`, what is not built yet, and
which decisions are still open. Finding numbers (F-xx) refer to the implementation-readiness
review. Nothing here assumes anything about Saha's identity provider, infrastructure,
retention policy or approved internal environments: those are listed under
[Pending decisions](#pending-decisions).

## Access control (F-01)

* **Projects** own websites and their scans. Every account has a personal project, which
  cannot be shared. Team projects have members with one role each:

  | Role | May |
  | --- | --- |
  | viewer | see websites, scans, results, alerts and members |
  | tester | + start and cancel scans |
  | admin | + add, change and delete websites; monitoring; project audit log; request internal targets |
  | owner | + manage members and roles; rename the project |

* **One permission table** (`webcheck/policy.py`, `PERMISSIONS`), deny by default. Every
  website, scan, history, dashboard, project and target route goes through it. Non-members
  get 404 (existence is not revealed); members whose role is too low get 403, and the
  refusal is audited.
* **Platform administrators** (`users.is_platform_admin`) approve internal targets and see
  the full audit log. They hold no project rights through the flag. The flag is granted
  only from the command line: `python -m webcheck grant-admin EMAIL` / `revoke-admin`.
* A project always keeps at least one owner (checked under a row lock, so two concurrent
  demotions cannot both succeed).
* Tests: `tests/test_projects_roles.py` generates a role × action matrix from the table,
  and a snapshot test makes any change to the table a deliberate, reviewed change.
  `tests/test_review_m1.py` walks every route with an id in the URL map as a non-member
  and as an anonymous visitor.

## Sessions (F-06)

* Server-side (`user_sessions`). The cookie holds a random 256-bit token; the database
  holds its SHA-256.
* A session ends 7 days after sign-in or after 24 hours unused.
* Sign-out revokes the session on the server, so a copied cookie stops working at once.
  "Sign out everywhere", `python -m webcheck deactivate-user EMAIL` and expiry revoke every
  session of the user. Users can list and end their own sessions (`/api/account/sessions`).
* Cookie: HttpOnly, SameSite=Lax; in production Secure and `__Host-` prefixed.
* Tests: `tests/test_sessions_revocation.py` copies the cookie into a second client and
  checks it is refused after each kind of revocation.

## Passwords (F-07)

scrypt N=2^15, r=8, p=3 (an OWASP-equivalent setting, 32 MiB per hash), upgraded at the
next sign-in for older hashes. Argon2id would need a new dependency (argon2-cffi, MIT):
decision D-7.

## Audit trail (F-03)

* `audit_events` records sign-in outcomes (without the attempted e-mail for unknown
  accounts), sign-out, session revocation, registration, account activation, admin grants,
  project and membership changes, website changes, scan starts and cancellations, target
  requests and decisions, and refused actions.
* Where a change is made, its event is written in the same transaction.
* Details are sanitised: keys that look like secrets are replaced, URLs are stored with
  secrets redacted, strings are capped at 500 characters.
* **Separate database roles (review R-06).** A trigger (migration 0013) refuses UPDATE
  always, and allows DELETE and TRUNCATE only for the role that owns `audit_events`: the
  owner/migration role, used for retention purges once D-4 is decided. The application
  connects as a **different role** with only `INSERT` and `SELECT` on `audit_events`; it
  owns no table, trigger or function, so it cannot switch the protection off. Set up:
  1. a database administrator creates the role: `CREATE ROLE webcheck_app LOGIN PASSWORD '...'`;
  2. with the owner's URL: `python -m webcheck migrate` then `python -m webcheck grant-app-role webcheck_app`
     (or set `WEBCHECK_APP_DB_ROLE=webcheck_app` and `migrate` re-applies the grants after every upgrade);
  3. run the app with `WEBCHECK_DATABASE_URL` for `webcheck_app`.

  **Production refuses to start** when the app's role is a superuser, owns `audit_events`,
  or holds UPDATE, DELETE or TRUNCATE on it. Development and testing log a warning instead.
  The check also refuses a role that is a *member* of the owner role, even NOINHERIT (review
  N-03), and one holding TRIGGER on the table.
* **Remaining limits:** whoever holds the owner's credentials can still purge or drop the
  table; and the app role can insert events with any `at` and actor fields (review N-04), so
  those fields are the app's claims. Shipping events to an external, write-once log store, and
  forcing `at = now()` in an insert trigger, are the next steps (D-2).

## Outbound connections

### HTTP scans (unchanged rules, F-16 narrowed)

`scanner/url_safety.py` and `scanner/pinned_connection.py` are unchanged except that the
development switch `WEBCHECK_DEV_ALLOW_HOSTS` can now reach only loopback addresses and
is ignored when `WEBCHECK_ENV=production`. HTTP scans never reach internal targets.

### Browser isolation (F-04, F-05)

**Requirement (from the P0 brief):** default-deny networking; access only to explicitly
approved internal staging targets; cloud metadata and all unapproved internal destinations
stay blocked.

**Built in P0 (policy):**

* `webcheck/egress.py` `decide()` is the single rule. It allows a connection only to a
  public address under the scanner's existing SSRF rules, or to an approved, unexpired
  internal target, matching its exact host name, an approved port, and with every resolved
  address inside the approved networks. Everything else is denied.
* Never reachable, even by approval: **one shared list** in `scanner/url_safety.py`
  (`NEVER_ALLOWED_NETWORKS`, `METADATA_HOSTNAMES`, `is_metadata_host`), used by both the HTTP
  scanner and `decide()` (review R-01): cloud metadata over IPv4 and IPv6 (169.254.169.254,
  fd00:ec2::254 for AWS, fd20:ce::254 for Google Cloud, 100.100.100.200, 192.0.0.192, and the
  metadata host names), loopback, link-local, unspecified, multicast, broadcast and reserved
  ranges, also in IPv4-mapped, NAT64 and 6to4 forms. Requests whose networks overlap it are refused.
* Internal targets (`internal_targets`): requested by a project admin (exact host name,
  private networks of at most /24 or /64, ports, reason, at most 90 days), and approved by
  a platform administrator who is **not the requester and has never been a member of the
  project in any role** (review R-04, N-02: one person may hold several accounts, or leave,
  approve and rejoin; the membership history comes from the append-only audit trail), while the
  requester is still a project admin (R-05). Approvals expire and can be revoked. Every step is
  audited. **Nothing is approved by default.**

  **Accepted risk until decision D-1 (identity provider):** one person holding a platform-admin
  account *and* a completely separate account that requests from a project the admin account
  never joined cannot be told apart from two people. Mitigations meanwhile: registration stays
  closed in production, accounts are created by administrators (`create-user`), platform-admin
  rights are granted from the command line and audited, and every approval records both
  accounts. SSO that ties accounts to people (D-1) closes this.

  **Retention dependency (review N-10):** the "never a member" rule reads the membership
  history (`project.create`, `member.add`, `member.role_change`, `member.remove`) from
  `audit_events`. Any retention purge decided under D-4 must keep those events, or the history
  must first move to its own never-purged table; otherwise a former member becomes eligible again.
* Tests: `tests/test_egress_targets.py`, including the "never reachable" probe suite.

**Not built (depends on D-2, D-3, D-5):**

1. Browser workers in a separate container or VM, on a network with **no route out** except
   the egress proxy (an internal Docker network or a Kubernetes NetworkPolicy, D-2).
2. An egress proxy that resolves each host itself, calls `decide()` with those addresses,
   and connects only to them (DNS pinning). It also handles WebSocket upgrades, and it is
   the only DNS the workers can use.
3. Chromium hardened for this: WebRTC disabled or forced through the proxy, QUIC off,
   service workers blocked, downloads off, a fresh context per run, no saved state.
4. **Gate before any authenticated browser testing:** the probe suite run from *inside* a
   worker (HTTP, HTTPS, WebSocket, WebRTC, DNS rebinding, IPv6 and redirect cases) must show
   every unapproved request failing, with evidence kept with the release.

Playwright's `page.route()` is not a security boundary (service workers bypass it): the
network and the proxy are.

## Credentials for authenticated tests (F-02, not built)

Not built in P0: nothing needs it until browser automation, which is out of scope. The
design is envelope encryption (a per-secret data key, wrapped by a key held outside the
database). The choice between an environment secret and a cloud KMS is decision D-3.
Secrets must never appear in logs, audit details, reports, screenshots or traces.

## Authorisation under concurrency (review R-02)

Every write that depends on a role re-reads it inside the writing transaction: member
changes from the locked member rows (FOR UPDATE), website writes and target requests from
the membership row read FOR SHARE, scan starts inside the scan INSERT. A concurrent removal
or demotion either commits first, and the write is refused, or waits for the write to commit.
Tests: `tests/test_review_round2.py`.

## Failure behaviour

* **Database outage:** requests that need the database answer 503 with `Retry-After`; nobody
  is signed in while it is down, and a sign-out that cannot reach the server says so (the
  session is ended on the next successful sign-out). The anonymous scanner page still loads.
* **Concurrent website delete and scan save (review N-09, Low):** deleting a website while one
  of its scans is being saved can deadlock in PostgreSQL. One side is cancelled: the delete
  answers 503 (retry it), or that scan's alerts are skipped (logged as `notify_failed`).
  No data is corrupted. Fix planned: lock the website first when saving a scan.
* **Rollback (review R-03):** downgrades never delete data to fit. Below 0008 the downgrade
  refuses while websites lack a creator, a user has one address in two projects, or team
  projects exist; 0009 and 0010 refuse while the audit trail or target records hold rows.
  Rolling back past 0009 would remove the audit trail, so export it first. Known limit
  (review N-05): the checks run step by step, so a refused rollback from head stops after the
  later, harmless steps (0013 to 0011) have run; upgrade again to return to head.

## Supply chain (F-15)

Actions pinned to commit SHAs, `requirements-lock.txt` with hashes (CPython 3.12) installed
in CI with `--require-hashes`, a CycloneDX SBOM from the audit job, and pinned lint and
audit tools. Open: the `postgres:16` CI image is tag-pinned, not digest-pinned. Automated
dependency updates (Dependabot) are free but change repository behaviour, so they are not
enabled here.

## Content Security Policy (F-14)

`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none';
frame-ancestors 'none'; ...`. No inline scripts, styles or event handlers. A test keeps
templates and scripts that way.

## Open findings (Low and Informational)

From the independent review of PR #2. None blocks P0; each is tracked in
[issue #3](https://github.com/malik-almarshdi/WebCheck/issues/3).

| ID | Severity | Finding | Planned fix |
| --- | --- | --- | --- |
| R-08 | Low | Members removed from a project keep its alerts (site URL, scan time) | Hide or delete them on removal, or filter by current membership |
| R-09 | Low | State-changing API routes with no body accept non-JSON requests without an `Origin` header (cross-site protection rests on the Origin check and SameSite cookies) | Require `application/json` or a CSRF header on every state-changing API route |
| R-10 | Low | Target requests accept malformed host names and any port (22, 5432, 6379) | Validate LDH/IDNA labels; HTTP(S) ports only unless a decision says otherwise |
| R-11 | Low | Some audit writes are best-effort (`scan.start`, `scan.cancel`, `authz.denied`) | Same transaction as the action, or fail the request |
| R-13 | Low | Lock file includes test packages; CI `postgres:16` image pinned by tag only | Split runtime and test locks; pin the image digest |
| R-14 | Info | Viewers see internal-target requests; members see each other's e-mail; owners can probe whether an e-mail has an account | Admin-only target listing |
| N-04 | Low | The app role can insert audit events with any `at` or actor values | BEFORE INSERT trigger forcing `at = now()`; write-once log store later |
| N-05 | Low | A refused rollback stops at an intermediate revision | Run all refusal checks before the first downgrade step |
| N-07 | Low | Scan cancel does not re-check the role inside a transaction | Re-check in the `request_cancel` update |
| N-08 | Low | Azure WireServer `168.63.129.16` counts as public | Add to the shared never-allowed list if Azure hosting is possible (D-2) |
| N-09 | Low | Website delete during a scan save can deadlock (503 on one side) | Lock the website first when saving a scan |
| N-10 | Low | Retention could erase the membership history the approval rule reads | Keep those events, or move the history to its own table (D-4) |
| — | Info | The TRIGGER-privilege part of the production audit-role check has no test | Add one |
| — | Accepted risk | A fully separate second account can approve its holder's own target | SSO binding accounts to people (D-1) |

## Gate before authenticated browser testing

All of these, independently reviewed, before any browser automation or internal target is used:

1. F-04: worker network with no route out except the egress proxy (D-2).
2. Egress proxy that resolves each host, calls `egress.decide()`, connects only to the checked
   addresses, handles WebSocket upgrades and is the workers' only DNS.
3. Hardened Chromium: no WebRTC leaks, QUIC off, service workers blocked, fresh context per run.
4. F-02: credential vault (D-3).
5. The in-worker probe suite (HTTP, HTTPS, WebSocket, WebRTC, DNS rebinding, IPv6, redirects) passes.
6. Decisions D-1 to D-8 answered.

## Pending decisions

| Id | Decision | Why it matters | Default until decided |
| --- | --- | --- | --- |
| D-1 | Identity provider: OIDC SSO (which one?) or local accounts with MFA | F-10 account lifecycle, MFA | Local accounts, closed registration, CLI-created users |
| D-2 | Where workers run (Docker on a VM, Kubernetes, other) | The isolated network and egress proxy (F-04), the worker service (F-09), the audit log role | Not built; browser automation not started |
| D-3 | Key management for the credential vault (environment secret or cloud KMS, paid) | F-02 | Not built; no credentials stored |
| D-4 | Retention for results, artifacts and audit events | F-17, audit purges | Nothing purged except sessions (30 days after end) and rate-limit counters |
| D-5 | Which internal environments may be tested, and who approves them | F-05 approvals | No targets approved; two-person rule enforced |
| D-6 | Artifact storage (disk or an existing object store) | F-17 | Not built |
| D-7 | Argon2id (argon2-cffi, MIT) or keep scrypt | F-07 | scrypt at an OWASP-equivalent setting |
| D-8 | E-mail (SMTP) for invitations, verification and alerts | F-20 sign-up enumeration, F-10 | In-app only; registration closed in production |
