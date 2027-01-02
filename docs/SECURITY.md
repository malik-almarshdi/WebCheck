# Security model (P0 and P1)

> ⚠️ **Not production-ready for authenticated browser testing.** No browser automation exists or
> may be enabled, and no internal target may be approved or connected, until every item of the
> [browser-testing gate](#gate-before-authenticated-browser-testing) is done and independently
> tested. What is production-ready after P0 and P1: the HTTP scanner and the quality platform
> (accounts, projects and roles, audit trail, monitoring, the durable scan queue), deployed with the
> three database roles described below and backed up as in [OPERATIONS.md](OPERATIONS.md).

This describes what is in place on `feature/p1-platform-foundations`, what is not built yet, and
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

## Row-level security (F-11, P1)

PostgreSQL enforces project isolation as well as the application (migration 0015). Row-level
security is enabled on projects, project_members, websites, scans, findings, notifications,
alerted_issues, internal_targets and project_membership_events.

* **Who is asking.** At the start of every transaction the app sets `webcheck.user_id` (the
  signed-in user), `webcheck.owner_session` (an anonymous visitor's scans) and
  `webcheck.platform_admin` with `set_config(..., true)`, so the values end with the transaction
  and cannot leak to the next request on a pooled connection. They are set per request when the
  user is loaded and reset at teardown. With none set, the policies show nothing.
* **What the policies allow.** A project's rows are visible to its members; anonymous scans to
  the session that started them; platform administrators may read and lock (but never change)
  memberships while deciding on a target. Inserts into another user's project are refused. Global
  counts for the server-wide scan limits come from a SECURITY DEFINER function, so the limits stay
  global while the web role sees only its own rows.
* **Roles.** The owner (migration) role bypasses RLS, as PostgreSQL does for owners. The web app's
  role is subject to it; **production refuses to start** if that role is a superuser, has
  BYPASSRLS, is (a member of) the owner, or is registered as a system role. Scan workers run as a
  separate role registered as a *system* role (`python -m webcheck grant-worker-role ROLE`), which
  sees every project's rows; `python -m webcheck worker` refuses to start in production if its role
  is not one, or could alter the audit trail.
* **Tests** (`tests/test_rls_p1.py`, run as the real roles): with every project filter in
  `webcheck/policy.py` removed (a simulated query bug), one user still sees nothing of another's
  projects, while the same bug leaks with the owner role (the baseline); raw SQL as the app role
  sees, changes and inserts only the actor's rows, and nothing without an actor; the app role
  cannot register itself as a system role or rewrite the membership history.
* **Isolation, not roles.** The policies separate projects: they decide which projects' rows a
  user's requests can reach. Roles within a project (viewer, tester, admin, owner) are enforced by
  the application (`webcheck/policy.py`, re-checked inside each writing transaction), not by the
  policies: at the database level any member's request may change the project's rows. A project
  with no members can be seen and joined only by the user who created it, during creation
  (`projects.created_by`, set by the database: migrations 0018 and 0019, review P1-R06 and V5);
  orphaned and existing projects cannot be claimed.
* **Functions.** Every trigger and SECURITY DEFINER function runs with
  `search_path = pg_catalog, public, pg_temp`, and `grant-app-role` revokes TEMPORARY on the
  database from PUBLIC, so no temporary table can shadow what they read or write (review P1-R01,
  migration 0017). `verify-db` checks both.
* **Limit.** RLS catches query bugs in the application. It does not stop an attacker who controls
  the web role's connection, who can set any request context; it limits that attacker to the
  web role's grants (no UPDATE or DELETE on the audit trail, no system role).

## Scan queue and workers (F-09, F-19, P1)

Scans are rows in PostgreSQL (`scans.status = 'queued'`), started in one transaction with their
audit event and the per-owner and server-wide limits (taken under an advisory lock, so concurrent
starts on several app instances cannot exceed them). Workers claim with `FOR UPDATE SKIP LOCKED`,
hold a lease renewed by a heartbeat, and a scan whose worker died is requeued (at most 3 attempts)
or failed. Cancellation re-checks the caller's role in the same transaction and reaches a scan on
any worker within seconds. Details and tests: [WORKER_ARCHITECTURE.md](WORKER_ARCHITECTURE.md).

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

## Sign-in lockout (issue #5)

An e-mail address is refused while it has **10 (`MAX_FAILED`) failed sign-ins in the last 15 minutes
(`LOCK_MINUTES`)**, whether or not an account exists (`webcheck.ratelimit.FailureLock`, used by
`AuthService.authenticate`). The answer is HTTP 429 "Too many failed sign-ins for this e-mail address",
even for the right password.

- **Exact count.** Failures are stored per whole second in `rate_limits` (bucket = `login-lock:` + an
  HMAC-SHA256 of the normalised address with the secret key; no raw address). A failure recorded in
  second *t* counts while the current second is below *t* + 900, on both sides of any boundary. The
  previous counter was an estimate (current window + previous window × remaining share), which let
  failures straddling a 15-minute boundary add up to less than 10 (issue #5).
- **Reserved before the password check.** Each attempt first takes a per-address advisory lock
  (`pg_advisory_xact_lock(int, int)`, a key space separate from the scan queue's), counts the address's
  *recorded* failures plus *pending* attempts (a second bucket, `login-lock-pending:`) in the window and,
  if there are fewer than 10, adds itself as pending; only then is the password checked. Exactly one
  outcome follows, each under the same lock: a failure moves the attempt from pending to recorded; a
  success deletes the recorded failures and its own pending entry, **but not other attempts still in
  flight**, which stay counted and are recorded when they fail. So at most 10 password checks per
  address can start in any 15 minutes, however many requests arrive at once, in however many
  processes, and a success never makes room for guesses already running (closes review I5-03). An
  attempt that never reports (a crashed process) stays pending until the window passes (fail closed).
  Before issue #5 the lock was checked before and counted after the check, so concurrent requests
  could all pass.
- **Bounded.** A refused attempt records nothing, so a lock ends 15 minutes after the failures that
  caused it, however often the address is tried meanwhile; there is no escalation and no permanent lock.
- **Order and unchanged protections.** The per-IP limit (30 per 10 minutes, `SharedRateLimiter`, an
  estimate, which is fine for a rate) is checked first, and a request it refuses reserves nothing.
  Unknown and real addresses take the same path, the same reservation, one password-hash check and the
  same SQL statements each (an unknown address's failure also runs the per-account `UPDATE`, against an
  id that cannot exist; tested by recording the statements, closes review I5-09), so the answers are
  identical. The remaining cost difference (a real row write, about 0.1 ms, review P1A-03) is far below
  the password hash's own variation (about 20 ms). Audit events and `users.failed_logins` are recorded as before.
- **One clock.** Failures are stamped and expired with the database's clock (`clock_timestamp()`), so
  a web process whose clock is skewed cannot shorten or stretch anyone's lock (review I5-02).
- **Bounded wait.** A reservation waits at most 2 s (`LOCK_WAIT`, `SET LOCAL lock_timeout`) for another
  one on the same address; past that it is answered as locked (HTTP 429, audited as `locked`), never a
  500, so requests queued on one address cannot hold pooled connections for long (review I5-01). A reset
  that times out leaves the failures to expire; the sign-in itself still succeeds.
- **Operational.** An attempt that fails for a server error after its reservation (for example a
  database error during the user lookup) counts as a failure. To clear one address's lock early, see
  OPERATIONS.md §6.

Independent review of the fix (findings I5-01 to I5-10; verdict "ready", nothing above Low):

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| I5-01 | Low | Requests waiting on one address's lock held pooled connections; a slow holder starved other sign-ins, and its waiters got a 500 after the server's lock timeout | **Fixed:** 2 s bounded wait, answered as locked (429, audited); tested |
| I5-02 | Low | Each process used its own clock; a fast clock expired other processes' failures early, a far-ahead one wrote future rows | **Fixed:** database clock; tested with a skewed host clock |
| I5-03 | Low | A successful sign-in's reset also removed failures still in flight from concurrent attempts (at most 9 extra checks, only at the moment the real user signs in) | **Fixed (Phase 1):** pending and recorded buckets; a success removes only the recorded failures and its own attempt; a deterministic end-to-end test (9 guesses held inside the password check while the user signs in) gives the attacker exactly 10 checks, and fails with the old reset |
| I5-04 | Low | App-level boundary tests passed on the old implementation (it ignored the injected clock) | **Fixed:** the tests drive the limiter module's clock too; 16 fail on the old code (re-review count), including all 10 boundary-straddling cases |
| I5-05 | Info | The "separate processes" test ran two app instances in one process | **Renamed;** the reviewer ran 6 processes × 12 threads × 5 rounds: exactly 10 granted each round |
| I5-06 | Info | The bucket rename drops existing lockouts at deploy; during a rolling deploy from a version with the old counter, an address can get up to 20 attempts in one window | **Assessed (Phase 1):** the old counter only exists in releases up to P0; P1 (unreleased, same 2.0.0a3) already requires stopping every older instance before migrating (Q-06), so no rolling deploy mixes the two counters. Between versions that both have this counter, rolling deploys are safe: every process shares the same rows and the database clock |
| I5-07 | Info | Times are whole seconds: a lock can end up to 1 s early | **Documented** (here) |
| I5-08 | Info | Targeted lockout: 10 requests lock any address for 15 minutes, about 10 more per 15 minutes keep it locked (one IP can hold about 3 addresses) | **Open, accepted residual risk** (see the classification table) |
| I5-09 | Info | A real account's failure also updated `users.failed_logins`, one extra statement the unknown-address path did not run | **Fixed (Phase 1):** both paths run the same statements; tested by recording every SQL statement of each path |
| I5-10 | Info (pre-existing defect) | `test_forked_worker_processes…` hung under load. Cause: SQLAlchemy configures mappers lazily under a module-wide lock; a fork while the maintenance thread held it left the child (a pre-forked server worker, as with `gunicorn --preload`) blocked forever on its first query | **Fixed:** `webcheck/models.py` configures every mapper at import, before any thread starts; deterministic test (a thread holds the lock across a fork) hangs 3/3 without the fix |
| I5-13 | Info (pre-existing, outside this change) | In the worker's run loop (`webcheck/worker.py`), the scan leaves the in-memory running set only after `job_finished` succeeds; if saving raises (for example a database error), the loop logs it but the scan stays listed until shutdown, when `_release_unfinished` acts on it | **Open, recorded** for a follow-up: move the removal into `try/finally` (not changed here, to keep this PR to issue #5) |
| P1A-01 | Low | (Phase 1 review) An operator unlock deleted pending entries; an attempt in flight could then take a new attempt's entry and free a slot (one extra check) | **Fixed:** an unlock clears recorded failures only; tested (exactly 10 checks around an unlock) |
| P1A-02 | Low | (Phase 1 review) The unlock's audit event was written in a separate transaction whose failure was ignored | **Fixed:** written in the reset's transaction; a failing audit write changes nothing; tested |
| P1A-03 | Info | Same statements, slightly different cost (a real row write) | **Documented:** about 0.1 ms against the hash's 20 ms variation |
| P1A-04 | Info | The unlock message could blame the wrong cause | **Fixed:** reports cleared failures and attempts still in progress separately |
| I5-12 | Info (test) | `test_a_running_scan_is_cancelled_through_another_process_within_seconds` checked the worker's running set at the instant the scan's status became cancelled; the worker saves the status first and frees its slot just after (by design), so the check raced (once, Python 3.11) | **Fixed:** waits up to 5 s for the slot to clear; 5/5 |
| I5-11 | Info (test) | The restore drill's cleanup allowed other roles' sessions 10 s to end; under heavy load one took longer and the drill failed after passing | **Fixed:** 60 s, and the failure names the sessions left |

## Environments, evidence, retention and account administration (Phase 2)

- **Environments** belong to a project (row-level security like websites). A website can only point at
  an environment of its own project: the database enforces it with a composite foreign key, so even a
  query bug cannot link projects. Viewers see environments, admins manage them; every change is audited.
- **Evidence** (screenshots, page HTML, console and network logs) is stored in PostgreSQL, covered by
  row-level security through its scan (like findings), by backups and by the restore drill.
  - Only the workers write it: the web role has SELECT only (UPDATE, DELETE and INSERT revoked; tested
    as the real role), so a compromised web process cannot forge or erase evidence.
  - Redacted *before* it is stored: every secret the run registered (in plain, URL-encoded and base64
    forms), credential headers (Authorization, Cookie, Set-Cookie, X-API-Key, …) and `password=`/`token=`
    pairs. Screenshots are masked by the browser before capture (Phase 5).
  - Downloads are attachments with `X-Content-Type-Options: nosniff`, `Content-Security-Policy:
    default-src 'none'; sandbox` and `Cache-Control: private, no-store`; stored HTML is served as text, so
    it can never run in WebCheck's origin. Each item records its SHA-256 (also sent as a header), and the
    database checks the size against the data (≤ 10 MiB).
- **Retention.** Each project keeps finished scans for `retention_days` (7–3650, default 365; owners
  set it). The worker role deletes expired scans with their findings and evidence, in batches, and audits
  each run with the counts. Queued and running scans are never deleted; the audit trail and membership
  history are not affected.
- **Account administration** (platform administrators only, checked on the server): list accounts,
  deactivate (ends every session at once; not one's own account) and reactivate, and clear a sign-in
  lockout. All audited. Granting administrator rights stays on the command line.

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
* **Server-set fields (review N-04, migration 0016).** A BEFORE INSERT trigger sets `at = now()`
  for every role but the table owner (so the app cannot backdate events; operators importing an
  archive run as the owner), and records `db_role` (the PostgreSQL role that wrote the row) and
  `context_user_id` (the user the request was acting for, from the RLS context). The functions
  behind these triggers pin their `search_path`, and the app role may not create temporary tables,
  so the trigger cannot be fooled by a shadowing table (independent review of P1, P1-R01; migration
  0017). The time and `db_role` are the database's; `actor_id`, details and the context are the
  application's claims (a compromised web role controls them).
* **Remaining limits:** whoever holds the owner's credentials can still purge or drop the table;
  `actor_id`, `details` and the request context are still set by the app, so a compromised app
  role can write misleading events (with the right time). A hash chain or an external, write-once
  log store is the next step (D-2).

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

  **Membership history (review N-10, P1).** The "never a member" rule reads
  `project_membership_events`, an append-only table filled by a database trigger on every
  membership change (who, which role, by whom; backfilled from the audit trail by migration 0015),
  and the audit trail as well. Audit retention (D-4) therefore no longer affects the rule. The
  history table may only be emptied by the owner role and is kept by every downgrade.
* Tests: `tests/test_egress_targets.py`, including the "never reachable" probe suite.

**Built in Phase 3 (enforcement), `webcheck/browser/`:**

1. **No route out.** Each browser run gets its own network namespace whose only interface is a private
   loopback (`unshare --user --map-root-user --net`, then a second user namespace mapping to an ordinary
   uid). Public, private, metadata and the host's own addresses are unreachable from inside, at the
   kernel level: WebRTC, DNS, QUIC or a compromised renderer have nowhere to go. The single channel out
   is a Unix socket (a file) to the egress proxy, reached through an in-namespace relay.
   **Private mounts (finding P3-00, Critical, found and fixed in Phase 3):** a network namespace does not
   hide the filesystem, and in testing the sandbox could connect to PostgreSQL's Unix socket in `/tmp`
   (and another host socket under `/run`). The sandbox now also gets its own mount namespace: `/tmp`,
   `/var/tmp`, `/run` and `/dev/shm` are empty private tmpfs mounts (propagation private), and only the
   run directory is bind-mounted back in (`/run/webcheck-run`). Tested from inside: no host socket
   connects, `/tmp` is empty; without the private mounts the test fails and shows both host sockets.
2. **Egress proxy** (`proxy.py`, one per run): HTTP `CONNECT` and absolute-form HTTP only. It resolves each
   host **once**, requires *every* address to pass `egress.decide()` (unchanged: public under the SSRF
   rules, or an approved internal target for an in-scope host; metadata, loopback and link-local never)
   and the run's scope (`EgressPolicy`: exact hosts or `*.domain`; third parties public-only or blocked),
   then connects only to an address it checked (DNS pinning; a new connection is a new check, so DNS
   rebinding fails). Credentials in the authority, odd schemes and malformed requests are refused.
   Per-run limits: connections at once, requests, bytes, idle time. Refusals carry
   `X-WebCheck-Egress: refused`, so a refusal is never mistaken for the site's own 403. Every decision is
   logged for the run's evidence. The test-only loopback allowance exists only when explicitly
   configured, for listed ports, and is refused in production.
3. **Chromium** (`child.py`): non-root inside the namespace, with Chromium's own sandbox on, a fresh
   profile and context per run, every request through the proxy including loopback (`<-loopback>`),
   WebRTC limited to proxied TCP, QUIC, background networking, component updates, sync, translation and
   pings off, downloads refused, no permissions. Service workers are blocked twice: Playwright's
   setting, and the `navigator.serviceWorker` API removed before any page script runs (in testing,
   Playwright's setting alone let a registration succeed). Screenshots mask password, card and marked
   fields, and are withheld entirely if a registered secret is visible on the page.
4. **Runner** (`runner.py`): as root it first drops to a dedicated system user (`wcbrowser`, no shell; no
   capabilities, empty bounding set); resource limits (no core files, open files, file size); a new
   session, killed as a whole on the wall-clock timeout; a private run directory (0700) removed
   afterwards. The sandbox's output is untrusted: JSON and evidence files are read only from inside the
   run directory, never through symbolic links, with size limits and fixed name patterns.

**Proof (automated):** `tests/test_browser_proxy_p3.py` (44: every never-allowed range, metadata names,
IPv6 forms, DNS rebinding, pinning, scope, ports, malformed requests, limits, untrusted output) and
`tests/e2e/test_browser_isolation.py` (7, real Chromium in the sandbox): every host Unix socket unreachable,
host files unreadable, the root read-only, only the run's own processes visible, a double-forked escapee
killed with its run; direct connections from inside to
public, private, metadata, host-loopback and host addresses all fail; a hostile page's image, iframe,
fetch (IPv4 and IPv6), WebSocket, beacon, prefetch, metadata request and redirect never reach the
forbidden service (its connection counter stays at 0); no service worker registers; an overstaying run
is killed and leaves no process or directory. Mutation checks: without the network namespace 4 of 4
fail; with an allow-all policy the hostile-page test fails and 20 proxy tests fail; without the
service-worker removal the hostile-page test fails.

**Independent review of Phase 3 (findings P3-01 to P3-08; proxy bypass attempts: none succeeded):**

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| P3-00 | Critical | Host Unix sockets (PostgreSQL in /tmp) reachable from the sandbox | **Fixed** (private mounts, then the minimal root below); tested with every host socket `find` reports |
| P3-01 | Medium | Runs shared one uid with no PID namespace: a run could see and signal others, and a double-forked `setsid` process survived the process-group kill | **Fixed:** a PID namespace per run (`--pid --fork --kill-child`); the sandbox is its init and reaps everything; its exit makes the kernel kill every process of the run; on timeout the init is killed first so nothing is left unreaped. Tested: a double-forked escapee dies with its run; a run sees only its own processes; no browser-user process remains |
| P3-02 | Medium | A run directory base outside the hidden paths exposed other runs' jobs and proxy sockets; the socket's owner change followed links | **Fixed:** the minimal root shows no run directory but the run's own; a base inside any path the root shows is refused; the socket lives in a root-owned 0711 directory the browser user cannot change, and its owner is set without following links |
| P3-03 | Low | The result reader followed an `out` symlink | **Fixed:** every component opened relative to a directory handle without following links; tested |
| P3-04 | Medium | The sandbox could read the host filesystem (world-readable configuration) | **Fixed:** `pivot_root` into a minimal root on a private tmpfs: read-only `/usr` and merged-usr links, a short `/etc` list, the Python installation and packages, the browsers and the code; fresh `/tmp`, `/dev`, `/dev/shm`, `/proc` (this PID namespace); the root itself read-only. Tested: host configuration and data files unreadable, writes to `/` fail |
| P3-05 | Low | Plain HTTP: a pipelined second request on one connection was forwarded unchecked (to the checked address) | **Fixed:** one framed request per connection (`Content-Length`; chunked refused with 411); nothing more is read from the client; tested |
| P3-06 | Low | Refused connections were not bounded, so a hostile page could exhaust the runner's file descriptors | **Fixed:** every accepted connection counts against `max_connections`; over it, closed at once |
| P3-07 | Info | Service-worker removal held in every frame and realm tried; the test's check could pass vacuously | **Fixed:** the API is deleted (not only hidden); the test requires `sw:unavailable` |
| P3-08 | Info | Code under /tmp was hidden by the private /tmp | **Fixed** by the minimal root, which binds the code wherever it is |
| P3-09 | **High** | (re-review) The whole application directory was bound into every sandbox: generated PDF reports of every project and any `.env` were readable and could leave through public egress | **Fixed:** only the `webcheck` package is bound (at `/opt/webcheck-code`); no shown path may be or contain the application directory. Tested with a planted report and dotfile; showing the app directory again fails the test |
| P3-10 | Medium | (re-review) Shown paths were derived from `sys.path` (a script's or PYTHONPATH directory was exposed) | **Fixed:** a fixed allowlist (interpreter prefix, site-packages, browsers); tested with a directory added to `sys.path` |
| P3-11 | Medium | (re-review) Read-only applied to the top mount only (a submount stayed writable), and a Unix socket inside a read-only bound path still connected | **Fixed:** `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY/NOSUID/NODEV)` (mountinfo walk on older kernels); the runner refuses to start if any socket lives under a shown path. Tested: a tmpfs submount stays read-only inside; a planted socket refuses the run |
| P3-12 | Medium | (re-review) A FIFO planted as `results.json` blocked the worker forever | **Fixed:** opened `O_NONBLOCK`, regular files only; tested |
| P3-13 | Medium | (re-review) The proxy buffered a whole request body (up to 200 MiB) in memory | **Fixed:** streamed in 64 KiB chunks charged to the byte limit as read; bodies over 10 MiB refused (413) before any upstream connection |
| P3-14 | Low | (re-review) The child owned the run directory and could swap `ctl/` for a link, so root deleted a file named `proxy.sock` elsewhere | **Fixed:** the run directory is root-owned (0711); the child owns only `work/`; tested that renaming `ctl` fails |
| P3-15 | Low | (re-review) Duplicate `Content-Length` and bare-LF headers were forwarded; read errors escaped as task exceptions | **Fixed:** refused (400) before any upstream connection; errors caught; tested |
| P3-16 | Info | (re-review) `/tmp` was mounted after the binds | **Fixed:** mounted first |
| P3-18 | Medium | (third review) No disk quota: a run could write hundreds of MiB into its run directory on the worker's disk | **Fixed:** the run directory is read-only inside the sandbox; the child writes only to a private tmpfs (64 MiB, 1024 files); the sandbox's init copies back only `results.json` and `out/<page|shot>-N.<html|png>`, regular files only, within that budget. Tested: a 300 MiB fill writes at most the cap, and nothing to the run directory |
| P3-19 | Low | (third review) The socket check was cached per runner, and skipped the bound `/etc` entries | **Fixed:** checked before every run, including `/etc` entries; `/usr` excluded (root-owned, too large to walk per run) |
| P3-20 | Info | (third review) A non-ASCII digit in `Content-Length` raised an error; a NUL byte in a header was forwarded | **Fixed:** ASCII digits only; control characters in the head refused (400); tested |
| P3-17 | Info | (re-review) If the worker process itself dies, `unshare --kill-child` does not fire | **Fixed in code, cgroup still recommended:** workers sweep at start and in every housekeeping cycle (`runner.sweep_orphans`): a browser-user process whose first ancestor of another user is PID 1 is killed, and stale `wcb-*` run directories are removed; live runs of other workers are untouched (`tests/test_sweep_p317.py`, e2e sweep during a live run). Running workers under systemd or a container cgroup remains the belt-and-braces measure |

**Third review verdict (on `390f2a9`):** "the boundary is now adequate for real targets, subject to the owner's
explicit approval; nothing Critical or High remains open". Its one Medium (P3-18) and the Low/Info items are
fixed above; P3-17 is fixed by the worker's orphan sweep (a cgroup is still recommended).

**Gate:** real websites are browser-tested only with `WEBCHECK_BROWSER_TESTING=authorized` and the website
owner's approved authorisation, enforced when every run starts (section "Browser testing authorisation" below). Memory and CPU
limits need cgroups (a container runtime or systemd slice) in deployment: `RLIMIT_AS` is incompatible
with Chromium's address-space reservations (docs/OPERATIONS.md, browser workers).

Playwright's `page.route()` is not a security boundary (service workers bypass it): the
network namespace and the proxy are.

## Credential vault (F-02, Phase 4)

**Decision D-3 (key management), taken as a safe default:** an asymmetric envelope with keys in files
outside the database. No cloud KMS is required (no cost, no external dependency); the key interface
(`webcheck/vault.py` `load_keys`) is the one place to add a KMS-backed provider later.

* **Who can do what.** The web app holds only the vault's **public** keys: it seals credentials and can
  never open one, so a compromised web process (or its database role) cannot read stored secrets. Only
  the scan workers hold the **private** keys (`<key_id>.key`, refused unless mode 600, no links) and open a
  credential at the moment a run needs it. People can create, rename, rotate (replace) and delete
  credentials (project admins) and see their metadata (testers and above); **no endpoint returns a secret
  value**, and the database holds none in the clear.
* **Cryptography.** Per credential: a fresh X25519 key pair, ECDH with the vault key, HKDF-SHA256,
  AES-256-GCM (PyCA `cryptography`, Apache-2.0/BSD). The associated data binds the ciphertext to its
  credential id, project, kind, key id and version, so a ciphertext copied to another row or project, or
  replayed after a rotation, does not open (tested by copying one row's ciphertext into another with SQL).
* **Keys.** `python -m webcheck vault-keygen [--dev] DIR` writes a pair; the newest key id is current
  (or `WEBCHECK_VAULT_CURRENT_KEY`). Development keys (`--dev`) are refused in production, as is a key
  directory inside the application's directory. Keys are never in the database or environment variables,
  and must be backed up separately from database backups (OPERATIONS.md).
* **Rotation and deletion.** Rotating a credential replaces it (new version, current key). A new vault
  key plus `python -m webcheck vault-rekey` re-seals everything; destroying the old private key then makes
  any old ciphertext left in backups or the WAL unreadable (crypto-shredding). Deleting a credential
  deletes its row; until PostgreSQL reuses the space and the WAL is recycled, the sealed bytes may persist
  on disk, which is why key retirement is the guarantee, not row deletion.
* **No secrets in logs, evidence or reports.** Opened values are `Secret` strings (redacted `repr`),
  registered with the log scrubber for the run (every log line, in plain, URL-encoded and base64 forms)
  and passed to evidence redaction and the browser's screenshot check (withheld if one is visible).
  Audit events record names, kinds, field names, key ids and versions only (tested against the stored
  rows and audit details).
* **Bound to one origin (QA phase, security review SEC-01).** Every credential carries an `origin`
  (scheme, host, port), sealed with the secret; for a form login it defaults to the sign-in page's origin.
  A worker uses a credential only when that origin is exactly the website's authorised origin, and over
  plain HTTP only on loopback outside production (SEC-02). Moving a website to another origin also removes
  the credential from its test profile. Before this, a project admin could point a website (or a new one) at
  a host they control and the next scan sent the stored token there; re-binding now needs the secret itself
  (a rotation). Credentials stored before this change carry no origin and are refused until rotated.
* **Database.** `credentials` (migration 0021) is under row-level security by project; the worker role
  may only read it and update `last_used_at`; `verify-db` checks the table and its policy.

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
* **Concurrent website delete and scan save (review N-09, fixed in P1):** saving a scan locks its
  website (FOR KEY SHARE) before the scan row, the same order a delete takes, so the two no longer
  deadlock: one waits for the other. Test: `tests/test_queue_p1.py`.
* **Worker loss:** a killed worker's running scans are requeued once their lease is stale (5
  minutes), at most 3 attempts. A worker stopped with SIGTERM gives its scans up to 60 s, then
  hands the unfinished ones straight back to the queue. Each lease names one claim
  (`<worker>#<random nonce>`), so a thread whose scan was requeued and claimed again, even within the
  same process, can no longer renew or save it (P1-4).
* **Rollback (review R-03):** downgrades never delete data to fit. Below 0008 the downgrade
  refuses while websites lack a creator, a user has one address in two projects, or team
  projects exist; 0009 and 0010 refuse while the audit trail or target records hold rows.
  Rolling back past 0009 would remove the audit trail, so export it first. 0014 refuses while
  scans are queued or running, 0015 while membership history exists, and 0016 while audit events
  record their writer. **Pre-flight (review N-05, fixed in P1):** every check on the way to the
  destination runs before the first step, so a refused downgrade changes nothing and lists all
  the reasons (`webcheck/migration_preflight.py`).
* **Backups and restore:** [OPERATIONS.md](OPERATIONS.md). `python -m webcheck verify-db` checks a
  restored database still has its policies, triggers, functions and role separation; the
  dump-restore-verify drill runs in CI (`tests/test_restore_drill.py`).

## Supply chain (F-15)

Actions pinned to commit SHAs; `requirements-lock.txt` (runtime packages only, review R-13) with
hashes (CPython 3.12) for production installs, and `requirements-test-lock.txt` for CI's locked job,
both installed with `--require-hashes` and kept identical on every runtime pin by
`tests/test_locks.py`; a CycloneDX SBOM from the audit job; pinned lint and audit tools.
The CI PostgreSQL service image is pinned by digest (`postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084`), the digest the tag resolved to in CI on 2026-12-29; update it deliberately. Automated
dependency updates (Dependabot) are free but change repository behaviour, so they are not
enabled here.

## Content Security Policy (F-14)

`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none';
frame-ancestors 'none'; ...`. No inline scripts, styles or event handlers. A test keeps
templates and scripts that way.

## Testing engines (Phases 5–9)

What the extended scan does on top of the HTTP scan, and the controls on each part.

| Area | Control | Tested in |
| --- | --- | --- |
| Who decides what a scan does | The website's **test profile**: project admins only (`website.test_profile`), re-checked inside the saving transaction (R-02), audited with before and after. Testers start scans with the saved profile; they cannot change it | `tests/test_engines_db_p5.py`, route-coverage tables |
| Credentials | Only a credential **of the website's own project** can be named (checked on save) and the worker opens it only for the scan's project (`CredentialOpener.open(cred, project)`). Values are registered for log redaction while open and forgotten afterwards | `test_profile_rejects_other_projects_credentials…`, `test_a_credential_is_only_opened_for_its_own_project` |
| Credential to the browser | Sent **once over standard input** to the sandboxed child; `job.json` never holds it (asserted on every run in the e2e test). Header credentials (Basic, bearer, custom header) are added **only to requests for the target origin**; other origins never see them | `tests/e2e/test_engines_browser.py` |
| Credential in outputs | Screenshots mask password and card fields; a screenshot that shows any credential value as text is withheld. Cookies are recorded by name and flags only. Evidence is redacted with the credential values before storage. The stored result, the evidence rows and the API exchange log are checked for the token in tests | `test_demo_workflow_end_to_end`, e2e test |
| Embedded workers | The web process never opens credentials in production (embedded workers refuse; only `python -m webcheck worker` loads private keys) | `test_embedded_workers_never_open_credentials_in_production` |
| Browser gate | `off` by default (reported as skipped with the reason); `local` = loopback targets only, outside production; `authorized` = real websites with the owner's approved authorisation only (migration 0025, below) | `test_browser_is_skipped_and_recorded…` |
| Non-destructive by default | `SafeHttpClient.fetch` still refuses anything but GET/HEAD; the new `api_request` allows GET/HEAD/OPTIONS, and POST/PUT/PATCH/DELETE only when the profile has `allow_unsafe_api`, which needs `confirm_unsafe: true` in the same request and is audited (`unsafe_api_enabled`). Unsafe methods never follow redirects | `test_client_refuses_data_changing_methods…`, `test_unsafe_api_operations_run_only_when_allowed` |
| SSRF | Every API and probe request goes through the same validated, pinned client (redirects re-checked). An OpenAPI document cannot redirect testing: its server must be the website's own host, otherwise nothing is called | `test_api_request_keeps_ssrf_rules`, `test_api_server_outside_the_website_is_never_called` |
| Probes | Reflection uses a random marker with HTML metacharacters (no script); SQL indicators add one quote to existing parameters and look for database errors (no timing, union or stacked payloads). Both are labelled **partial**: a person confirms | `test_security_probes_find_the_planted_flaws` |
| Untrusted browser output | Everything read from the sandbox is type-checked and size-limited before it becomes a finding | `test_browser_results_are_treated_as_untrusted` |
| Reviews | `finding_reviews`: row-level security by project (and the row's project must be the website's), testers and above, false positives and accepted risks need a reason, every change audited | `test_demo_workflow_end_to_end` |
| Claims | Reports say "Testing practices aligned with ISTQB principles and OWASP security guidance" and that WebCheck is not certified; each check is labelled automated, partial or manual, and a skipped part says why | catalogue and report tests |

Independent review of Phases 5–9 (all confirmed findings fixed, each with a regression test in
`tests/test_review_p5r.py` or `tests/e2e/test_engines_browser.py`; P5R-01 and P5R-04 mutation-checked):

| Id | Severity | Finding | Fix |
| --- | --- | --- | --- |
| P5R-01 | Critical | `POST /api/scan` (no sign-in needed) accepted the new options, so a request could name any project's credential and project id, an attacker's API document and data-changing tests; the worker (system role) opened the credential and sent it to the attacker | `ScanOptions.from_dict` ignores every extended option unless called with `extended=True`, which only the saved test profile does. Workers rebuild the extended options from the website row at run time and never trust the stored scan options, so the credential is always one of the website's own project |
| P5R-02 | High | API calls followed redirects and re-sent the credential headers to another origin | `api_request` never follows redirects; a 3xx is the answer |
| P5R-03 | High | OpenAPI path keys such as `.attacker.example/c` changed the host; the server check ignored scheme and port; a `Host` header parameter was passed through | Path keys must start with `/` and contain no `//`, `@`, `\`, `?` or `#`; every request's final URL must have the website's exact origin (scheme, host, port), and a server URL with a user name is out of scope; `Host`, framing, hop-by-hop, `Authorization` and `Cookie` header parameters are dropped |
| P5R-04 | Medium (latent) | Header credentials added with `route.continue_()` were re-sent on redirects to other origins (blocked today by the single-origin egress scope) | The child fetches target-origin requests itself with `max_redirects=0` and fulfils them; the browser follows a redirect as a new request, which gets no credential off-origin |
| P5R-05 | Low | The "without credentials" retry reused the authenticated session's cookies (false High) | Anonymous calls use a separate client with an empty cookie jar |
| P5R-06 | Low | Credential values echoed by a page could appear in the stored result | The whole result is redacted with the credential values before it is saved |
| P5R-07 | Low | Anonymous users could turn on probes against any site | Fixed with P5R-01 |
| P5R-08 | Info | Profile URLs were compared by host only | Same origin required (scheme, host, port), no user names |
| R2-01 | Medium (re-review) | The authorised origin was taken from where the home page redirected to, so a site redirecting to another origin got the credential scoped to that origin | The authorised origin is the registered website's (read from the website row by the worker). If the scan ends up on another origin, the credential is not opened and the report says why; browser pages and API calls stay on the registered origin |
| R2-02 | Low (re-review) | Scan metadata and the asset evidence were stored before or without redaction | The whole final result (keys too) and every evidence item are redacted with the credential values |
| R2-03 | Info (re-review) | Routing header parameters (`X-Forwarded-*`, `X-Original-URL`, `Forwarded`, method overrides) were passed through | Dropped |
| R3-01 | Low (third review) | Changing a website's address kept the old profile's API document and sign-in URLs | Moving to a new origin clears them (audited as part of the website change); they must be set again |
| R3-02 | Info (third review) | The browser compares origins as strings; a stored URL with an explicit default port would not get header credentials | Fails closed (sign-in reported failed); accepted |
| R3-03 | Info (third review) | Redaction matches each credential value separately, not derived forms (e.g. base64 of Basic `user:pass`) beyond the generic Authorization redaction | Accepted; documented |

Review of the product pages, the sandbox sweep and the demo script (no cross-project or role leak and no XSS
found in the pages; the items below are fixed):

| Id | Severity | Finding | Fix |
| --- | --- | --- | --- |
| UI-01 | Medium | The first sweep killed every live run when the worker was PID 1 (a container) | Rewritten on positive proof: each run directory records its worker (PID and start time); only runs whose exact worker is gone are ended (`tests/test_sweep_p317.py` includes a worker that is PID 1; e2e: a SIGKILLed worker's sandbox is cleaned up, a live run is not) |
| UI-02 | Low–Medium | A process exiting mid-sweep could make a live run look orphaned | No ancestry walk any more; a missing process is never taken as proof |
| UI-03 | Low | PID reuse between listing and kill | Kills go through a pidfd after re-checking the user and the run directory in the arguments |
| UI-04 | Info | Sweep scope and tests touching the host's processes | Only processes carrying one of the sweeper's own stale run directories are ever signalled |
| UI-05 | Low–Medium | The demo walkthrough honoured proxy variables (sign-ins could leave loopback) | Proxies ignored (`trust_env=False`, proxy variables unset, `curl --noproxy`) |
| UI-06 | Low | The demo script accepted any database, inherited host/debug settings, ran everything as root and interpolated URLs into Python | Refuses non-loopback databases not named `webcheck_demo*`, forces loopback host and no debugger, runs the web app and demo shop as the invoking user, reads URLs from the environment, account file mode 600 |
| UI-07 | Info | Page sections hid database errors | Only "not allowed" and "vault not configured" leave a section out; other errors fail the page |
| UI-08 | Low–Medium (re-review) | Workers in different PID namespaces sharing one run-directory base could sweep each other's live runs | The owner record carries the PID namespace and boot id; runs from another namespace are never judged, runs from before a reboot are gone |
| UI-09 | Low (re-review) | The demo's database guard could be bypassed with URL query parameters (`host=`, `dbname=`) | Query parameters are refused |
| UI-10 | Info (re-review) | An unreadable start time could mark a live run as orphaned | No owner record is written then (never swept as orphaned) |
| UI-11 | Info (re-review) | Sweep side effects; `set -u` with an empty array on old bash | Documented in `sweep_orphans`; array expansion made safe |

Remaining risks (Phases 5–9):

| Id | Severity | Risk | Status |
| --- | --- | --- | --- |
| P5-01 | Low | The reflection marker is sent as a query parameter to up to eight pages; a site that stores search terms stores the harmless marker | Accepted, documented; turn off "Safe security probes" in the profile |
| P5-02 | Low | Partial checks (XSS, SQL error, CSRF indicators) can be false positives or miss protections the page does not show | By design: labelled partial; reviewers can mark false positives with a reason |
| P5-03 | Info | The advisory list for front-end components is curated and small; absence of a finding is not proof of safety | Stated in every report's limitations |
| P5-04 | Info | Data-changing API tests use example bodies from the specification and can create or delete data on the target | Off by default; needs an admin, an explicit confirmation and is audited; use disposable environments |
| P5-05 | Info | A form-login screenshot after sign-in is withheld when the page shows the username (it is treated as a secret) | Expected; the sign-in result is still recorded |

## QA phase: independent security review (SEC-01 to SEC-12)

Read-only review of commit `d556bf9` by a separate reviewer (`docs/QA_REPORT.md` §9). Severities are the
reviewer's; none was lowered.

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| SEC-01 | **High** (confirmed by running, with stubs) | Any project admin could have a stored credential sent to a host they control (website URL changed, or credential attached to a new website) | **Fixed:** origin sealed with the secret and checked by the worker; credential cleared from a moved website's profile; `tests/test_qa_security.py` (end-to-end scenario fails without the fix) |
| SEC-02 | Low | Credentials sent over plain HTTP | **Fixed:** refused except loopback in development |
| SEC-03 | Low | Viewers can download evidence (screenshots, HTML) captured while signed in with the project's credential | **Fixed (D-11 decided):** evidence of a scan that was given a credential is for testers, admins and owners only (`evidence.view_authenticated`; refusals audited); for viewers, that scan's result and reports lose evidence excerpts, snippets and browser/API detail (FR-08). Residual: finding descriptions remain visible to viewers |
| SEC-04 | Low | Adding a member reveals whether an address has an account; first registrant of an address receives invitations | **Fixed:** members are added only by invitation, answered identically whether or not an account exists; the invitation is accepted only by someone who holds the one-time link *and* signs in with (or creates an account for) the invited address; tokens stored as SHA-256; acceptance through a definer function. Tested |
| SEC-05 | Low | Anyone can lock any account for 15 minutes (per-address lockout) | **Fixed (mitigated):** a browser that signed in to an address before carries a signed known-device cookie and has its own failure budget, so a stranger who exhausts the address's budget locks out only new browsers, not the owner's. A stranger can still delay the owner's first sign-in from a new browser for 15 minutes (accepted; administrators can unlock, `unlock-signin`). Second-factor codes have their own lock. Tested |
| SEC-06 | Low | The browser that renders hostile pages was not pinned | **Partly fixed:** `requirements-worker-lock.txt` pins Playwright 1.63.0 and its dependencies with hashes (installed with `--require-hashes` in CI); `python -m webcheck browser-manifest write|verify` records and checks the Playwright driver and both Chromium builds file by file (`webcheck/browser/pin.py`); with `WEBCHECK_BROWSER_MANIFEST` set, browser runs refuse to start on any change; the worker image refuses to build without a committed manifest (independent review FR-07). **Open:** the reviewed manifest itself is not committed yet, so the first download is pinned by Playwright's version only. The build-and-verification procedure is ready and its tooling tested without Docker (`docs/IMAGE_BUILD.md`, `deploy/scripts/build-images.sh`, `browser-manifest compare` and `check-expected`); it has **not been carried out**: the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy) (checked 2027-01-01; not a missing runtime, not authentication), so it must run on two external build hosts. A GitHub Actions workflow for host A (`.github/workflows/image-build.yml`: the same checked steps on a GitHub-hosted runner, provenance attestations, no credentials, no push unless approved) is prepared and policy-checked, **not run**; host B must still be an ordinary non-GitHub host (`docs/IMAGE_BUILD.md`, "Independence"). Fixed only when the criteria in `docs/IMAGE_BUILD.md`, "When SEC-06 / FR-07 may be marked fixed", are met |
| SEC-07 | Low | `WEBCHECK_EXTRA_CA_FILE` (lab CA) trusted for every host and allowed in production | **Fixed:** refused in production; a corporate CA in production is decision D-10 |
| SEC-08 | Info | TLS settings for the development server accepted in production; key permissions unchecked | **Fixed:** refused in production; warning when the key is readable by others |
| SEC-09 | Info | Every PDF download left a copy in `reports/`, outside RLS, retention and backups | **Fixed:** no copy is written; every leftover copy is deleted at start |
| SEC-10 | Info | Opening a credential, and evidence/report downloads, write no audit event | **Fixed:** every credential use by a worker is audited in the same transaction that opens it (refusals too); every evidence download (and refusal) and every report view or PDF download is audited. Tested |
| SEC-11 | Info | The sandbox mounted all of `/etc/ssl` | **Fixed:** `/etc/ssl/certs` and `openssl.cnf` only |
| SEC-12 | Info | `/healthz` and the OpenAPI document show version, queue and route list | **Fixed:** public `/healthz` returns only `ok`/`status`; `/healthz/details` and `/metrics` need `WEBCHECK_MONITORING_TOKEN` (or a platform administrator); `/api/openapi.json` needs sign-in when sign-in is required. Tested |

### Risks of the new probes (QA phase, independent review QA-05)

| ID | Risk | Severity | In place | Status |
| --- | --- | --- | --- | --- |
| QP-1 | The search-field probe presses Enter in a site's search field while signed in | Low | Real search fields only (type, role, name, label, placeholder or a "search" container), never one inside a POST form; every non-GET request from the page is aborted while it runs (tested end to end) | Accepted |
| QP-2 | The neighbouring-object probe reads other users' objects with the test credential (up to 2 per kind of URL, 4 kinds) | Low | GET only, bodies never stored, same origin only; the anonymous retry comes from a fresh context | Accepted: this is the test itself. Run on test data with a test account |
| QP-3 | The opt-in sign-in rate-limit probe can trip the site's per-address or per-IP lock-outs and alarms | Low | Off unless the profile sets `rate_limit_probe`; a made-up user name; 15 attempts at most; runs last | Accepted; operators enable it knowingly |
| QP-4 | URLs seen only by the signed-in browser are re-probed with GET requests (harmless markers, AND conditions, a quote) without credentials | Low | Same origin, at most 12 URLs, same probes as public pages | Accepted |
| QP-5 | The browser replays the app's own `Authorization` header for the neighbouring-object probe | Low | Same origin only; values kept in memory and added to the redaction list, never recorded (tested) | Accepted |

## Production readiness: independent security review (PR #11, FR-01 to FR-20)

An independent reviewer read the complete change (`2b76011..8d779b9`) and reproduced two High findings. Status
after the fixes (tests in `tests/test_production_identity.py`, `tests/test_deploy.py`, `tests/test_browser_pin.py`):

| Id | Severity | Finding | Status |
|---|---|---|---|
| FR-01 | High | Single sign-on skipped the local second factor | **Fixed:** the session records that the second factor was used (`mfa_ok`); an account with TOTP needs it in every session (single sign-on without the provider's MFA goes through `/login/mfa`; older sessions are ended) |
| FR-02 | High | Single sign-on linked by address to accounts someone else could have created | **Fixed, re-review confirmed:** linking by address only to accounts whose address was proven (`users.email_verified_at`: an e-mailed reset or invitation used, or the provider verified it) and with no other identity at that issuer; otherwise the owner signs in locally and links from Account security. Whether an invitation was e-mailed comes from the definer lookup (row-level security hides the row from the invitee; tested as the app role) |
| FR-03 | Medium | One-time tokens in the nginx and gunicorn access logs | **Fixed:** both redact `/reset/` and `/invitations/` tokens |
| FR-04 | Medium | Turning on two-step sign-in needed no password | **Fixed:** the current password is required |
| FR-05 | Medium | `/forgot` timing showed whether an account exists | **Fixed:** the reset mail is sent from a background thread |
| FR-06 | Medium → Low | Browser worker as the host's root | **Fixed (guard), re-review:** browser runs refuse to start as the host's real root without a user namespace, in every environment. With real-site browser testing now possible (`authorized`, migration 0025), the override `WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1` is **refused in production** (configuration error); it remains only for the test configuration and loopback lab scripts in development. Low: the Medium condition (host root behind hostile pages) cannot be configured in production |
| FR-07 | Medium | The browser manifest vouched for itself | **Partly fixed (open):** the worker image refuses to build without a committed manifest; the reviewed manifest is not committed yet (SEC-06). The procedure that closes it (two independent recording builds compared file by file, checked against the locked Playwright, a tampered-manifest build that must fail, a second person's review) is in `docs/IMAGE_BUILD.md`, with a GitHub Actions workflow for host A; **not yet executed** |
| FR-08 | Low | Viewers got signed-in content through the result and reports | **Fixed:** for viewers, signed-in results lose evidence excerpts, snippets, and browser, API and asset detail (counts only); finding descriptions and check summaries stay |
| FR-09 | Low | `/api/scan/<id>` result reads are not audited | **Open, accepted:** the endpoint is polled during scans; report views and downloads and every evidence download are audited |
| FR-10 | Low | New definer functions executable by PUBLIC and workers | **Fixed:** PUBLIC revoked; EXECUTE for the web app role only; workers explicitly refused |
| FR-11 | Low | No long-window cap on second-factor guessing | **Fixed:** 20 wrong codes per account per 24 hours, besides 5 per 15 minutes |
| FR-12 | Low | Invitations outlived the inviter's authority | **Fixed:** acceptance requires the inviter to still be an owner. The table's row-level security allows any member to write invitation rows at the database level (the application requires an owner): defence in depth only, open |
| FR-13 | Low | Invitations created password accounts with password sign-in off | **Fixed:** with `WEBCHECK_PASSWORD_LOGIN=0` the invitee signs in with single sign-on, then accepts. With automatic account creation also off, a new person cannot join until an administrator creates their account (`create-user`) or turns on `WEBCHECK_OIDC_AUTO_CREATE` for their domain |
| FR-14 | Low | No throttling of password re-checks; turning MFA off kept other sessions | **Fixed:** a per-account lock (5 per 15 minutes) on the account pages' password and code checks; turning MFA off signs out every other session |
| FR-15 | Low | Known-device cookie not revocable | **Fixed:** bound to the account's session version (sign out everywhere, password reset and administrator sign-out end it). Side effect (Info): after a password change or turning MFA on, the person's own browser also loses its allowance until its next sign-in |
| FR-16 | Low | Free text on the sign-in page from the URL | **Fixed:** fixed message codes only |
| FR-17 | Low | The invitation page tells the link holder whether the address has an account | **Open, accepted:** with e-mail configured only the invitee holds the link; without e-mail the inviting owner does |
| FR-18 | Low | Egress gaps: NAT64 prefix; worker systemd unit allows all loopback services | **Partly fixed:** `64:ff9b::/96` blocked in nftables, iptables and Kubernetes. Restricting the worker unit's `IPAddressAllow` to the database's address is a per-site setting (`docs/DEPLOYMENT.md`) |
| FR-19 | Info | `WEBCHECK_EXTRA_CA_FILE` read as a secret file; issuer trailing "/" stripped; web container has no egress for SMTP/OIDC | **Fixed** for the first two; the third is a deployment choice (allow the web service to reach the mail server and the identity provider) |
| FR-20 | Info | `auth.login` audited at the password step; bootstrap of required MFA | **Open, documented:** the password step is audited as `auth.login` and the second step as `auth.mfa_verify`; enrol administrators' second factor when their accounts are created |

Migration 0024 was changed in place during the review (new columns and grants). No database outside this
workspace was ever migrated with an earlier 0024; anyone who did must recreate it or migrate down to 0023 and up
again.

## Browser testing authorisation (production readiness, migration 0025)

The repository owner's conditions for testing real websites with the isolated browser, and how each is enforced
(`webcheck/browser_authorizations.py`, `webcheck/engines.py`, `webcheck/worker.py`, `webcheck/browser/child.py`;
tests in `tests/test_browser_authorizations.py` and `tests/e2e/test_engines_browser.py`. Each rule below has a test
that fails when the rule is removed (mutation-checked, including the protections the reviews found untested, NR-03
and RV-03). Two checks are redundant by design and are not separately caught: the second origin check before typing
covers the first, and in `authorized` mode the browser's own probes are already off without `intrusive_allowed`):

| Condition | Enforcement |
|---|---|
| The target owner explicitly authorised testing | A project **owner** records who authorised it, their contact and where the written authorisation is kept; a **platform administrator** who is not the requester and never belonged to the project approves it (the internal-target rules, R-04/N-02/R-05), for 1–90 days. WebCheck cannot check a signature: the approver must |
| The exact target and scope are registered | The record names the website's exact origin (scheme, host, port) and up to 10 host names (the website's own host required; wildcards only inside the website's own registrable domain, as computed from a built-in list of common public suffixes and shared hosting domains, so `*.co.uk` or `*.github.io` are refused; suffixes missing from that list (for example `*.co.il`) are not recognised, so the approver must check every wildcard (all scope entries are shown, and hosts outside the website's domain are flagged)). A run is refused unless an approved, unexpired record of the website's own project matches the website's **current** origin, re-read when the run starts; the browser always starts from the registered address, never from where the site redirects. If several records are active, the most recently approved one decides. Moving a website revokes its open records in the same transaction (each audited as `browser_auth.revoke`) |
| SSRF and egress protections remain enforced | The run uses the production egress policy with exactly the registered scope: public addresses only, metadata and the other never-allowed ranges always refused, private hosts only through an approved internal target; third-party hosts blocked unless the record allows public ones. Development loopback allowances only outside production |
| Destructive, load or intrusive testing off unless separately authorised | Without `intrusive_allowed`, on a server with `authorized`: no input or search-field probes, no neighbouring-object reads, no re-probing of URLs seen in the browser, and **none of the scan's HTTP probes** either (injection, reflection, open-redirect, exposed-file, error-page and CORS probes, the sign-in rate-limit probe: reported as skipped with the reason; review NR-01). What still happens is observation: the HTTP crawl, the passive header, cookie, TLS and disclosure checks, the browser's signed-in crawl of GET links (links that look like sign-out, delete or other actions are skipped, but a GET link with side effects can still be followed: NR-10), and the sign-in itself, whose form POST may go only to the target origin (below). Data-changing API operations keep their own confirmation (`allow_unsafe_api`) |
| The credential stays on the target origin in the browser | A form login types nothing unless the sign-in page is still on the target origin after any redirect, and while the credential is in the form every navigation, form post, fetch or XHR to another origin is aborted; a body-preserving 307/308 redirect of the sign-in POST is followed only within the target origin and for at most 5 hops (re-review RV-01, RV-05: Chromium would otherwise re-send the password to the redirect's target without asking route handlers again). Header credentials were already added for the target origin only (P5R-04). Tested end to end with the egress policy deliberately allowing the other origin: form posting elsewhere, sign-in page redirecting elsewhere, 307 and 308 after the POST. While the password is in the form, **nothing at all** goes to another origin (no navigation, form post, fetch, XHR, beacon, prefetch or subresource: an image's address can carry the password as well as a form can; CDN content of the pages seen during sign-in may be missing), cross-origin WebSockets are left unconnected, and the guard covers the whole browser context: pop-ups (and their pop-ups) and dedicated workers. It stays until the sign-in page is closed and no new page has appeared for a quiet period (every page opened since the sign-in began is closed), and pages that could not be closed are discarded with the whole sign-in context (below). Service and shared workers are removed from pages. Underneath the browser's routes, **the egress proxy itself allows only the target's host and port for the whole sign-in** (a sign-in lock, refused before any DNS lookup), which also covers what the routes do not see: beacons and keep-alive requests sent as a page goes away, and a dedicated worker's WebSocket. The password is typed in a browser context of its own, which is closed (cancelling anything of the sign-in still in flight, such as a keep-alive request the target holds open and later redirects elsewhere) before the child lifts the lock, with a token from its job file that page content cannot read; the crawl then continues in a new context that starts from the signed-in cookies, local storage and IndexedDB (session storage through the filter below). If the sign-in context cannot be closed or the lock cannot be lifted, the run stays on the target. A target whose host name is not plain ASCII (IDN) cannot be signed in to (it fails closed). With third parties blocked, the egress proxy refuses an out-of-scope host by name, before any DNS lookup (a page could otherwise send the password as a host name to an attacker's name server). Session storage carried to later pages never includes a value containing the password itself (the literal string: an encoded copy is not recognised). Tested end to end with real Chromium, through the real runner and proxy: a form, a redirect, 307/308, a pop-up posting, navigating or fetching, a delayed pop-up, a burst of pop-ups racing the clean-up, a dedicated worker's fetch and its WebSocket, an image, a page's WebSocket, a beacon and a keep-alive request on page close, session storage read by a later page; each leaked without its fix. A keep-alive request that the target holds open and then redirects elsewhere after the sign-in is also tested (it leaked when the lock was lifted before the sign-in context was closed). Cookies, local-storage items and IndexedDB records carried to the crawl are dropped whole when their data (names, values, record keys) hold a secret of the credential, plainly or decoded: as a whole or in tokens inside the value (such as `Basic <base64>`, a query string, a JWT-like value), percent- or form-encoded, HTML entities, JSON (also nested), base64 or base64url, hex; an entry nested more than 64 levels or a value longer than 256 KB is dropped too (not checked); only Playwright's known fields are carried, and metadata fields (domain, path, expiry, key paths) drop an entry only when equal to a secret (a secret inside a cookie's path, for example, is carried; a store's `keyPathArray` and `indexes`, the database layout, are carried unchecked); session storage is filtered for the password itself; a secret in a database or store name, a state costing more than a fixed decoding budget, or any failure carries nothing and the result says so (tested end to end: a copy in each place, read by a later page, leaked before this; unit tests for each encoding, for nesting 3 000 levels deep, and for passwords equal to a cookie's domain or path, which drop nothing). **Not covered:** the target origin itself (the password is for it); a script that keeps a copy transformed otherwise (split, reversed, encrypted, or encoded more than four layers deep, or embedded in a metadata field with other text) in the target origin's storage and sends it from a later page; a secret shorter than 4 characters (not searched for) (the site receives the password anyway; this matters for a compromised third-party script on it); a shared worker could not reach any server in the sandbox even with the protections removed, so its removal is defence in depth, not demonstrated |
| Checked at execution time | The worker checks the record when each browser run starts, not when the scan is queued; every decision (allowed or refused, with the reason) is audited as `browser.run`; requests, approvals, rejections and revocations as `browser_auth.*` |
| Host root (FR-06) | `WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1` is refused in production: browser workers run as a non-root user or as root inside a user namespace |

Residual risks (accepted, documented):

* **Authenticity of the authorisation** is a human check: WebCheck records the reference; the approving
  administrator must verify the written authorisation. Requester and approver are different people only as far
  as accounts map to people (decision D-1: single sign-on binds accounts to people).
* **Revocation during a run:** a run that has already started finishes (at most 150 seconds); the next run is refused.
* **The requester losing the owner role after approval** does not end the authorisation (as for internal targets);
  owners and platform administrators can revoke it.
* **Websites added by IP address** cannot use wildcards; IPv6-literal websites cannot be authorised (fail closed).
* **`third_party: public`** lets the browser load other public hosts the site uses (CDNs, fonts, analytics), as a
  visitor's browser would; scope wildcards (`*.example.com`) cover all subdomains. Both are chosen per record and
  shown to the approver.
* **Isolation on the production host** depends on the deployment: user-namespace remapping or rootless Docker,
  AppArmor and cgroup v2 were not available where this was built (docs/DEPLOYMENT.md, "What was not verified").
  Verify them on the staging host before approving the first authorisation.

### Independent security review of the authorisation change (NR-01 to NR-10)

Reviewed at `595b29d`; no Critical or High. Status after the fixes (tests in `tests/test_browser_authorizations.py`,
`tests/e2e/test_engines_browser.py`):

| Id | Severity | Finding | Status |
|---|---|---|---|
| NR-01 | Medium | "Intrusive only if separately authorised" covered the browser probes, not the scan's HTTP probes | **Fixed:** with `authorized`, the worker withholds the HTTP probes and the rate-limit probe unless an active authorisation allows intrusive testing; reported as skipped; tested that nothing is sent |
| NR-02 | Medium | A form-login credential could be typed into, or posted to, another origin after a redirect or by the form's `action` | **Fixed:** origin checked after loading and before typing; cross-origin navigations, posts, fetches and XHRs aborted while the credential is in the form; 307/308 handled (RV-01); e2e with the other origin allowed by egress |
| NR-03 | Low | Four protections had no failing test; the docs said every rule was mutation-checked | **Fixed:** tests for a former member, a demoted requester, a website moved before approval and browser-seen URLs; all mutation-checked |
| NR-04 | Low | Wildcards not tied to the website's domain | **Fixed:** inside the registrable domain only; public suffixes and shared hosting domains refused; outside hosts flagged to the approver |
| NR-05 | Low | Move-revocations only in `website.update`; no audit for missing websites; project not tied to the website | **Fixed:** each a `browser_auth.revoke` event; refusals audited; records of another project ignored |
| NR-06 | Low | Docs overclaimed (private sites, the scan's address, TLS 1.0, X-Real-IP, rate limit) | **Fixed:** wording corrected; the proxy check now tests TLS 1.0 too (with a control) and that the 429 is nginx's own page; X-Real-IP is cleared by the proxy configuration (`proxy_set_header X-Real-IP ""`), not observed at the app |
| NR-07 | Info | An older, broader authorisation outranked a newer, narrower one | **Fixed:** the most recently approved one decides |
| NR-08 | Info | Requester losing the role after approval; two accounts per person; revocation during a run | **Accepted, documented** (residual risks above; D-1) |
| NR-09 | Info | Unnormalised stored origins make the browser's origin match fail (fewer pages; fails closed) | **Fixed:** the job's origin and every comparison in the browser use one normalised form (lower case, no default port, no user info, no trailing dot, IPv6 in brackets), and a malformed origin matches nothing, not even another malformed one (`tests/test_origin_normalisation.py`) |
| NR-10 | Info | Observation still includes the sign-in POST and a GET crawl | **Documented** (condition 4 above) |

Re-review at `af9501e` (verdict: approve; no Critical, High or Medium):

| Id | Severity | Finding | Status |
|---|---|---|---|
| RV-01 | Low (reproduced) | A 307/308 answer to the sign-in POST made the browser re-send the password to another origin | **Fixed:** body-preserving redirects followed only within the target origin, otherwise refused; e2e for 307 and 308 |
| RV-02 | Low | The public-suffix list is partial (`*.co.il`, `*.com.pk`, `*.s3.amazonaws.com` accepted) | **Fixed:** wildcards are checked against the full Public Suffix List (ICANN and private sections), and refused also when a public suffix lies below them (IR-01), vendored unchanged from upstream commit `fb7b2f6c` and pinned by SHA-256 (`webcheck/public_suffix.py`; a changed or missing file is refused); `amazonaws.com`, `wordpress.com` and `com.ae` are treated as suffixes as well (stricter). Tests replay all 78 official upstream test vectors and the three examples above (`tests/test_public_suffix.py`). The list must be refreshed from upstream from time to time; a new suffix missing from an old copy is the remaining (Low) risk, and the approver still reviews every wildcard |
| RV-03 | Info | Four protections without a failing test; overstated doc claims | **Fixed:** tests for the rate-limit withholding, the fail-closed authorisation check and the missing-website audit; the docs name the two redundant checks |
| RV-05 | Low (reproduced, re-review at `4fb9c36`: approve) | More than 5 same-origin 307/308 hops reopened the RV-01 leak | **Fixed:** a body-preserving redirect still pending after 5 hops is refused; e2e case with 7 hops then another origin |
| RV-04 | Info | The probe decision is taken when the scan starts; the HTTP-probe condition applies only with `authorized` | **Documented:** a revocation during the HTTP phase (up to 300 s) stops the next scan's probes; with `off`, the HTTP probes of registered websites follow their test profiles as before this change |


Review of the deployment tooling, the image procedure and RV-02 at `678d754` (verdict: approve with changes; no
Critical or High); re-review of the fixes at `629944e`: **approve**. Each fix has a test that fails without it, unless noted:

| Id | Severity | Finding | Status |
|---|---|---|---|
| IR-01 | Medium (reproduced) | A wildcard could still cover public suffixes nested below a domain (`*.kawasaki.jp`, `*.fastly.net`, `*.windows.net`, `*.sch.uk`; 1 169 such names in the list) | **Fixed:** a wildcard is refused when any rule of the list lies below its name (`public_suffix.has_suffix_below`); tests for `*.fastly.net`, `*.windows.net`, `*.platform.sh`, `*.kawasaki.jp` |
| IR-02 | Medium | The independence check (`compare`) ran inside an image built by the host being checked | **Fixed:** `compare` runs on the host with the checked-out code (`host_pin`), and prints both files' SHA-256; a test runs it for real. `check-expected` still runs in the image (it needs the installed Playwright); the independent evidence is the host-side comparison of two builds |
| IR-03 | Low | Only `preflight` checked for a clean tree, and untracked files were ignored; the production images were labelled with a commit not containing their manifest | **Fixed:** `record`, `build` and `verify` refuse changes and untracked files; `build` requires the manifest committed (step 5 commits it locally before building); `BUILD-RECORD.md` kept out of the build context |
| IR-04 | Low (reproduced) | A binary left in the tools directory was used without a check | **Fixed:** every run re-extracts the tools from the hash-checked archives (a planted stub is overwritten; verified by hand) |
| IR-05 | Low (reproduced) | `check-expected` accepted a manifest without the headless shell, with an empty driver, or with a one-file Chromium; `compare` ignored the build directory and extra fields | **Fixed:** every build the locked Playwright uses is required, the driver is compared with the installed wheel's, the directory must be the expected one, a plausibility floor of 50 entries; `compare` checks directories and, last, that nothing else differs |
| IR-06 | Low | Paths pasted into `sh -c` strings in `build-images.sh`; a pipeline's status hidden by `tee` | **Fixed:** values passed as arguments to `bash -c` with `pipefail` |
| IR-07 | Low | `verify` could fall back to an unpinned `nginx:1.28-alpine` | **Fixed:** it stops if the compose file pins no digest |
| IR-08 | Low | Requests and approvals made under the older wildcard rules were not checked again | **Fixed:** the scope is re-validated when an administrator approves and when every run starts |
| IR-09 | Low (pre-existing) | `KEEP=0` or a non-number in `backup.sh` would delete every backup set | **Fixed:** `KEEP` must be a positive whole number (checked by hand: 0, 00, 08, abc, -1 refused) |
| IR-10 | Info | Vector count stated as 75 (it is 78); the list's pin guards against accidental, not malicious, change; a missing or changed list fails closed with a server error | **Fixed** (count) / **documented** |
| IR-11 | Low (reproduced, re-review at `629944e`: approve) | The clean-tree check did not see files hidden by `.gitignore` (`build/`, `venv/`) that `.dockerignore` still sends into the image | **Fixed:** ignored files under the build-context directories are refused too (Python caches excepted: `.dockerignore` drops them) |
| IR-12 | Info | The database test for IR-08 is refused for the IP-literal reason, as its fixture website is `127.0.0.1` | **Documented:** it still fails without the fix; the list-based reason is covered by the non-database `_decide_run` test |
| IR-13 | Info | `compare` printed whole-file hashes that always differ (dates); a missing list raised in the run check | **Fixed:** only the content SHA-256 is printed; a missing or changed list refuses the run with a reason |

Review of the sign-in pop-up guard, NR-09 and the image-build docs at `c2d9577` (verdict: request changes):

| Id | Severity | Finding | Status |
|---|---|---|---|
| SR-01 | Medium (introduced, reproduced) | A pop-up opened at the end of sign-in could escape the clean-up and outlive the guard | **Fixed:** the sign-in page is closed first, new pages are closed until none appears for 300 ms (waiting for the page event), the guard is lifted only then, and kept if a page cannot be closed; a burst test fails 3/3 against the previous clean-up |
| SR-02 | Medium (pre-existing) | GET subresources (images, scripts) could carry the password to another origin | **Fixed:** the browser's routes refuse every cross-origin request while the guard is on, and the egress proxy's sign-in lock refuses whatever the routes do not see (SR-12) |
| SR-03 | Medium (pre-existing) | The egress proxy resolved a host before checking the scope: DNS exfiltration under `third_party=block` | **Fixed:** out-of-scope names are refused before any lookup (`refuse_before_resolving`; tested, and mutation-checked) |
| SR-04 | Low (pre-existing) | WebSockets and shared workers are not seen by routes | **Fixed:** a page's cross-origin WebSockets are left unconnected while the guard is on, a worker's are refused by the sign-in lock (SR-13; both tested, both leak without their fix); SharedWorker removed from pages (defence in depth: it reached no server in the sandbox even without the fix) |
| SR-05 | Low (pre-existing) | The password could be kept in storage and sent from a later page | **Fixed for plain and encoded copies:** no cookie, local-storage item or IndexedDB record whose value holds a secret, plainly or percent-, form-, JSON- or base64-encoded, is carried to the crawl (tested end to end; review WB-05); otherwise transformed copies (split, encrypted) remain, **documented** above |
| SR-06 | Low (introduced) | A backslash in the host part reads differently in Chromium and Python | **Fixed:** refused by every normaliser (tested, both sides mutation-checked) |
| SR-07 | Info | A third normaliser kept a trailing dot | **Fixed:** the credential vault and the API tests use the same form |
| SR-08, SR-09, SR-11 | Info | No false equality found; IPv6 bracketing changes no stored data; wording | **No change needed** |
| SR-10 | Low | `pin-bases --check` accepted a bare tag and did not read CI's postgres digest | **Fixed:** bare tags outside comments fail, and `.github/workflows/ci.yml` is checked too (tested) |

Re-review of the SR fixes at `cdab799` (verdict: request changes):

| Id | Severity | Finding | Status |
|---|---|---|---|
| SR-12 | Medium (pre-existing, reproduced) | Beacons and keep-alive requests sent as a page closes or navigates bypass the browser's routes | **Fixed:** the egress proxy's sign-in lock allows only the target's host and port until the child lifts it (tested end to end: both reached the other origin without the lock) |
| SR-13 | Low–Medium (pre-existing, reproduced) | A dedicated worker's WebSocket is not seen by Playwright's WebSocket routing | **Fixed** by the same sign-in lock (tested end to end; leaks without it) |
| SR-14 | Low | `pin-bases --check` missed a bare tag on a line that also held the pinned one; a silent exit when a reference had no pinned copy | **Fixed:** comments removed first, every occurrence checked; no silent exit (tested) |
| SR-15 | Low | The session-storage filter recognises only the literal password | **Documented** (wording corrected) |
| SR-16 | Info | The WebSocket route stays installed for the rest of the run | **Fixed** by SR-17: it lives in the sign-in context, which is closed after the sign-in |

Re-review of the sign-in lock at `ba7b6e9` (verdict: approve with changes):

| Id | Severity | Finding | Status |
|---|---|---|---|
| SR-17 | Low (reproduced) | A keep-alive request to the target, still in flight when the lock was lifted, could be redirected elsewhere afterwards | **Fixed:** the sign-in runs in a context of its own, closed before the lock is lifted (closing it cancels the request); tested end to end: the password reached the other origin when the lock was lifted with the sign-in context still open |
| SR-18 | Info | The lock's host was not in the proxy's canonical form (IPv6), failing closed | **Fixed:** the proxy's own normaliser (tested) |
| SR-19 | Info | The lock stays for a run whose sign-in never starts; the token stays valid after use | **As intended** (fails closed; the lock is already gone) |
| SR-20 | Info | `pin-bases --check` read digests in comments (a false mismatch, failing safe) | **Fixed:** comments ignored (tested) |

Final re-review at `5bf7592` (verdict: **approve**):

| Id | Severity | Finding | Status |
|---|---|---|---|
| SR-21 | Low | IndexedDB was not carried from the sign-in context to the crawl | **Fixed:** `storage_state(indexed_db=True)` (tested end to end; fails without it) |
| SR-22 | Low | The lock was lifted even if closing the sign-in context failed | **Fixed:** lifted only after a successful close; otherwise the run stays on the target (not tested: a failing close could not be induced) |
| SR-23 | Info | Wording about a guard kept for the rest of the run | **Fixed** (pages are discarded with the sign-in context) |
| SR-24 | Info | IDN target hosts cannot be signed in to (fails closed) | **Documented** |

Review of the GitHub Actions image build and the carried-state filter at `0b761aa` (verdict: approve with changes;
no Critical or High):

| Id | Severity | Finding | Status |
|---|---|---|---|
| WB-01 | Medium | The publish job would never run (a skipped job upstream made its implicit `success()` false) | **Fixed:** `always() && !cancelled() && ...`; the checker requires the exact condition |
| WB-02 | Medium | The documented attestation check did not tie a signature to a commit or to the reviewed workflow | **Fixed (docs):** verify with `--source-digest`, `--signer-digest`, `--source-ref`, `--deny-self-hosted-runners`, and an empty `git diff` of the workflow and `build-images.sh` against the reviewed commit |
| WB-03 | Medium | `permissions: {}` does not contain a malicious trivy: runners have passwordless `sudo` and the job's runtime token (artifacts, cache) | **Fixed:** trivy runs in a `FROM scratch` container (nobody, read-only, no capabilities, no Docker socket, archives read-only), after the attestations; downloads are trusted only through `gh attestation verify` (tested here: the container builds and produces a CycloneDX SBOM from an image archive; the vulnerability mode needs trivy's database, not reachable from this workspace) |
| WB-04 | Medium (reproduced) | The workflow policy checker could be bypassed by simple reformulations | **Fixed:** `on:` as a string or list, `toJSON(secrets)` and `secrets[...]`, the exact publish condition, job-level `uses`/`secrets`/`container`/`services`, `write-all`, download-artifact options, trivy outside the scan job, a push split over lines, the scan's isolation flags; every workflow is checked for pull_request_target, unpinned reusable workflows and `secrets: inherit`; each has a test that breaks it |
| WB-05 | Low (reproduced) | The carried-state filter missed common encodings of the password | **Fixed:** values are decoded (percent, form, JSON, nested JSON, base64; tokens too since WB-15) and every secret of the credential is searched for; tested per encoding |
| WB-06 | Low (reproduced) | A password equal to a key name wiped the whole state silently | **Fixed:** only values are compared; a wipe is reported in the result |
| WB-07 | Low (reproduced) | The registry refusal listed only Docker Hub names and accepted dotless names (Docker Hub namespaces) | **Fixed:** a registry host is required, malformed names refused, and `IMAGE_REGISTRY` must equal the administrator's `IMAGE_REGISTRY_APPROVED`; visibility cannot be checked (documented: the registry must be private) |
| WB-08 | Low | `verify` would run any trivy on `PATH` in the build job | **Fixed:** `WEBCHECK_NO_TRIVY=1` in the build job (tested) |
| WB-09 | Low | Publishing needs the default branch, and the archives expire after 3 days | **Documented** (publish by hand from an organisation machine until the merge; approve within 3 days) |
| WB-10 | Info | Artifact names repeat across re-run attempts | **Fixed:** `overwrite: true`; integrity still comes from the build job's hash output |
| WB-11 | Info | The pushed record labelled the image id as the config digest | **Fixed** (labelled `image-id`) |
| WB-12 | Info | Artifact-storage wording; the Docker Hub token is reachable by any writer | **Fixed (docs):** storage wording; the token must be read-only, public repositories only |

Re-review at `f0b4eeb` (verdict: approve with changes):

| Id | Severity | Finding | Status |
|---|---|---|---|
| WB-13 | Medium | The scan container's writable host folder would let a malicious scanner plant a link for the host's upload to follow (the upload process's environment holds the runtime token) | **Fixed:** no writable host folder; reports on standard output, written by the host; the database in a Docker volume; scanning with no network (tested here: the SBOM comes back this way) |
| WB-14 | Low (reproduced) | Further checker bypasses (extra `docker run` flags, checkout of another repository, `shell:`, artifact names across jobs, `gh`) | **Fixed** (each with a test), and documented: the checker guards against accidental weakening, not a security boundary |
| WB-15 | Low (reproduced) | The filter decoded only whole values (missed `Basic <base64>`, base64 in a query string, JWT payloads, hex, HTML entities) | **Fixed:** tokens inside values are decoded too; tested per form; wording narrowed |
| WB-16 | Low | The documented diff check did not cover everything the jobs run | **Fixed (docs):** `git diff --stat` against the reviewed commit must list only the expected files |
| WB-17 | Low | Evidence files other than the archives and the build record were not attested | **Fixed:** `SHA256SUMS` is attested, which covers every file it lists |
| WB-18 | Low (reproduced) | Deep nesting crashed the browser run; metadata fields (domain, path, expiry) were compared | **Fixed:** iterative, depth-capped walk (too deep = dropped), only data fields compared, any failure carries nothing and is reported |
| WB-19 | Info | `docker.io.` (fully qualified) accepted | **Fixed** |
| WB-20 | Info | Workflow commands in printed reports; a missing SBOM unnoticed; the scanner's network | **Fixed:** neutralised, checked, no network while scanning |

Second re-review at `4b2b84d` (verdict: **approve**). The follow-ups, done afterwards:

| Id | Severity | Finding | Status |
|---|---|---|---|
| WB-21 | Low (reproduced) | The scan's `docker run` check was a denylist (`--volume=`, `-v/`, `--net host`, `-u0`, `--env-file`, `docker container run` ...) | **Fixed:** every `docker` command of the scan job is parsed with `shlex` and compared with an exact allowlist of options, values, volumes and the image; tested per form |
| WB-22 | Low (reproduced) | JSON nested past the cap inside a string, values over the size limit, and unknown or metadata fields were carried unchecked | **Fixed:** such entries are dropped; only Playwright's known fields are carried; metadata drops an entry when equal to a secret; tested |
| WB-23 | Low (reproduced) | One crafted value could cost seconds of CPU; many could stall the run | **Fixed:** values over 256 KB are dropped, and a decoding budget per state carries nothing (reported) when exceeded; a worst-case state takes about 2 s (measured here) |
| WB-24 | Info | Filter limits not stated; the scanner's stderr reached the log raw | **Fixed:** limits documented; stderr printed through the same neutralising filter |
| WB-25 | Info | The scanning container's memory limit (4 GB) was below its 6 GB `/tmp` | **Fixed:** 8 GB (a standard runner has 16 GB); the first real run shows whether it suffices |

Confirmation of the follow-ups at `58c74d1` (verdict: **approve**; nothing weakened):

| Id | Severity | Finding | Status |
|---|---|---|---|
| WB-26 | Info | The older `##[...]` workflow-command syntax was not neutralised in the scan job's output | **Fixed** (the scan job has no outputs anything uses) |
| WB-27 | Info | The filter can drop legitimate state (a value over 256 KB, or a state over the decoding budget), turning an authenticated scan into an unauthenticated one | **Accepted, documented:** it fails closed and is reported in the result (`storage_dropped`, `storage_wiped`); a possible refinement is a plain search of over-size values instead of dropping them |
| WB-28 | Info | Not every deliberate limit of the filter was documented | **Fixed (docs):** exact-match metadata, and the unchecked database layout fields |

### The proxy image: nginx 1.28 replaced by 1.30 (NG-01 to NG-03)

Found on the first resolve run (workflow run 53188359218) and while preparing the switch. Nothing was deployed, and
no digest was committed.

| Id | Severity | Finding | Status |
|---|---|---|---|
| NG-01 | Medium (not deployed) | The proxy pinned `nginx:1.28-alpine`: the 1.28 line has ended (1.28.3, 2026-03-24, is its last release; Docker's official tags no longer include it), and 34 security fixes from 1.30.1 to 1.30.9 are missing, several in features this configuration uses (the regex `map` in the access-log format, CVE-2026-42533; HTTP/2; TLS 1.3; the rewrite module) | **Fixed in configuration, digest open:** `nginx:1.30-alpine` (nginx 1.30.9). `nginx -t` passes with 1.30.9 built from the official source, and the proxy check passes 16/16 (`docs/IMAGE_BUILD.md`, "The proxy image"); the digest is resolved and reviewed with the other base images (SEC-06 / FR-07 stay open) |
| NG-02 | Low | With `set -o pipefail`, `verify` ended silently when the compose file pinned no nginx digest: the IR-07 message was never printed (it still failed closed) | **Fixed:** the message is reachable; tests for a leftover 1.28 pin and a look-alike tag |
| NG-03 | Low | Image tags were used as patterns in `pin-bases` and `verify` (`1.30` also matched `1x30`): `--write` would fill a look-alike line's placeholder with the real tag's digest, and `--check` named it as a pin (it still failed with MISMATCH) | **Fixed:** the dots are literal; a look-alike placeholder stays zero and `pin-bases --write` stops; tested |

### Enterprise operation: independent review of the deployment path (ER-01 to ER-11)

An independent reviewer checked the commit that added the cloud architecture, the Kubernetes browser workers, the
deploy, verification and rollback path, the load test and the audit export (verdict: request changes). Nothing
had been pushed or deployed. All findings were fixed before the work left the workspace:

| Id | Severity | Finding | Status |
|---|---|---|---|
| ER-01 | High | The release check verified the attestation by workflow path only, not bound to the reviewed commit (as `docs/IMAGE_BUILD.md` requires, WB-02): an edited workflow on any `image-build/...` branch could sign a backdoored build that passed | **Fixed:** the build run (workflow, success, branch, trigger, commit), the commit's ancestry on the default branch, and `--source-digest`, `--signer-digest` and `--source-ref` on both attestations; the record must name the commit; production needs the committed build record; 19 tests, including "an unreviewed commit is refused even with valid attestations" |
| ER-02 | Medium | The workflow's guard can be removed by a copy of the workflow on another branch; the environment's branch policy and self-review were not checked, and the cloud trust condition was not documented | **Fixed:** the guard checks the branch policy (default branch only) and, for production, that self-review is prevented. The docs now name the real boundaries (environment settings, the Workload Identity attribute condition, with an example) and say that the guard is a check. D-17 (second approver) |
| ER-03 | Medium | The rollback used `rollout undo`, which goes one revision back. A Deployment whose template did not change would have been moved to an older release, and the rollback was verified against no version | **Fixed:** revisions recorded before the change, `undo --to-revision`, verified against the version running before; tests |
| ER-04 | Medium | A failed `annotate` after other Deployments were changed exited without rolling back | **Fixed:** every Deployment is recorded as touched before its first change, and any failure there rolls back; test |
| ER-05 | Medium | Browser pods have no process limit (Compose has `pids: 1024`; Kubernetes has no per-pod field) | **Documented as a platform requirement:** `podPidsLimit` 1024 on every node pool (manifest, `docs/DEPLOYMENT.md`, `docs/CLOUD_ARCHITECTURE.md`); checked in staging |
| ER-06 | Medium | The audit export could skip, for good, an event whose transaction committed after a higher id had been exported (`at` is the transaction's start) | **Fixed:** skipped ids are tracked as gaps and looked up again; late commits are exported; gaps open past `--gap-hours` are reported, not dropped silently; a test reproduces the race with a long transaction |
| ER-07 | Low | The chain's limits were not stated (unkeyed, truncation at the end undetected); a crash could leave a repeated batch that `--verify` reported as tampering; stdout mode not durable | **Fixed:** heads printed for keeping elsewhere and `--expect-head`; the output's length kept in the state, so an unacknowledged batch is cut off and a shorter file refused; limits documented |
| ER-08 | Low | `check-k8s.py` missed container-level overrides (root, seccomp) and a one-direction default-deny; the SYS_ADMIN rule was never tested alone | **Fixed:** the rules and their self-test cases; it reads the listed files (no overlays are used; documented) |
| ER-09 | Low | The deploy workflow's policy rules did not check the guard's permissions, an `if: always()` on the deploy job, or extra jobs | **Fixed:** all three, each caught in a broken copy |
| ER-10 | Low | `verify-deployment.py` passed readiness on HTTP 200 with `{"ok": false}`; a failure on the sign-in page ended without a report; the expected version came from the checkout | **Fixed:** readiness needs `ok: true` (a regression test fails against the earlier script); request failures are reported; the version comes from the attested build record |
| ER-11 | Info | The first commit's message said that only Google Cloud is generally available in the Kingdom; the record itself says "the only hyperscaler" (Oracle, Alibaba, Huawei and Tencent also are) | **Fixed** in the commit message |

Re-review of the fixes (verdict: approve with fixes). ER-01 to ER-11 confirmed closed; three problems found in
the fixes themselves, fixed before the push, each with a test that fails on the earlier code:

| Id | Severity | Finding | Status |
|---|---|---|---|
| ER-12 | Medium | `audit-export --out` with a missing or mistyped `--state` read an offset of 0 and would have truncated an existing archive to nothing | **Fixed:** an existing, non-empty output with no state file is refused, untouched |
| ER-13 | Medium/Low | When the port-forward did not open, its message was captured as the "previous version". After a good rollback, the check then expected that string and reported "rollback failed" | **Fixed:** messages go to stderr; the version is empty when it cannot be read, and the rollback is then verified without a version |
| ER-14 | Low | Abandoned gaps were saved only when nothing at all was exported; two exporters could share one state file | **Fixed:** saved whenever they change; a lock file allows one exporter per state file |

Noted, not changed: the production release check finds the run and digests in the committed build record by
text search. It does not parse host B's comparison from it; the record is a reviewed file on the default branch.

### Google Cloud deployment configuration (GCP-01 to GCP-03)

Found while writing `deploy/gcp/` (the Terraform and the GKE overlay; not applied). Each has a check or a test
that fails on the earlier version:

| Id | Severity | Finding | Status |
|---|---|---|---|
| GCP-01 | Medium | The first draft turned on the load balancer's request log. Google logs the full URL, so the one-time tokens of `/reset/<token>` and `/invitations/<token>`, and the OIDC callback's code, would be stored in Cloud Logging, readable by anyone with log access. nginx and gunicorn redact them; Google's log cannot | **Fixed:** the log is off in the BackendConfig; gunicorn's redacted log records the requests; `check-k8s.py --gcp` fails if it is turned on (self-test case). Turning it on is decision D-18 |
| GCP-02 | Medium | Behind Google's load balancer the app's single hop count was wrong: Google appends two values to `X-Forwarded-For`, one `X-Forwarded-Proto`, and passes a client's `X-Forwarded-Host` through. With `WEBCHECK_TRUST_PROXY=1` the app would log and rate-limit Google's front-end address instead of the client, and trust a forged host name | **Fixed:** `WEBCHECK_TRUST_PROXY_PROTO` and `WEBCHECK_TRUST_PROXY_HOST` set the hops per header (default: the same as `WEBCHECK_TRUST_PROXY`, so existing deployments are unchanged); the GKE overlay sets 2 / 1 / 0; tests replay Google's headers (client address, `https`, the real host) and show the single-count result (Google's address, `http`, the forged host) |
| GCP-03 | Low | The backend timeout was 60 s, equal to gunicorn's worker timeout, so the load balancer could cut a request before the app's own error page | **Fixed:** 75 s, as nginx had; `check-k8s.py --gcp` requires more than 60 s (self-test case) |

Independent review of this work (commit `d1b0b7d`, verdict: request changes). All were handled before the push:

| Id | Severity | Finding | Status |
|---|---|---|---|
| GR-01 | High | `host-b.sh verify-evidence` took the phase from the folder: a made-up `result.txt` with `phase: x` and fresh sums printed `EVIDENCE OK` with no digest checked | **Fixed:** `--phase digests\|record` is required; `result.txt` must be exactly its two lines. Test: the fabricated folder is refused |
| GR-02 | Medium | The `MATCH` lines were counted, not compared with the pinned digests; `exit=` lines were ignored | **Fixed:** the expected file is built from the commit with git (four exact `MATCH <image> <pinned digest>` lines) and each step must end with `exit=0`. Tests: a MATCH for another digest, and a failed step with OK text, are refused |
| GR-03 | Medium | The evidence's sums were made and kept with it, so an edit plus new sums went unnoticed; hidden files were not counted | **Fixed:** the operator posts the hash of `SHA256SUMS` on pull request #11 from his GitHub account; `verify-evidence` requires it (`--sums-sha256`); hidden files count. Test: an edited, re-summed folder is refused. Limit: it shows the folder is the one the operator reported, not that the operator's machine was honest |
| GR-04 | Medium | Nothing enforces the host B gate before the record stage | **Documented as procedural** (`docs/IMAGE_BUILD.md`, `docs/HOST_B.md`): the record branch is pushed only after `EVIDENCE OK` is recorded on pull request #11. Not enforced by a workflow: remains a procedural control |
| GR-05 | Medium | Cloud Armor applies the first matching rule, and the throttles (which match everything, and allow under the limit) came before the Log4Shell and WAF rules, so those never ran | **Fixed:** deny and WAF rules at 250 to 264, before the throttles at 300 and 400. The claim "Log4Shell rule enforced" is true only with this order. Not tested against Google (no project) |
| GR-06 | Medium | The deploy workflow's GitHub runner could not reach a control plane limited to the administrators' ranges | **Fixed:** the DNS control-plane endpoint with IAM (`use_dns_based_endpoint`), a project role of exactly `container.clusters.get` and `.connect`; the IP endpoint stays limited. Verified only by `tofu validate` and the workflow checks; to confirm in staging |
| GR-07 | Medium | The runbook created the web and worker roles with gcloud, which makes them members of `cloudsqlsuperuser` (refused by `verify-db`), and put a password on a command line | **Fixed in the runbook:** only the owner is a gcloud user (password set at a prompt); the other roles in SQL with `\password`; URLs through standard input; `verify-full` with the server CA |
| GR-08 | Medium (uncertain) | A cluster with no default pool (`initial_node_count = 0`) needs GKE 1.36.4-gke.1469000 or later | **Open, to check at the first plan:** documented in `gke.tf` and the runbook, with the fallback |
| GR-09 | Medium | Phase 2 on Apple silicon would build arm64 and never match GitHub's amd64 recording | **Fixed:** `host-b.sh record` stops unless Docker builds linux/amd64 (natively, or `DOCKER_DEFAULT_PLATFORM=linux/amd64`, recorded as emulated); `verify-evidence --phase record` checks it. Test |
| GR-10 | Low | The edge sign-in limit covered only `POST /login` | **Fixed:** `/login`, `/login/mfa`, `/register`, `/forgot` |
| GR-11 | Low (uncertain) | The monitoring paths were matched on the raw path only | **Fixed:** also the decoded, lower-case path. The app's token check stays the real control |
| GR-12 | Low | The cloud trust bound the repository by name, and the workflow by prefix | **Fixed:** numeric repository and owner ids; the workflow reference compared exactly |
| GR-13 | Low | The deploy identity can create Jobs and patch Deployments in `webcheck`, so a stolen deploy token could read that namespace's Secrets | **Accepted and documented** (runbook step 7), with the fix named (an admission policy); needs a change on `main` and an approved environment first |
| GR-14 | Low | A relative `--out` was compared before being resolved | **Fixed:** resolved first; refused clearly, nothing left behind. Test |
| GR-15 | Low | The guide packed every earlier evidence folder | **Fixed:** the exact folder the script printed |
| GR-16 | Info | `'²'.isdigit()` made a hop setting crash instead of giving a configuration error | **Fixed:** ASCII digits only. Test |
| GR-17 | Info | GCP-03 claimed a check that did not exist; the Log4Shell claim was wrong (GR-05) | **Fixed:** the check exists; the claim is now true with the new order |

Not fixed here, with their reasons (listed in `deploy/gcp/terraform/README.md` and the checkov skips):
the browser pool's seccomp and AppArmor profiles need an installer on GKE nodes (a separate, reviewed change;
until then the browser Deployment's pods are refused, which fails safe); Google's WAF rules other than the
Log4Shell rule run in preview until they are tuned (which needs D-18 or a staging period); the audit log bucket's
retention lock is left for the company to decide (locking cannot be undone).

## Self-testing results

`docs/SELFTEST.md`. Accepted: HTTPS findings in the development lab (environmental), SR-11 (Low: `/healthz` and
the OpenAPI document reveal version and queue state), production configuration not scanned (SR-14).

## Findings register (Low and Informational)

From the independent review of PR #2, tracked in
[issue #3](https://github.com/malik-almarshdi/WebCheck/issues/3). P1 status:

| ID | Severity | Finding | Status (P1) |
| --- | --- | --- | --- |
| R-08 | Low | Members removed from a project keep its alerts | **Fixed:** alerts about a website are shown, counted and markable only while the user may see it |
| R-09 | Low | State-changing API routes accept non-JSON bodies without an `Origin` header | **Fixed:** form-type bodies (urlencoded, multipart, text/plain) get 415 on `/api/` |
| R-10 | Low | Target requests accept malformed host names and any port | **Fixed:** LDH labels, IDN as punycode, names IDNA would change are refused; ports 80, 443, 8080, 8443 only (others need D-5) |
| R-11 | Low | Some audit writes are best-effort | **Fixed:** `scan.start` and `scan.cancel` in the same transaction as the change. `authz.denied` stays best-effort (a refusal has no change to share a transaction with) |
| R-13 | Low | Lock file includes test packages; CI image pinned by tag | **Fixed:** runtime-only production lock, separate test lock. Image digest: see Supply chain |
| R-14 | Info | Viewers see internal-target requests; members see each other's e-mail; owners can probe whether an e-mail has an account | **Partly fixed:** target listing is admin-only. **Open:** member e-mails are visible to members, and adding a member reveals whether the e-mail has an account (needs invitations, D-8) |
| N-04 | Low | The app role can insert audit events with any `at` or actor values | **Partly fixed:** the database sets `at` and records the writing role and request user. **Open:** `actor_id` and details remain the app's claims (hash chain / write-once store, D-2) |
| N-05 | Low | A refused rollback stops at an intermediate revision | **Fixed** in `migrations/env.py`: every step's check runs before the first step (the first fix ran it only from the migrations that refuse, so a downgrade from head still committed 0019–0017 first: independent review Q-01) |
| N-07 | Low | Scan cancel does not re-check the role inside a transaction | **Fixed** in the queue's cancel transaction |
| N-08 | Low | Azure WireServer `168.63.129.16` counts as public | **Fixed:** in the shared never-allowed list |
| N-09 | Low | Website delete during a scan save can deadlock | **Fixed:** lock order |
| N-10 | Low | Retention could erase the membership history the approval rule reads | **Fixed:** own append-only table |
| — | Info | The TRIGGER-privilege part of the production audit-role check has no test | **Fixed:** `tests/test_issue3_p1.py` |
| — | Accepted risk | A fully separate second account can approve its holder's own target | **Open until D-1** (SSO binding accounts to people) |

New in P1 (P1-4 fixed; the rest open and accepted for now):

| ID | Severity | Risk | Mitigation / plan |
| --- | --- | --- | --- |
| P1-1 | **Medium** (raised from Low at the final verification) | RLS does not stop an attacker who controls the web role (it can set any request context) | Role grants still apply; production refuses a privileged web role; network-level isolation of the database (D-2) |
| P1-2 | Low | The worker role sees every project's rows (it must, to run their scans) and processes untrusted web content | Least-privilege grants (review Q-04): no sessions, no writes to accounts, projects, members or targets; separate credentials; production refuses a worker role that can alter the audit trail or bypass RLS |
| P1-3 | Info | Restoring an older backup brings back revoked sessions, removed members and revoked approvals | Runbook step: re-apply security changes from the audit trail, or revoke all sessions (OPERATIONS.md §3) |
| P1-4 | Low | A lease named the worker process, not the claim: a scan requeued and claimed again by another thread of the same process could be saved by both | **Fixed:** the lease is `<worker>#<random nonce>`; `tests/test_review_p1.py` fails without it |
| P1-5 | Info | A bodiless cross-site request carries no Content-Type, so the R-09 check does not see it; the Origin check and SameSite cookies still block it | None needed now |
| P1-7 | Low | A scan that hangs a worker and is handed back on every SIGTERM keeps its attempt count, so it is never marked failed by attempts | See the classification above (hard deadline and hand-back cap planned for P2) |
| P1-6 | Info | The N-04 trigger also sets `db_role` and `context_user_id` for the owner, so re-importing an archive with plain INSERTs loses the original values (pg_restore is unaffected: it creates triggers after loading data) | Import with the trigger disabled, as the owner |

## Remaining risks: classification for the merge decision

None of these is accepted silently. Every severity is the one the finding was raised with; none
has been lowered. "Prerequisite" says what an attacker or operator must already have. The decision
column is for the repository owner.

| ID | Risk | Severity (as raised) | Prerequisite | Impact if it happens | In place now | Status and plan | Decision needed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Q-06 | **Migration downtime.** Upgrading from a pre-P1 version to schema 0014 needs every old web instance stopped first: old instances' stale-scan recovery marks every scan in the new queue "interrupted". | Low | An operator doing a rolling upgrade from M1 or P0 | Queued scans fail during the upgrade window (no data loss; users re-run them) | Documented (OPERATIONS.md, CHANGELOG upgrade steps) | **Open, operational.** Needs one planned stop of the web tier for this one upgrade; later upgrades can roll. No code fix planned. | Accept a short planned outage for the P1 upgrade |
| Q-08 | **Project existence disclosure.** The SECURITY DEFINER functions (`webcheck_scan_counts`, `webcheck_project_is_empty`, `webcheck_project_claimable`) answer for any id, so whoever runs SQL as the web role learns whether a project or website id exists and how many scans it has active. | Info | Direct SQL as the web role (a compromised app or an injection bug), plus the target's random UUID. Not reachable through the HTTP API: ids reach these functions only after the route's own visibility check (`_site_or_404`), or are the caller's own owner key | Existence and activity of another project; no names, URLs, results or data | Ids are random UUIDv4; functions are fingerprinted by verify-db | **Open, accepted pending sign-off.** Fix planned (P2): answer only for ids visible to the request's user. | Accept as Info until P2, or ask for the fix before merge |
| Q-09 | **No RLS on `audit_events`, `users`, `user_sessions`.** Isolation there is the application's filters only. | **Low** (raised from Info at the final verification: one query bug could expose other users' password and session-token hashes) | A query bug in an audit, account or session view, or direct SQL as the web role | Cross-project audit entries (actions, project ids, URLs); other users' account rows, including password hashes (salted scrypt) and session-token hashes | Application filters with route tests; the worker role has no access to `user_sessions` and only `users.id`/`is_active`; passwords and tokens stored only as hashes | **Open, accepted pending sign-off.** `users` and `user_sessions` are read before a user is known (sign-in, session lookup), so RLS needs a separate pre-authentication path: a design change, planned with D-1 (SSO). An RLS policy on `audit_events` (member of its project, or platform admin) is planned for P2. | Accept until P2/D-1 |
| P1-1 | **Database-connection compromise.** RLS does not stop an attacker who controls the web role's connection: it can set any request context (`webcheck.user_id`, `webcheck.platform_admin`). | **Medium** (raised from Low at the final verification) | Code execution in the web app, or its database credentials | Through the web role's normal grants, all of: read and change every project's rows; **take over any account** (set `users.is_platform_admin`, replace password hashes); **sign in as anyone** (insert `user_sessions` rows); **approve an internal target directly** (update `internal_targets`), skipping the two-person rule. It cannot alter or delete audit events or membership history, register a system role, create tables or schemas, or switch the triggers off; its writes are recorded with `db_role` | Least-privilege grants; production refuses an over-privileged web role, including indirect memberships (the complete privilege policy); audit events record the database role and context; append-only history; internal targets still need the egress gate before any browser use (not built) | **Open, accepted (architectural).** Narrowing it needs per-user database identities, or moving account, session and approval writes behind a separate service or SECURITY DEFINER functions with their own checks: a P2 design item. Network isolation of the database is D-2. | Accept as the documented limit of RLS for P1, or require the narrowing before production |
| P1-7 | **Hung worker recovery.** A scan stuck inside one non-cooperative call keeps its lease (housekeeping renews it), holds its website's and owner's slot and one worker thread, and if handed back on every stop it never runs out of attempts. | Low | A target that makes the scanner hang in a call with no timeout | One worker thread and one website/owner slot blocked until the worker is restarted; no data loss | The scan engine's total time limit (`max_duration`), per-request HTTP timeouts, SIGTERM hand-back | **Open, fix planned (P2):** a hard deadline (stop and fail a scan running longer than its time limit plus a margin) and a cap on hand-backs. | Accept until P2 |
| I5-08 | **Targeted sign-in lockout (denial of service).** Anyone can lock any e-mail address for 15 minutes with 10 wrong passwords, and keep it locked with about 10 more per 15 minutes; one IP (30 attempts per 10 minutes) can hold about 3 addresses locked. | Info (inherent in per-address lockout; unchanged by issue #5) | Knowing the victim's e-mail address | The user cannot sign in with a password while it lasts; no data exposure | Bounded: no escalation, refused attempts do not extend it (tested), per-IP limit; operators can clear it (OPERATIONS.md §6) | **Open, accepted.** Lasting fix: SSO or a second factor (D-1), or lockout per (address, client) with a higher per-address ceiling | Accept, or ask for the per-(address, client) design |
| I5-03 | **Reset cleared in-flight failures.** | Low | — | — | — | **Fixed in Phase 1** (pending and recorded buckets; see the sign-in lockout section) | None |
| D-1 | **Separate-account target approval.** One person with a platform-admin account and a completely separate project account can approve their own internal-target request. | Accepted risk, residual of R-04 (two-person rule); not rated separately | Two accounts held by one person (sign-up is closed by default in production, so accounts are CLI-created; opening it logs a warning) | An internal target approved by one person instead of two | Two-person rule between accounts; "never a member" rule backed by append-only history; every approval audited with the database role | **Open until D-1** (SSO binding accounts to people). No code fix possible without an identity provider. | Accept until SSO is chosen and deployed |

### Final hardening round (repository owner's request)

| ID | Item | Status |
| --- | --- | --- |
| FH-1 | The worker's start-up did not refuse a role that is (directly or indirectly) a member of a superuser or otherwise privileged role (raised Low in the re-check of F3) | **Fixed:** `webcheck/db_policy.py`, enforced by the worker's start-up |
| FH-2 | Start-up checks covered parts of the privilege policy | **Fixed:** one complete policy for both start-ups and verify-db: attributes (SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, REPLICATION) of the role and of every role it is a member of, directly or indirectly, NOINHERIT included; owner and powerful predefined-role memberships; every table and column privilege against the role's allow-list, through every membership; TEMPORARY/CREATE on the database and CREATE on `public`; `session_replication_role`; system-role status |
| FH-3 | Two row-lock tests used a one-second pause | **Fixed:** deterministic: they wait until PostgreSQL reports the request blocked by the test's transaction (`pg_blocking_pids`), and fail with an explicit message if it never blocks |
| FH-5 | (final verification N-1, Low) Default privileges (`ALTER DEFAULT PRIVILEGES`) were not checked, and re-running the grant step did not remove TRUNCATE/TRIGGER/REFERENCES | **Fixed:** the policy flags default privileges aimed at the role, its memberships or PUBLIC; `grant-app-role` revokes TRUNCATE, REFERENCES and TRIGGER on all tables; tested |
| FH-6 | (N-2, Low) Rights on schemas other than public were not checked at start-up | **Fixed:** the policy flags USAGE or CREATE on any other schema; tested |
| FH-7 | (N-3, Low) A database where PUBLIC may create in schema public (PostgreSQL 14 and older) was refused with the wrong advice | **Fixed:** the grant steps run `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, and the refusal names that; tested that re-running the grant steps clears it |
| FH-8 | (N-4, Low) The `session_replication_role` lookup could pick a lower-priority "origin" row | **Fixed:** any applicable setting that is not "origin" is flagged; tested where the owner is a superuser (CI) |
| FH-9 | (Info) `pg_monitor`, `pg_read_all_settings`, `pg_read_all_stats` were not on the powerful-role list | **Fixed:** added |
| FH-10 | (re-check of FH-5..9, Low) Where the migration role owns neither the database nor schema public, the grant steps cannot revoke PUBLIC's rights (PostgreSQL only warns), and the refusal's advice could not work | **Fixed:** `grant-app-role` / `grant-worker-role` check the result against the policy and exit 1 listing what is left and who must fix it; OPERATIONS.md says to run them as the owner of the database and of public; tested |
| FH-11 | (CI, Python 3.14, once) `test_two_workers_never_claim_the_same_scan` failed: one pool drained all 30 instant scans before the second pool started. A race in the test's "work was shared" assertion (the no-double-claim guarantee held) | **Fixed:** deterministic barrier: scans wait until all 12 worker threads hold one; 10/10 runs pass |
| — | (Info, by design) The policy is strict: any default privilege aimed at the app or worker role, and any other schema they can use (for example a shared `extensions` schema), is refused | **Documented:** keep WebCheck in its own database (OPERATIONS.md) |
| FH-4 | No tests that each start-up check refuses each unsafe configuration | **Fixed:** `tests/test_startup_policy_p1.py` (37 cases; 12 need a superuser owner and run in CI, verified locally once with the owner temporarily superuser, then reverted), including the real `python -m webcheck worker` refusing in production |

Final independent review of PR #4 at `c1cc2ea` (third reviewer, findings F3-01 to F3-06):

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| F3-01 | Medium | The worker role could update every column of any website (move it into another project, change its URL) | **Fixed:** SELECT on websites plus UPDATE on `next_scan_at` and `last_scheduled_at` only; verify-db checks it; tested |
| F3-02 | Medium | verify-db and the start-up checks used `has_table_privilege`, which ignores column grants: a column INSERT on `webcheck_system_roles` let the app role become a system role (bypassing RLS) while every check passed | **Fixed:** column-capable privileges are checked on any column (`has_any_column_privilege`) in verify-db, `rls_risk` and `audit_tamper_risk`; four escalations tested |
| F3-03 | Low | `ALTER ROLE ALL SET session_replication_role = replica` (superuser only) switches every protective trigger off; verify-db did not look at cluster-wide role settings | **Fixed:** verify-db includes `ALTER ROLE ALL` settings and checks `session_replication_role = origin`; the web app and the worker refuse to start otherwise; tested where the owner is a superuser (CI) |
| F3-04 | Low | The R-11 test only checked that the audit event existed | **Fixed:** a failing audit write must leave no scan |
| F3-05 | Low | No test for the server-wide cap under RLS | **Fixed:** two users, cap 1, the second start is refused |
| F3-06 | Info | Runbook described the worker's grants wrongly; no stop-timeout guidance | **Fixed:** OPERATIONS.md (grants, stop timeout above 60 s, preload mode, clocks) |

Also from that review: the FOR SHARE locks in the enqueue and cancel role re-checks are now tested (a demotion in progress must be waited for); a web role that is a member of a superuser or BYPASSRLS role is refused. Recorded, not changed: the scans policy matches `owner_session = ''` for a transaction with no actor (the app never writes such rows; hardening), the enqueue holds the server-wide advisory lock while it waits for a membership row lock (one slow membership change briefly delays all starts), and `/healthz` shows the queue depth publicly.

Independent review of the complete P1 diff (second reviewer, findings Q-01 to Q-10):

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| Q-01 | Medium | The N-05 pre-flight ran only from refusing migrations: a downgrade from head committed 0019, 0018 and 0017 (undoing P1-R01 and P1-R06) before 0016 refused, while saying nothing had changed; its test accepted the intermediate revision | **Fixed:** checks run from `env.py` before the first step; the test asserts the database stays at head with the protections intact |
| Q-02 | Medium | Production accepted embedded workers connected as the owner or a superuser | **Fixed:** always checked in production (also BYPASSRLS) |
| Q-03 | Medium | verify-db checked only that policies and triggers exist | **Fixed:** exact policy set, policy-expression hash (PostgreSQL 16; WARN on other versions), hash of every protected function body, and (after two re-checks) the exact trigger set with each trigger's function, type, enabled state "O", no WHEN condition, no column list, no arguments and its function in `public`: a REPLICA trigger, an extra trigger, a re-pointed, re-typed or conditional trigger, `UPDATE OF` columns or a same-named function in another schema all FAIL |
| Q-04 | Medium | The worker role could write every table, including `users` (platform-admin flag) and `user_sessions` | **Fixed:** least-privilege worker grants (no sessions, no account, project or member writes; `users` id and is_active only); verify-db checks them |
| Q-05 | Low | Two P1-4 lease checks had no failing test | **Fixed:** tests for lease renewal and for a stopping pool that must not release another worker's scan |
| Q-06 | Low | During an upgrade, pre-P1 instances fail every durable-queue scan | **Documented:** stop all old instances before migrating to 0014 (OPERATIONS.md) |
| Q-07 | Low | The lease `<worker>#<attempt>` could repeat after a hand-back | **Fixed:** random per-claim nonce; tested |
| Q-08 | Info | The definer functions answer about any project or website id (existence/activity oracle for a user who knows another project's id) | **Open, accepted:** ids are random UUIDs; restricting the functions is planned |
| Q-09 | **Low** (raised from Info at the final verification) | `audit_events`, `users` and `user_sessions` are not under RLS; a query bug in the project audit view could leak across projects | **Open:** the audit view filters by project in the application; an RLS policy on `audit_events` is planned |
| Q-10 | Info | Stale drill record and N-05 status; progress text of a cancelled hand-back | **Fixed** |
| Q-11 | Medium | (re-check) The env.py pre-flight crashed `alembic stamp` to an older revision | **Fixed:** stamp steps are skipped; tested |
| Q-13 | Medium | (final check) A rewrite rule (`DO INSTEAD NOTHING` on audit or membership-history inserts) or an inherited child table holding forged audit rows passed verify-db; a deferred constraint trigger did too (harmless) | **Fixed:** verify-db fails on any user rewrite rule, any child of a WebCheck table, any WebCheck table or protected function not owned by the owner role, and any constraint or deferrable protected trigger; tested (the ownership check has no failing test: the local owner cannot hand ownership to another role) |
| Q-14 | Medium | (final check) A schema searched before `public` (one named after the app role, or set by `ALTER DATABASE/ROLE … SET search_path`) holding views over WebCheck's tables let the app role read other projects' rows (a view runs with its owner's rights, and the owner bypasses RLS); verify-db passed | **Fixed:** every WebCheck connection pins `search_path=public,pg_temp`; verify-db fails on any extra schema and on any preset database or role setting (search_path, `webcheck.*` defaults or others); reproduced and tested (the app role sees 1 other-project website with the pin removed, 0 with it) |
| Q-12 | Info | (re-check) Offline `--sql` downgrades failed with an unclear error, after part of the script was written | **Fixed:** refused before any SQL is written when the plan crosses a migration that checks for data loss; others still produce their SQL |

Also from that review, hardening without a reproduced failure: a member of a system role is now refused as a web role (test runs where the owner may create roles, as in CI); worker and maintenance threads clear any request actor when they start.

Independent review of P1 (findings P1-R01 to P1-R08):

| ID | Severity | Finding | Status |
| --- | --- | --- | --- |
| P1-R01 | Medium | Temporary tables could shadow the tables trigger and definer functions use (backdated audit events, unrecorded membership changes, wider RLS, system role) | **Fixed:** pinned search_path (0017), TEMP revoked, verify-db checks; `tests/test_review_p1.py` |
| P1-R02 | Medium | Embedded workers under RLS never recovered stale scans and the embedded scheduler never queued scans | **Fixed:** both use a queue on the worker role's connection |
| P1-R03 | Medium | Embedded workers on the app role ran nothing, silently | **Fixed:** refused in production, warned otherwise, reported by `/healthz` |
| P1-R04 | Low | The N-09 test could not fail | **Fixed:** checks PostgreSQL's deadlock count and the alert path; fails 3/3 without the lock |
| P1-R05 | Low | Website create, project rename and add-member could deadlock | **Fixed:** project row locked first; test fails 5/5 without it |
| P1-R06 | Low | RLS does not encode roles; an empty project was open to any signed-in user | **Fixed** (empty projects) and **documented** (roles are the application's, above) |
| P1-R07 | Low | `verify-db` missed NOINHERIT members of the owner and some grants | **Fixed:** MEMBER check, history and system-role grants, TEMP, function search paths |
| P1-R08 | Low | Docs overstated SIGTERM handling and audit attribution | **Fixed** wording (OPERATIONS.md, SECURITY.md, WORKER_ARCHITECTURE.md, README) |
| V5 | Low | (re-review) A client could set `projects.created_by` on insert, or a member change it | **Fixed:** a trigger sets it from the request context and keeps it on update (migration 0019) |
| V6 | Info | (re-review) Revoking TEMPORARY from PUBLIC affects every role on the database | **Documented** in OPERATIONS.md (grant it explicitly to roles that need it) |
| V7 | Info | (re-review) A scan of a website deleted meanwhile answered 503 | **Fixed:** 404 "Website not found" |

The re-verification at `5ca056f` confirmed P1-R01 to P1-R08 fixed with evidence, and found V5 to V7.

## Gate before authenticated browser testing

**Status (2026-12-30):** items 1–5 are built and independently reviewed (Phases 3–5 and the reviews above).
Real-target use is additionally bound by the owner's conditions (`docs/PROGRESS.md`): explicit authorisation by
the target's owner, the exact target and scope registered, SSRF and egress protections enforced, destructive,
load and intrusive testing off unless separately authorised. Saha internal systems remain prohibited until
explicit organisational authorisation. **These conditions are now enforced in code** (production readiness,
migration 0025) on servers with `WEBCHECK_BROWSER_TESTING=authorized`, for the browser and for the scan's HTTP
probes: section "Browser testing authorisation". With `off` (the default) no browser runs, and the HTTP scan's safe
probes of registered public websites follow their test profiles, as before.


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
| D-1 | Identity provider: OIDC SSO (which one?) or local accounts with MFA | F-10 account lifecycle, MFA | **Implemented, provider to choose:** local accounts with TOTP two-step sign-in (required for platform administrators in production by default, `WEBCHECK_REQUIRE_MFA`), and generic OpenID Connect single sign-on (`WEBCHECK_OIDC_*`). Remaining: which identity provider, and whether password sign-in stays on (`WEBCHECK_PASSWORD_LOGIN`) |
| D-2 | Where workers run (Docker on a VM, Kubernetes, other) | The isolated network and egress proxy (F-04), the worker service (F-09), the audit log role | Undecided, options prepared: Docker Compose, Kubernetes and systemd under `deploy/` (least-privilege browser worker settings tested in containers built locally; images not built from registries here), see `docs/DEPLOYMENT.md`. Remaining: which platform and host |
| D-3 | Key management for the credential vault (environment secret or cloud KMS, paid) | F-02 | **Decided (Phase 4):** asymmetric envelope with key files outside the database; KMS later if available |
| D-4 | Retention for results, artifacts and audit events | F-17, audit purges | Finished scans, with their evidence, are deleted after the project's `retention_days` (365 by default) by the worker; sessions 30 days after they end; rate-limit counters. The audit trail and membership history are not purged |
| D-5 | Which internal environments may be tested, and who approves them | F-05 approvals | No targets approved; two-person rule enforced |
| D-6 | Artifact storage (disk or an existing object store) | F-17 | Evidence (screenshots, HTML, API logs) is stored in PostgreSQL (`evidence` table, under row-level security); no object store. PDF reports are generated on request and not stored (SEC-09) |
| D-7 | Argon2id (argon2-cffi, MIT) or keep scrypt | F-07 | **Decided:** keep scrypt (N=2^15, r=8, p=3; OWASP-equivalent; no new native dependency) |
| D-8 | E-mail (SMTP) for invitations, verification and alerts | F-20 sign-up enumeration, F-10 | **Implemented, server to choose:** SMTP with STARTTLS/TLS (`WEBCHECK_MAIL_BACKEND=smtp`, `WEBCHECK_SMTP_*`); without it, invitation and reset links are shown once to the manager or administrator who made them. Remaining: which mail server and sender address |
| D-9 | Whether, and how, the Saha name may appear with WebCheck ("WebCheck by Saha") | A company name on the product implies endorsement | `WEBCHECK_BRAND_SUFFIX` / `WEBCHECK_BRAND_TAGLINE` are off by default; the demonstration sets them on request. Needs Saha's approval before any use outside a private demonstration |
| D-10 | A company CA for scanning internal HTTPS sites in production | `WEBCHECK_EXTRA_CA_FILE` is refused in production (SEC-07) | Lab only; a production design would limit the CA to registered hosts and require name constraints |
| D-11 | Should viewers see evidence captured with the project's credential? (SEC-03) | Screenshots of signed-in pages may show what a viewer could not see | **Decided:** no; testers and above only (SEC-03) |
| D-12 | Who receives vulnerability reports, and the response time | `docs/SECURITY_POLICY.md` | None: to be named by the operating organisation before release |
| D-13 | How real websites may be tested with the isolated browser | The browser renders hostile pages and acts on the target with the project's credential | **Decided and enforced (migration 0025):** only with `WEBCHECK_BROWSER_TESTING=authorized` and, per website, the target owner's authorisation recorded by a project owner and approved by a platform administrator outside the project, for at most 90 days, checked when every run starts; intrusive probes only when separately authorised (section "Browser testing authorisation"). Which websites, and who at the operating organisation may approve, remain the organisation's choice |
