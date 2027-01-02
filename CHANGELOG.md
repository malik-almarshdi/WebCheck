# Changelog

## Production readiness (`feature/production-readiness`, 2026-12-31)

- Enterprise operation (2027-01-02):
  - cloud architecture record `docs/CLOUD_ARCHITECTURE.md` (provider evaluation for in-Kingdom hosting,
    recommended design, cost estimate, isolation model, operations ownership, decisions D-14 to D-16);
  - Kubernetes browser workers in their own namespace (`deploy/k8s/browser/`), PodDisruptionBudgets and zone
    spreading, and a policy check (`deploy/scripts/check-k8s.py`, with a self-test, in CI);
  - the deployment path: `deploy.yml` (manual, protected environments, attested images only),
    `check-release.sh`, `deploy-k8s.sh` (migration first, automatic rollback) and `verify-deployment.py`, with
    tests and a self-test against the production stack;
  - a load and concurrency test (`selftest/load/`);
  - `audit-export` (incremental, tamper-evident audit export for a SIEM or an archive).

- Security closure: SEC-03 (signed-in evidence for testers and above), SEC-04 (invitation-only membership,
  no account enumeration), SEC-05 (known-device lockout allowance), SEC-06 (hash-locked worker requirements,
  verified browser build manifest), SEC-10 (credential use, evidence and report access audited), SEC-12
  (minimal public health; token-protected details and Prometheus metrics; API description behind sign-in).
- Identity: TOTP two-step sign-in (required for platform administrators in production by default), password
  change and recovery, administrator reset links, two-step reset and sign-out, OpenID Connect single sign-on,
  configurable SMTP e-mail. Migration 0024.
- Production: secrets from files (`WEBCHECK_*_FILE`), gunicorn, containers, compose, Kubernetes and systemd
  units, reverse proxy, egress firewall rules, backup/restore and upgrade scripts, Prometheus alerts
  (`deploy/`); production-configuration check (`selftest/production_check/`): 51/51, including the production
  reverse proxy itself (`deploy/nginx/nginx.conf`, `nginx -t` and its rules) and the production gunicorn
  configuration.
- Real-site browser testing under the owner's conditions (migration 0025): `WEBCHECK_BROWSER_TESTING=authorized`;
  per-website authorisations from the target's owner (recorded by a project owner, approved by a platform
  administrator outside the project, 1–90 days), checked when every run starts, exactly the registered scope under
  the production egress rules, intrusive browser probes only when separately authorised, every decision audited;
  moving a website revokes its authorisations; `WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1` refused in production.
- Independent review of that change (NR-01..NR-10): with `authorized`, the scan's HTTP probes and the rate-limit
  probe also need the owner's separate authorisation for intrusive testing; a form-login credential is never typed
  into or sent to another origin; wildcards only inside the website's domain; the newest approval decides; every
  revocation audited.
- A host nginx must be 1.25.1 or later (`http2 on;`); the container image pins the 1.30 stable line
  (`nginx:1.30-alpine`; 1.28 has ended and lacks 34 later security fixes). `nginx -t` and the proxy check pass
  with 1.30.9 built from source; the image digest is still to be resolved and reviewed (`docs/IMAGE_BUILD.md`,
  "The proxy image"). In `build-images.sh`, the tag is set once (`NGINX_BASE`), image tags are matched
  literally (their dots were patterns), and `verify` now prints why it stops when no nginx pin is found (review
  NG-01..NG-03).
- Deployment checks with the real tools (`deploy/scripts/check-deploy-configs.sh`, CI job `deploy-configs`):
  promtool with alert unit tests, kubeconform on the rendered Kubernetes files, hadolint, shellcheck,
  systemd-analyze. Fixes in `backup.sh` (retention) and `drill.sh` (masked failures) found that way.
- Image build and verification procedure (`docs/IMAGE_BUILD.md`, `deploy/scripts/build-images.sh`),
  `browser-manifest compare` and `check-expected`. **Not yet carried out**: SEC-06 / FR-07 stay open.
- Wildcard scopes checked against the full, pinned Public Suffix List (RV-02).
- `.github/workflows/image-build.yml`: the image build procedure on a GitHub-hosted runner (host A only; host B
  stays an ordinary non-GitHub host): stages resolve, record and build, run only by hand or on `image-build/<stage>/**`
  branches; GitHub artifact attestations for the archives, the build record and the manifest; trivy isolated with no
  rights; publishing only by hand to an approved private registry in a protected environment. Its security policy is
  checked by `deploy/scripts/check-workflows.py` (with actionlint, in `deploy-configs`). **Not run yet**: SEC-06 /
  FR-07 stay open.
- Sign-in guard on the whole browser context: while the password is in the form nothing goes to another origin
  (pop-ups, dedicated workers, subresources, WebSockets included); pop-ups are closed before the guard is lifted;
  service and shared workers are removed from pages; during the sign-in the egress proxy itself allows only the
  target origin (beacons and keep-alive requests on page close, a worker's WebSocket), lifted by the child with a
  token once the sign-in's own browser context is closed (which cancels anything still in flight); cookies, local
  storage and IndexedDB carried to the crawl hold no plain or encoded copy of a secret (percent, form, HTML, JSON, base64, hex; whole values or tokens in them; up to four layers; values over 256 KB or nested past 64 levels are dropped); out-of-scope names are refused
  before any DNS lookup (review SR-01..SR-24). Not covered: a copy transformed otherwise (split, encrypted) that a script keeps in the target origin's storage.
- NR-09: origins compared in one normalised form; a malformed origin matches nothing.
- `docs/IMAGE_BUILD.md` states the exact blocker (the Claude workspace's proxy rejects the Docker Hub hosts with
  HTTP 403, workspace network policy) and the external build-host procedure: prerequisites, the exact pinned
  inputs, a command summary and the required evidence; `pin-bases --check` confirms the base digests on host B.
- Docs: installation, deployment, configuration reference, administrator and user manuals, troubleshooting,
  backup and recovery, incident response, security policy, upgrade, monitoring.
- Health score version 3 unchanged; history does not compare scores of different versions.
- Host B package (decided 2027-01-02: the lead engineer's own computer): `deploy/scripts/host-b.sh` (`digests`,
  `record`, `verify-evidence`) and `docs/HOST_B.md` for Linux, macOS and Windows (WSL2). Each of the four base
  digests is matched separately, Prometheus also against quay.io; the evidence is checksummed and checked before
  the record stage may start (12 tests).
- Google Cloud deployment as code, not applied: `deploy/gcp/terraform` (network, company-held keys, Cloud Armor,
  private GKE with Binary Authorization and `podPidsLimit`, Cloud SQL HA, registry, secrets, the deploy
  workflow's keyless identity bound to the repository, branch, workflow and environment) and the GKE overlay
  `deploy/gcp/k8s`, with `deploy/gcp/deploy-rbac.yaml`. Checked in CI: kubeconform, `check-k8s.py --gcp` with a
  self-test, `tofu fmt` and `tofu validate`.
- `WEBCHECK_TRUST_PROXY_PROTO` and `WEBCHECK_TRUST_PROXY_HOST`: trusted hops per header, for load balancers that
  append to `X-Forwarded-For` and pass `X-Forwarded-Host` through (GCP-02). Defaults keep the old behaviour.

## QA phase (`feature/qa-hardening`, 2026-12-31)

Self-testing turned into product fixes; full report in `docs/QA_REPORT.md`.
- Security (independent review SEC-01..12): credentials bound to an origin sealed with the secret and refused
  elsewhere (High); no credential over plain HTTP outside loopback; lab TLS settings refused in production; no
  PDF copies on disk; sandbox sees `/etc/ssl/certs` only; Playwright pinned. **Upgrade note:** existing
  credentials have no origin and are not used until rotated with one.
- HTTPS test lab: `WEBCHECK_EXTRA_CA_FILE` (one extra trusted CA, never "verify off"), `WEBCHECK_TLS_CERT/KEY`
  for the development server; the self-test and the presentation run over HTTPS.
- Detection: single-page apps (hash routes, sign-in, session storage, router links, in-page refusals), search
  fields rendered as markup, dialogs on load, IDOR by neighbouring ids (browser and API), probes on the app's
  own requests, attribute-context XSS, boolean-based SQL injection (AND only), soft-404-aware exposed files,
  allow-list redirect variant, opt-in sign-in rate-limit probe. Fewer false positives (`<output>` labels,
  SPA sign-in and access control).
- Health score v3 (final verification pass): categories with nothing to measure are not measured; history does
  not compare scores of different versions. v2: capped while High or Critical findings are reported (74 for one High, 5 lower per further High, never below 50; 49 for a Critical), stored with its version.
- Branding: optional `WEBCHECK_BRAND_SUFFIX` / `WEBCHECK_BRAND_TAGLINE`.
- Benchmarks: OWASP Juice Shop 20.5.0 (independent baseline 0/11 in scope; 6/11 after tuning); blind
  benchmark 27/28 after tuning (13/28 independent, earlier).
- `demo/presentation.sh`: a clean demonstration environment with synthetic data; WebCheck and the demo shops
  are served over HTTPS with the lab CA.
- Final verification pass: a check that tested nothing (zero pages, requests, parameters, cookies or
  components, or probes none of which got an answer; HSTS over HTTP) is reported "Not tested" (skipped) and is never Passed or
  counted as passed; each check records how many items it tested (`tested`). The API report lists every
  documented operation as tested (with its HTTP status) or not executed (with the reason), in HTML and PDF,
  including operations under paths beyond the first 500, which are not read; an empty specification is a
  warning, not Passed.

## Self-testing (`feature/self-testing`, 2026-12-30)

WebCheck scanned itself in six rounds; method, results and limits in `docs/SELFTEST.md`.
- New: `/api/openapi.json` (read-only operations), `selftest/` (launcher, driver, benchmark shop with a fixed
  twin, independently written blind benchmark, scorers).
- Fixed what WebCheck found in itself (ST-01..07, R5-1) and what the independent review found (SR-02..13).
- Scanner: signed-in crawl and probes, JS/attribute reflection, more database error wording, exposed files,
  open redirect, invalid-credential and CORS API checks, slow pages, error handling, responsive layout; fewer
  false alarms.
- Blind benchmark before tuning: 13/28 found, 0/12 hard negatives flagged.

## Integrated in `feature/m1-quality-platform` (2026-12-30)

PRs #6 (`ac29aa3`), #7 (`6634822`) and #8 (`163cfad`) merged with merge commits, in that order, with the owner's
approval. `main` is unchanged; nothing is deployed. The sections below describe what each brought.

## Platform completion (PR #7, Phases 2–4; PR #8, Phases 5–11)

Built on the sign-in lockout fix below (PR #6). Progress record: `docs/PROGRESS.md`.

### Phase 2: platform foundations
- **Environments** per project (`/api/projects/<id>/environments`); websites can be assigned to one of their project's environments (`PUT /api/projects/<id>/websites/<id>/environment`). Composite foreign key: never another project's.
- **Evidence storage** (`/api/scan/<id>/evidence`, `/api/evidence/<id>/download`): redacted before storage, read-only for the web role, served as sandboxed attachments with a SHA-256.
- **Retention** per project (`/api/projects/<id>/retention`, owners, 7–3650 days, default 365), applied by the worker role and audited.
- **Account administration** for platform administrators (`/api/admin/users`, deactivate, activate, unlock sign-in), audited.
- Migration `0020` (downgrade refuses while environments, evidence or custom retention settings exist).
- Decision: one deployment per organization; projects are the tenant boundary (`docs/PROGRESS.md`).

### Phase 3: isolated browser infrastructure
- **`webcheck/browser/`**: per-run network namespace with no route out, egress proxy (DNS-pinned, every address checked by `egress.decide()`, scope, limits, refusals marked), in-namespace relay over a Unix socket, hardened non-root Chromium with its own sandbox, runner with privilege drop, resource limits, process-group timeout and untrusted-output handling.
- Service workers are removed from pages before any script runs (Playwright's block setting alone let one register in testing).
- Tests: 44 proxy tests (no browser) and 4 real-browser isolation tests; CI's browser job enables unprivileged user namespaces to run them.
- Independent review fixes: a PID namespace per run (escapees die with the run; runs cannot see each other), a minimal read-only root via `pivot_root` (no host files or sockets), the proxy socket in a root-owned directory, result files read through directory handles, one request per plain-HTTP connection, bounded refusals (P3-00 Critical and P3-01/02/04 Medium among them; all fixed and tested).
- Real-target browser testing remains disabled pending approval.

### Phase 4: credential vault
- **Sealed by the web app, opened only by workers**: X25519 + HKDF-SHA256 + AES-256-GCM per credential; the web app holds public keys only. Ciphertexts are bound to their row, project, kind, key id and version.
- `/api/projects/<id>/credentials` (admins manage, testers see metadata; no endpoint returns a secret), rotation (`PUT …/secret`), rename, delete; all audited without secret values.
- `python -m webcheck vault-keygen [--dev] DIR` and `vault-rekey`; development keys refused in production; private key files must be mode 600.
- Opened secrets are redacted from every log line while a run holds them.
- `cryptography` (PyCA, Apache-2.0/BSD) moves from test-only to runtime; both locks updated with the same hashes.
- `WEBCHECK_BROWSER_TESTING` (`off` by default; `local` for synthetic fixtures outside production); any other value is refused until real-target testing is approved.
- Migration `0021` (`credentials`, row-level security by project).

### Phases 5–8: testing engines (branch `feature/testing-engines`)
- **Website test profiles** (`GET/PUT /api/websites/<id>/test-profile`, admins; migration `0022`, audited): isolated browser, a vault credential of the same project, sign-in page, paths the account must not reach, an OpenAPI document on the website's own host, safe security probes. Data-changing API tests need `allow_unsafe_api` **and** `confirm_unsafe: true`. Manual and scheduled scans use the profile.
- **Authenticated browser testing**: the worker opens the credential and passes it to the sandboxed child once over standard input (never written to disk); form, HTTP Basic, bearer, header and cookie sign-in; header credentials are added only to requests for the target origin. The child records forms, cookies (names and flags only), library versions, scripts and resources, and visits restricted paths. Gate unchanged: `WEBCHECK_BROWSER_TESTING=off` (default) skips and says so; `local` allows loopback targets only, never in production.
- **API engine** (`scanner/api_tests.py`): OpenAPI 3 / Swagger 2 JSON; declared status codes, JSON-schema validation (types, required, enums, arrays, `$ref`, `allOf`/`oneOf`/`anyOf`), secured operations retried without credentials, malformed parameters, unknown paths, stack traces, timings. GET/HEAD/OPTIONS only unless authorised; the API server must be the website's host; every request through the SSRF-safe client (`SafeHttpClient.api_request`).
- **Security checks** (`scanner/security_extra.py`): cookie attributes, CORS reflection, TLS (plain HTTP, certificate expiry), information disclosure, reflected input (XSS indicators) and database-error disclosure (SQL injection indicators) with harmless markers only.
- **Functional checks from the browser**: page load, console and uncaught errors, failed and broken resources, forms (plain-HTTP submission, unlabeled fields, foreign actions), CSRF token indicators, sign-in, session cookie flags, role-specific access.
- **Asset audit** (`scanner/assets.py`): third-party hosts, scripts and stylesheets without Subresource Integrity, front-end components against a curated advisory list (with CVE ids), licences.
- **Check catalogue** (`scanner/catalogue.py`): each check labelled automated, partial or manual, with OWASP Top 10 and ASVS areas. Wording: "Testing practices aligned with ISTQB principles and OWASP security guidance"; WebCheck is not certified.
- **Evidence** saved per scan: masked screenshots, page HTML, console and network logs, the API exchange (no credential values), the component inventory.
- **Demo**: `demo/demo_app.py` (synthetic shop with planted flaws, loopback only) and `demo/walkthrough.py` (the whole workflow over HTTP).

### Phase 9: review, retest and reports
- **Finding review** (`PUT /api/websites/<id>/reviews/<fingerprint>`, testers and above; migration `0023`, row-level security, audited): confirmed, false positive or accepted risk (each with a reason), fixed. The next scan marks a fix **verified** or **reopened**.
- **HTML report** (`/scans/<id>/report`) and an extended **PDF**: executive summary and risk rating, scope and method, test coverage with automation levels and OWASP mapping, comparison with the previous scan and the retest outcome, evidence index with SHA-256, limitations. Optional `WEBCHECK_ORG_NAME` adds "Prepared for …".
- **Website page**: test profile form, coverage table, findings with review controls, Retest, evidence downloads, report links.

### Product pages and operations
- **Projects** (`/projects`, `/projects/<id>`): create projects, add members and change roles, store test logins in the vault (write-only), environments, retention, internal-target requests, the project's audit trail. Every action calls the existing JSON API; sections a role cannot see are left out.
- **Administration** (`/admin`, platform administrators): accounts (deactivate, activate, unlock sign-in), internal-target approvals (two-person rule), the full audit trail.
- Adding a website asks which project it belongs to.
- **P3-17 fixed in code**: workers end sandboxes whose worker died and remove stale run directories, without touching live runs.
- `demo/run_demo.sh`: the whole local demonstration in one command.

## Sign-in lockout fix (PR #6) ([issue #5](https://github.com/malik-almarshdi/WebCheck/issues/5), branch `fix/issue-5-lockout-window`)

### Security
- **The sign-in lockout counts failures exactly.** An address is refused while it has 10 failed sign-ins in the last 15 minutes, on both sides of any time boundary. The previous estimate let 10 failures straddling a 15-minute boundary count as 9.994, so an 11th password check ran.
- **No race under concurrency.** Each attempt is reserved before the password is checked, under a per-address PostgreSQL advisory lock, so at most 10 checks per address start in any 15 minutes, across all processes. Before, concurrent attempts could all pass the check.
- Refused attempts record nothing, so a lock lasts at most 15 minutes after the failures that caused it. Per-IP limits and identical answers for unknown addresses are unchanged.
- Time comes from the database clock, so skewed web-process clocks cannot shorten or stretch a lock; a reservation waits at most 2 s on another for the same address and is then answered as locked (429), never a 500.
- No migration. Counts use the existing `rate_limits` table (bucket prefix `login-lock:`); old `login-fail:` rows are ignored and purged. **Upgrading clears existing lockouts**; upgrades from releases with the old counter already require stopping every old instance (P1), so the two counters never run side by side.
- **A success no longer frees the slots of guesses in flight** (Phase 1, closes I5-03): attempts are pending until their password check ends; a success clears recorded failures and its own attempt only. Reservations are single-use tokens.
- **Real and unknown addresses run the same SQL statements** on a failed sign-in (closes I5-09).
- **`python -m webcheck unlock-signin EMAIL`**: operator unlock of the recorded failures (attempts in flight keep counting until they finish), audited in the same transaction (replaces the Python snippet in OPERATIONS.md).
- Accepted and documented: targeted lockout of an address remains possible by design (I5-08).

### Tests
- `tests/test_lockout_issue5.py`: boundaries, the exact threshold, expiry, concurrency (threads, separate app instances and a deterministic blocked-reservation test), reset, enumeration, the per-IP limit, persistence, the app role, the database clock and the bounded wait. Time-dependent tests use a fixed clock (the database-clock and bounded-wait tests use real time on purpose, with bounds, no sleeps); the previously flaky enumeration test uses a fixed clock too.

### Fixed while verifying
- **A forked process could hang on its first query** (pre-existing): SQLAlchemy configures mappers lazily under a module-wide lock, and a fork while the maintenance thread held it (for example `gunicorn --preload`) left the child blocked forever. Every mapper is now configured when the models are imported; a deterministic test holds the lock across a fork.
- The cross-process cancel test waits for the worker to free its slot after saving the cancelled status, instead of racing it.
- The restore drill's cleanup waits up to 60 s for other roles' sessions to end (10 s was too short under heavy load).

## 2.0.0a3 – Saha QA Platform, P1 platform foundations (unreleased, branch `feature/p1-platform-foundations`)

Durable scan queue with separate workers, PostgreSQL row-level security, and the remaining Low and Informational findings from the P0 review ([issue #3](https://github.com/malik-almarshdi/WebCheck/issues/3)). Migrations `0014`–`0019`. Still no browser automation; no internal target may be approved or connected.

### Upgrading
- **Stop every pre-P1 web app instance before migrating** (old instances would fail scans waiting in the new queue), then run `python -m webcheck migrate` with the owner role.
- Re-run `python -m webcheck grant-worker-role <role>`: the worker role now gets least-privilege grants.
- Create a worker role and run `python -m webcheck grant-worker-role <role>`; run `python -m webcheck worker` as its own service. Production web processes run no workers (`WEBCHECK_EMBEDDED_WORKERS=0`).
- Production refuses to start if the web app's role bypasses row-level security (superuser, BYPASSRLS, owner, or registered as a system role).
- Production installs use `requirements-lock.txt`, which now holds runtime packages only.
- After upgrading, run `python -m webcheck verify-db`.

### Reliability
- **F-09/F-19 Durable queue.** Scans are rows in PostgreSQL; workers claim with `FOR UPDATE SKIP LOCKED`, hold leases renewed by heartbeats, and a dead worker's scans are requeued (at most 3 attempts) or failed. `python -m webcheck worker [--threads N]` with clean SIGTERM handling; workers listed in `/healthz`.
- Per-owner, per-website and server-wide limits (`WEBCHECK_MAX_ACTIVE_SCANS`) and the start rate limit hold across all processes. Manual scans run before scheduled ones.
- Cancel reaches a scan on any worker within about a second; queued scans are cancelled at once.
- **N-09** website delete and scan save no longer deadlock (the save locks the website first).

### Security
- **F-11 Row-level security** on every project table, driven by a per-transaction request context. With every application project filter removed, users still see only their own projects (tested as the real roles).
- **N-10** membership history in its own append-only table, written by a database trigger; the two-person approval rule no longer depends on audit retention.
- **N-07** cancel re-checks the role in its transaction; **R-11** `scan.start` and `scan.cancel` audited in the same transaction as the change.
- **N-04** the database sets audit event times and records the writing role and request user (`0016`).
- **R-08** removed members no longer see the project's alerts. **R-09** the JSON API refuses form-type bodies (415). **R-10** internal-target host names are validated (LDH, IDN as punycode) and only web ports accepted. **R-14** target listing is admin-only. **N-08** Azure WireServer `168.63.129.16` is never allowed.
- **R-13** runtime-only production lock, separate test lock, CI records the postgres image digest.
- **N-05** a refused downgrade changes nothing and lists every reason.

### Fixed after the independent review of P1
- **P1-R01** functions pin `search_path` (temporary schema last, `0017`) and the app role may not create temporary tables, so a temporary table can no longer shadow what triggers and definer functions use.
- **P1-R02/R03** embedded workers recover and schedule as the worker role; embedded workers that cannot see the queue are refused in production and reported by `/healthz`.
- **P1-R05** website create takes the project lock first (no deadlock with rename and add-member).
- **P1-R06** only a project's creator may join it while it has no members (`projects.created_by`, `0018`).
- **P1-R04/R07/R08** a deadlock test that can fail, a stricter `verify-db`, corrected docs.
- **P1-4** each lease names one claim (`<worker>#<random nonce>`), so an earlier claim of a requeued scan can no longer save it; a worker stopped with SIGTERM hands unfinished scans straight back to the queue.
- Second independent review: **Q-01** a downgrade from head is checked in full before any step (the first N-05 fix was incomplete); **Q-02** production checks the embedded workers' role; **Q-03** verify-db fingerprints policies and protected functions; **Q-04** least-privilege worker role; **Q-05** lease tests that can fail; **Q-07** per-claim lease nonce; Q-06, Q-08, Q-09 documented. Re-check: verify-db checks the exact triggers (function, type, enabled), `alembic stamp` downwards works again, offline downgrades are refused clearly. Final check: verify-db also fails on rewrite rules, inherited child tables, foreign ownership and constraint/deferrable protected triggers. Every WebCheck connection pins `search_path=public,pg_temp`, and verify-db fails on extra schemas or search_path settings (Q-14).
- Final hardening: one complete database privilege policy (`webcheck/db_policy.py`) enforced by the web app's and the worker's start-up and by verify-db, including indirect and NOINHERIT role memberships, column grants, database and schema rights and `session_replication_role`; deterministic row-lock tests; refusal tests for every unsafe configuration.
- Final review of PR #4: **F3-01** the worker may update only the scheduler's two website columns; **F3-02** column-level grants are checked everywhere; **F3-03** cluster-wide role settings and `session_replication_role` are checked (start-up refuses); **F3-04/F3-05** tests for audit atomicity and the server-wide cap under RLS; the enqueue and cancel row locks are tested; OPERATIONS.md: stop timeout, preload mode, clocks.
- Re-review: **V5** `created_by` is set by a trigger, never by a client (`0019`); **V6** documented; **V7** a scan of a website deleted meanwhile answers 404.

### Operations
- `docs/OPERATIONS.md`: backups (`pg_dump`, point-in-time recovery), restore procedure, what restoring an older copy brings back, routine procedures.
- `python -m webcheck verify-db`: read-only check of schema revision, RLS, policies, triggers, definer functions and roles.
- Automated dump-restore-verify drill in CI (`tests/test_restore_drill.py`).

## 2.0.0a2 – Saha QA Platform, P0 hardening (unreleased, branch `feature/saha-p0-hardening`)

Foundations for an internal QA platform, from the implementation-readiness review. No authenticated browser automation yet. Migrations `0008`–`0013`. Upgrading signs everyone out once (sessions move to the server).

### Security (High findings first)
- **F-01 Projects and roles.** Websites and scans belong to projects; members are viewers, testers, admins or owners; one deny-by-default permission table (`webcheck/policy.py`). Each account gets a personal project, and existing websites move into it. Platform administrators are granted from the command line only. Alerts go to every member of the project.
- **F-03 Audit trail.** Append-only `audit_events` (a trigger refuses updates and deletes) for sign-ins, sessions, accounts, projects, members, websites, scans, targets and refused actions; written in the same transaction as the change; secrets scrubbed.
- **F-05 Internal targets** with a two-person approval (requester ≠ approver), exact host names, narrow private networks, ports and an expiry of at most 90 days. Nothing approved by default.
- **F-04 Egress policy** (`webcheck/egress.py`): default deny; public addresses under the existing SSRF rules, or approved internal targets only; cloud metadata and loopback/link-local never reachable. The isolated network and egress proxy are not built (decision D-2).
- **F-06 Server-side sessions.** Sign-out, "sign out everywhere" and deactivation end sessions at once, also for copied cookies; 24-hour idle timeout; session list and revoke API.
- **F-07** scrypt N=2^15, r=8, p=3 (OWASP-equivalent), upgraded at sign-in.
- **F-12** sign-in required by default in production with a database.
- **F-14** CSP without `'unsafe-inline'`; `object-src 'none'`.
- **F-16** `WEBCHECK_DEV_ALLOW_HOSTS` reaches loopback addresses only, and is ignored when `WEBCHECK_ENV=production`.
- **F-15** GitHub Actions pinned to commit SHAs; `requirements-lock.txt` with hashes, installed in CI with `--require-hashes`; CycloneDX SBOM.

### Reliability
- **F-08** the scan INSERT no longer runs under the job manager lock (another user's scan list: 3.02 s → 0.009 s during a 3 s insert).
- **F-19** scans are leased to their process: a stalled process cannot resume or overwrite a recovered scan.
- **F-09 groundwork** cancel through any process; design for the separate worker service in `docs/WORKER_ARCHITECTURE.md`.
- **F-18** migrations take an advisory lock, so concurrent runs take turns.

### Fixed after independent review (PR #2)
- **R-01** Google Cloud's IPv6 metadata address `fd20:ce::254` could be approved; one shared never-allowed list now serves the scanner and the egress policy.
- **R-02** roles are re-checked inside the locked writing transaction (members, websites, scan starts, targets).
- **R-03** downgrades refuse instead of deleting websites, scans, audit events or target records.
- **R-04/R-05** no member of a project may approve its internal targets; the requester must still be a project admin.
- **R-06** only the audit table's owner may purge it (migration `0013`); the app runs as a separate role with INSERT and SELECT only (`grant-app-role`); production refuses to start otherwise.
- **R-07** audit redaction matches whole key words; **R-12** a failed start update no longer cancels a scan.
- Database outages answer 503 and never sign anyone in.

### Added
- CLI: `grant-admin`, `revoke-admin`, `deactivate-user`, `activate-user`, `grant-app-role`.
- JSON API for projects, members, project audit, internal targets, admin review and account sessions.
- `docs/SECURITY.md` (security model, browser isolation requirements, pending decisions D-1 to D-8).

### Changed
- `websites` are unique per project (was per user); `MAX_WEBSITES_PER_USER` became `MAX_WEBSITES_PER_PROJECT` (still 50). The duplicate-site message now reads "This website is already in the project."
- Cookie sessions from before this version are no longer accepted.

## 2.0.0a1 – M1 Quality Intelligence Platform (unreleased, branch `feature/m1-quality-platform`)

A Website Quality Intelligence Platform built on the unchanged scanner. It's **optional**: without `WEBCHECK_DATABASE_URL`, WebCheck behaves exactly as 1.1.0. The scanning engine, the anonymous scanner page, the existing JSON API responses and the PDF report are unchanged.

### Added
- **PostgreSQL persistence** (SQLAlchemy 2, psycopg 3, Alembic migrations `0001`–`0006`; `python -m webcheck migrate`):
  - scans keep their full result, plus a row per finding with a line-number-free fingerprint
  - scans survive restarts and the 4-hour in-memory limit
  - heartbeats recover scans interrupted by a crash
  - the app refuses to start on an unreachable or unmigrated database
- **Accounts:**
  - registration, sign-in and sign-out
  - passwords stored as scrypt hashes, under a password policy
  - account lockout and per-IP attempt limits, with no way to tell whether an e-mail address has an account
  - session fixation protection, "sign out everywhere", CSRF tokens on every form
  - `WEBCHECK_REGISTRATION=closed` hides sign-up; `WEBCHECK_REQUIRE_LOGIN=1` turns off anonymous scanning
- **Strict per-user data isolation** for websites, scans, reports and notifications. Another user's data answers 404.
- **Website management:** up to 50 websites per user, with pages and a JSON API. Every address is checked against the SSRF rules when added and before every scan.
- **Scheduled monitoring** (daily or weekly):
  - claims due websites safely across processes (`SKIP LOCKED`)
  - never starts overlapping scans of a website (partial unique index)
  - respects server capacity and keeps 2 places free for manual scans
  - defers rather than skips when the server is busy
- **Health Score (0–100):**
  - six categories with documented weights, each built only from real findings
  - "not measured" instead of invented values; versioned formula
- **History:** new, resolved and recurring issues against the previous scan, first-seen dates, and a trend of the score and open issues.
- **Recommendations:** deterministic and ranked by the score points each fix gives back.
- **Alerts:** in-app notifications for new critical or high-severity issues and for availability changes (down or recovered). Deduplicated in the database; the same issue isn't alerted again within 7 days.
- **Dashboard:** average health, availability, open, new and resolved issues, monitoring, trend, recent scans and alerts.
- **CI:** PostgreSQL 16 service for the test and browser jobs. Database tests are required in CI and skipped locally without `WEBCHECK_TEST_DATABASE_URL`.

### Production-readiness review
These issues were each confirmed by a failing test first; every fix is a separate commit.
- **Website limit:** the 50-website limit could be exceeded by concurrent requests (30 parallel adds stored 10 for a limit of 5). The count and insert now run in one transaction, serialised per user.
- **Sign-in limits:** they were per process. They're now shared through PostgreSQL (`rate_limits`, migration `0007`), with no new infrastructure.
- **Lockout enumeration:** the lockout revealed which addresses have accounts. It now counts failures per address, whether or not an account exists.
- **Registration limit:** registration is now rate limited (10 per IP per hour).
- **Open redirect:** an open redirect after sign-in (`next=/\t/evil.example` became `//evil.example`) is fixed.
- **Session lifetime:** sessions now end 7 days after sign-in instead of sliding forever.
- **Secret key:** `repr(Settings)` no longer prints the secret key.
- **Cross-site requests:** state-changing requests marked `Sec-Fetch-Site: cross-site` are refused, in addition to the Origin check.
- **Forked workers:** they reused the parent's database connection and had no maintenance thread; both are fixed.
- **Failed saves:** a finished scan whose save failed was lost; the save is now retried.
- **Deleted websites:** a scan finishing after its website was deleted no longer logs errors.
- **Statement timeout:** database sessions now have one (60 s).
- **Production defaults:**
  - registration closed, with `python -m webcheck create-user` to create accounts
  - an `__Host-session` cookie
  - warnings for open registration, anonymous scanning, a remote database without TLS, and forwarded headers without a trusted proxy
- **Access matrix:** a new test covers every route with an id, called by another user and by an anonymous session.

### Changed
- **Finished scans are saved first.** The job manager stores a finished scan before showing it as finished, so "completed" always means "stored". Without persistence nothing changes.
- **Lock timeout.** Database sessions use `lock_timeout = 10s`, so a lock conflict raises instead of hanging.
- **Version 2.0.0a1.**

## 1.1.0 – M0 Stabilisation (unreleased, branch `feature/m0-stabilisation`)

No change for users and no breaking API change. (One addition: the API can now answer `503` when the server's scan queue is full.) This release fixes the bugs found in the Phase 1 audit and adds the engineering foundation (CI, configuration, logging) that later milestones build on.

### Fixed
- **W1: concurrent scan starts.** Simultaneous requests from one browser session could start several scans, although only one is allowed; 10 at once all succeeded. The session check, rate limit, job creation and insert now happen atomically.
- **W2: active jobs evicted.** Once more than 200 jobs were stored, the oldest job was removed even while it was still queued or running, and its owner got "Scan not found". Only finished jobs are now removed, oldest first. Retention counts from when a job finishes.
- **W9: HTTP connections left open.** Each scan left its HTTP sessions open (8 of 8 in a test scan) until garbage collection. The client now tracks every session, `close()` releases them, and every scan closes its client.
- **W12: rate limiting.**
  - Per-IP counters are swept every 60 s instead of growing forever.
  - A rejected start no longer uses up quota.
  - `WEBCHECK_TRUST_PROXY` accepts a number of proxy hops (`1` keeps the old meaning).
- **Threads for waiting scans.** Each accepted scan used to get its own thread, which waited for one of 3 slots, so the number of waiting threads had no limit. Scans now run on a fixed pool of 3 worker threads. At most 10 more wait in a queue (`WEBCHECK_MAX_QUEUED_SCANS`, 1–100), in arrival order.
  - When the server is full, `POST /api/scan` returns **503** with `Retry-After: 30`; the busy error subclasses the existing limit error, and per-session and per-IP limits still return 429.
  - A busy rejection doesn't use up rate-limit quota.
  - Cancelling a waiting scan removes it from the pending queue at once. The queue is a FIFO list guarded by the manager lock instead of `queue.Queue`, so cancelled scans can't pile up in it: before, 200 cancel cycles left 200 objects in a 2-place queue. Order is kept, and cancelling while a worker picks the job up is safe.
  - The worker pool never exceeds its size. Before, a scan started while the pool was shutting down created a second pool next to the old one: 2 scans ran at once with a pool of 1, and 11 worker threads were seen for a pool of 2. Workers now leave the pool only when they decide to exit, under the manager lock. A replacement waits until the exiting thread has ended, and a start during shutdown cancels the shutdown.
- **W16: truncated labels.** Stat-card labels such as "Pages scanned" were cut off at desktop widths. They now wrap, and the cards keep equal heights.

### Added
- **`config.py`.** All settings are validated at start-up. With `WEBCHECK_ENV=production` the app refuses to start:
  - without a 32+ character `WEBCHECK_SECRET_KEY`
  - with `WEBCHECK_SECURE_COOKIES=0`; cookies are always Secure in production
  - with `FLASK_DEBUG=1`
  - with the test-only `WEBCHECK_DEV_ALLOW_HOSTS`

  Production also defaults to JSON logs.
- **Security headers.** `Strict-Transport-Security` when cookies are Secure, plus `Permissions-Policy` and `Cross-Origin-Opener-Policy`.
- **Structured logging** (`logging_config.py`), in JSON or text, with `X-Request-ID` correlation:
  - an access log that never includes query strings
  - scan lifecycle events
  - rate-limit and CSRF rejections
  - configuration warnings
- **Log sanitisation** (`log_safety.py`). Nothing sensitive in URLs is written to the logs:
  - credentials, query strings and fragments are dropped
  - secret-looking path segments are replaced with `[redacted]`: reset and invitation links, API keys, JWTs, UUIDs, long hex or random IDs, e-mail addresses, session parameters, and segments after `token`, `reset` or `invite`
  - `Bearer` values and `password=…`-style pairs are scrubbed from messages, fields and tracebacks
  - the development server's request lines are scrubbed too
  - access-log entries now carry the matched `route` and the `scan_id`
- **GitHub Actions CI:** ruff lint, tests on Python 3.10–3.14, browser tests in Chromium, and a `pip-audit` dependency scan with one documented, time-limited exception (Pillow advisory GHSA-rr9w-vmjp-9cg9, which WebCheck can't reach).
- **Browser smoke tests** in the repository (`tests/e2e`, Playwright).
- **Concurrency regression tests.** 6 of them fail on 1.0.0.
- **Configuration and logging tests**, and **guard tests** for the library internals that DNS pinning relies on.
- **`pyproject.toml`** (pytest and ruff settings) and **`requirements-dev.txt`**.

### Changed
- **`urllib3` pinned to `<3`.** DNS pinning extends urllib3 2.x internals.
- **Four lint findings fixed.** None changes behaviour.
- **Job retention.** It stays **4 hours**, as in 1.0.0; it now counts from when a scan finishes instead of when it started, and is documented and covered by a test.

## 1.0.0 – 2026-12-07

First complete release.

### Final review changes (hosting compatibility, issue locations)
- **Fixed: a Render free-tier site was reported as "HTTP 503, 0 pages".** The root cause was a hosting cold start: Render immediately answers 503 with `x-render-routing: hibernate-pending-wake` while a sleeping free service starts. WebCheck now recognises this and waits for up to 90 s, showing the wait in the progress panel, then continues the scan. See README section 4.
- **Bounded retries.** Transient 502/503/504 and dropped connections are retried with short backoff and strict caps, and `Retry-After` is honoured. Persistent conditions are never retried.
- **Precise availability states.** These replace a bare status code: available, waking up, temporary server error, persistent server error, suspended or not deployed, DNS failure, connection failure, timeout, TLS error, access restricted, bot protection, rate limited and not found. Each comes with an explanation and a request timeline.
- **Bot protection is recognised and reported, never bypassed.** This covers Cloudflare challenges plus Sucuri, Imperva, DataDome, DDoS-Guard and Akamai blocks.
- **Honest request headers.** The User-Agent uses the standard `Mozilla/5.0 (compatible; WebCheck/…)` format with normal Accept and Language headers, and there is no browser imitation.
- **TLS certificates are verified with the operating system's certificate store** (through `truststore`), the same one Chrome and `curl.exe` use.
- **Exact locations.** Every finding now lists where it occurs: the page, the line number in the HTML source, and the HTML snippet.
- **"Why it matters".** Every finding explains its impact, in the interface and in the PDF.
- **JavaScript-rendered pages** (single-page app shells) are detected and explained.
- Security headers are no longer judged on hosting error or loading pages.
- New setting: `WEBCHECK_WAKE_WAIT_SECONDS`.
- README: a live demo checklist was added.

### Changed after the first 1.0.0 package
- **Removed the mandatory ownership/consent checkbox.** A scan now starts straight away from just a URL. The API no longer needs a `consent` field, and ignores one if it is sent. A small notice asking users to use the tool responsibly, which blocks nothing, replaces it. Every security protection is unchanged: SSRF checks, public-IP validation, NAT64 handling, DNS pinning, redirect checks and rate limits.

### Features
- A dashboard with a URL input and scan options, live scan progress with cancel, a list of recent scans for the session, and empty, loading and error states.
- The scanning engine checks:
  - availability, response time and HTTPS
  - broken internal links
  - broken images, with optional checking of CDN images
  - page titles and meta descriptions
  - image alt text
  - security headers
- Results show summary cards, three charts, an overview of the checks, findings you can search and filter with expandable detail, and a table of the pages scanned.
- PDF report built with ReportLab: summary, statistics, severity breakdown, every issue with its fix, and recommendations. Unicode font and Arabic shaping are supported.
- A JSON API and a `/healthz` endpoint.

### Security
- SSRF protection on every request and every redirect hop. Private, loopback, link-local, metadata, CGNAT, reserved and multicast addresses are blocked.
- NAT64 support. Addresses in `64:ff9b::/96` are judged by the IPv4 address inside them, so networks with DNS64 can scan public sites while NAT64-wrapped private addresses stay blocked.
- DNS pinning. Connections go only to the validated IP, and the peer address is checked again after connecting. This stops DNS rebinding.
- Rate limiting with automatic slow-down when a site answers HTTP 429, per-request and per-scan time limits, and session isolation.
- Defences for the app itself: a CSRF Origin check, a strict CSP for WebCheck's own pages, and escaping of all scanned content.

### Fixes from the final review
- Input with `://` inside a query string (for example `example.com/?next=http://x`) was wrongly rejected.
- `:0` was accepted and silently changed to port 80.
- IPv6 literal URLs lost their brackets in the crawler.
- A `<title>` inside an inline SVG icon hid a missing page title.
- HTTP 429 was reported as a broken link.
- Cancelling a scan didn't stop link and image checks that were already queued.
- A start URL that isn't HTML gave empty results with no explanation.
- Concurrent PDF downloads could write the same file at the same time. Saved reports now expire after 24 hours, and tests no longer write into `reports/`.
- Client IPs could be spoofed through `X-Forwarded-For`. `ProxyFix` is now used.
- API errors (405) are now returned as JSON.
- Frontend:
  - the poll error counter now resets after a successful poll
  - a scan cancelled before it started now shows a message
  - the Results link now works before the first scan
  - right-to-left page titles now display correctly
  - stat-card labels no longer wrap unevenly
- PDF table columns no longer split words with the wider Unicode font.
