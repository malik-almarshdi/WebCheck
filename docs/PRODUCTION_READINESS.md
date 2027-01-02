# Production readiness report (PR #11)

Branch `feature/production-readiness` (draft PR #11 into `feature/m1-quality-platform`, base `2b76011`). Nothing is
merged into `main`, nothing is deployed, no Saha system was contacted, no real credentials or paid services were
used. Every figure below comes from a run recorded in this repository; where something could not be run here, this
report says so.

## Verdict

**Not yet releasable to production.** The application, its security controls, its operations procedures and its
deployment files are complete and tested on one machine. What remains is outside this workspace or needs the
operating organisation:

1. **The container images have never been built**: the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy); checked on 2027-01-01, the Docker engine itself
   works and no credentials are involved (`docs/IMAGE_BUILD.md`). Their base,
   nginx and Prometheus digests are placeholders, and the **reviewed browser manifest (SEC-06 / FR-07, Medium,
   partly fixed)** can only be recorded from a clean image build compared with a second build. This is the one
   open Medium finding. The exact build-and-verification procedure is ready and its tooling tested without Docker
   (`docs/IMAGE_BUILD.md`, `deploy/scripts/build-images.sh`); it has **not been carried out**, and SEC-06 / FR-07
   stay open until it has, on two external build hosts, with a second person's review. Host A can be a
   GitHub-hosted runner: `.github/workflows/image-build.yml` runs the same checked steps there, with provenance
   attestations and no credentials (prepared and policy-checked); host B must be an ordinary host that
   is not a GitHub-hosted runner. Its first stage, resolve, **ran and passed** on 2027-01-01 (run 53188359218;
   nothing built or pushed). It showed that `nginx:1.28-alpine` is a tag whose line has ended, so the proxy now
   pins `nginx:1.30-alpine` (NG-01, `docs/IMAGE_BUILD.md`, "The proxy image"). Resolve ran again for it (run
   53198636646, passed), and the reviewed base digests are committed (`c8a84c2`). Python, nginx and PostgreSQL
   match Docker's published metadata. **Host B's independent check has not run.** Host B is decided (2027-01-02):
   the lead engineer's own computer, on its own network. The package is in the repository and tested:
   `deploy/scripts/host-b.sh` and `docs/HOST_B.md` (each of the four digests matched separately; Prometheus also
   compared between Docker Hub and quay.io; 12 tests, a mismatch in any one image fails, Prometheus included).
   The record stage waits until its evidence passes `host-b.sh verify-evidence`.
2. **No staging deployment** on the chosen platform (D-2): user-namespace remapping or rootless Docker, AppArmor,
   cgroup v2, IPv6 egress rules, a live Prometheus with alerting, and Kubernetes if chosen were not available here.
   The drill and the production-configuration check must be repeated there.
3. **Organisation decisions:** D-1 identity provider, D-8 mail server, D-9 use of the Saha name, D-10 company CA
   (only if internal HTTPS sites are to be tested), D-12 vulnerability contact, D-13 which websites may be
   browser-tested and who approves.

## Against the enterprise product objective (2027-01-02)

WebCheck is to be operated by the company as a production system. Each expectation, what exists, the evidence,
and what is still missing (with its exact blocker):

| # | Expectation | Status | Evidence, or the blocker |
|---|---|---|---|
| 1 | Production cloud hosting and deployment architecture | **Designed and written as code, not applied** | `docs/CLOUD_ARCHITECTURE.md`: Google Cloud Dammam (the only hyperscaler generally available in the Kingdom on 2026-12-31) with GKE and Cloud SQL HA; costs estimated. **New:** `deploy/gcp/terraform` (validated; checkov 120 passed, 0 failed, 5 skipped with reasons) and the GKE overlay `deploy/gcp/k8s` (policy-checked), in CI. Public HTTPS decided (2027-01-02). **Blocked by** D-2 (provider), D-14 (data residency), D-15 (contract) |
| 2 | Secure public HTTPS, controlled sign-in and use | **Built and tested on one machine** | TLS 1.2/1.3, HSTS, closed registration, invitations, TOTP for administrators, OIDC SSO, rate limits (production check 51/51). **New:** load balancer, SSL policy and Cloud Armor as code; the app's proxy trust split per header for Google's load balancer (GCP-02, tested). **Open:** D-1 (identity provider), D-18 |
| 3 | Reliable, isolated browser workers | **Built and tested in containers; Kubernetes manifest not run** | Sandbox, seccomp, capabilities and egress proxy (`docs/DEPLOYMENT.md`); `deploy/k8s/browser/` (own namespace, user namespace, tainted pool), policy-checked. **Open:** the staging node pool (profiles installed, isolation tests run there) |
| 4 | Tenant, project, environment and role isolation | **Built** | Single-tenant deployment per company (`docs/CLOUD_ARCHITECTURE.md`, "Isolation model"); row-level security per project, environments, roles, separate cloud projects for staging and production |
| 5 | Credential and secret management | **Built** | Sealed vault (workers hold the private key), secrets as files, Secret Manager with company-held KMS keys designed |
| 6 | SSRF and outbound protection | **Built and tested** | `webcheck/egress.py`, per-run egress proxy with sign-in lock, NetworkPolicies (identical for both worker kinds, checked), Cloud NAT with static addresses designed |
| 7 | Functional, UI, API and security testing | **Built; detection measured, not complete** | Juice Shop 6/11 in scope; WebCheck does not claim comprehensive vulnerability detection (below) |
| 8 | Evidence integrity, traceable findings, remediation, retesting | **Built** | Evidence hashes, finding reviews, retests (`docs/USER_GUIDE.md`) |
| 9 | Enterprise audit logging and accountability | **Built** | Append-only audit trail; **new:** `audit-export`, an incremental export (late commits included) with a SHA-256 chain for a SIEM or an archive (18 tests). Its heads must be kept in a separate system |
| 10 | Monitoring, alerting, backup, restore, DR | **Built and drilled on one machine** | Prometheus rules with unit tests, backup and restore drill at 0025. **Open:** D-16 (RPO/RTO; one in-Kingdom Google region), live alert routing in staging |
| 11 | Reproducible builds with verified pinned digests | **In progress** | Digests resolved twice on GitHub and committed. Host B decided; its package is ready and tested (`docs/HOST_B.md`). **Waiting for** the lead engineer to run it; then record and build (SEC-06 / FR-07 open) |
| 12 | CI/CD, deployment verification, rollback, operations documentation | **Built and tested without a cluster** | **New:** `deploy.yml` (manual, protected environments, attested builds of reviewed commits only), `check-release.sh` (19 tests), `deploy-k8s.sh` with rollback to the recorded revisions (15 tests), `verify-deployment.py` (6 tests; self-test: healthy passes, 5 fault cases caught). **New:** the Workload Identity condition (ER-02) and the deploy identity's cluster role written as code. **Open:** applying them and the GitHub environments (administrator), D-17, first run in staging |
| 13 | Performance, concurrency, reliability, security testing | **Measured on one machine** | **New:** load test (`docs/TESTING.md` 4a): 0 errors; about 145 requests/s on 2 CPUs; the proxy's limit holds. Concurrency, failure drills and security reviews in the suite. **Open:** repeat on the target cloud |
| 14 | Maintainable architecture, clear ownership | **Documented** | Ownership table in `docs/CLOUD_ARCHITECTURE.md`; runbooks (`docs/OPERATIONS.md`, `INCIDENT_RESPONSE.md`, `BACKUP_RECOVERY.md`, `UPGRADE.md`). **Open:** a named deputy for on-call |

The path to a production go-live:
1. The organisation's decisions: D-1, D-2, D-14, D-15, D-16, D-17, D-18.
2. Host B's check (`docs/HOST_B.md`, the lead engineer's computer), then the record and build stages.
3. The staging environment: cluster, database, registry and node pool.
4. `deploy.yml` to staging, with the browser isolation tests, the load test and a restore drill there.
5. An independent review of the staging evidence.
6. Production.

## Acceptance criteria

| Criterion | Status | Evidence |
|---|---|---|
| No Critical, High or unresolved Medium security finding | **One Medium open: FR-07/SEC-06** (blocked by item 1). No Critical or High | `docs/SECURITY.md`: SEC-01..12, FR-01..20, NR-01..10, RV-01..05 |
| All production security controls implemented | Yes, except the committed browser manifest (item 1) | `docs/SECURITY.md` |
| All tests pass | Yes | full suites on the final code, below |
| CI passes on the exact final commit | Recorded in the PR | GitHub checks on the PR head |
| Independent review approves | Yes: FR (two High fixed, re-reviewed), NR (two Medium fixed), RV (approve at `4fb9c36`; RV-05 fixed after) | `docs/SECURITY.md` |
| Production configuration tested | Yes, on one machine: 51/51 | `selftest/production_check/results/production-check.txt` |
| Backup and restore demonstrated | Yes, at schema 0025 | `docs/BACKUP_RECOVERY.md` (drill) |
| End-to-end workflows work | Yes | production check (sign-in with TOTP, invitations, scans, reports, failure drills); e2e browser tests |
| Reports and evidence reliable | Yes, within the documented limits | `docs/QA_REPORT.md`, `docs/SELFTEST.md` |
| Known limitations documented | Yes | below, `README.md`, `docs/SECURITY.md` |

## What was done in PR #11

* **Security closure:** SEC-03, SEC-04, SEC-05, SEC-10, SEC-12 fixed; SEC-06 partly (item 1). The two outstanding
  Info notes from the QA phase resolved (`3f9dcdc`).
* **Identity:** TOTP two-step sign-in (required for platform administrators in production), password change and
  recovery, invitation-only membership without account enumeration, OpenID Connect single sign-on, SMTP e-mail,
  session revocation (migration 0024).
* **Real-site browser testing under the owner's conditions** (migration 0025, `WEBCHECK_BROWSER_TESTING=authorized`):
  per-website authorisation from the target's owner, recorded by a project owner and approved by a platform
  administrator who never belonged to the project, 1–90 days; checked when every run starts; exactly the registered
  scope under the production egress rules; intrusive probes (browser and HTTP) only when separately authorised; the
  form-login credential never typed into or sent to another origin; every decision audited; moving a website
  revokes its authorisations; the host-root override refused in production.
* **Infrastructure (`deploy/`):** hardened images (non-root, read-only root, hash-locked dependencies), compose,
  Kubernetes and systemd units, an isolated browser worker profile (seccomp, capabilities, AppArmor), nginx with TLS
  1.2/1.3, egress firewall rules (nftables and iptables, tested in network namespaces), secrets from files,
  least-privilege database roles with row-level security, backup/restore/upgrade scripts, Prometheus alerts,
  health checks, resource limits.
* **Documentation:** installation, deployment, configuration reference, administrator and user manuals,
  troubleshooting, backup and recovery, incident response, security policy, upgrade, monitoring.

## Tests and checks recorded here

* **Full suites at `7f3e3b3`** (the last code commit): Python 3.10, 3.11, 3.12 and 3.14 each 1238 passed, 17 skipped;
  Python 3.13 with the browser tests 1281 passed, 14 skipped; 0 failures; ruff clean. (On 3.12 one deploy test
  first failed only because gunicorn was missing from that local environment; with it installed, as in CI, it
  passes.) CI on `7f3e3b3`: 18/18. The commit after it changes documentation and the recorded check output only.
* **Production-configuration check, 51/51:** WebCheck run as production on one machine (production settings,
  secrets from files, production vault keys, the production gunicorn configuration, a separate worker, the real
  `deploy/nginx/nginx.conf`): workflow, security controls and failure drills (no worker: the scan waits; a worker
  killed mid-scan: recovered and finished; database down and back: 503, then recovery without a restart; clean
  shutdown on SIGTERM), plus 15 proxy checks (TLS 1.0/1.1 refused with controls, unknown hosts refused,
  HSTS, monitoring endpoints hidden, sign-in rate limit by nginx, token redaction, forwarded-address replacement).
  Done with nginx 1.24 (`http2` spelt the older way) and no IPv6.
* **Backup and restore drill** at schema 0025: verify-db 24/0 on the restored copy; row-level security,
  append-only audit trail, membership history and browser authorisations intact.
* **Upgrade and rollback** through 0025 with data; the downgrade refuses to drop recorded authorisations.
* **Production-like tests in the suite:** multi-user concurrency and per-owner limits, worker kill and lease
  recovery, database failure at start and during save, stale-scan recovery, authentication abuse (lockout,
  known-device allowance, second-factor limits), authorisation boundaries for every route and role, row-level
  security across projects, large reports and API specifications, restore drill.

## Added after the RV review (no image build needed)

* `deploy/scripts/check-deploy-configs.sh`, also a CI job (`deploy-configs`): `promtool` (rules, configuration and
  alert unit tests: every alert fires on its condition and stays silent otherwise), `kustomize` + `kubeconform
  -strict` (Kubernetes 1.31, 9 resources), `hadolint`, `shellcheck`, `systemd-analyze verify` and `security`
  (web 1.1, migrate 1.3, worker 2.7). Each tool is downloaded at a pinned version and checked against its SHA-256.
* Two script fixes found by `shellcheck`: `backup.sh` retention no longer parses `ls`; `drill.sh` no longer masks a
  failing command behind `export`. The drill was re-run afterwards: passed at schema 0025.
* `browser-manifest compare` and `check-expected` (two builds identical; manifest matches the locked Playwright,
  its revisions, browser versions and executable hashes), and the scripted image procedure
  (`deploy/scripts/build-images.sh`, with `--dry-run`), with tests.
* RV-02 fixed: the full Public Suffix List, pinned.
* The sign-in guard now covers the whole browser context (pop-ups, dedicated workers, subresources and WebSockets),
  the egress proxy allows only the target origin for the whole sign-in (beacons, keep-alive requests, a worker's
  WebSocket), out-of-scope names are refused before any DNS lookup, and NR-09 is fixed (one normalised origin form; a malformed
  origin matches nothing). Review SR-01..SR-24. Cookies and storage carried to the crawl hold no plain or encoded
  (percent, form, HTML, JSON, base64, hex; whole values or tokens in them; up to four layers; values over 256 KB or nested past 64 levels are dropped) copy of a secret. Not covered, and documented: a copy transformed otherwise (split,
  encrypted) that a script keeps in the target origin's storage.
* The image-build blocker is stated exactly (the Claude workspace's proxy rejects the Docker Hub hosts with HTTP
  403), with the external build-host procedure and its required evidence in `docs/IMAGE_BUILD.md`.

## Known limitations (product)

* Detection is measured, not complete: Juice Shop 6/11 in scope after tuning (0/11 independent); five weaknesses
  missed; no stored-XSS write-then-read probe; IDOR needs one of the account's own object ids. WebCheck does not
  claim comprehensive vulnerability detection.
* Private websites cannot be registered; internal-target approvals widen only the isolated browser's egress.
* Wildcard scopes are checked against a pinned copy of the full Public Suffix List (RV-02, fixed), which must be
  refreshed from upstream from time to time; the approver still checks every wildcard.
* Organisations are not a separate tenant level: isolation is per project (row-level security).
