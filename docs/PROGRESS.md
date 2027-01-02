# Platform completion: progress record

Working record for the "complete WebCheck" directive (2026-12-30). Each phase lists what is built,
where, how it is verified, and what is left. Work resumes from this file.

**Branches.** All phases are integrated in `feature/m1-quality-platform` (see Integration below). Historically: Phase 1 was on `fix/issue-5-lockout-window` (PR #6, head `98637d7`). Phases 2–4 are on
`feature/platform-completion` (draft PR #7); Phases 5–11 on `feature/testing-engines` (stacked on #7), which starts from PR #6's head and merges it; its PR targets
`feature/m1-quality-platform` and contains PR #6's commits until #6 is merged. Nothing is merged
without the repository owner's approval; `main` is not touched; nothing is deployed.

## Status

| Phase | State | Where | Verification |
| --- | --- | --- | --- |
| 1. Authentication hardening | **Done** (in PR #6, awaiting approval) | `webcheck/ratelimit.py` `FailureLock`, `webcheck/auth.py`, `python -m webcheck unlock-signin` | `tests/test_lockout_issue5.py` (43); independent review: ready (P1A-01/02 fixed) |
| 2. Platform foundations | **Done** for this pass: environments, evidence storage, retention, account administration; organizations decided (below) | migration `0020`, `webcheck/environments.py`, `evidence.py`, `retention.py`, `users.py`, `web_platform.py` | `tests/test_platform_p2.py` (13) |
| 3. Browser isolation and egress | **Done**; three independent review rounds: P3-00 (Critical), P3-09 (High), nine Medium and the Lows fixed; third-review verdict: adequate for real targets subject to the owner's approval; P3-17 open (deployment: cgroup); real-target use gated (`WEBCHECK_BROWSER_TESTING=off`) | `webcheck/browser/` | `tests/test_browser_proxy_p3.py` (53), `tests/e2e/test_browser_isolation.py` (11); mutation-checked |
| 4. Credential vault | **Done**; key decision D-3 documented | `webcheck/vault.py`, `credentials.py`, migration `0021`, CLI `vault-keygen`/`vault-rekey` | `tests/test_vault_p4.py` (20) |
| 5. Authenticated testing engine | **Done** (`feature/testing-engines`): test profiles, vault sign-in over stdin, target-origin-only headers, forms/cookies/libraries, restricted paths; browser gate unchanged (off / local loopback) | `webcheck/engines.py`, `test_profiles.py`, `browser/child.py`, `scanner/browser_checks.py`, migration `0022` | `tests/test_engines_p5.py`, `tests/test_engines_db_p5.py`, `tests/e2e/test_engines_browser.py` |
| 6. API testing engine | **Done**: OpenAPI 3/Swagger 2 JSON, schemas, status codes, auth retries, malformed input, timings; safe methods only unless authorised | `scanner/api_tests.py`, `SafeHttpClient.api_request` | same |
| 7. Functional and security checks | **Done**: cookies, CORS, TLS, disclosure, XSS/SQL indicators (partial), browser functional checks; catalogue with automated/partial/manual and OWASP mapping | `scanner/security_extra.py`, `catalogue.py` | same |
| 8. Dependency, licence and asset audit | **Done**: SRI, third-party hosts, curated advisories, licences | `scanner/assets.py` | same |
| 9. Reporting | **Done**: HTML and PDF with executive summary, scope, coverage, comparison, retest, evidence, limitations; finding review (migration `0023`) | `reporting/context.py`, `pdf_report.py`, `templates/report.html`, `webcheck/reviews.py` | `tests/test_engines_db_p5.py` |
| 10. Dashboard and UX | **Done**: website page panels (profile, coverage, findings + review, retest, evidence, reports); project pages (members, test logins, environments, retention, internal targets, audit); administration page (accounts, target approvals, audit); project picker when adding a website | `templates/websites/_testing.html`, `templates/projects/`, `templates/admin.html`, `webcheck/web_pages.py`, `static/js/manage.js` | `tests/e2e/test_ui_workflow.py` (the whole workflow through the pages in Chromium) |
| 11. Operational readiness | **Done** for these features: worker requirements, demo runbook | `docs/OPERATIONS.md` §7–8, `demo/` | demo run (final report) |
| 12–13. Verification and final review | Ongoing per phase | | |

## Integrating the pull requests (verified 2026-12-30)

| Order | PR | Branch → base | Depends on | Notes |
| --- | --- | --- | --- | --- |
| 1 | #6 | `fix/issue-5-lockout-window` → `feature/m1-quality-platform` | — | Sign-in lockout (Phase 1) |
| 2 | #7 | `feature/platform-completion` → `feature/m1-quality-platform` | #6 (contains its commits) | Phases 2–4; after #6 its diff is Phases 2–4 only |
| 3 | #8 | `feature/testing-engines` → `feature/platform-completion` | #7 | Phases 5–11 and the product pages; **retarget to `feature/m1-quality-platform` after #7 is merged** (GitHub does it automatically only if the base branch is deleted) |

Simulated in a scratch worktree: merging #6, then #7, then #8 into `feature/m1-quality-platform` gives no
conflicts, and the result is identical to #8's head (migrations 0001–0023 in one chain). Use merge commits
(not squash or rebase) for #6 and #7: a squash would rewrite the commits #7 and #8 contain and make their
diffs conflict. Merging `feature/m1-quality-platform` into `main` is a separate decision.

## Phase 1: what was resolved

| Item from the directive | Result |
| --- | --- |
| Concurrent successful and failed sign-ins | A success clears recorded failures and its own attempt only; guesses in flight stay counted (closes I5-03). Deterministic end-to-end test |
| Lockout counter reset | Single-use reservation tokens; outcome per attempt; operator reset clears recorded and pending |
| Atomic updates | Every step is one transaction under a per-address advisory lock; database clock |
| Multiple processes | Shared rows; reviewer ran 6 processes × 12 threads: exactly 10 checks per window |
| Rolling deployments | Old counter only up to P0; upgrades from it already require a full stop (Q-06) |
| Persistence | PostgreSQL rows, survive restarts; tested |
| Per-account and per-IP limits | Per-address exact lock; per-IP estimate first; tested |
| Timing differences | Same SQL statements on both failure paths (closes I5-09); one hash check each |
| Account enumeration | Identical answers at every step; tested |
| Recovery and unlock | `unlock-signin` CLI and `POST /api/admin/users/<id>/unlock-signin`, audited |

## Decisions (safe defaults, documented)

| Topic | Decision | Why | Revisit when |
| --- | --- | --- | --- |
| Organizations | **One deployment per organization; projects are the tenant boundary.** No organization layer above projects | RLS, roles and audit already isolate projects; a second tenancy layer would change every policy. Branding is configurable, so each organization can run its own instance | A shared multi-organization service is needed |
| Evidence storage | In PostgreSQL (`evidence`, ≤ 10 MiB per item), not object storage | Covered by RLS, backups and the restore drill with no new infrastructure or cost | Evidence volume makes the database too large (then: object storage with signed, scan-scoped URLs) |
| Platform administrators | Granted only from the command line | A stolen administrator session must not be able to create administrators | SSO with group-based roles (D-1) |
| Key management (D-3) | Asymmetric envelope, key files outside the database; web app public keys only | A compromised web process cannot read credentials; no paid KMS needed | A cloud KMS or HSM is available |
| Retention | Per project, 7–3650 days, default 365; applied by the worker role | Only the worker role sees every project under RLS | Legal hold requirements |

## Integration (2026-12-30, approved by the repository owner)

All three pull requests are merged into `feature/m1-quality-platform` with merge commits (no squash, no
rebase). `main` is unchanged (`4918352`). Nothing is deployed.

| Step | PR | Merged head | Merge commit | CI on the branch after the merge |
| --- | --- | --- | --- | --- |
| 1 | #6 sign-in lockout (Phase 1) | `98637d7` | `ac29aa34f36718cc8eb8f7b2c4307b45245d60e0` | 9/9 jobs passed |
| 2 | #7 platform completion (Phases 2–4) | `0cd4dfa` | `6634822e582a27804c24fc22597ff18eec4d9228` | 9/9 jobs passed; migrations 0001–0021, one head |
| 3 | #8 testing engines and product (Phases 5–11) | `b6018af` | `163cfad0a09e49dcf79b4386c75d91a6e029f98c` | 9/9 jobs passed; migrations 0001–0023, one head; `verify-db` 24/24 on a fresh database; full suites at `163cfad`: 1051 passed on Python 3.10, 3.11, 3.12 and 3.14, 1079 on 3.13 with the browser tests, none failed |

#8 was retargeted from `feature/platform-completion` to `feature/m1-quality-platform` before its merge; its
head had all 18 checks passing, and the merge produced a tree identical to its head (no other change).

## Real-target browser testing: the owner's conditions

The owner allows browser testing of real websites **only** when all of these hold:

1. The target's owner has explicitly authorised the testing.
2. The exact target and the permitted scope are registered.
3. The existing SSRF and egress protections remain enforced.
4. Destructive, load or intrusive testing is disabled unless separately authorised.

Saha internal systems remain prohibited until explicit organisational authorisation is obtained.

**State of the code (PR #11, migration 0025):** the conditions are enforced in code by
`WEBCHECK_BROWSER_TESTING=authorized`: an authorisation record per website (who authorised, contact, where the
written authorisation is kept, the exact origin and scope, third-party policy, intrusive flag, at most 90 days),
requested by a project owner and approved by a platform administrator who never belonged to the project; checked
by the worker when each browser run starts; the egress policy limited to the registered scope with the production
rules; intrusive browser probes only when separately authorised; data-changing API tests still need their own
confirmation. Every decision is audited (`browser.run`). See `docs/SECURITY.md`, "Browser testing authorisation".

## Self-testing (2026-12-30)

Branch `feature/self-testing`, PR #9, **merged** (see Final integration). See `docs/SELFTEST.md`.

## QA phase and final verification (2026-12-31)

Branch `feature/qa-hardening` from `feature/self-testing` (`74d63e9`), PR #10, **merged** (see Final
integration). Report: `docs/QA_REPORT.md` (§16: final verification pass). Final round js7 (from `367ded9`):
WebCheck scans itself with no finding above Info in the HTTPS lab; 33/33 script checks; Juice Shop 6/11 in scope
(after tuning; 0/11 independent), each detection re-checked by hand against the lab; blind benchmark 27/28 (after
tuning; 13/28 independent, earlier); shop 22/22 with 0 false positives on its fixed twin. No check is reported
Passed without having tested something. Independent reviews: PR #9 ready; PR #10 FR-01..FR-09 fixed and
confirmed (FR-09 and its follow-up N-1/N-2 by a second confirmation); the two Info notes left open then were resolved in PR #11 (`3f9dcdc`).

## Final integration (2026-12-31, approved by the repository owner)

| Order | PR | Branch → base | Merged as | CI on the merge commit |
| --- | --- | --- | --- | --- |
| 1 | #9 | `feature/self-testing` (`74d63e9`) → `feature/m1-quality-platform` (`4ad5fb0`) | merge commit `b9eca48` | 9/9 passed |
| 2 | #10 | `feature/qa-hardening` (`1f3e800`) → `feature/m1-quality-platform` (`b9eca48`) | merge commit `6111239` | 9/9 passed |

Merge commits, no squash or rebase; each merge was pinned to the reviewed head. Each merge commit's tree is
identical to its PR's head. Before PR #10 was merged its diff against the new base was checked to be the same
as before PR #9's merge (21 commits, 83 files, merge base `74d63e9`). After both merges: migrations 0001–0023 in
one chain (single head, applied to an empty database); full suites at `6111239`: Python 3.10, 3.11, 3.12, 3.14
each 1136 passed, 14 skipped; 3.13 with the browser tests 1168 passed, 14 skipped; 0 failures. `main` is
unchanged (`4918352`); nothing is deployed.

## Production readiness (PR #11, `feature/production-readiness`, draft, not merged)

Branch from `feature/m1-quality-platform` (`2b76011`). Done:

* Security closure: SEC-03, SEC-04, SEC-05, SEC-10, SEC-12 fixed; SEC-06 partly (the reviewed browser manifest
  needs a clean image build, see below); independent review FR-01..FR-20 fixed or accepted.
* Identity: TOTP two-step sign-in, password change and recovery, invitations, OIDC single sign-on, SMTP (migration
  0024).
* Real-site browser testing under the owner's conditions, enforced in code (migration 0025,
  `WEBCHECK_BROWSER_TESTING=authorized`); independent review NR-01..NR-10: two Medium (NR-01 HTTP probes, NR-02
  form-login origin) and the Lows fixed; Info accepted or documented; re-review RV-01..RV-05: approve, RV-01 and
  RV-05 (redirect leaks) fixed. Report: `docs/PRODUCTION_READINESS.md`.
* Deployment files (`deploy/`), operations and user documentation, production-configuration check (51/51, with
  the real nginx and gunicorn configuration), backup/restore drill and upgrade/rollback at schema 0025.
* Deployment files checked with the real tools, also in CI (promtool with alert unit tests, kubeconform, hadolint,
  shellcheck, systemd-analyze); RV-02 fixed (full, pinned Public Suffix List); the image build and verification
  procedure prepared and tested without Docker (`docs/IMAGE_BUILD.md`), **not yet carried out**.
* Sign-in credential guard on the whole browser context (pop-ups, dedicated workers, subresources, WebSockets), plus an egress-proxy sign-in lock (only the target origin until the child lifts it); out-of-scope names refused before DNS; NR-09 fixed (review SR-01..SR-24).
* Image build on GitHub Actions: the resolve stage ran and passed (run 53188359218, 2027-01-01; no image built
  or pushed). The proxy moves from the ended 1.28 line to `nginx:1.30-alpine` (NG-01..NG-03; `nginx -t` and the
  proxy check pass with 1.30.9 built from source). Next: a second resolve run for the new tag, then the digest
  review and commit (awaiting the owner's approval).
* The resolve stage ran again for the new tag (run 53198636646); the reviewed base digests are committed
  (`c8a84c2`). Host B's independent check is prepared but not run (no host B available).
* Enterprise operation: cloud architecture and costs (`docs/CLOUD_ARCHITECTURE.md`); Kubernetes browser workers
  and a manifest policy check; deploy, verify and automatic rollback; load test; audit export. Status against the
  14 expectations: `docs/PRODUCTION_READINESS.md`.
* Decided 2027-01-02: public cloud HTTPS; the lead engineer's computer is host B. Done: the host B package
  (`docs/HOST_B.md`, `deploy/scripts/host-b.sh`, tested); the Google Cloud deployment as code (`deploy/gcp/`,
  validated, not applied); proxy trust per header (GCP-01..GCP-03). Next: the lead engineer runs host B's
  `digests` phase; the record stage only after its evidence passes `verify-evidence`.

What still prevents a production release (outside this workspace or needing the organisation):

1. **Container images were never built** here (the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy)): base, nginx and
   Prometheus digests are placeholders, and the **reviewed browser manifest (SEC-06, FR-07: Medium, partly fixed)**
   can only be recorded from a clean image build checked against a second build: follow `docs/IMAGE_BUILD.md` on
   two external build hosts (host A can be GitHub Actions: `.github/workflows/image-build.yml`, prepared, not run).
   SEC-06 / FR-07 stay open until then.
2. A staging deployment on the target platform (D-2): user-namespace remapping or rootless Docker, AppArmor, cgroup
   v2, IPv6 egress rules, a live Prometheus and alerting, Kubernetes if chosen; then the drill on staging.
3. Organisation decisions: D-1 identity provider, D-8 mail server, D-9 use of the Saha name, D-10 company CA,
   D-12 vulnerability contact, D-13 which websites and who approves browser testing.
4. Merging PR #11 (the owner's approval), then `feature/m1-quality-platform` into `main` (the owner's decision).

## Next steps (resume here)

Phases 1–11, the self-testing phase and the QA phase are complete and integrated in
`feature/m1-quality-platform`. Remaining, each needing a decision or a separate change:

1. ~~Real-target browser testing under the owner's conditions~~ (done in PR #11, migration 0025).
2. Merging `feature/m1-quality-platform` into `main` (the owner's decision; not done).
3. Deployment (D-2) and the pending decisions D-1, D-5, D-7, D-8 in `docs/SECURITY.md`.
4. Accepted residual risks: `docs/SECURITY.md` (P5-01…05, R3-02/03; Info items), and the QA phase's open items:
   SEC-03 (D-11), SEC-04 (D-8), SEC-05 (accepted), SEC-06 (partly), SEC-10, SEC-12 (accepted); decisions D-9
   (Saha name) and D-10 (company CA).
5. Before any deployment: the production-configuration check exists (PR #11, 51/51 on one machine); a scan of the
   real production configuration (SR-14) and independent re-labelling of the Juice Shop findings remain.
