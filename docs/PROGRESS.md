# Platform completion: progress record

Working record for the "complete WebCheck" directive (2026-12-30). Each phase lists what is built,
where, how it is verified, and what is left. Work resumes from this file.

**Branches.** Phase 1 is on `fix/issue-5-lockout-window` (PR #6, head `98637d7`). Phases 2–4 are on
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

## Next steps (resume here)

1. Phase 3: done (third review fixed at `1408d93`). Enabling real-target browser testing needs the owner's approval.
2. Phase 5, the authenticated testing engine, on `webcheck/browser/`:
   - a `browser` scan type in the durable queue, run only by workers with `WEBCHECK_BROWSER_TESTING=local`
     (local synthetic fixtures) until real targets are approved;
   - a login step from a vault credential (opened by the worker; passed to the sandbox on a pipe, not on disk);
   - a same-scope crawl, form inventory, console and network errors, broken links;
   - evidence through `EvidenceWriter` with the credential values registered for redaction;
   - structured findings; tests against a local synthetic app with a login.
3. Phases 6–11 in order: API testing (OpenAPI, non-destructive by default), security checks catalogue
   (automated, partially automated, manual), dependency, licence and asset audit, reporting, UI for every
   new endpoint, and operations documentation.
