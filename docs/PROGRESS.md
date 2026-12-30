# Platform completion: progress record

Working record for the "complete WebCheck" directive (2026-12-30). Each phase lists what is built,
where, how it is verified, and what is left. Work resumes from this file.

**Branches.** Phase 1 is on `fix/issue-5-lockout-window` (PR #6). Later phases are on
`feature/platform-completion`, which starts from PR #6's head; its PR targets
`feature/m1-quality-platform` and contains PR #6's commits until #6 is merged. Nothing is merged
without the repository owner's approval; `main` is not touched; nothing is deployed.

## Status

| Phase | State | Where | Verification |
| --- | --- | --- | --- |
| 1. Authentication hardening | **Done** (in PR #6, awaiting review) | `webcheck/ratelimit.py` `FailureLock`, `webcheck/auth.py`, `python -m webcheck unlock-signin` | `tests/test_lockout_issue5.py` (42); CI 18/18 on `1b0c252`; independent review requested |
| 2. Platform foundations | **In progress**: environments, evidence storage, retention, account administration done | migration `0020`, `webcheck/environments.py`, `evidence.py`, `retention.py`, `users.py`, `web_platform.py` | `tests/test_platform_p2.py` (13) |
| 3. Browser isolation and egress | Not started | | |
| 4. Credential vault | Not started | | |
| 5. Authenticated testing engine | Not started | | |
| 6. API testing engine | Not started | | |
| 7. Functional and security checks | Not started (HTTP checks exist from M0/M1) | | |
| 8. Dependency, licence and asset audit | Not started | | |
| 9. Reporting | Partly exists (PDF report, history) | | |
| 10. Dashboard and UX | Partly exists (M1 dashboard) | | |
| 11. Operational readiness | Partly exists (OPERATIONS.md, restore drill, verify-db) | | |
| 12–13. Verification and final review | Ongoing per phase | | |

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
| Retention | Per project, 7–3650 days, default 365; applied by the worker role | Only the worker role sees every project under RLS | Legal hold requirements |
