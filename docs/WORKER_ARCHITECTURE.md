# Scan workers: current state and the path to a separate worker service

Status: groundwork in P0 (findings F-09 and F-19). The separate worker service itself is
phase P2 of the readiness plan and is **not** built yet.

## Today (after P0)

Scans still run on a fixed pool of threads inside each web process (`jobs.JobManager`).
What P0 changed so that this can move out of the web process without another redesign:

| Concern | Before P0 | After P0 |
| --- | --- | --- |
| Database I/O under the manager lock | The INSERT ran inside the lock; other requests waited (3.02 s measured) | Slot reserved under the lock, INSERT outside it (0.009 s measured) |
| Who holds a scan | Implicit: whichever process has it in memory | `scans.lease_owner` names the process (host:pid:random, new after fork) |
| A stalled process wakes after recovery | Its scan kept running and its save overwrote the recovered row | Next heartbeat finds the lease gone: the scan stops and is not saved |
| Cancel | Only in the process holding the scan (409 elsewhere) | Any process: sets `scans.cancel_requested_at`; the holder stops it on its next heartbeat (progress: about every 15 s; queued: next maintenance tick, about 60 s) |
| Limits | Per process, in memory | Unchanged (still per process); see "Remaining" |

## Target design (P2)

```
web process ──INSERT scans(status=queued)──▶ PostgreSQL ◀──claim / heartbeat / save── worker process(es)
     ▲                                          │
     └──────────── reads status ────────────────┘
```

1. **The web process only enqueues.** `POST /api/scan` and website scans insert a
   `queued` row (all limits checked in SQL in the same transaction) and return.
2. **Workers claim with `FOR UPDATE SKIP LOCKED`:**
   ```sql
   UPDATE scans SET status = 'running', lease_owner = :me, heartbeat_at = now(), attempts = attempts + 1
   WHERE id = (SELECT id FROM scans WHERE status = 'queued' ORDER BY created_at
               FOR UPDATE SKIP LOCKED LIMIT 1)
   RETURNING *;
   ```
   No two workers can claim the same row, and a crashed worker's row is recovered by
   the existing heartbeat rule (`recover_stale`), now keyed on the lease.
3. **Leases, heartbeats, saves and cancel requests work exactly as they do after P0.**
   They are already written against the database, not process memory.
4. **Limits move into SQL:** one active scan per website (already a partial unique
   index), one per owner, and a server-wide cap (`SELECT count(*) ... FOR UPDATE` on a
   small `scan_capacity` row, or an advisory lock), so they hold across any number of
   web and worker processes.
5. **Retries:** at most N attempts for scans that failed because a worker died; a scan
   that failed on its own merits is not retried.
6. **Deployment:** `python -m webcheck worker` as its own service with its own
   resource limits. Browser workers (P3/P4) are a second worker type on an isolated
   network that reaches targets only through the egress proxy (docs/SECURITY.md).

## Remaining before P2 (tracked)

* The per-owner and server-wide limits are still per process (F-09). With several
  gunicorn workers each holds its own queue cap.
* Scans still run in the web process, so a heavy scan competes with page requests.
* A cancel request for a **queued** scan in another process waits for that process's
  next maintenance tick (up to about 60 s).
* Infrastructure for the worker service (container, process manager) depends on
  decision D-2.
