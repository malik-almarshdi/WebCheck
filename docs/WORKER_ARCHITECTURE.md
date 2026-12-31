# Scan workers and the durable queue

Status: built in P1 (findings F-09 and F-19; review N-07, N-09, R-11). HTTP scans only: browser
workers are not built and may not be enabled (docs/SECURITY.md, browser-testing gate).

```
web app (any number) ──enqueue──▶ PostgreSQL: scans (status queued/running) ◀──claim / heartbeat / save── workers
         ▲                              │                                                (python -m webcheck worker)
         └──── status, cancel ──────────┘
```

Without a database, WebCheck keeps the v1.1 in-memory `jobs.JobManager` (one process, nothing
persisted). Everything below applies when `WEBCHECK_DATABASE_URL` is set.

## How a scan moves

1. **Enqueue** (`webcheck/queue.py`, `ScanQueue.start`): one transaction takes a server-wide
   advisory lock, re-checks the caller's project role, checks the limits, inserts the row as
   `queued` and writes the `scan.start` audit event. Limits hold across every app instance:
   * one active scan per owner (`owner_key`: the user, the anonymous browser session or the
     website), backed by the partial unique index `uq_scans_owner_active`;
   * one active scan per website (`uq_scans_website_active`);
   * `WEBCHECK_MAX_ACTIVE_SCANS` queued + running scans server-wide (counted by a SECURITY DEFINER
     function, so the count is global under row-level security);
   * the per-client start rate limit, shared through the database.
2. **Claim** (`webcheck/worker.py`): manual scans before scheduled ones, then oldest first:
   ```sql
   UPDATE scans SET status = 'running', lease_owner = :me, heartbeat_at = now(), attempts = attempts + 1
   WHERE id = (SELECT id FROM scans WHERE status = 'queued' AND available_at <= now()
               ORDER BY priority, created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
   RETURNING *;
   ```
   No two workers can claim the same row.
3. **Run:** progress heartbeats (about every second while scanning, at most every 15 s) renew the
   lease. Start, heartbeat and save only change the row while it still names this worker, so a
   stalled worker never resumes or overwrites a recovered scan.
4. **Save:** results, findings and alerts in one transaction. The website row is locked
   (FOR KEY SHARE) before the scan row, the same order a website delete takes, so the two cannot
   deadlock (N-09).
5. **Cancel** (any app instance): a queued scan is cancelled at once; a running one gets
   `cancel_requested_at` and stops at its worker's next heartbeat (about a second). The caller's
   role is re-checked in the same transaction, which also writes the `scan.cancel` event (N-07,
   R-11).
6. **Recover:** every 20 s each worker renews its leases, retries saves that failed, and puts back
   running scans whose heartbeat stopped more than 5 minutes ago, with a back-off of 15 s × attempts.
   After 3 attempts, or if a cancel was requested, the scan is marked failed instead. A worker
   stopped with SIGTERM stops claiming, gives running scans up to 60 s to finish, hands the rest
   straight back to the queue (attempt not counted) and exits. Each lease names one claim,
   `<worker>#<random nonce>`, so an earlier claim of a requeued scan can never renew or save it.

Workers register in `scan_workers` (id, host, threads, last seen); `/healthz` lists the live ones
and warns when scans are queued but none is running.

## Deployment

| Setting | Default | Production default |
| --- | --- | --- |
| `WEBCHECK_EMBEDDED_WORKERS` | 3 worker threads inside each web process | 0 (run `python -m webcheck worker` separately; a warning is logged otherwise) |
| `WEBCHECK_WORKER_DATABASE_URL` | unset (embedded workers use the app's URL) | the worker role's URL, if embedded workers are used at all |
| `WEBCHECK_MAX_ACTIVE_SCANS` | 3 running + the queue cap | same |
| `python -m webcheck worker --threads N` | 3 threads | as needed; run several processes to scale |

The worker service connects as the worker role (docs/SECURITY.md, row-level security) and needs no
inbound network access. How it is run (container, process manager, host) is decision D-2; docs/DEPLOYMENT.md
describes the Docker Compose, Kubernetes and systemd options in `deploy/`.

## Tests

`tests/test_queue_p1.py` runs several app instances and real worker processes against one
database: a scan enqueued in one process runs in another; 30 scans over 3 workers, none claimed
twice; SIGTERM exits cleanly; SIGKILL, then the scan is requeued and run as attempt 2; per-owner and
server-wide caps across processes; manual before scheduled; cancel across processes within 5 s;
the N-07 cancel race; the atomic `scan.start` audit event; the N-09 deadlock (made to fail by
removing the lock); `/healthz`; production defaults. `tests/test_worker_leases.py` covers leases
and stale-worker recovery.

## Remaining

* Browser workers (a second worker type on an isolated network, reaching targets only through
  the egress proxy) are not built; see the gate in docs/SECURITY.md.
* A worker that is alive but stuck inside one request keeps renewing its lease until the scan's
  own time limits end it.
* Queue metrics beyond `/healthz` (wait times, attempts) are not exported yet.
