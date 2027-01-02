# Monitoring

What to watch, where it comes from and which alerts fire. Rules: `deploy/monitoring/webcheck-alerts.yml`; an
example Prometheus configuration: `deploy/monitoring/prometheus.yml`; in Docker Compose, Prometheus runs with
`--profile monitoring` on the internal `monitoring` network.

## Endpoints

| Endpoint | Who may reach it | Answer |
| --- | --- | --- |
| `GET /healthz` | public (through nginx), container and Kubernetes probes | `{"ok": true|false, "status": "ok"|"unavailable"}`, HTTP 200 or 503 (database unreachable). Nothing else (application workstream). |
| `GET /healthz/details` | internal network only; `Authorization: Bearer $WEBCHECK_MONITORING_TOKEN` or a platform-admin session (401 otherwise) | the earlier `/healthz` body: `version`, `database`, `workers`, `queued`, `warning`. nginx answers 404 for every path under `/healthz/`. |
| `GET /metrics` | internal network only; same token or a platform-admin session (401 otherwise) | Prometheus text format, the contract below. nginx answers 404. |

Prometheus scrapes each web instance directly (`web:8000` in Compose, the `webcheck-web` Service port in
Kubernetes, where NetworkPolicy `web` admits the `monitoring` namespace). The token is `WEBCHECK_MONITORING_TOKEN`,
given to the app as `WEBCHECK_MONITORING_TOKEN_FILE` and to Prometheus as `credentials_file`.

## Metric contract

Exported by the web app at `/metrics` (job `webcheck-web`):

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `webcheck_up` | gauge | – | 1 while the process serves requests |
| `webcheck_db_up` | gauge | – | 1 if the database answered during this scrape, 0 otherwise |
| `webcheck_workers_live` | gauge | – | scan-worker threads seen in the last minute, all hosts |
| `webcheck_queue_queued` | gauge | – | scans queued, server-wide |
| `webcheck_queue_running` | gauge | – | scans running, server-wide |
| `webcheck_scans_finished_last_hour` | **gauge** | `status` = `completed`, `failed`, `cancelled` | scans that finished in the last hour, by outcome, from the database: every web instance reports the same value, so the rules use `max`, not `sum` |
| `webcheck_info` | gauge (always 1) | `version` | the running version |

Written by `deploy/scripts/backup.sh` for node-exporter's textfile collector (`TEXTFILE_DIR`):
`webcheck_backup_last_success_timestamp_seconds{database}`, `webcheck_backup_last_size_bytes{database}`,
`webcheck_backup_last_duration_seconds{database}`.

## Alerts

| Alert | Severity | Fires when | First step |
| --- | --- | --- | --- |
| WebCheckAppDown | critical | a web instance cannot be scraped or reports `webcheck_up == 0` for 2 min | container/unit status and logs; docs/TROUBLESHOOTING.md |
| WebCheckNoWebInstances | critical | no web instance scraped successfully for 5 min | service discovery, the monitoring network, the token |
| WebCheckDatabaseDown | critical | `webcheck_db_up == 0` for 2 min | PostgreSQL status, network policy, credentials |
| WebCheckVersionsMixed | warning | two versions for 30 min | finish or roll back the upgrade (docs/UPGRADE.md) |
| WebCheckQueueBacklogNoWorkers | critical | scans queued and no live worker for 5 min | start workers; read their refusal message |
| WebCheckWorkerHeartbeatsMissing | warning | no live worker for 10 min | as above |
| WebCheckWorkerCapacityDropped | warning | live worker threads below half the 6-hour peak for 15 min | crash loops, OOM kills |
| WebCheckQueueBacklogGrowing | warning | more than 10 queued for 30 min with workers alive | scale workers |
| WebCheckHighScanFailureRate | warning | failed / (completed + failed) over the last hour above 25 %, with at least 5 such scans, for 15 min | worker logs: egress refusals, timeouts, browser refusals |
| WebCheckBackupTooOld | critical | last successful backup older than 26 h | run `deploy/scripts/backup.sh`, read its log |
| WebCheckBackupMetricMissing | warning | no backup metric for 2 h | `TEXTFILE_DIR` and node-exporter's `--collector.textfile.directory` |

The rule expressions were parsed with a PromQL parser (`promql-parser` 0.12.0) where they were written; they have
not been loaded into a running Prometheus there (no Prometheus binary available). Run
`promtool check rules deploy/monitoring/webcheck-alerts.yml` before deploying, and once `/metrics` exists,
`promtool test rules` with your own series.

## Logs

* The app logs JSON lines to stderr in production (`WEBCHECK_LOG_FORMAT=json`): one `http_request` event per
  request (path without query string), configuration warnings (`config_warning`), worker events
  (`workers_started`, `workers_stopping`, `worker_role_unsafe`, `browser_sweep`, `browser_no_results`).
* gunicorn writes one access line per request without query string or Referer (`deploy/gunicorn.conf.py`).
* nginx logs `$uri` (no query string), status, time and user agent.
* Docker rotates every container's log (json-file, 10 MB × 5). Ship them to your log store (decision D-2).
* Audit events stay in the database (`audit_events`, append-only); they are not logs and are not rotated.

Health probes in the deployment files: web `deploy/healthcheck/web_healthcheck.py` (GET /healthz, 200 = healthy),
worker `deploy/healthcheck/worker_healthcheck.py` (this container's worker pool wrote its heartbeat within 120 s).
