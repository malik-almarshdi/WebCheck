# Production deployment

How WebCheck runs in production with the files in `deploy/`, why each choice was made, and what was verified.
Step-by-step commands: docs/INSTALL.md. Settings: docs/CONFIGURATION.md. Where WebCheck is finally hosted is still
decision D-2 (docs/SECURITY.md); these files support a single Docker host, Kubernetes and plain systemd hosts.

## Architecture

```
                 Internet
                    │  443 (TLS 1.2/1.3), 80 (redirect, ACME)
          ┌─────────▼──────────┐   network "edge" (the only published ports)
          │ proxy: nginx       │   HSTS, body/time limits, sign-in POST rate limit,
          │ uid 101, read-only │   /metrics and /healthz/* never served
          └─────────┬──────────┘
                    │ http :8000   network "frontend" (internal, 172.31.251.0/28)
          ┌─────────▼──────────┐                          ┌──────────────────────┐
          │ web: gunicorn      │◀── network "monitoring" ─│ Prometheus (optional)│
          │ app:app, uid 10001 │    (internal) /metrics   │ bearer token         │
          │ trusts 1 proxy hop │                          └──────────────────────┘
          │ no internet egress │
          └─────────┬──────────┘
                    │ 5432        network "backend" (internal: no route out)
          ┌─────────▼──────────┐        ┌───────────────────────┐   ┌──────────────────────────┐
          │ db: PostgreSQL 16  │◀───────│ migrate (one-shot)     │   │ backup (on demand)        │
          │ roles: webcheck    │        │ owner: migrate +       │   │ pg_dump custom + roles,   │
          │ (owner), _app,     │        │ verify-db              │   │ checksums, textfile metric│
          │ _worker            │        └───────────────────────┘   └──────────────────────────┘
          └─────────▲──────────┘
                    │ 5432
          ┌─────────┴──────────┐  network "worker_egress" (bridge wc-egress0) ──▶ host nftables:
          │ worker(s)          │  DNS + TCP 80/443 to PUBLIC addresses only; RFC 1918, loopback,
          │ python -m webcheck │  link-local/metadata, CGNAT, ULA, other ports, the host: dropped
          │ worker, uid 10002  │ ──▶ Internet (scan targets)
          │ [browser sandbox:  │
          │  userns + egress   │  in-process: webcheck/egress.py + the browser's egress proxy decide
          │  proxy, wcbrowser] │  every connection first; the host rules are defence in depth
          └────────────────────┘
```

Secrets reach every container as files (`/run/secrets/<name>`, Docker secrets) named by `WEBCHECK_*_FILE`
variables; none is in the compose file or the environment of `docker inspect`.

## Components

| Service | Image / unit | Runs as | Notes |
| --- | --- | --- | --- |
| proxy | `nginx:1.28-alpine@sha256:<placeholder>` | uid 101 | `deploy/nginx/nginx.conf`, `webcheck_proxy.conf` |
| web | `deploy/Dockerfile` / `webcheck-web.service` | uid 10001 | `gunicorn --config deploy/gunicorn.conf.py app:app` (app.py builds `app = create_app()` at import; the factory form `'app:create_app()'` works too) |
| worker | `deploy/Dockerfile.worker` / `webcheck-worker@.service` | uid 10002 (HTTP scans); root + 6 capabilities for browser runs | `python -m webcheck worker --threads N`; `stop_grace_period: 75s` |
| migrate | web image / `webcheck-migrate.service` / `deploy/k8s/migrate-job.yaml` | uid 10001, owner role | `python -m webcheck migrate && python -m webcheck verify-db` |
| db | `postgres:16@sha256:8c56a5f8…` (the digest CI uses) | uid 999 | first start: `deploy/postgres/initdb/10-webcheck-roles.sh` creates the three roles (no superuser, CREATEDB or CREATEROLE) and the database |
| backup | `postgres:16` (same digest), profile `backup` | uid 999 | `deploy/scripts/backup.sh` |
| prometheus | `prom/prometheus@sha256:<placeholder>`, profile `monitoring` | uid 65534 | `deploy/monitoring/` |

## Images

Both Dockerfiles are multi-stage. The build stage creates `/opt/venv` from the hash-locked requirements
(`pip install --require-hashes --only-binary=:all: --no-deps`: wheels only, so no compiler is needed or present in
any stage), copies only the application's runtime files (`.dockerignore` is an allowlist), compiles bytecode (the
root filesystem is read-only at run time) and removes pip. The final stage copies the venv and the code, creates
the accounts, sets `USER`, a `HEALTHCHECK` and OCI labels (`org.opencontainers.image.*`: title, version, revision,
created, source, licence, base image).

* **Base image digest.** `python:3.12-slim-bookworm@sha256:000…000` is a **placeholder**: where these files were
  written, the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy), so no digest could be read and no image was built (`docs/IMAGE_BUILD.md`, "Why the
  images are not built in the Claude workspace"). It and the nginx and Prometheus placeholders are filled on an
  external build host with `deploy/scripts/build-images.sh pin-bases --write` and confirmed on a second one with
  `pin-bases --check` (`docs/IMAGE_BUILD.md`, steps 2 and 4; the first host can be GitHub Actions, the `resolve`
  stage of `.github/workflows/image-build.yml`).
* **Worker image and the browser (SEC-06).** `requirements-worker-lock.txt` pins Playwright 1.63.0 and its
  dependencies by hash; `python -m playwright install chromium` downloads the build Playwright expects; the build
  then writes, or verifies against `deploy/browser/browser-manifest.json` when committed, the manifest
  `/etc/webcheck/browser-manifest.json` (SHA-256 of the Playwright driver and every Chromium file), and verifies it
  again in the final stage. `WEBCHECK_BROWSER_MANIFEST` makes every browser run check it (once per process, then
  by `stat`). `playwright install-deps chromium` adds Chromium's Debian libraries and fonts (no compilers); pin
  them through a Debian snapshot mirror if you need reproducible system packages (not done here).

## Networks and egress

| Network | Internal | Members | Why |
| --- | --- | --- | --- |
| edge | no | proxy | the only published ports (80, 443) |
| frontend | yes (fixed subnet) | proxy, web | nginx's address `172.31.251.10` is `GUNICORN_FORWARDED_ALLOW_IPS` |
| backend | yes | web, worker, migrate, db, backup | the database is never reachable from outside, and nothing here has a route out |
| monitoring | yes | web, prometheus | `/metrics` stays internal |
| worker_egress | no (bridge `wc-egress0`, no inter-container traffic) | worker | the workers' only way to the targets |

The web app has **no internet egress** (all its networks are internal); it needs none in production (no embedded
workers). If the identity workstream adds outgoing e-mail, give the web app a separate, filtered path to the mail
relay only.

**Worker egress, host level** (defence in depth beside `webcheck/egress.py`, which already allows only public
addresses or approved internal targets, and the browser's egress proxy):

* `deploy/egress/webcheck-egress.nft`: an `inet webcheck_egress` table that only ever drops, at priority
  `filter - 10` on the forward and input hooks, for packets entering from `wc-egress0`: everything except
  TCP 80/443 to addresses outside the blocked sets (RFC 1918, 0/8, loopback, 169.254/16 with the metadata address,
  100.64/10, the IETF/test/benchmark ranges, multicast, 240/4; IPv6 loopback, IPv4-mapped, NAT64 local-use,
  Teredo, documentation, 6to4, ULA fc00::/7, link-local fe80::/10, multicast), and every connection from a worker
  to the host itself. DNS is not needed (Docker's embedded resolver answers inside the container and queries from
  the host); `@dns_resolvers_*` exist for setups that need it. Approved internal targets need their networks in
  `@internal_targets_*` (a deliberate second step). **The app also scans ports 8080 and 8443**; add them to
  `@web_ports` if you need them (default: 80, 443 only, as specified).
* `deploy/egress/apply-iptables.sh`: the same rules for iptables hosts, in Docker's `DOCKER-USER` chain and INPUT.
* Load the nftables table at boot after Docker (e.g. a systemd unit `ExecStart=/usr/sbin/nft -f
  /opt/webcheck/app/deploy/egress/webcheck-egress.nft`, `After=docker.service`).

Verify:
```sh
sudo nft -c -f deploy/egress/webcheck-egress.nft          # syntax
sudo deploy/egress/test-egress-netns.sh nft               # functional test in throw-away network namespaces
sudo deploy/egress/test-egress-netns.sh iptables
sudo deploy/egress/test-egress-netns.sh none              # baseline: must FAIL (proves the probes see the rules)
sudo nft list table inet webcheck_egress                  # counters on the live host
docker compose -f deploy/docker-compose.prod.yml exec worker python -c \
  "import socket; socket.create_connection(('169.254.169.254', 80), timeout=3)"   # must time out
```
Recorded where these files were written: `nft -c` passed; the namespace test passed for nft and iptables (9 of 9
IPv4 expectations: public 80/443 open; public 8080, 10.9.9.9, 192.168.7.7, 172.20.0.5, 169.254.169.254,
100.64.1.1 and the host's own port blocked); the baseline without rules failed 7 of 9 as it must. The kernel there
had no IPv6, so the IPv6 expectations were skipped.

## Browser worker

In production the isolated browser tests a real website only with `WEBCHECK_BROWSER_TESTING=authorized` and an
approved authorisation from that website's owner, checked by the worker when every run starts (docs/SECURITY.md,
"Browser testing authorisation"); `local` (loopback fixtures) is refused in production. The default worker runs
HTTP scans only, as an unprivileged user with Docker's default seccomp and no capabilities. Browser workers use
`deploy/docker-compose.browser.yml`, which gives the worker what the sandbox needs, and nothing more (production and
`authorized` by default; a lab sets `WEBCHECK_BROWSER_WORKER_ENV=development` and `WEBCHECK_BROWSER_TESTING=local`).

What the sandbox does (`webcheck/browser/runner.py`, `sandbox.py`): as root it `setpriv`s to `wcbrowser`, then
`unshare --user --map-root-user --net --mount --pid --fork`, mounts tmpfs/proc/bind mounts inside the new
namespaces, `pivot_root`s into a minimal read-only root and starts Chromium in a second user namespace; Chromium's
own sandbox adds user/PID/network namespaces and `chroot` (an `strace` of a run showed only CLONE_NEWUSER,
CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWNET, one `pivot_root` and one `chroot`).

| Setting | Value | Why (and how it was checked) |
| --- | --- | --- |
| user | root in the container, **with Docker `userns-remap` or rootless Docker** | the runner drops each run to `wcbrowser`, so the sandbox never runs as the uid that can read the vault's private keys (`.key` root-owned, 0600). userns-remap keeps container root unprivileged on the host, which `systempaths=unconfined` requires |
| capabilities | `cap_drop: ALL`, `cap_add: SETUID SETGID SETPCAP CHOWN DAC_OVERRIDE KILL` | removing each in turn broke the isolation tests: without SETPCAP `setpriv: apply bounding set: Operation not permitted`, without CHOWN or DAC_OVERRIDE two isolation tests failed, without KILL the test that an overrunning run is killed failed; FOWNER was not needed. **No CAP_SYS_ADMIN, never `--privileged`** |
| seccomp | `deploy/seccomp/webcheck-browser-worker.json` | Docker's default profile (moby/profiles at a pinned commit, SHA-256 checked) + `unshare`, `clone`, `mount`, `umount2`, `pivot_root`, `mount_setattr`, `chroot`, generated by `deploy/seccomp/make_worker_profile.py`. With the default profile: `unshare failed: Operation not permitted`. Never `seccomp=unconfined` |
| /proc | `systempaths=unconfined` | Docker masks parts of /proc; the kernel then refuses a fresh /proc for the sandbox's PID namespace (`mount /run/webcheck-root/proc: Operation not permitted`, reproduced). Only with userns-remap/rootless (above) |
| /tmp | tmpfs `exec,nosuid,nodev`, 512 MiB | the sandbox re-mounts its run directory read-only inside its user namespace without carrying `noexec`, which the kernel refuses for a mount inherited with noexec (`mount /run/webcheck-run: Operation not permitted`, reproduced) |
| AppArmor | `deploy/apparmor/webcheck-browser-worker` (docker-default + `userns`, `mount`, `pivot_root`) | docker-default denies `mount`; Ubuntu 23.10+ restricts user namespaces to profiles allowing `userns`. **Not tested** (no AppArmor where written) |
| no-new-privileges | on | compatible: setpriv only drops privileges, unprivileged user namespaces need none |
| read-only root | on | the sandbox builds its root on tmpfs inside its own mount namespace |

Verification recorded where these files were written (Docker 29.9.3, kernel 6.18, cgroup v1, seccomp, no AppArmor),
using a local image made from the build host's own Python, Playwright 1.63.0 and Chromium (the real images could
not be built: the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy)):
* `docker compose -f deploy/docker-compose.prod.yml -f deploy/docker-compose.browser.yml run --rm --no-deps worker
  ...` with exactly the override's settings: effective and bounding capabilities `0x1e3` (the six above),
  `NoNewPrivs 1`, seccomp mode 2; browser isolation and engine tests: **17 passed** (the manifest check was active).
* The same settings with `docker run`: the full browser suite (isolation, engines, probes, TLS) **20 passed**; as a
  non-root user with no capabilities the sandbox also worked (9 of 10; the one failure was a test that plants a
  file in the checkout, which that user could not write); with Docker's default seccomp it failed.
* Not verified: userns-remap or rootless Docker (not available there), AppArmor, cgroup v2.

**Non-root alternative** (no userns-remap available): run the browser worker as uid 10002 with the same seccomp,
`systempaths=unconfined` and `/tmp` settings but **no** capabilities (verified to work). The sandbox then runs as
the worker's own uid; its minimal root still hides the vault keys, but a sandbox escape would land on the uid that
owns them. Prefer userns-remap.

**Kubernetes** (planned, not in `deploy/k8s/`): a browser worker needs `hostUsers: false` (user namespaces),
`securityContext.procMount: Unmasked`, a `Localhost` seccomp profile with the file above, an AppArmor profile, the
six capabilities and `runAsUser: 0`; that violates Pod Security "restricted" and needs its own namespace.

## Proxy (nginx)

* TLS 1.2 and 1.3 only, Mozilla "intermediate" ECDHE AEAD ciphers, X25519/P-256/P-384, no session tickets;
  unknown host names get their handshake rejected (`ssl_reject_handshake`).
* One `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every answer (the app's copy is
  replaced, nginx's own errors get it too).
* `client_max_body_size 64k` (the app refuses more than 16 KiB with 413), header/body/send timeouts, keep-alive
  below gunicorn's, `proxy_read_timeout 75s` above gunicorn's 60 s timeout.
* Exactly one trusted hop: `X-Forwarded-For` is **replaced** with `$remote_addr` (never appended), plus
  `X-Forwarded-Proto` and `X-Forwarded-Host`; `X-Real-IP`, `X-Forwarded-Port` and `X-Forwarded-Prefix` from
  clients are removed. Matches `WEBCHECK_TRUST_PROXY=1` (ProxyFix x_for/x_proto/x_host=1) and gunicorn's
  `forwarded_allow_ips` = nginx's address.
* Rate limit on `POST /login` and `POST /register` (10 per minute per address, burst 5, HTTP 429), beside the
  app's own lockout. (The sign-in route is `/login` in `webcheck/auth.py`; there is no `/auth/login`.) A general
  20 requests/s per address with burst 100, and 50 connections per address.
* `/metrics` and everything under `/healthz/` answer 404 at the proxy; public `/healthz` is passed through.
* Access log without query strings (`$uri`).
* **Validated** by the production-configuration check (`selftest/production_check/proxy_check.py`): the file is
  rendered with only the host name, certificate and temp paths, upstream address and ports changed, `nginx -t`
  passes, and its rules are checked against the running production app: 308 redirect, no handshake for unknown
  host names, TLS 1.0 and 1.1 refused (each with a control showing the client can offer it), TLS 1.2/1.3
  accepted, one HSTS header, no version in `Server`, `/metrics` and `/healthz/...` not reachable through the proxy
  even with the token, `POST /login` rate limited by nginx itself (its own 429 page, after the burst of 5), no
  one-time tokens or query strings in the access log, a client's `X-Forwarded-For` replaced (observed in the app's
  access log). `X-Real-IP` is cleared by the configuration, not observed separately. Done with nginx 1.24 (where `http2 on;` needs the older
  `listen ... http2` form; production pins 1.28) and without IPv6 (IPv6 listeners not exercised). **Requires
  nginx 1.25.1 or later** as written. Before the first start of the real image:
  `docker compose -f deploy/docker-compose.prod.yml run --rm --no-deps proxy nginx -t`.

## gunicorn

`deploy/gunicorn.conf.py`: `gthread`, `WEB_CONCURRENCY` processes (default 2×CPU+1, at most 8) × 4 threads,
`timeout 60`, `graceful_timeout 30`, `max_requests 2000` with jitter, request line/header limits, no preload (app.py
starts threads at import), no control socket, heartbeat files in `/dev/shm`, `forwarded_allow_ips` from
`GUNICORN_FORWARDED_ALLOW_IPS` (required and never `*` when `WEBCHECK_TRUST_PROXY` is set), access log
`client via proxy "METHOD /path PROTO" status bytes ms "user-agent"` without query string. Checked: `gunicorn
--check-config`; served the production app (app role, `WEBCHECK_ENV=production`, secrets from files) with
`/healthz` 200 and `"database": "ok"` (the body at commit ca010b3; it is now in `/healthz/details`); ran under the kernel's MDWE (no writable+executable memory), which is why
the web unit sets `MemoryDenyWriteExecute=yes`.

## Database

Single host: the `db` service, data in the `pgdata` volume, no published port, scram-sha-256 for local and host
connections, the three roles created by the init script; the migrate service then applies the grants
(`WEBCHECK_APP_DB_ROLE`, `WEBCHECK_WORKER_DB_ROLE`) and `verify-db` must pass before the web app and workers start
(`service_completed_successfully`). The init script's database settings (owner `webcheck`, `REVOKE ALL ... FROM
PUBLIC`, `CONNECT` for the two roles) were checked on the local server: migrate + verify-db 24 PASS.

**Managed PostgreSQL** (RDS, Cloud SQL, Azure): remove the `db` service and its `depends_on`, create the roles in
SQL (not in the provider's console: OPERATIONS.md §1), put the URLs with `?sslmode=verify-full` in the
`*_database_url` secrets (`deploy/scripts/make-secrets.sh --host <server>` writes verify-full), give the `backend`
network a route to the server (an internal network has none: attach the workers/web to a network with a
restricted route, or run them on a host in the database's VPC), and use the provider's PITR (docs/BACKUP_RECOVERY.md).

## Resource limits and lifecycle

Every service has `cpus`, `memory` and `pids` limits (cgroup: the right place, per-process address-space limits
break Chromium), `restart: unless-stopped` (one-shots `no`), health checks, json-file logs limited to 10 MB × 5,
`init: true` (zombie reaping), `read_only: true` with tmpfs for `/tmp` (and nginx's caches, PostgreSQL's socket
directory). Workers get `stop_grace_period: 75s` (they give running scans 60 s after SIGTERM, OPERATIONS.md);
the web app 35 s; PostgreSQL 60 s. Scale workers with `docker compose ... up -d --scale worker=3`; each replica's
health check finds its own heartbeat by hostname.

## Kubernetes

`deploy/k8s/` (validated against the Kubernetes 1.33 schemas with `kubernetes-validate --strict`; not applied to a
cluster): namespace with Pod Security `restricted`; `webcheck-web` Deployment (2 replicas, non-root, read-only root,
no capabilities, RuntimeDefault seccomp, startup/readiness on `/healthz`, liveness on the TCP port so a database
outage does not restart pods) and Service; `webcheck-worker` Deployment (terminationGracePeriodSeconds 75, exec
probes with the heartbeat check, an init container that copies the vault keys out of the Secret volume because
Secret files are symbolic links, which the vault refuses); a migrate Job with its own Secret for the owner's URL;
NetworkPolicies (default deny; web: in from the ingress controller and monitoring namespaces, out to DNS and the
database; workers: out to DNS, the database and TCP 80/443 on public addresses only, with the same exceptions as
the host rules; migrate: DNS and the database). Replace the placeholders (registry, database address, ingress
namespace, `GUNICORN_FORWARDED_ALLOW_IPS`). Secrets:
```sh
kubectl -n webcheck create secret generic webcheck --from-file=app_database_url --from-file=worker_database_url \
  --from-file=secret_key --from-file=monitoring_token
kubectl -n webcheck create secret generic webcheck-owner --from-file=owner_database_url
kubectl -n webcheck create secret generic webcheck-vault --from-file=<id>.key --from-file=<id>.pub
kubectl -n webcheck create secret generic webcheck-vault-public --from-file=<id>.pub
```

## systemd (no containers)

`deploy/systemd/`: `webcheck-web.service`, `webcheck-worker@.service` (one per instance), `webcheck-migrate.service`
and the drop-in `webcheck-worker@.service.d/browser.conf.example`. Secrets through `LoadCredential=` (read as
`/run/credentials/<unit>/<name>` via `WEBCHECK_*_FILE`), cgroup limits (`MemoryMax`, `CPUQuota`, `TasksMax`),
`KillMode=control-group` and `TimeoutStopSec=75` for workers (P3-17: the cgroup ends every sandbox of a worker
that dies). Hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `PrivateDevices`, empty
`CapabilityBoundingSet`, `RestrictAddressFamilies`, `SystemCallFilter`, `IPAddressDeny/Allow` and more. For
workers, chosen to stay compatible with the sandbox, emulated on the build host with mount namespaces:
`ProtectKernelTunables=` and `ProtectKernelLogs=` **break** the sandbox (its /proc mount is refused), so both are
off; `PrivateDevices=`, `ProtectControlGroups=` and a hidepid /proc did not; `RestrictNamespaces=user mnt pid net`
(the namespaces seen in the strace); `SystemCallFilter=@system-service @mount @sandbox`;
`MemoryDenyWriteExecute=no` (V8). `systemd-analyze verify` reports only the missing `/opt/webcheck/venv`
binaries; `systemd-analyze security --offline=yes`: web 1.1, migrate 1.3, worker 2.7, browser worker 3.8 (all
"OK"). The units were **not run** under systemd there (no systemd as PID 1); run the browser test procedure
below on the target host.

## Browser check on a target host

After deploying a browser-capable worker (staging):
```sh
docker compose -f deploy/docker-compose.prod.yml -f deploy/docker-compose.browser.yml exec worker \
  python -m webcheck browser-manifest verify /etc/webcheck/browser-manifest.json
docker compose -f deploy/docker-compose.prod.yml -f deploy/docker-compose.browser.yml exec worker \
  python -c "from webcheck.browser.runner import BrowserRunner; print(BrowserRunner().available() or 'ready')"
```
`ready` means every precondition holds (tools, user, browsers, manifest, sockets, permissions); then run a scan
of the demo shop with the browser enabled in that staging environment (OPERATIONS.md §8).

## What was not verified, and why

* **No image was built or pulled**: the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy). The base, nginx and Prometheus digests are placeholders. The Dockerfiles' steps were exercised separately: the locks install with `--require-hashes
  --only-binary=:all:` on Python 3.12 and 3.13, the manifest write/verify/compare/check-expected, gunicorn with the
  production app. The build is to be done with `docs/IMAGE_BUILD.md` (`deploy/scripts/build-images.sh`).
* **Verified with the real tools** (`deploy/scripts/check-deploy-configs.sh`, also a CI job; each tool at a pinned
  version, checked against its published SHA-256):
  * `promtool`: the alert rules and `prometheus.yml` parse, and `deploy/monitoring/webcheck-alerts.test.yml`
    passes (every alert fires on its condition and stays silent otherwise; mutation-checked);
  * `kustomize build deploy/k8s | kubeconform -strict` for Kubernetes 1.31: 9 resources, all valid;
  * `hadolint` on both Dockerfiles (two justified, documented ignores);
  * `shellcheck`: deployment scripts with warnings as errors, lab scripts for errors;
  * `systemd-analyze verify` of the three units (with stub binaries), and `systemd-analyze security`:
    exposure web 1.1, migrate 1.3, worker 2.7 ("OK").
* **Still not verified here:** a live Prometheus and Alertmanager, a running Kubernetes cluster, AppArmor,
  userns-remap or rootless Docker, IPv6 egress rules, the units under a booted systemd. These need the staging host
  (`docs/IMAGE_BUILD.md`, step 8).

## Notes from the independent security review (PR #11)

* **Browser worker and host root (FR-06).** In production, browser runs refuse to start when the worker is the
  host's real root (uid 0 mapped to host uid 0). Run the browser worker as a non-root user, or as root inside a
  user namespace (Docker `userns-remap`, rootless Docker, Kubernetes user namespaces). Only to accept the risk
  knowingly: `WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1`.
* **Worker loopback access (FR-18).** `deploy/systemd/webcheck-worker@.service` uses `IPAddressAllow=localhost`
  so the worker reaches a local PostgreSQL. On a host with other local services, replace it with the database's
  address (for example `IPAddressAllow=127.0.0.1/32` plus `IPAddressDeny=any`, and a firewall rule limiting the
  worker user to TCP 5432), or put PostgreSQL on its own host.
* **Web egress for e-mail and single sign-on (FR-19).** The compose and Kubernetes files give the web service no
  internet access. With `WEBCHECK_MAIL_BACKEND=smtp` or `WEBCHECK_OIDC_ISSUER`, allow the web service to reach
  exactly the mail server (TCP 587 or 465) and the identity provider (TCP 443), and nothing else.
* **Browser manifest (FR-07).** The worker image builds only with a committed, reviewed
  `deploy/browser/browser-manifest.json` (`deploy/browser/README.md`).
