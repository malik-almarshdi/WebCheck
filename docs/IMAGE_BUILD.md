# Building and verifying the container images

This is the procedure for the first production build of WebCheck's images, and for every later one. It is
also the only way to close the open Medium finding **SEC-06 / FR-07**: the Chromium build that renders hostile
pages must be pinned to a manifest that was **recorded by a clean image build, corroborated by a second
independent build, and reviewed by a second person**.

> **Status: SEC-06 / FR-07 are OPEN (Medium, "partly fixed").** The procedure and its tooling are ready, and every
> step that does not need Docker has been tested. **The images have not been built.** They cannot be built in the
> Claude workspace where WebCheck is developed: **the workspace's outbound proxy rejects the Docker Hub hosts with
> HTTP 403, because of the workspace's network policy** (details below). The build must be done on two external
> build hosts with this procedure: host A can be a GitHub-hosted runner (`.github/workflows/image-build.yml`,
> below), host B must be an ordinary host that is not. Until it has been carried out and its evidence committed, SEC-06 / FR-07 stay
> open.

## Why the images are not built in the Claude workspace

Checked on 2027-01-01 (04:22, UTC+03:00). Every outbound HTTPS connection from the workspace goes through a local
proxy (`HTTPS_PROXY=http://127.0.0.1:42665`) that enforces the workspace's network policy:

| Check | Result |
|---|---|
| `docker --version`, `dockerd --version` | 29.9.3: client and engine installed |
| `docker info` (engine started in the workspace) | running, overlayfs, cgroup v1, `HTTPS Proxy: http://127.0.0.1:42665` |
| `getent ahosts registry-1.docker.io` / `auth.docker.io` | exit 2: no local DNS answer (the proxy resolves names itself; `pypi.org`, `github.com` answer) |
| `curl https://registry-1.docker.io/v2/` | `CONNECT tunnel failed, response 403` |
| `curl "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull"` | `CONNECT tunnel failed, response 403` |
| `curl https://production.cloudflare.docker.com/` (layer downloads) | `CONNECT tunnel failed, response 403` |
| the proxy's own report for those three hosts | `connect_rejected, HTTP 403 (this session's network settings don't allow this host)` |
| `curl https://pypi.org/simple/` (control) | HTTP 200: the proxy itself works |
| `docker pull python:3.12-slim-bookworm` | `Forbidden (agent proxy: no rule or network setting allows this host)` |
| `~/.docker/config.json` | absent: no credentials involved (official images are pulled anonymously) |

So the cause is **network policy**: not a missing Docker runtime, and not authentication. No other build tool
(buildah, podman, kaniko, BuildKit's `buildctl`) is installed, and any of them would need the same base images.
The workspace's restrictions are **not** to be worked around: no mirror registries, no other relays, no
hand-made base images (they would not be the pinned official images this procedure verifies). Even with Docker Hub
allowed, processes inside a workspace build could not use the proxy without extra certificate layers in the
images, so the real build belongs on ordinary external hosts.

Everything is driven by `deploy/scripts/build-images.sh`. Every step can be shown first with `--dry-run`, which
prints the exact Docker commands without running them:

```sh
deploy/scripts/build-images.sh --dry-run verify
```

## The external build hosts: prerequisites

* **Two build hosts** (A and B), Linux x86_64, run by different people or at least on different networks, **not**
  the Claude workspace and not behind the same proxy or mirror. Each needs Docker 24 or later with buildx, git,
  `sha256sum`, `openssl` and `python3`, about 15 GB of free disk, and a user allowed to run `docker`.
* Direct outbound HTTPS (port 443), without a TLS-intercepting proxy or registry mirror, on both hosts, to:
  * Docker Hub (`registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`);
  * PyPI (`files.pythonhosted.org`): wheels only, each checked against `requirements-*-lock.txt`;
  * Playwright's browser download hosts (`cdn.playwright.dev`, `playwright.download.prss.microsoft.com`: the two
    hosts named in Playwright 1.63.0's driver).
* A clean checkout of the revision to build. `preflight`, `record`, `build` and `verify` refuse to run on a tree
  with uncommitted changes **or untracked files** (an untracked file under the build context would end up in an
  image labelled with the commit). Keep recordings outside the tree (`/tmp/record-A`, as below).
* Python 3.9 or later on each host (for the host-side `compare`; it uses only the standard library).
* Optional, but recommended: `trivy` (free, open source) for an image vulnerability scan (step 7).
* A **reviewer**: a second person who did not run the builds (step 9).

Check each host before starting (none of these changes anything):

```sh
docker version --format 'client {{.Client.Version}}, engine {{.Server.Version}}'   # 24 or later
docker buildx version
git --version && python3 --version && sha256sum --version | head -1 && openssl version
env | grep -i _proxy                                          # should be empty, or a proxy you trust
docker buildx imagetools inspect python:3.12-slim-bookworm --format '{{json .Manifest.Digest}}'   # reaches Docker Hub
curl -sS -o /dev/null -w '%{http_code}\n' https://files.pythonhosted.org/                # any HTTP status: reachable
curl -sS -o /dev/null -w '%{http_code}\n' https://cdn.playwright.dev/                     # any HTTP status: reachable
```

Nothing in this procedure pushes an image or deploys anything.

## Exact pinned inputs (at commit `51fd373`)

The build must reproduce exactly these inputs. Anything marked "to be pinned" is resolved in step 2 on host A and
confirmed independently in step 4 on host B; it is **not** known yet, because the workspace's proxy rejects the Docker Hub hosts
(HTTP 403).

| Input | Where it is pinned | Value |
|---|---|---|
| `postgres:16` (database, backup client) | `deploy/docker-compose.prod.yml`, `.github/workflows/ci.yml` | `sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084` (recorded by CI, 2026-12-29) |
| `python:3.12-slim-bookworm` (both images' base) | `deploy/Dockerfile`, `deploy/Dockerfile.worker` | **to be pinned** (all-zero placeholder) |
| `nginx:1.30-alpine` (proxy; the nginx.org stable line, replacing 1.28: see "The proxy image" below) | `deploy/docker-compose.prod.yml` | **to be pinned** (all-zero placeholder) |
| `prom/prometheus:v3.5.0` (monitoring) | `deploy/docker-compose.prod.yml` | **to be pinned** (all-zero placeholder) |
| Python dependencies, web | `requirements-lock.txt` (hashes for every wheel) | file SHA-256 `6b26c00bdea73885d9daee9aa6dc6ef9a0dcda8c20dfbdd8408b240b7fa35eeb` |
| Python dependencies, worker | `requirements-worker-lock.txt` | file SHA-256 `ddf447894f5655c86d098be9be91262ab9b8cbac5dd4765dfde0bd472789614b` |
| Playwright | `requirements-worker-lock.txt` | `playwright==1.63.0` (hash-locked wheel) |
| Chromium, headless shell | Playwright 1.63.0's `browsers.json`, inside that wheel | revision `1243`, browser version `153.0.8010.12` (both) |
| Chromium files | `deploy/browser/browser-manifest.json` | **to be recorded** (steps 3 to 5) |

The lock-file hashes change whenever the locks are reviewed and updated; check them against the commit you build
(`sha256sum requirements-lock.txt requirements-worker-lock.txt`).

### The proxy image: nginx 1.30 stable (replaces 1.28)

**Why.** The first resolve run (workflow run 53188359218, 2027-01-01, at `0f1f73f`) resolved `nginx:1.28-alpine` to
`sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236`. That digest was **not** committed: the
1.28 line has ended. Docker's official nginx tags (docker-library/repo-info, master @ `46dbc78d`) no longer
include 1.28; the current ones are `1.30-alpine` / `stable-alpine` and `1.31-alpine` (mainline). 1.28.3
(2026-03-24) is the last 1.28 release, and nginx's change log lists 34 security fixes in 1.30.1 to 1.30.9 that it
does not have. The tag is set once, as `NGINX_BASE` in `deploy/scripts/build-images.sh`: `pin-bases` resolves it
and `verify` runs `nginx -t` in exactly that pinned image. The compose file carries the same tag.

**What to expect in step 2.** `nginx:1.30-alpine` is nginx 1.30.9 on Alpine 3.24.4 (uid/gid 101 `nginx`, busybox
`wget` for the health check, `curl`), according to Docker's published metadata (repo-info @ `46dbc78d`), which
lists the tag's index digest as `sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce`. Use
that as the reference when checking the resolved digest (handoff step 1). If upstream has published a newer 1.30.x
or rebuilt the image since, the digest differs: check it against repo-info **as of that day**, and the version must
still be 1.30.x.

**Compatibility, checked without Docker** (the workspace cannot pull the image; evidence kept with the build
record):

* nginx **1.30.9** and, for comparison, **1.28.3**, built from the official sources (github.com/nginx/nginx, tags
  `release-1.30.9` @ `21dca23b` and `release-1.28.3` @ `9b958b00`), with the build options of nginx.org's Alpine
  packages.
* `nginx -t` on the **unmodified** `deploy/nginx/nginx.conf` and `webcheck_proxy.conf`, mounted at the container's
  paths (`/etc/nginx/...`, `web` resolving as in `verify`): **syntax ok** on both versions, with no warnings. The
  socket step then needs IPv6, which this workspace's kernel lacks (`socket() [::]:8080 failed (97)`, identical on
  both versions). With only the three `listen [::]:...` lines removed, the test is **successful** on both.
* `selftest/production_check/proxy_check.py` (unmodified) against the production gunicorn configuration:
  **16/16 on both versions, same outcomes**: 308 redirect, loopback health location, no handshake for unknown
  names, TLS 1.0/1.1 refused and 1.2/1.3 accepted, one HSTS header, no version in `Server`, monitoring endpoints
  hidden, `POST /login` limited with 429, no tokens or query strings in the access log, `X-Forwarded-For` replaced.
  HTTP/2 negotiated.
* **Not covered here:** the image's own build (Alpine's OpenSSL and musl instead of this machine's OpenSSL 3.0.13
  and glibc), and IPv6 listeners. `verify` (step 7) runs `nginx -t` in the pinned image, and the staging test
  (step 8) covers the rest.

**Changes from 1.28 to 1.30 that touch this configuration** (nginx's change log, 1.29.0 to 1.30.9):

| Change | Effect here |
|---|---|
| upstream `keepalive` on by default; `proxy_http_version` 1.1 by default; `Connection` no longer sent by default | None: `keepalive 16`, `proxy_http_version 1.1` and `proxy_set_header Connection ""` are set explicitly |
| `Host`, `:authority` and the request line's host and port validated as RFC 3986 says | Stricter: a malformed `Host` now gets 400 from nginx instead of reaching the app |
| a single LF as a line terminator in a chunked body is an error | Stricter parsing (less room for request smuggling); standard clients are not affected |
| TLS 1.3 certificate compression off by default | None (not configured) |
| some SSL errors logged at `info` instead of `crit` (invalid alert, record layer failure, SSL alert number N, `ech_required`) | Fewer lines at `error_log ... warn`; no alert relies on them |
| QUIC: transport parameters ignored on TLS connections, limits on stateless reset packets | None (no HTTP/3 listener) |

**Security fixes after 1.28.3 that apply to this configuration** (a subset of the 34): the regex `map` with a
capture used in the access-log format (CVE-2026-42533: exactly the `$webcheck_log_uri` map); string expressions in
request logging (CVE-2026-93479); HTTP/2 (CVE-2026-123007 flow control, CVE-2026-123633); TLS 1.3 keepalive
(CVE-2026-141128); an endless loop reading a request body over TLS (CVE-2026-118899); the rewrite module, which
`return` belongs to (CVE-2026-42945, CVE-2026-9256). The other 26 concern modules, directives or settings this
configuration does not use: mail, stream, mp4, SSI, HTTP/3, FastCGI/SCGI/uwsgi, `slice` and background cache
updates, `charset_map` (`charset utf-8;` converts nothing), `alias`/`try_files`, `root` with variables,
`ssl_ocsp`, `resolver`, `ssl_early_data`, session-ticket key rotation (tickets are off), `ignore_invalid_headers
off`, `proxy_set_body`, and subrequests. The full list is in the evidence.

**Image contents:** the `alpine` variant (the one pinned, as before) also ships dynamic modules (njs, acme, xslt,
geoip, image-filter) and `curl`. This configuration loads no module (`load_module` is not used). `alpine-slim`
would leave them out and still has busybox `wget`; that would be a separate, reviewed change (decision, not made
here).

**Re-checking a later nginx without Docker** (for example before moving to 1.32): build the release from the
official tag with the package's options, run `nginx -t` on the configuration as above, and run
`selftest/production_check/proxy_check.py` with that binary first on `PATH`. Then change `NGINX_BASE` and the
compose tag together (a test checks that they agree), and repeat step 2.

## GitHub Actions as the external build environment (recommended for host A)

`.github/workflows/image-build.yml` runs this procedure, unchanged, on a standard GitHub-hosted runner
(`ubuntu-24.04`, x86_64). The runner reaches Docker Hub, PyPI and Playwright's download hosts directly: nothing
goes through the Claude workspace or its proxy, nothing is mirrored, and the official images are pulled by their
pinned digests exactly as on any other host. Every step calls `deploy/scripts/build-images.sh`, so every check
below applies there too.

### Evaluation against the requirements

| Requirement | On a GitHub-hosted runner |
|---|---|
| Direct access to Docker Hub, PyPI, Playwright's hosts | Yes (Docker Hub's anonymous pull limit, 100 per 6 hours per address, applies; an optional read-only Docker Hub token, `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` repository secrets, raises it) |
| Docker 24+ with buildx, git, sha256sum, openssl, python3 3.9+ | Yes (checked by `preflight` on every run) |
| Official base images by pinned digest only | Yes: `record` and `build` refuse placeholders; `pin-bases --check` confirms on the runner that every committed digest is what Docker Hub serves |
| Hash-checked Python wheels, locked Playwright, manifest verification | Yes: the same Dockerfiles and locks; `build` refuses without the committed manifest |
| Clean, labelled revision; no cache | Yes: a fresh checkout at the exact commit; `--no-cache --pull`; the clean-tree checks run |
| Both negative checks, `nginx -t`, users, labels, no pip | Yes: `verify` in full |
| Build evidence | Yes: host facts (runner image and version, run link), every log, `BUILD-RECORD.md`, SHA-256 of everything, kept as run artifacts |
| Provenance | Yes: GitHub artifact attestations (Sigstore, public transparency log) for the image archives, the build record and the recorded manifest |
| No credentials exposed, no public push, no paid infrastructure | Yes: see "Security design" below. Standard GitHub-hosted runners are free for public repositories; the image archives (about a gigabyte) are kept only 3 days so that artifact storage stays small (check the account's billing settings: GitHub's limits on artifact storage are documented for private repositories) |
| **Two independent hosts (step 4)** | **No, not on its own.** See "Independence" |

### Independence: a GitHub-hosted runner is ONE of the two hosts

Step 4 requires two recordings from hosts that do not share a failure: different operators or at least different
networks. Two GitHub-hosted runners share the provider, the runner image, the network path out of the provider's
data centres and the people who can change them; a compromise of any of these would affect both recordings in the
same way, so they would agree and prove nothing. **The requirement is therefore unchanged: host A may be a
GitHub-hosted runner (the `record` stage), but host B must be an ordinary host that is not a GitHub-hosted runner**,
run by a different person or on a different network (for example an organisation build server or a developer
workstation), following step 4 by hand. The comparison runs on host B, with the checked-out code.

### Security design of the workflow

* **When it runs:** never on pull requests or ordinary pushes; only by hand (`workflow_dispatch`, available once the
  file is on the default branch) or by pushing a branch named `image-build/<stage>/<anything>` at the commit to
  build (needs write access; a deliberate act). Stages: `resolve`, `record`, `build`.
* **Rights:** top-level `permissions: {}`; the build jobs may only read the repository; **only the `attest` job may
  sign** (`id-token`, `attestations`), it checks the artifacts' SHA-256 against what the build job recorded, and it
  runs no code but GitHub's own attestation action. No job may write contents or packages.
* **Scanner isolation:** trivy is pinned (0.77.0) and checksum-checked, and runs in a job with **no rights and no
  secrets**, after the attestations, **inside containers** built `FROM scratch` (only the checked binary and CA
  certificates), as `nobody`, with a read-only root, no capabilities, `no-new-privileges` and no Docker socket. One
  container fetches the vulnerability database into a Docker volume (network, no host folder); the scanning
  containers have **no network**, the archives read-only and **no writable host folder**: reports come back on
  standard output and the host writes them as ordinary files (a writable folder would let a malicious scanner plant
  a link that the host's upload would follow, review WB-13). The reports and the scanner's own log are printed with
  workflow commands neutralised, and a missing SBOM fails the job. The checker compares every `docker` command of
  the scan job with an exact list of allowed options and volumes (review WB-21). Its release process was compromised in March 2026 (CVE-2026-33634, malicious v0.69.4
  and Docker Hub images), and a checksum only proves the download is the published file; a GitHub-hosted runner
  gives passwordless `sudo` and holds the job's runtime token, so a job's `permissions: {}` alone would not contain a
  malicious scanner (review WB-03). The build job sets `WEBCHECK_NO_TRIVY=1`, so `verify` never runs a trivy found on
  its `PATH` there.
* **Secrets:** only the optional Docker Hub token (build stages) and the registry credentials (publish, in a
  protected environment). Anyone with write access can push an `image-build/...` branch with an edited workflow,
  so the Docker Hub token must be one whose exposure is harmless: **read-only, public repositories only**. The
  repository is public, so every log and artifact is public: none holds a secret.
* **No injection:** no expression is expanded inside a shell script; inputs reach scripts through environment
  variables. Actions are pinned to full commit SHAs (checkout, upload-artifact, download-artifact,
  attest-build-provenance only). Checkout does not keep the token.
* **Publishing:** never automatic, never to Docker Hub (refused by name); see "Publishing" below.
* These rules are checked on every push by `deploy/scripts/check-workflows.py` (run by
  `deploy/scripts/check-deploy-configs.sh`, CI job `deploy-configs`, with actionlint), and each rule has a test that
  breaks it (`tests/test_image_build_workflow.py`). **The checker guards against accidental weakening; it is not a
  security boundary**: anyone with write access can write a script no static check recognises. What binds a result
  to the reviewed workflow is the attestation check against the reviewed commit (handoff steps 2 and 6).

### The procedure with GitHub Actions (handoff)

The commands assume the commit to build is `$REV` on `feature/production-readiness` (PR #11 keeps it a draft;
nothing is merged). Starting a stage requires write access and, for the organisation, approval to run the build
(see "What needs approval").

1. **Resolve the base digests (host A = GitHub).**
   `git push origin "$REV:refs/heads/image-build/resolve/$(date +%Y%m%d)"`. Download the run's `resolve-<run id>`
   artifact (`gh run download <run id>`): `pin-bases.txt`, `pin-bases.patch`, `host-facts.txt`. Check on Docker Hub
   that each digest is the official image's, apply the patch on the branch, commit ("Pin base image digests") and
   push. Delete the `image-build/...` branch afterwards.
   **Gate: host B's phase 1 before step 2.** Host B runs `deploy/scripts/host-b.sh digests --commit "$PINNED"`
   (`docs/HOST_B.md`), where `$PINNED` is a commit that holds the reviewed digests and `host-b.sh` (the branch head
   given to host B). Its evidence must pass `host-b.sh verify-evidence --phase digests --sums-sha256 <hash>`, with
   the hash host B's operator posted on pull request #11 (the expected digests read from `$PINNED` with git; four
   exact `MATCH` lines, Prometheus included; every step `exit=0`) **before** the record stage starts, and the
   record stage runs at that same commit. This gate is procedural, not enforced by a workflow: the result is
   recorded on pull request #11 before the record branch is pushed.
2. **Recording build (host A = GitHub).** `git push origin "$PINNED:refs/heads/image-build/record/$(date +%Y%m%d)"`,
   where `$PINNED` is the digest commit. The job runs `pin-bases --check` (the runner must resolve the same digests)
   and `record`. Download `record-<run id>`, then verify its provenance:
   `gh attestation verify manifest.json --repo malik-almarshdi/WebCheck --signer-workflow malik-almarshdi/WebCheck/.github/workflows/image-build.yml --source-digest "$PINNED" --signer-digest "$PINNED" --source-ref "refs/heads/image-build/record/<date>" --deny-self-hosted-runners`.
   The digest options tie the signature to that commit and to the workflow file **as it is in that commit**: anyone
   with write access could run an edited workflow on another `image-build/...` branch, and a check of the workflow
   path alone would accept what it signed (review WB-02). So also confirm that nothing else changed since the
   reviewed commit: `git diff --stat <reviewed commit> "$PINNED"` must list **only** the three base-digest files
   (`deploy/Dockerfile`, `deploy/Dockerfile.worker`, `deploy/docker-compose.prod.yml`); everything the jobs run
   (the workflow, `deploy/scripts/`, `webcheck/browser/`, the Dockerfiles, the locks) is then the reviewed version
   (review WB-16).
3. **Independent recording (host B = an ordinary host, not GitHub; step by step in `docs/HOST_B.md`, run with
   `deploy/scripts/host-b.sh`: phase 1 `digests` before the record stage, phase 2 `record` after it).** On host B, at `$PINNED`:
   `deploy/scripts/build-images.sh preflight`, `pin-bases --check`, `record /tmp/record-B`, then
   `deploy/scripts/build-images.sh compare <GitHub's manifest.json> /tmp/record-B/manifest.json`. Identical, with
   equal content SHA-256, or stop.
4. **Adopt (step 5).** `deploy/scripts/build-images.sh adopt <the manifest>`, commit ("Reviewed browser manifest"),
   push to the branch.
5. **Production build and verification (GitHub).** `git push origin "$MANIFEST_COMMIT:refs/heads/image-build/build/$(date +%Y%m%d)"`.
   Jobs: `build` (`pin-bases --check`, `build`, `verify` with both negative checks, `record-evidence`, image archives),
   `attest` (provenance for both archives and `BUILD-RECORD.md`), `scan` (trivy report and CycloneDX SBOMs).
   Download `build-<run id>` (evidence, 90 days), `images-<run id>` (archives, **3 days**) and `scan-<run id>`.
6. **Verify what you downloaded**, with the same options as in step 2 and `"$MANIFEST_COMMIT"` as the digest:
   `gh attestation verify webcheck-worker.tar --repo malik-almarshdi/WebCheck --signer-workflow malik-almarshdi/WebCheck/.github/workflows/image-build.yml --source-digest "$MANIFEST_COMMIT" --signer-digest "$MANIFEST_COMMIT" --source-ref "refs/heads/image-build/build/<date>" --deny-self-hosted-runners`,
   and the same for `webcheck-web.tar`, `BUILD-RECORD.md` and `SHA256SUMS`; then `sha256sum -c SHA256SUMS`, which,
   with `SHA256SUMS` itself attested, covers every evidence file (`verify.log` with both negative checks,
   `build.log`, `host-facts.txt` with the run link, the image ids; review WB-17). `git diff --stat <reviewed commit>
   "$MANIFEST_COMMIT"` must list only the base-digest files and `deploy/browser/browser-manifest.json`. **Only the
   attestations prove where a file came from**; an unattested file proves nothing. The scan reports are not
   attested (they come from the isolated, untrusted scanner). The attested archive is what carries the proof. After
   `docker load -i webcheck-worker.tar`, the image id equals `webcheck-worker.image-id` when your Docker engine uses
   the same image store as the runner (classic or containerd); with the other store the id is written differently,
   so rely on the archive's attestation.
7. **Steps 8 to 10 as below** (staging, independent review, evidence commit). The build record gets: the runs' links
   (in `host-facts.txt`), host B's `host.txt` and the `compare` output, the attestation verification output, and the
   scan report.

### Publishing to an organisation-approved registry

Nothing is published by the stages above. Two ways, both only to a **private registry the organisation has approved**
(never Docker Hub or another public registry):

* **Recommended, no registry credentials in GitHub:** on an organisation machine, after step 6 (the archives'
  SHA-256 and attestations verified): `docker load -i webcheck-web.tar`,
  `docker tag webcheck-web:<version> <registry>/webcheck-web:<version>-<rev>`, `docker push ...`, and the same for
  the worker. Record the digest that `docker push` prints for each image in the build record, and deploy by that
  digest (`<registry>/webcheck-worker@sha256:...`, as `deploy/k8s` and the compose file expect).
* **From GitHub Actions (optional, later):** this needs the workflow **and the commit to publish on the default
  branch** (`workflow_dispatch` runs only from there, and the environment should allow deployments from it only),
  so it is for builds after PR #11 and the manifest commit have been merged; until then, use the way above. An
  administrator creates the environment **`image-registry`** with required reviewers and deployments allowed from the
  default branch only, the variables `IMAGE_REGISTRY` (for example `registry.example.org/webcheck`) and
  `IMAGE_REGISTRY_APPROVED` (set to the same value, as the record of the approval), and the secrets
  `REGISTRY_USERNAME` / `REGISTRY_PASSWORD` (a push-only robot account for these two repositories). Then: *Run
  workflow*, stage `build`, `publish` ticked. The `publish` job starts only after the build, verification and
  attestations succeeded and a reviewer approved it; it checks the archives' hashes and image ids again, refuses
  Docker Hub, names Docker would read as Docker Hub namespaces, malformed names and a registry that differs from the
  approved one, pushes, and records the pushed digests (`publish-<run id>`). **Approve within 3 days**: the image
  archives expire then (run the build again otherwise). The registry must be private: the check cannot see a
  registry's visibility.

### What needs approval or action outside this repository

| Item | Who |
|---|---|
| Running the build on GitHub-hosted runners (pushing `image-build/...` branches) | the repository owner / organisation |
| Optional read-only Docker Hub token (only if the anonymous pull limit is hit) | the organisation (a Docker Hub account it controls) |
| Host B (an ordinary, non-GitHub build host) and its operator | the lead engineer's own computer, on its own network (decided 2027-01-02; `docs/HOST_B.md`) |
| The reviewer of steps 2, 4 and 9 | the organisation |
| The private registry, and (optionally) the `image-registry` environment with its reviewers and credentials | the organisation (a deployment decision, with D-2) |
| Billing: standard runners are free for public repositories; artifact storage uses the account's allowance (spending limit stays at its default unless changed) | the repository owner |

## Step 1: preflight (host A)

```sh
deploy/scripts/build-images.sh preflight
```

This checks the tools and that the tree is clean. It prints the revision, the version and the Playwright version
pinned in `requirements-worker-lock.txt`.

## Step 2: pin the base images (host A)

```sh
deploy/scripts/build-images.sh pin-bases            # show the current digests
deploy/scripts/build-images.sh pin-bases --write    # replace the all-zero placeholders
git diff deploy/                                    # review
git commit -am "Pin base image digests" && git push
```

* `pin-bases` resolves the digest of each base image: `python:3.12-slim-bookworm`, `nginx:1.30-alpine`,
  `prom/prometheus:v3.5.0`, and `postgres:16` (that one is already pinned to the digest CI uses).
* `--write` replaces **only the all-zero placeholders**, in `deploy/Dockerfile`, `deploy/Dockerfile.worker` and
  `deploy/docker-compose.prod.yml`. A digest that is already pinned but differs upstream is reported, never
  replaced. Review that upstream change separately.
* Before committing, check on Docker Hub that each image is the official one: `library/python`, `library/nginx`,
  `prom/prometheus`. Keep the `pin-bases` output for the evidence (step 10).

The recording build and the production build both refuse to run while a placeholder remains.

## Step 3: recording build on host A

```sh
deploy/scripts/build-images.sh record /tmp/record-A
```

* It builds the worker with `--no-cache --pull --build-arg RECORD_BROWSER_MANIFEST=1`. Playwright 1.63.0
  (hash-locked) downloads Chromium, and the image records the SHA-256 of every file of the full browser, the
  headless shell and Playwright's Node driver in `/etc/webcheck/browser-manifest.json`.
* That manifest is written to `/tmp/record-A/manifest.json`.
* It then checks the manifest against what the locked Playwright expects (`browser-manifest check-expected`):
  * the Playwright version equals the one in `requirements-worker-lock.txt`;
  * the Chromium and headless-shell revisions and browser versions equal those in Playwright's own
    `browsers.json`, which sits inside the hash-checked wheel;
  * each executable's recorded SHA-256 is that of its file.

  The result goes to `/tmp/record-A/summary.txt`. The step stops if anything differs.

The recording image carries `/etc/webcheck/UNPINNED-BROWSER` and **must not be deployed**.

If `deploy/browser/browser-manifest.json` already exists (a re-pin after a Playwright upgrade), `git rm` it in a
commit first. Otherwise the build verifies against the old manifest instead of recording a new one.

## Step 4: an independent second recording on host B, and the comparison

On host B, check out **the same commit** (with the pinned bases from step 2), then:

```sh
deploy/scripts/build-images.sh preflight
deploy/scripts/build-images.sh pin-bases --check        # every pinned digest must equal what host B resolves
deploy/scripts/build-images.sh record /tmp/record-B
```

`pin-bases --check` resolves each base image on host B, independently of host A, and stops on any difference
(`MISMATCH`), including the postgres digest pinned in `.github/workflows/ci.yml`, and on any use of an image tag
without a digest outside comments (`UNPINNED`). Do it soon after step 2: tags such as `python:3.12-slim-bookworm` are rebuilt upstream from time to
time, and a new upstream digest is a reason to stop and find out, not to carry on.

Copy `/tmp/record-B/manifest.json` to host A (or the other way round). Then, on either host:

```sh
deploy/scripts/build-images.sh compare /tmp/record-A/manifest.json /tmp/record-B/manifest.json
```

The comparison runs **on the host, with the checked-out code** (`webcheck/browser/pin.py`), not inside one of
the images being compared: a tampered build host controls its own image, so its image's opinion is worth nothing
here. Run it on the host that did **not** produce the recording you trust less, or on both. It prints each
recording's content SHA-256 (the files themselves differ by their dates) and checks, file by
file:
* the Playwright version and driver;
* every Chromium and headless-shell file: hash, size, executable bit, links;
* the revisions and the build directories;
* the machine type;
* and, as a final catch, that nothing else in the two manifests differs.

It ignores only when and where each recording was made. Any difference fails the step. Then stop and find out why
before going further. Each summary also prints a **content SHA-256**: the two must be equal.

**What this proves, and what it does not.** Two builds on different hosts, from clean caches, downloaded the same
bytes from Playwright's download host. A tampered build host, a manipulated network path, or a corrupted
download on one side would show up as a difference.

Playwright does not publish hashes of its browser archives, so a compromise of the download host itself would
affect both builds the same way. What limits that risk:
* the Chromium revision is the one fixed by the hash-checked Playwright wheel;
* the manifest pins every later build and every worker (trust on first use, corroborated by two independent
  downloads).

That residual risk is accepted in `docs/SECURITY.md`.

## Step 5: adopt the manifest (host A)

```sh
deploy/scripts/build-images.sh adopt /tmp/record-A/manifest.json
```

This writes `deploy/browser/browser-manifest.json` (mode 0644). **Commit it locally, but do not push yet**:

```sh
git add deploy/browser/browser-manifest.json && git commit -m "Reviewed browser manifest (to be reviewed, step 9)"
```

`build` refuses an uncommitted manifest, so that the images carry the revision label of a commit that contains it.
The reviewer checks it before anything is pushed (step 9).

## Step 6: the production build

```sh
deploy/scripts/build-images.sh build
```

This builds `webcheck-web:<version>` and `webcheck-worker:<version>` with `--no-cache --pull`. The worker build
copies the adopted manifest into the image and **fails unless the downloaded browser matches it**, in the build
stage and again in the final stage.

## Step 7: verify the images

```sh
deploy/scripts/build-images.sh verify
```

**Both images:**
* they run as the unprivileged users: web 10001, worker 10002;
* they carry the revision label of the commit;
* their base is pinned by a real digest, not the placeholder;
* `pip` is absent (it must fail with "No module named pip");
* the application packages import on a read-only root with no network.

**Worker:**
* the manifest inside the image is byte-identical to `deploy/browser/browser-manifest.json`;
* `browser-manifest verify` passes in the final image;
* `check-expected` passes;
* there is no `UNPINNED-BROWSER` marker;
* `unshare` and `setpriv` are present (the sandbox needs them);
* `WEBCHECK_BROWSER_MANIFEST` points at the manifest, so workers refuse browser runs if anything on disk changes.

**Negative checks**, each of which must fail **for the stated reason** (a failure for any other reason fails
the step):
* `browser-manifest verify` against a copy of the manifest with one executable hash changed must report "does NOT
  match";
* building the worker from a copy of the commit with that tampered manifest must stop with "does NOT match".

**Proxy:** `nginx -t` on `deploy/nginx/nginx.conf` in the pinned `nginx:1.30-alpine` image (`NGINX_BASE`; a
leftover pin of another tag is not used: `verify` stops if the compose file pins no `nginx:1.30-alpine` digest).

**Vulnerability scan:** if `trivy` is installed, both images are scanned for fixable HIGH/CRITICAL
vulnerabilities. Review any that it reports before release.

## Step 8: staging smoke test (on the staging host, not in this procedure's scripts)

This needs a staging host on the chosen platform (decision D-2). Follow `docs/INSTALL.md` with the built images:
1. `deploy/scripts/make-secrets.sh`, a TLS certificate for the staging name, and vault keys;
2. `docker compose -f deploy/docker-compose.prod.yml up -d`;
3. `docker compose ... exec web python -m webcheck verify-db`;
4. sign in and scan a website you own;
5. a browser worker (`deploy/docker-compose.browser.yml`, with userns-remap or rootless Docker, AppArmor
   profile loaded) running one authorised browser scan of a website whose owner authorised it;
6. the restore drill (`deploy/scripts/drill.sh`) against the staging database server.

Record what you ran and the results in the build record (step 10).

## Step 9: independent review

A second person, who did not run the builds, checks:
* the base-image digest commit from step 2 (official images, expected tags);
* both recordings' `summary.txt` and `host.txt`, and the `compare` output (identical, equal content SHA-256);
* the adopted `deploy/browser/browser-manifest.json`: the Playwright version equals the lock, the Chromium revision
  and version are what Playwright 1.63.0 expects, and the entry count and size are plausible (for comparison, a
  development install of the same Playwright, laid out slightly differently from an image build, has 322 and 290
  entries, 410 MB and 296 MB);
* the `verify` output, including both negative checks (and that the revision label is the manifest commit);
* the trivy output, if run.

## Step 10: commit the evidence

```sh
deploy/scripts/build-images.sh record-evidence deploy/browser/BUILD-RECORD.md
```

Add to `deploy/browser/BUILD-RECORD.md`:
* both recordings' `host.txt`;
* the `compare` output;
* the `verify` output;
* the staging results (step 8);
* the reviewer's name.

Then commit `deploy/browser/BUILD-RECORD.md` on top of the manifest commit from step 5, and push both in a PR that
the reviewer approves. (`.dockerignore` keeps `BUILD-RECORD.md` out of the build context, so the record commit changes
nothing that is in the images, which stay exactly the labelled manifest commit.)

## Summary: every verification command, in order

| Step | Host | Command | Must show |
|---|---|---|---|
| 1 | A | `deploy/scripts/build-images.sh preflight` | `OK: preflight` |
| 2 | A | `deploy/scripts/build-images.sh pin-bases --write`, review, commit | `OK: base digests written`, no zeros left |
| 3 | A | `deploy/scripts/build-images.sh record /tmp/record-A` | `summary.txt` starts with `OK: the manifest records the Playwright pinned` |
| 4 | B | `deploy/scripts/build-images.sh pin-bases --check` | `OK: every pinned base digest equals the one this host resolves independently` |
| 4 | B | `deploy/scripts/build-images.sh record /tmp/record-B` | as step 3 |
| 4 | A or B | `deploy/scripts/build-images.sh compare /tmp/record-A/manifest.json /tmp/record-B/manifest.json` | identical; equal content SHA-256 |
| 5 | A | `deploy/scripts/build-images.sh adopt /tmp/record-A/manifest.json`, commit locally | manifest committed |
| 6 | A | `deploy/scripts/build-images.sh build` | both images built; the worker's manifest check passed |
| 7 | A | `deploy/scripts/build-images.sh verify` | `OK: image verification passed`, with both negative checks failing for the stated reason |
| 8 | staging | `docs/INSTALL.md` and the list in step 8 | each item passed |
| 10 | A | `deploy/scripts/build-images.sh record-evidence deploy/browser/BUILD-RECORD.md` | the record written |

## Required evidence

Commit all of this in `deploy/browser/BUILD-RECORD.md` (step 10), or attach it to the PR that adds it:

1. the `pin-bases --write` output (host A) and the `pin-bases --check` output (host B);
2. both hosts' `host.txt` (host name, Docker version, time, commit) and `summary.txt` (`check-expected`);
3. the `compare` output, with both content SHA-256 values;
4. the `build` and `verify` output, in full, including both negative checks;
5. the `trivy` output, if it was run, and how any finding was handled;
6. the staging results (step 8);
7. the reviewer's name, and the date of the review (step 9);
8. the commits: the digest commit (step 2), the manifest commit (step 5), which is the images' revision label, and
   the record commit (step 10);
9. where host A is a GitHub-hosted runner: the links of the `resolve`, `record` and `build` runs, their
   `host-facts.txt` (runner image and version), the `gh attestation verify` output for the recorded manifest and
   both image archives, and the `scan` report.

## When SEC-06 / FR-07 may be marked fixed

All of these must be true and visible in the repository:

1. no all-zero digest remains in `deploy/` (step 2);
2. `deploy/browser/browser-manifest.json` is committed and equals both independent recordings, which compare
   identical (step 4);
3. `check-expected` passed for it (steps 3 and 7);
4. the production worker image was built against it, and `verify` passed, **including both negative checks**
   (steps 6 and 7);
5. `deploy/browser/BUILD-RECORD.md` holds the evidence and names the reviewer (steps 9 and 10).

Only then change SEC-06 and FR-07 in `docs/SECURITY.md` to "Fixed" (with the commit of the build record) and
update `docs/PRODUCTION_READINESS.md`.

## Later builds

* **Same Playwright:** steps 1, 6 and 7. The committed manifest makes any change in the downloaded browser fail the
  build.
* **Upgrading Playwright:** a reviewed change of `requirements-worker-lock.txt`. Then `git rm` the old manifest and
  repeat steps 3 to 10.
* **New base digests** (security updates of the base images): step 2 for the changed image, then steps 6 and 7.
* **A new nginx line** (when the 1.30 stable line ends): see "The proxy image" above, then step 2 for nginx and
  steps 6 and 7.
