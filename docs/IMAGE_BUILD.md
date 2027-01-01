# Building and verifying the container images

This is the procedure for the first production build of WebCheck's images, and for every later one. It is
also the only way to close the open Medium finding **SEC-06 / FR-07**: the Chromium build that renders hostile
pages must be pinned to a manifest that was **recorded by a clean image build, corroborated by a second
independent build, and reviewed by a second person**.

> **Status: SEC-06 / FR-07 are OPEN (Medium, "partly fixed").** The procedure and its tooling are ready, and every
> step that does not need Docker has been tested. **The images have not been built.** They cannot be built in the
> Claude workspace where WebCheck is developed: **the workspace's outbound proxy rejects the Docker Hub hosts with
> HTTP 403, because of the workspace's network policy** (details below). The build must be done on two external
> build hosts with this procedure. Until it has been carried out and its evidence committed, SEC-06 / FR-07 stay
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
| `nginx:1.28-alpine` (proxy) | `deploy/docker-compose.prod.yml` | **to be pinned** (all-zero placeholder) |
| `prom/prometheus:v3.5.0` (monitoring) | `deploy/docker-compose.prod.yml` | **to be pinned** (all-zero placeholder) |
| Python dependencies, web | `requirements-lock.txt` (hashes for every wheel) | file SHA-256 `6b26c00bdea73885d9daee9aa6dc6ef9a0dcda8c20dfbdd8408b240b7fa35eeb` |
| Python dependencies, worker | `requirements-worker-lock.txt` | file SHA-256 `ddf447894f5655c86d098be9be91262ab9b8cbac5dd4765dfde0bd472789614b` |
| Playwright | `requirements-worker-lock.txt` | `playwright==1.63.0` (hash-locked wheel) |
| Chromium, headless shell | Playwright 1.63.0's `browsers.json`, inside that wheel | revision `1243`, browser version `153.0.8010.12` (both) |
| Chromium files | `deploy/browser/browser-manifest.json` | **to be recorded** (steps 3 to 5) |

The lock-file hashes change whenever the locks are reviewed and updated; check them against the commit you build
(`sha256sum requirements-lock.txt requirements-worker-lock.txt`).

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

* `pin-bases` resolves the digest of each base image: `python:3.12-slim-bookworm`, `nginx:1.28-alpine`,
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

**Proxy:** `nginx -t` on `deploy/nginx/nginx.conf` in the pinned `nginx:1.28-alpine` image.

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
   the record commit (step 10).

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
