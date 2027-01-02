# Host B: the independent second host, on your own machine

The image build needs two hosts that do not share a failure (`docs/IMAGE_BUILD.md`, "Independence"). GitHub's
hosted runner is host A. Host B is an ordinary machine that is **not** a GitHub-hosted runner, reaching Docker Hub
over its own network. This guide runs host B on the lead engineer's own computer.

**Independence, as the procedure defines it:** "different operators or at least different networks". The same
person operates both hosts here, so this rests on the network and the provider being different:

* **Use** your own computer on your normal home or office connection.
* **Do not use** a GitHub Codespace, a cloud VM, or a VPN or proxy that exits in a cloud provider's data centre.
  Codespaces and GitHub's runners share Microsoft's infrastructure.

Host B has two jobs, at different times:

| Phase | When | What | Time and space |
|---|---|---|---|
| **1. Digests** | **Now**, before GitHub's record stage | Resolves the four pinned base images on your machine and compares each with the reviewed digest: Python, nginx, Prometheus (also checked against the Prometheus project's second registry, quay.io), PostgreSQL. It runs `build-images.sh preflight` and `pin-bases --check` | A few minutes. Nothing is pulled or built: it reads registry manifests only |
| **2. Recording** | After GitHub's record stage, with its attested `manifest.json` | Builds the worker image on your machine, records the browser manifest independently, and compares it with GitHub's. It must build **linux/amd64**, as GitHub does | 15 to 40 minutes natively; about 6 GB of disk; downloads Chromium. On Apple silicon or Windows on Arm, emulated: much slower |

Nothing is pushed, signed or deployed, and no password or token is needed: Docker Hub is read anonymously.

## 1. What your machine needs

| | Linux | macOS | Windows |
|---|---|---|---|
| Docker 24 or later, with buildx | Docker Engine, or Docker Desktop | Docker Desktop | Docker Desktop, with **WSL 2** integration turned on for your Ubuntu distribution |
| Where to run the commands | a terminal | Terminal | the **Ubuntu (WSL 2)** terminal, not PowerShell or Git Bash |
| bash 4.4+, git, Python 3.9+, `sha256sum` | usually present (`sudo apt install git python3 coreutils`) | `brew install bash coreutils git python` (macOS ships bash 3.2 and no `sha256sum`) | `sudo apt install git python3 coreutils` inside Ubuntu |

On Windows, clone into the Linux file system (`~/...` inside Ubuntu), **not** under `/mnt/c/...`: files there can
change their line endings and permissions, and the clean-tree check then stops.

Check before starting (nothing here changes anything):

```sh
docker version --format 'client {{.Client.Version}}, engine {{.Server.Version}}'   # 24 or later
docker buildx version
bash --version | head -1          # 4.4 or later (on macOS: /opt/homebrew/bin/bash --version)
git --version && python3 --version && sha256sum --version | head -1
env | grep -i _proxy              # should print nothing (or a proxy you trust, not in a cloud provider)
docker buildx imagetools inspect python:3.12-slim-bookworm --format '{{json .Manifest.Digest}}'   # reaches Docker Hub
```

## 2. Get exactly the reviewed commit

```sh
mkdir -p ~/webcheck-hostb && cd ~/webcheck-hostb
git clone https://github.com/malik-almarshdi/WebCheck.git
cd WebCheck
git checkout --detach <COMMIT>          # the full 40-character commit you were given
git rev-parse HEAD                      # must print exactly <COMMIT>
git status --porcelain                  # must print nothing
```

Before you run the script, read it: `less deploy/scripts/host-b.sh`. It is short, it runs only the documented
steps, and it writes every output to the evidence folder.

## 3. Phase 1: the digests (now)

```sh
bash deploy/scripts/host-b.sh digests --commit <COMMIT>
```

On macOS, run it with Homebrew's bash: `/opt/homebrew/bin/bash deploy/scripts/host-b.sh digests --commit <COMMIT>`
(`/usr/local/bin/bash` on Intel Macs).

It ends with `HOST B digests: PASS` or `FAIL`, and the path of the evidence folder, next to the clone:
`~/webcheck-hostb/host-b-digests-<time>`. What it checked:

1. **The host:** not a GitHub Actions runner; whether any proxy variables are set; the versions of Docker, buildx,
   git and Python (`host.txt`).
2. **The commit:** `HEAD` equals `<COMMIT>`, and the tree is clean (`commit.txt`).
3. **`build-images.sh preflight`** (`preflight.txt`).
4. **`build-images.sh pin-bases --check`**, the documented check. It resolves every base image on this host and
   stops on any difference, including the PostgreSQL digest pinned in CI (`pin-bases-check.txt`).
5. **Each of the four images, one by one:** the digest this host resolves, against the digest pinned at
   `<COMMIT>`, giving `MATCH` or `MISMATCH` (`digests.txt`), with each full manifest list (`inspect-*.txt`).
6. **Prometheus, a second way:** its per-platform images on Docker Hub against quay.io, the project's own
   registry (`prometheus.txt`). "IDENTICAL" corroborates the digest from a second source. "DIFFERENT" is reported,
   not hidden: the registries can hold separately pushed copies, and the Docker Hub check in 4 and 5 still decides.

**If anything says MISMATCH or FAIL: stop.** Do not rerun until the cause is known. An upstream image is
sometimes rebuilt under the same tag; that is a reason to find out, not to carry on. Send the folder anyway.

## 4. Sending the evidence back

The script's last lines give the folder and its **`SHA256SUMS hash`**. The hash is what makes the folder
tamper-evident. It travels apart from the folder, over a channel tied to your GitHub account:

1. **Post the hash on GitHub.** Signed in as yourself, add a comment to pull request #11:
   `host B digests <COMMIT>: SHA256SUMS <hash>`. Anyone who changes a file and recomputes the sums gets a
   different hash from the one you posted.
2. **Pack exactly that folder** (the name the script printed, not a wildcard, so no earlier run comes with it):
   ```sh
   cd ~/webcheck-hostb
   tar czf host-b-digests.tgz host-b-digests-<time>
   ```
3. **Attach `host-b-digests.tgz`** in the conversation. It holds no secrets: host facts (host name, operating
   system and tool versions), command outputs and public registry manifests.

The reviewer, in a clone that has `<COMMIT>`, runs
`bash deploy/scripts/host-b.sh verify-evidence <folder> --commit <COMMIT> --phase digests --sums-sha256 <posted hash>`.
It reads the four expected digests from the repository at `<COMMIT>` with git (not from the folder), and checks:

* that `SHA256SUMS` hashes to the value you posted, that every file matches it, and that no file (hidden ones
  included) was added or removed;
* the commit, and that this was not a GitHub runner;
* `result.txt` is exactly `phase: digests` / `HOST B digests: PASS`;
* `preflight` and `pin-bases --check` ended with `exit=0`, and `pin-bases --check` reported OK;
* `digests.txt` is exactly four lines, `MATCH <image> <the digest pinned at <COMMIT>>`, Prometheus included;
* the Prometheus corroboration line.

**The gate is procedural.** Nothing in GitHub blocks the record stage by itself: it starts only when the reviewer
has run this check, it printed `EVIDENCE OK`, and the result is recorded on pull request #11. Only the repository
owner can push the branch that starts it (`docs/IMAGE_BUILD.md`, "Gate").

## 5. Phase 2: the independent recording (later)

After GitHub's record stage, you will get its run id and, as its attested artifact, `manifest.json`.

1. **Verify the manifest's attestation** if `gh` is installed:
   `gh attestation verify manifest.json --repo malik-almarshdi/WebCheck --signer-workflow malik-almarshdi/WebCheck/.github/workflows/image-build.yml --source-digest <COMMIT> --signer-digest <COMMIT> --deny-self-hosted-runners`.
   The reviewer verifies it in any case.
2. **Record and compare:**
   ```sh
   cd ~/webcheck-hostb/WebCheck && git checkout --detach <COMMIT> && git status --porcelain
   docker version --format '{{.Server.Arch}}'    # amd64: go on. arm64 (Apple silicon): first
   #   export DOCKER_DEFAULT_PLATFORM=linux/amd64   (Docker Desktop emulates it; recorded as "emulated")
   bash deploy/scripts/host-b.sh record --commit <COMMIT> --github-manifest /path/to/manifest.json
   ```
   The script stops if Docker would build another platform: the recordings compare the machine type and
   Chromium's files, so an arm64 build can never match GitHub's.
   It runs `preflight` and `pin-bases --check` again, builds the worker image, records its browser manifest, and
   compares it with GitHub's on your machine, with the checked-out code. It must end with
   `HOST B record: PASS`, after the line "the two recordings are identical".
3. **Send the `host-b-record-<time>` folder back** the same way: post its hash on pull request #11, then attach
   it. The reviewer checks it with `--phase record`.

## What this does not do

* It does not make host B a second person: a different reviewer for step 9 (`docs/IMAGE_BUILD.md`) is a separate
  requirement.
* It does not prove that Docker Hub or Playwright's download host serve honest bytes to everyone. It shows that
  two independent hosts on different networks received the same ones.
