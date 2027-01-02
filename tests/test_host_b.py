"""deploy/scripts/host-b.sh: host B checks all four pinned base digests itself (Prometheus included), refuses to be
a GitHub runner or the wrong commit, and its evidence is checked by `verify-evidence`. Driven with a stub docker
in a fresh clone; the real run happens on the operator's machine (docs/HOST_B.md)."""
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASES = ["python:3.12-slim-bookworm", "nginx:1.30-alpine", "prom/prometheus:v3.5.0", "postgres:16"]

DOCKER = r'''#!/usr/bin/env python3
"""Stub docker: digests from STUB_<n> (else the pinned ones in STUB_PINNED), per-platform lists from STUB_PLAT."""
import json, os, sys
a = sys.argv[1:]
pinned = json.loads(os.environ["STUB_PINNED"])
over = json.loads(os.environ.get("STUB_OVERRIDE", "{}"))
if a[:1] == ["version"]:
    print("docker: client 27.0.0-stub, server 27.0.0-stub, linux/amd64"); sys.exit(0)
if a[:2] == ["context", "show"]:
    print("default"); sys.exit(0)
if a[:2] == ["buildx", "version"]:
    print("github.com/docker/buildx v0.20.0-stub"); sys.exit(0)
if a[:3] == ["buildx", "imagetools", "inspect"]:
    ref = a[3]
    if "--format" in a:
        d = over.get(ref, pinned.get(ref))
        if d is None:
            print("not found", file=sys.stderr); sys.exit(1)
        print(json.dumps(d)); sys.exit(0)
    plat = os.environ.get("STUB_QUAY_PLAT") if ref.startswith("quay.io/") else None
    p = plat or "sha256:" + "5" * 64
    print(f"Name:      {ref}\nMediaType: application/vnd.oci.image.index.v1+json\nDigest:    x\n\nManifests:\n"
          f"  Name:      {ref}@{p}\n  MediaType: application/vnd.oci.image.manifest.v1+json\n  Platform:  linux/amd64\n")
    sys.exit(0)
print("unexpected docker call: " + " ".join(a), file=sys.stderr); sys.exit(9)
'''


def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


def _pinned(repo):
    text = "".join((repo / f).read_text() for f in ("deploy/Dockerfile", "deploy/Dockerfile.worker", "deploy/docker-compose.prod.yml"))
    out = {}
    for ref in BASES:
        m = sorted(set(re.findall(re.escape(ref) + r"@(sha256:[0-9a-f]{64})", text)))
        assert len(m) == 1, (ref, m)
        out[ref] = m[0]
    return out


@pytest.fixture(scope="module")
def clone(tmp_path_factory):
    """A clean clone of this commit, plus the working tree's version of the scripts under test."""
    base = tmp_path_factory.mktemp("hostb")
    repo = base / "WebCheck"
    subprocess.run(["git", "clone", "-q", str(ROOT), str(repo)], check=True)
    for rel in ("deploy/scripts/host-b.sh", "deploy/scripts/build-images.sh"):
        shutil.copy2(ROOT / rel, repo / rel)
    _git(repo, "add", "-A")
    if _git(repo, "status", "--porcelain"):
        _git(repo, "commit", "-qm", "scripts under test")
    stub = base / "bin"
    stub.mkdir()
    (stub / "docker").write_text(DOCKER)
    (stub / "docker").chmod(0o755)
    return {"repo": repo, "commit": _git(repo, "rev-parse", "HEAD"), "bin": stub, "base": base, "pinned": _pinned(repo)}


def run(clone, *args, override=None, env_extra=None, out=None, quay=None):
    import json
    out = out or (clone["base"] / f"ev-{os.urandom(4).hex()}")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "RUNNER_"))}
    env.update({"PATH": f"{clone['bin']}:{env['PATH']}", "STUB_PINNED": json.dumps(clone["pinned"]),
                "STUB_OVERRIDE": json.dumps(override or {}), **(env_extra or {})})
    if quay:
        env["STUB_QUAY_PLAT"] = quay
    r = subprocess.run(["bash", "deploy/scripts/host-b.sh", *args, "--out", str(out)], cwd=clone["repo"], env=env,
                       capture_output=True, text=True, timeout=300)
    return r, out


def verify(clone, out, commit=None):
    return subprocess.run(["bash", str(ROOT / "deploy/scripts/host-b.sh"), "verify-evidence", str(out),
                           "--commit", commit or clone["commit"]], capture_output=True, text=True, timeout=60)


def test_all_four_digests_checked_and_the_evidence_accepted(clone):
    r, out = run(clone, "digests", "--commit", clone["commit"], quay="sha256:" + "5" * 64)
    assert r.returncode == 0, r.stdout + r.stderr
    lines = (out / "digests.txt").read_text().splitlines()
    assert [ln.split()[1] for ln in lines] == BASES and all(ln.startswith("MATCH ") for ln in lines)
    assert "prom/prometheus:v3.5.0 " + clone["pinned"]["prom/prometheus:v3.5.0"] in lines[2]
    assert "OK: every pinned base digest equals the one this host resolves independently" in (out / "pin-bases-check.txt").read_text()
    assert "IDENTICAL per-platform images on Docker Hub and quay.io" in (out / "prometheus.txt").read_text()
    for f in ("host.txt", "commit.txt", "preflight.txt", "result.txt", "host-b.log", "SHA256SUMS",
              "inspect-prom_prometheus_v3.5.0.txt", "inspect-quay.io_prometheus_prometheus_v3.5.0.txt"):
        assert (out / f).is_file(), f
    v = verify(clone, out)
    assert v.returncode == 0 and "EVIDENCE OK" in v.stdout, v.stdout


@pytest.mark.parametrize("ref", BASES)
def test_any_mismatch_fails_including_prometheus(clone, ref):
    r, out = run(clone, "digests", "--commit", clone["commit"], override={ref: "sha256:" + "e" * 64})
    assert r.returncode == 1
    assert f"MISMATCH {ref} pinned {clone['pinned'][ref]}, this host resolves sha256:{'e' * 64}" in (out / "digests.txt").read_text()
    assert "MISMATCH" in (out / "pin-bases-check.txt").read_text()                 # the documented check fails too
    assert "HOST B digests: FAIL" in (out / "result.txt").read_text()
    v = verify(clone, out)
    assert v.returncode == 1 and "EVIDENCE NOT ACCEPTED" in v.stdout


def test_a_different_quay_copy_is_reported_not_hidden(clone):
    r, out = run(clone, "digests", "--commit", clone["commit"], quay="sha256:" + "6" * 64)
    assert r.returncode == 0                                   # informational: the Docker Hub check stands
    assert "DIFFERENT per-platform digests on quay.io" in (out / "prometheus.txt").read_text()


def test_a_github_runner_is_refused(clone):
    r, out = run(clone, "digests", "--commit", clone["commit"], env_extra={"GITHUB_ACTIONS": "true"})
    assert r.returncode == 1 and "must be an ordinary host" in r.stdout
    assert not (out / "digests.txt").exists()
    assert verify(clone, out).returncode == 1


def test_the_wrong_commit_is_refused(clone):
    r, out = run(clone, "digests", "--commit", "f" * 40)
    assert r.returncode == 1 and "not " + "f" * 40 in r.stdout
    assert not (out / "digests.txt").exists()


def test_tampered_or_incomplete_evidence_is_not_accepted(clone):
    r, out = run(clone, "digests", "--commit", clone["commit"])
    assert r.returncode == 0
    d = out / "digests.txt"
    d.write_text(d.read_text().replace("MATCH", "MATCH", 1) + "")      # unchanged: still accepted
    assert verify(clone, out).returncode == 0
    d.write_text(d.read_text() + "MATCH    extra:image sha256:" + "1" * 64 + "\n")
    v = verify(clone, out)
    assert v.returncode == 1 and "does not match SHA256SUMS" in v.stdout
    assert verify(clone, out, commit="a" * 40).returncode == 1        # evidence for another commit


def test_output_inside_the_clone_is_refused(clone):
    r, _ = run(clone, "digests", "--commit", clone["commit"], out=clone["repo"] / "evidence")
    assert r.returncode == 2 and "outside the clone" in r.stderr


def test_arguments(clone):
    env = {**os.environ}
    bad = subprocess.run(["bash", "deploy/scripts/host-b.sh", "digests"], cwd=clone["repo"], capture_output=True, text=True, env=env)
    assert bad.returncode == 2 and "--commit is required" in bad.stderr
    bad = subprocess.run(["bash", "deploy/scripts/host-b.sh", "record", "--commit", clone["commit"], "--out",
                          str(clone["base"] / "rec-missing")], cwd=clone["repo"], capture_output=True, text=True,
                         env={**env, "PATH": f"{clone['bin']}:{env['PATH']}", "STUB_PINNED": "{}"})
    assert bad.returncode == 1 and "--github-manifest FILE is required" in bad.stdout


def test_the_script_checks_exactly_the_bases_build_images_resolves():
    """host-b.sh derives its list from build-images.sh: four images, Prometheus among them (no second list to drift)."""
    text = (ROOT / "deploy/scripts/build-images.sh").read_text()
    line = next(ln for ln in text.splitlines() if ln.startswith("BASES="))
    nginx = re.search(r'^NGINX_BASE="(.*)"$', text, re.M).group(1)
    assert re.findall(r'"([^"]+)"', line.replace("$NGINX_BASE", nginx)) == BASES
    assert stat.S_IXUSR & (ROOT / "deploy/scripts/host-b.sh").stat().st_mode
