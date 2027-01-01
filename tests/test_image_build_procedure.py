"""The image build and verification procedure (docs/IMAGE_BUILD.md, deploy/scripts/build-images.sh).

Docker is not available where these tests run, so they check what can be checked without it: the order of the
steps and their refusals (placeholder digests, a missing manifest), that the base digests are written only into
placeholders, and that every negative check demands its specific reason.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "scripts" / "build-images.sh"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git")

STUB = """#!/bin/sh
case "$*" in
  "buildx version") echo "buildx v0.17.0" ;;
  "version --format"*) echo "Docker 27.0" ;;
  "buildx imagetools inspect python:3.12-slim-bookworm"*) echo '"sha256:%s"' ;;
  "buildx imagetools inspect nginx:1.30-alpine"*) echo '"sha256:%s"' ;;
  "buildx imagetools inspect prom/prometheus:v3.5.0"*) echo '"sha256:%s"' ;;
  "buildx imagetools inspect postgres:16"*) echo '"sha256:%s"' ;;
  *) echo "unexpected docker call: $*" >&2; exit 9 ;;
esac
""" % ("1" * 64, "2" * 64, "3" * 64, "4" * 64)


@pytest.fixture()
def tree(tmp_path):
    """A committed copy of the repository's deploy files and locks, and a stub docker on PATH."""
    t = tmp_path / "tree"
    for rel in ("deploy/Dockerfile", "deploy/Dockerfile.worker", "deploy/docker-compose.prod.yml",
                "deploy/scripts/build-images.sh", "requirements-worker-lock.txt", "version.py",
                ".github/workflows/ci.yml"):
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, t / rel)
    # These tests walk the procedure from its start, so the copy gets back the all-zero placeholders of the bases
    # that pin-bases fills (postgres:16 stays pinned, as before the procedure). This keeps them independent of
    # whether the repository's own digests are committed yet.
    for rel in ("deploy/Dockerfile", "deploy/Dockerfile.worker", "deploy/docker-compose.prod.yml"):
        f = t / rel
        f.write_text(re.sub(r"((?:python:3\.12-slim-bookworm|nginx:1\.30-alpine|prom/prometheus:v3\.5\.0)@sha256:)"
                            r"[0-9a-f]{64}", r"\g<1>" + "0" * 64, f.read_text()))
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "docker").write_text(STUB)
    (tmp_path / "bin" / "docker").chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "GIT_AUTHOR_NAME": "t",
           "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-qm", "base"]):
        subprocess.run(cmd, cwd=t, check=True, env=env)
    return t, env


def run(tree, *args):
    t, env = tree
    return subprocess.run(["bash", "deploy/scripts/build-images.sh", *args], cwd=t, env=env, capture_output=True,
                          text=True, timeout=60)


def test_recording_and_building_are_refused_while_placeholders_remain(tree):
    for step in (["record", "/tmp/never"], ["build"]):
        r = run(tree, "--dry-run", *step)
        assert r.returncode != 0 and "placeholder digests remain" in r.stderr, step


def test_pin_bases_writes_only_the_placeholders(tree):
    t, _ = tree
    pg_before = (t / "deploy/docker-compose.prod.yml").read_text().count("postgres:16@sha256:8c56a5f8")
    r = run(tree, "pin-bases", "--write")
    assert r.returncode == 0, r.stderr
    text = "".join((t / f).read_text() for f in ("deploy/Dockerfile", "deploy/Dockerfile.worker",
                                                   "deploy/docker-compose.prod.yml"))
    assert "0" * 64 not in text
    assert text.count("python:3.12-slim-bookworm@sha256:" + "1" * 64) == 2
    assert "nginx:1.30-alpine@sha256:" + "2" * 64 in text and "prom/prometheus:v3.5.0@sha256:" + "3" * 64 in text
    # an already pinned digest is reported, never replaced
    assert (t / "deploy/docker-compose.prod.yml").read_text().count("postgres:16@sha256:8c56a5f8") == pg_before
    assert "postgres:16 is pinned to another digest" in r.stdout and "prom/prometheus:v3.5.0 is pinned" not in r.stdout


def test_pin_bases_check_confirms_every_digest_independently(tree):
    """Host B (step 4): every pinned digest must equal what this host resolves, placeholders included."""
    t, _ = tree
    r = run(tree, "pin-bases", "--check")
    assert r.returncode != 0 and "MISMATCH" in r.stderr and "python:3.12-slim-bookworm" in r.stderr
    assert run(tree, "pin-bases", "--write").returncode == 0
    r = run(tree, "pin-bases", "--check")                 # postgres:16 is still pinned to another digest
    assert r.returncode != 0 and "postgres:16" in r.stderr and "python:3.12" not in r.stderr
    compose = t / "deploy/docker-compose.prod.yml"
    compose.write_text(compose.read_text().replace(
        "8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084", "4" * 64))
    r = run(tree, "pin-bases", "--check")             # CI still pins postgres:16 to the old digest (SR-10)
    assert r.returncode != 0 and "postgres:16" in r.stderr, r.stderr
    ci = t / ".github/workflows/ci.yml"
    ci.write_text(ci.read_text().replace("8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084", "4" * 64))
    r = run(tree, "pin-bases", "--check")
    assert r.returncode == 0 and "equals the one this host resolves" in r.stdout, r.stderr
    # a bare tag anywhere (not in a comment) fails, even when every pinned digest matches (SR-10)
    w = t / "deploy/Dockerfile.worker"
    w.write_text(w.read_text() + "\n# python:3.12-slim-bookworm in a comment is fine\n")
    assert run(tree, "pin-bases", "--check").returncode == 0
    w.write_text(w.read_text() + "FROM python:3.12-slim-bookworm AS extra\n")
    r = run(tree, "pin-bases", "--check")
    assert r.returncode != 0 and "UNPINNED" in r.stderr and "AS extra" in r.stderr, r.stderr
    w.write_text(w.read_text().replace("FROM python:3.12-slim-bookworm AS extra\n", ""))
    assert run(tree, "pin-bases", "--check").returncode == 0
    # review SR-14: a bare tag next to a pinned one on the same line (here in a trailing comment after it)
    c = t / "deploy/docker-compose.prod.yml"
    text = c.read_text()
    pinned = "nginx:1.30-alpine@sha256:" + "2" * 64
    assert pinned in text
    c.write_text(text.replace("image: " + pinned, "image: nginx:1.30-alpine  # was " + pinned, 1))
    r = run(tree, "pin-bases", "--check")
    assert r.returncode != 0 and "UNPINNED" in r.stderr and "image: nginx:1.30-alpine" in r.stderr, r.stderr
    c.write_text(text.replace("image: " + pinned, "image: " + pinned + " nginx:1.30-alpine", 1))
    r = run(tree, "pin-bases", "--check")
    assert r.returncode != 0 and "UNPINNED" in r.stderr, r.stderr
    c.write_text(text + "\n# previously nginx:1.30-alpine@sha256:" + "9" * 64 + "\n")      # SR-20: not a pin
    assert run(tree, "pin-bases", "--check").returncode == 0
    c.write_text(text)
    assert run(tree, "pin-bases", "--bogus").returncode != 0


def test_build_needs_the_committed_manifest(tree):
    t, env = tree
    assert run(tree, "pin-bases", "--write").returncode == 0
    subprocess.run(["git", "commit", "-qam", "pinned"], cwd=t, check=True, env=env)
    r = run(tree, "--dry-run", "build")
    assert r.returncode != 0 and "browser-manifest.json is missing" in r.stderr
    r = run(tree, "--dry-run", "record", str(t / "rec"))
    assert r.returncode == 0 and "--no-cache --pull" in r.stdout and "RECORD_BROWSER_MANIFEST=1" in r.stdout
    assert "check-expected" in r.stdout


def test_preflight_refuses_uncommitted_changes(tree):
    t, _ = tree
    (t / "deploy/Dockerfile").write_text((t / "deploy/Dockerfile").read_text() + "\n# local edit\n")
    r = run(tree, "--dry-run", "preflight")
    assert r.returncode != 0 and "not clean" in r.stderr


def _pinned(tree):
    t, env = tree
    assert run(tree, "pin-bases", "--write").returncode == 0
    subprocess.run(["git", "commit", "-qam", "pinned"], cwd=t, check=True, env=env)


@pytest.mark.parametrize("step", [["preflight"], ["record", "/tmp/never"], ["verify"]])
def test_untracked_files_are_refused(tree, step):
    """Review IR-03: untracked files under the build context would end up in an image labelled as HEAD."""
    t, _ = tree
    _pinned(tree)
    (t / "deploy" / "planted.py").write_text("print('not committed')\n")
    r = run(tree, "--dry-run", *step)
    assert r.returncode != 0 and "not clean" in r.stderr and "planted.py" in r.stderr, step


def test_ignored_files_in_the_build_context_are_refused(tree):
    """Review IR-11: .gitignore hides build/ and venv/, but .dockerignore would send them into the image."""
    t, env = tree
    _pinned(tree)
    (t / ".gitignore").write_text("build/\n__pycache__/\n")
    subprocess.run(["git", "add", ".gitignore"], cwd=t, check=True, env=env)
    subprocess.run(["git", "commit", "-qm", "ignore"], cwd=t, check=True, env=env)
    (t / "webcheck" / "__pycache__").mkdir(parents=True)
    (t / "webcheck" / "__pycache__" / "x.cpython-313.pyc").write_bytes(b"cache")   # excluded by .dockerignore
    assert run(tree, "--dry-run", "preflight").returncode == 0
    (t / "webcheck" / "build").mkdir()
    (t / "webcheck" / "build" / "x.py").write_text("planted = True\n")
    r = run(tree, "--dry-run", "preflight")
    assert r.returncode != 0 and "inside the build context" in r.stderr and "webcheck/build/" in r.stderr


def test_build_needs_the_manifest_committed_and_a_clean_tree(tree):
    t, env = tree
    _pinned(tree)
    (t / "deploy/browser").mkdir(parents=True)
    (t / "deploy/browser/browser-manifest.json").write_text("{}\n")
    r = run(tree, "build")                          # not a dry run: the commit check applies
    assert r.returncode != 0 and "is not committed" in r.stderr
    subprocess.run(["git", "add", "-A"], cwd=t, check=True, env=env)
    subprocess.run(["git", "commit", "-qm", "manifest"], cwd=t, check=True, env=env)
    r = run(tree, "--dry-run", "build")
    assert r.returncode == 0 and r.stdout.count("--no-cache --pull") == 2, r.stderr


def test_compare_runs_on_the_host_with_the_checked_out_code(tree):
    """Review IR-02: never inside an image that is being checked."""
    r = run(tree, "--dry-run", "compare", "/a/first.json", "/b/second.json")
    assert r.returncode == 0, r.stderr
    assert "host_pin compare /a/first.json /b/second.json" in r.stdout and "docker" not in r.stdout


def test_host_compare_really_compares(tmp_path):
    """The host-side command, run for real against two manifests with the repository's code."""
    m = {"manifest_version": 1, "machine": "x86_64", "created_at": "x", "browsers_path": "/p",
         "playwright": {"version": "1.63.0", "driver": {"node": {"sha256": "a" * 64}}},
         "browsers": {"chromium": {"revision": "1243", "browser_version": "1", "dir": "chromium-1243",
                                   "executable": "c", "executable_sha256": "b" * 64,
                                   "files": {"c": {"sha256": "b" * 64}}}}}
    import json
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text(json.dumps(m))
    m["browsers"]["chromium"]["files"]["c"]["sha256"] = "c" * 64
    b.write_text(json.dumps(m))
    cmd = ["bash", "-c", 'source <(sed -n "/^host_pin()/,/^}/p" "$1"); cd "$2"; host_pin compare "$3" "$4"',
           "bash", str(SCRIPT), str(ROOT)]
    assert subprocess.run(cmd + [str(a), str(a)], capture_output=True, text=True, timeout=60).returncode == 0
    r = subprocess.run(cmd + [str(a), str(b)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "DIFFER" in r.stderr


def test_every_negative_check_names_its_reason(tree):
    """A command that must fail proves something only if it fails for the expected reason."""
    text = SCRIPT.read_text()
    calls = [ln for ln in text.splitlines() if ln.strip().startswith("expect_fail ")]
    assert len(calls) == 3
    assert all(ln.count('"') >= 4 for ln in calls), calls          # description AND reason
    _pinned(tree)
    r = run(tree, "--dry-run", "verify")
    assert r.returncode == 0, r.stderr
    for reason in ("No module named pip", "does NOT match"):
        assert f'must fail with "{reason}"' in r.stdout
    assert "Dockerfile.worker -t webcheck-worker:must-not-exist" in r.stdout          # tampered manifest build
    assert "nginx -t" in r.stdout and "nginx:1.30-alpine@sha256:" + "2" * 64 in r.stdout     # the pinned image


def test_nginx_tag_is_defined_once_and_matches_the_compose_file():
    """The proxy tag verify tests (NGINX_BASE) is the one pin-bases resolves and the one the compose file runs."""
    text = SCRIPT.read_text()
    tags = [ln.split('"')[1] for ln in text.splitlines() if ln.startswith("NGINX_BASE=")]
    assert tags == ["nginx:1.30-alpine"]
    assert 'BASES=("python:3.12-slim-bookworm" "$NGINX_BASE" ' in text
    assert "nginx:1.28" not in text
    compose = (ROOT / "deploy" / "docker-compose.prod.yml").read_text()
    assert [ln.split()[1].split("@")[0] for ln in compose.splitlines() if ln.strip().startswith("image: nginx")] == tags


@pytest.mark.parametrize("stale", ["nginx:1.28-alpine", "nginx:1x30-alpine"])
def test_verify_never_tests_another_nginx_pin(tree, stale):
    """A leftover 1.28 pin, or a look-alike tag (the dots in the tag are literal), is not the image nginx -t runs in."""
    t, env = tree
    _pinned(tree)
    c = t / "deploy" / "docker-compose.prod.yml"
    c.write_text(c.read_text().replace("nginx:1.30-alpine@sha256:", stale + "@sha256:"))
    subprocess.run(["git", "commit", "-qam", "stale nginx pin"], cwd=t, check=True, env=env)
    r = run(tree, "--dry-run", "verify")
    assert r.returncode == 0, r.stderr
    shown = r.stdout.replace("\\", "")                        # the dry run prints shell-quoted arguments
    assert stale not in shown and "nginx:1.30-alpine@sha256:<pinned digest>" in shown, shown
    r = run(tree, "pin-bases", "--check")                    # and host B's check fails: 1.30 is pinned nowhere
    assert r.returncode != 0 and "MISMATCH: the files pin nothing; this host resolves nginx:1.30-alpine@" in r.stderr, \
        r.stdout + r.stderr


def test_no_trivy_switch_skips_any_trivy_on_path(tree, tmp_path):
    """Review WB-08: in the workflow's build job, verify must not run a trivy it finds on PATH."""
    t, env = tree
    _pinned(tree)
    fake = tmp_path / "bin" / "trivy"
    fake.write_text("#!/bin/sh\necho TRIVY-RAN\n")
    fake.chmod(0o755)

    def verify(extra):
        return subprocess.run(["bash", "deploy/scripts/build-images.sh", "--dry-run", "verify"], cwd=t,
                              capture_output=True, text=True, timeout=60, env={**env, **extra})
    r = verify({"WEBCHECK_NO_TRIVY": "1"})
    assert r.returncode == 0 and "TRIVY-RAN" not in r.stdout and "WEBCHECK_NO_TRIVY=1" in r.stdout, r.stdout + r.stderr
    assert "WEBCHECK_NO_TRIVY=1" not in verify({}).stdout


def test_pin_bases_write_leaves_a_look_alike_placeholder_alone(tree):
    """The dots in a tag are literal: --write fills only the exact tag's placeholder, so a look-alike line keeps
    its zeros and pin-bases itself stops (record and build refuse the placeholder too)."""
    t, env = tree
    c = t / "deploy" / "docker-compose.prod.yml"
    c.write_text(c.read_text().replace("image: nginx:1.30-alpine@sha256:", "image: nginx:1x30-alpine@sha256:"))
    subprocess.run(["git", "commit", "-qam", "look-alike"], cwd=t, check=True, env=env)
    r = run(tree, "pin-bases", "--write")
    assert r.returncode != 0 and "all-zero placeholders remain" in r.stderr, r.stdout + r.stderr
    assert "nginx:1.30-alpine -> sha256:" + "2" * 64 + "   (in the files: not used)" in r.stdout, r.stdout
    text = c.read_text()
    assert "nginx:1x30-alpine@sha256:" + "0" * 64 in text and "nginx:1.30-alpine@" not in text
