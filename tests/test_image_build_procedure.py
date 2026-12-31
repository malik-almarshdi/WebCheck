"""The image build and verification procedure (docs/IMAGE_BUILD.md, deploy/scripts/build-images.sh).

Docker is not available where these tests run, so they check what can be checked without it: the order of the
steps and their refusals (placeholder digests, a missing manifest), that the base digests are written only into
placeholders, and that every negative check demands its specific reason.
"""
from __future__ import annotations

import os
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
  "buildx imagetools inspect nginx:1.28-alpine"*) echo '"sha256:%s"' ;;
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
                "deploy/scripts/build-images.sh", "requirements-worker-lock.txt", "version.py"):
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, t / rel)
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
    assert "nginx:1.28-alpine@sha256:" + "2" * 64 in text and "prom/prometheus:v3.5.0@sha256:" + "3" * 64 in text
    # an already pinned digest is reported, never replaced
    assert (t / "deploy/docker-compose.prod.yml").read_text().count("postgres:16@sha256:8c56a5f8") == pg_before
    assert "postgres:16 is pinned to another digest" in r.stdout and "prom/prometheus:v3.5.0 is pinned" not in r.stdout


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
    assert r.returncode != 0 and "uncommitted changes" in r.stderr


def test_every_negative_check_names_its_reason():
    """A command that must fail proves something only if it fails for the expected reason."""
    text = SCRIPT.read_text()
    calls = [ln for ln in text.splitlines() if ln.strip().startswith("expect_fail ")]
    assert len(calls) == 3
    assert all(ln.count('"') >= 4 for ln in calls), calls          # description AND reason
    r = subprocess.run(["bash", str(SCRIPT), "--dry-run", "verify"], cwd=ROOT, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, r.stderr
    for reason in ("No module named pip", "does NOT match"):
        assert f'must fail with "{reason}"' in r.stdout
    assert "Dockerfile.worker -t webcheck-worker:must-not-exist" in r.stdout          # tampered manifest build
    assert "nginx -t" in r.stdout
