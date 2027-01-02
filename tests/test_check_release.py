"""deploy/scripts/check-release.sh: a deployment goes ahead only with the attested build of a reviewed commit, and
only with that build's own images (review of 513fc5e, finding 1: the attestation must be bound to the commit)."""
import hashlib
import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "scripts" / "check-release.sh"
WEB = "registry.example.com/webcheck/webcheck-web@sha256:" + "a" * 64
WORKER = "registry.example.com/webcheck/webcheck-worker@sha256:" + "b" * 64
IDS = {"web": "sha256:" + "1" * 64, "worker": "sha256:" + "2" * 64}
RUN_ID = "4242"

GH = r'''#!/bin/sh
echo "gh $*" >> "$STUB_DIR/calls.log"
if [ "$1" = api ]; then printf '%s\n' "$STUB_RUN"; exit 0; fi
[ "${STUB_ATTEST:-ok}" = ok ]
'''
DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$STUB_DIR/calls.log"
case "$1" in
  pull) exit 0 ;;
  image) case "$3" in
           *webcheck-web@*) echo "${STUB_WEB_ID}" ;;
           *webcheck-worker@*) echo "${STUB_WORKER_ID}" ;;
         esac ;;
esac
'''


def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


@pytest.fixture
def release(tmp_path):
    repo = tmp_path / "repo"                                     # the default branch's checkout
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "f").write_text("reviewed\n")
    _git(repo, "add", "f")
    _git(repo, "commit", "-qm", "reviewed")
    reviewed = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "-b", "side")
    (repo / "f").write_text("not merged\n")
    _git(repo, "commit", "-qam", "unreviewed")
    unmerged = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", "main")

    build = tmp_path / "build"
    build.mkdir()

    def make_build(commit):
        for name, iid in IDS.items():
            (build / f"webcheck-{name}.image-id").write_text(iid + "\n")
        (build / "BUILD-RECORD.md").write_text(f"# Build record\n\n* revision: `{commit}`, version 2.0.0, built x on y\n")
        sums = f"{'c' * 64}  webcheck-web.tar\n" + "".join(
            f"{hashlib.sha256((build / f).read_bytes()).hexdigest()}  {f}\n"
            for f in ("webcheck-web.image-id", "webcheck-worker.image-id", "BUILD-RECORD.md"))
        (build / "SHA256SUMS").write_text(sums)
    make_build(reviewed)

    stub = tmp_path / "stub"
    stub.mkdir()
    for name, body in (("gh", GH), ("docker", DOCKER)):
        f = stub / name
        f.write_text(body)
        f.chmod(f.stat().st_mode | stat.S_IXUSR)

    def run(*extra, commit=None, attest="ok", web_id=IDS["web"], worker_id=IDS["worker"], web=WEB, worker=WORKER,
            path=".github/workflows/image-build.yml", conclusion="success", head=None,
            branch="image-build/build/20270102", event="push"):
        commit = commit or reviewed
        for f in stub.iterdir():
            if f.name not in ("gh", "docker"):
                f.unlink()
        env = {**os.environ, "STUB_DIR": str(stub), "GH": str(stub / "gh"), "DOCKER": str(stub / "docker"),
               "STUB_ATTEST": attest, "STUB_WEB_ID": web_id, "STUB_WORKER_ID": worker_id,
               "STUB_RUN": "\t".join([path, conclusion, head or commit, branch, event])}
        r = subprocess.run(["bash", str(SCRIPT), "--build-dir", str(build), "--build-run-id", RUN_ID,
                            "--build-commit", commit, "--web-image", web, "--worker-image", worker,
                            "--version-out", str(tmp_path / "version"), *extra],
                           capture_output=True, text=True, env=env, cwd=repo)
        calls = (stub / "calls.log").read_text() if (stub / "calls.log").exists() else ""
        return r, calls
    return {"run": run, "build": build, "repo": repo, "reviewed": reviewed, "unmerged": unmerged,
            "make_build": make_build, "tmp": tmp_path}


def test_the_attested_build_of_a_reviewed_commit_passes(release):
    r, calls = release["run"]()
    assert r.returncode == 0 and "RELEASE CHECK PASSED" in r.stdout, r.stdout + r.stderr
    c = release["reviewed"]
    for f in ("SHA256SUMS", "BUILD-RECORD.md"):                  # every attestation bound to commit and branch
        line = next(ln for ln in calls.splitlines() if f"attestation verify {release['build']}/{f}" in ln)
        assert f"--source-digest {c}" in line and f"--signer-digest {c}" in line
        assert "--source-ref refs/heads/image-build/build/20270102" in line and "--deny-self-hosted-runners" in line
        assert "--signer-workflow malik-almarshdi/WebCheck/.github/workflows/image-build.yml" in line
    assert (release["tmp"] / "version").read_text().strip() == "2.0.0"


def test_a_build_run_by_hand_on_the_default_branch_is_accepted(release):
    r, calls = release["run"](branch="main", event="workflow_dispatch")
    assert r.returncode == 0, r.stderr
    assert "--source-ref refs/heads/main" in calls


@pytest.mark.parametrize("kw, message", [
    ({"path": ".github/workflows/other.yml"}, "not .github/workflows/image-build.yml"),
    ({"conclusion": "failure"}, "concluded 'failure'"),
    ({"head": "f" * 40}, "built " + "f" * 40),
    ({"branch": "feature/x"}, "not an image-build/build/ branch"),
    ({"branch": "image-build/record/x"}, "not an image-build/build/ branch"),
    ({"branch": "feature/x", "event": "workflow_dispatch"}, "not the default branch"),
    ({"event": "pull_request"}, "triggered by 'pull_request'"),
])
def test_the_build_run_must_be_the_reviewed_build(release, kw, message):
    r, calls = release["run"](**kw)
    assert r.returncode != 0 and message in r.stderr, r.stderr
    assert "docker pull" not in calls


def test_an_unreviewed_commit_is_refused_even_with_valid_attestations(release):
    release["make_build"](release["unmerged"])
    r, calls = release["run"](commit=release["unmerged"])
    assert r.returncode != 0 and "not reviewed and merged" in r.stderr
    assert "attestation verify" not in calls and "docker pull" not in calls


def test_no_attestation_stops_before_pulling(release):
    r, calls = release["run"](attest="fail")
    assert r.returncode != 0 and "no valid attestation" in r.stderr and "docker pull" not in calls


def test_a_record_of_another_revision_is_refused(release):
    release["make_build"](release["unmerged"])                  # attested sums match, but the record is another build's
    r, _ = release["run"]()
    assert r.returncode != 0 and "records revision" in r.stderr


def test_a_swapped_registry_image_is_refused(release):
    r, _ = release["run"](worker_id="sha256:" + "9" * 64)
    assert r.returncode != 0 and "a different image: do not deploy" in r.stderr


def test_tampered_evidence_is_refused(release):
    (release["build"] / "webcheck-web.image-id").write_text("sha256:" + "3" * 64 + "\n")
    r, _ = release["run"](web_id="sha256:" + "3" * 64)
    assert r.returncode != 0 and "does not match SHA256SUMS" in r.stderr


def test_image_ids_must_be_covered_by_the_attested_sums(release):
    sums = release["build"] / "SHA256SUMS"
    sums.write_text("".join(ln + "\n" for ln in sums.read_text().splitlines() if "webcheck-worker.image-id" not in ln))
    r, _ = release["run"]()
    assert r.returncode != 0 and "webcheck-worker.image-id is not listed in SHA256SUMS" in r.stderr


def test_production_needs_the_committed_build_record(release):
    r, _ = release["run"]("--production")
    assert r.returncode != 0 and "production needs the committed deploy/browser/BUILD-RECORD.md" in r.stderr
    rec = release["repo"] / "deploy" / "browser" / "BUILD-RECORD.md"
    rec.parent.mkdir(parents=True)
    rec.write_text(f"run {RUN_ID}\n{WEB.split('@')[1]}\n")           # the worker digest is missing
    r, _ = release["run"]("--production")
    assert r.returncode != 0 and "does not name" in r.stderr
    rec.write_text(f"run {RUN_ID}\n{WEB.split('@')[1]}\n{WORKER.split('@')[1]}\n")
    r, _ = release["run"]("--production")
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("web", ["registry.example.com/webcheck/webcheck-web:2.0.0",
                                 "webcheck-web@sha256:" + "a" * 64,
                                 "registry.example.com/w@sha256:" + "a" * 63])
def test_tags_are_refused(release, web):
    r, calls = release["run"](web=web)
    assert r.returncode != 0 and "not pinned by digest" in r.stderr and calls == ""
