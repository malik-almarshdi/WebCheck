"""deploy/scripts/deploy-k8s.sh: deploy, verify, and automatic rollback, driven with a stub kubectl and a stub
verifier (no cluster needed). Each failure mode must leave the cluster on the previous images, or say that it
could not."""
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "scripts" / "deploy-k8s.sh"
WEB = "registry.example.com/webcheck/webcheck-web@sha256:" + "a" * 64
WORKER = "registry.example.com/webcheck/webcheck-worker@sha256:" + "b" * 64

KUBECTL = r'''#!/usr/bin/env python3
"""Stub kubectl: logs every call; fails where STUB_FAIL says (migrate, rollout:<dep>, setimage:<dep>, annotate:<dep>,
undo). Revisions: webcheck-web 7, webcheck-worker 4, webcheck-browser-worker 2. The port-forward answers
/healthz/details with version 1.9.0 (the release running before the deployment)."""
import os, sys, time
d = os.environ["STUB_DIR"]; args = sys.argv[1:]
fail = set(filter(None, os.environ.get("STUB_FAIL", "").split(",")))
with open(os.path.join(d, "calls.log"), "a") as f:
    f.write(" ".join(args) + "\n")
a = [x for x in args if x not in ("-n",)]
if args[:2] == ["config", "current-context"]:
    print("stub-context"); sys.exit(0)
if "get" in args and "deployment" in args:
    dep = args[args.index("deployment") + 1]
    if "revision" in " ".join(args):
        print({"webcheck-web": "7", "webcheck-worker": "4", "webcheck-browser-worker": "2"}[dep], end=""); sys.exit(0)
    print("web=registry.example.com/webcheck/webcheck-web@sha256:" + "0" * 64); sys.exit(0)
if "annotate" in args:
    dep = next(x for x in args if x.startswith("deployment/")).split("/", 1)[1]
    sys.exit(1 if f"annotate:{dep}" in fail else 0)
if "apply" in args:
    open(os.path.join(d, "applied.yaml"), "w").write(sys.stdin.read()); sys.exit(0)
if "wait" in args:
    sys.exit(1 if "migrate" in fail else 0)
if "set" in args and "image" in args:
    dep = next(x for x in args if x.startswith("deployment/")).split("/", 1)[1]
    sys.exit(1 if f"setimage:{dep}" in fail else 0)
if "rollout" in args and "undo" in args:
    dep = next(x for x in args if x.startswith("deployment/")).split("/", 1)[1]
    open(os.path.join(d, f"undone-{dep}"), "w").close()
    sys.exit(1 if "undo" in fail else 0)
if "rollout" in args and "status" in args:
    dep = next(x for x in args if x.startswith("deployment/")).split("/", 1)[1]
    undone = os.path.exists(os.path.join(d, f"undone-{dep}"))
    sys.exit(1 if (f"rollout:{dep}" in fail and not undone) else 0)
if "port-forward" in args:
    n_file = os.path.join(d, "pf-count")
    n = int(open(n_file).read()) if os.path.exists(n_file) else 0
    open(n_file, "w").write(str(n + 1))
    if "pf-first" in fail and n == 0:
        sys.exit(1)                                           # the first port-forward never opens
    port = int(next(x for x in args if ":" in x and x.split(":")[0].isdigit()).split(":")[0])
    import socket
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(8)
    while True:
        c, _ = s.accept()
        try:
            c.recv(4096)
            c.sendall(b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"version": "1.9.0"}')
        except OSError:
            pass
        c.close()
sys.exit(0)
'''

VERIFY = r'''#!/usr/bin/env python3
"""Stub verifier: exit codes from STUB_VERIFY ("0", "1,0", ...), one per call; writes the --report file."""
import json, os, sys
d = os.environ["STUB_DIR"]; seq = os.environ.get("STUB_VERIFY", "0").split(",")
n_file = os.path.join(d, "verify-count")
n = int(open(n_file).read()) if os.path.exists(n_file) else 0
open(n_file, "w").write(str(n + 1))
with open(os.path.join(d, "verify-calls.log"), "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
rc = int(seq[min(n, len(seq) - 1)])
report = sys.argv[sys.argv.index("--report") + 1]
json.dump({"ok": rc == 0}, open(report, "w"))
sys.exit(rc)
'''


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def stub(tmp_path):
    d = tmp_path / "stub"
    d.mkdir()
    for name, body in (("kubectl", KUBECTL), ("verify", VERIFY)):
        f = d / name
        f.write_text(body)
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    token = tmp_path / "token"
    token.write_text("t" * 48)

    def run(*extra, fail="", verify="0", web=WEB, worker=WORKER):
        for f in d.iterdir():                                    # each run starts from a clean stub state
            if f.name not in ("kubectl", "verify"):
                f.unlink()
        env = {**os.environ, "STUB_DIR": str(d), "STUB_FAIL": fail, "STUB_VERIFY": verify,
               "KUBECTL": str(d / "kubectl"), "VERIFY": f"{sys.executable} {d / 'verify'}", "PY": sys.executable,
               "PF_PORT": str(_free_port())}
        r = subprocess.run(["bash", str(SCRIPT), "--web-image", web, "--worker-image", worker,
                            "--url", "https://webcheck.example.com", "--token-file", str(token),
                            "--expect-version", "2.0.0", "--timeout", "5s", "--record-dir", str(tmp_path / "record"),
                            *extra], capture_output=True, text=True, env=env, timeout=120)
        calls = (d / "calls.log").read_text() if (d / "calls.log").exists() else ""
        result = (tmp_path / "record" / "result.txt").read_text() if (tmp_path / "record" / "result.txt").exists() else ""
        return r, calls, result, d
    return run


def _set_images(calls):
    return [c for c in calls.splitlines() if " set image " in f" {c} "]


def test_deploys_verifies_and_records(stub):
    r, calls, result, d = stub()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "deployed 2.0.0" in result
    sets = _set_images(calls)
    assert any("deployment/webcheck-web web=" + WEB in c for c in sets)
    assert any("deployment/webcheck-worker worker=" + WORKER + " vault-keys=" + WORKER in c for c in sets)
    assert "rollout undo" not in calls
    job = (d / "applied.yaml").read_text()                     # the migration ran first, with the new web image
    assert "name: webcheck-migrate-aaaaaaaaaaaa" in job and f"image: {WEB}" in job
    assert [ln.strip() for ln in job.splitlines() if ln.strip().startswith("image:")] == [f"image: {WEB}"]
    assert calls.index("wait --for=condition=complete") < calls.index(" set image ")
    v = (d / "verify-calls.log").read_text()
    assert "--expect-version 2.0.0" in v and "--details-url http://127.0.0.1:" in v


@pytest.mark.parametrize("bad", ["registry.example.com/webcheck/webcheck-web:2.0.0",
                                 "registry.example.com/webcheck/webcheck-web:latest",
                                 "webcheck-web@sha256:" + "a" * 64,
                                 "registry.example.com/w@sha256:" + "a" * 63])
def test_refuses_images_not_pinned_by_digest(stub, bad):
    r, calls, _, _ = stub(web=bad)
    assert r.returncode == 2 and "not pinned by digest" in r.stderr
    assert calls == ""                                           # nothing touched


def test_failed_migration_changes_nothing(stub):
    r, calls, result, _ = stub(fail="migrate")
    assert r.returncode == 1 and "migration failed; no Deployment was changed" in result
    assert not _set_images(calls) and "rollout undo" not in calls


def test_failed_rollout_goes_back_to_the_recorded_revisions(stub):
    r, calls, result, _ = stub(fail="rollout:webcheck-worker")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "rolled back to the recorded revisions and verified (version 1.9.0" in result
    # exactly the revisions recorded before the change: never a blind `undo` one release further back
    assert "rollout undo deployment/webcheck-web --to-revision=7" in calls
    assert "rollout undo deployment/webcheck-worker --to-revision=4" in calls
    assert not any(ln.endswith("rollout undo deployment/webcheck-web") for ln in calls.splitlines())


def test_failed_verification_rolls_back_and_verifies_the_previous_version(stub):
    r, calls, result, d = stub(verify="1,0")
    assert r.returncode == 1 and "did not pass verification" in result and "rolled back" in result
    assert calls.count("rollout undo") == 2
    v = (d / "verify-calls.log").read_text().splitlines()
    assert len(v) == 2 and "--expect-version 2.0.0" in v[0] and "--expect-version 1.9.0" in v[1]


def test_the_running_version_is_recorded_before_the_change(stub, tmp_path):
    r, _, _, _ = stub()
    assert r.returncode == 0
    assert (tmp_path / "record" / "previous-version.txt").read_text().strip() == "running version: 1.9.0"
    prev = (tmp_path / "record" / "previous-images.txt").read_text()
    assert "webcheck/webcheck-web revision 7:" in prev and "webcheck/webcheck-worker revision 4:" in prev


def test_a_failed_annotation_is_rolled_back_too(stub):
    r, calls, result, _ = stub("--browser", fail="annotate:webcheck-browser-worker")
    assert r.returncode == 1 and "annotating webcheck-browser/webcheck-browser-worker failed" in result
    for dep, rev in (("webcheck-web", 7), ("webcheck-worker", 4), ("webcheck-browser-worker", 2)):
        assert f"rollout undo deployment/{dep} --to-revision={rev}" in calls


def test_rollback_that_fails_is_reported_for_the_on_call(stub):
    r, _, result, _ = stub(fail="rollout:webcheck-web,undo")
    assert r.returncode == 3 and "ROLLBACK FAILED" in result


def test_rollback_that_does_not_verify_is_reported(stub):
    r, _, result, _ = stub(verify="1,1")
    assert r.returncode == 3 and "ROLLBACK FAILED OR NOT VERIFIED" in result


def test_failed_set_image_rolls_back_what_was_touched(stub):
    r, calls, result, _ = stub(fail="setimage:webcheck-worker")
    assert r.returncode == 1 and "setting the image of webcheck/webcheck-worker failed" in result
    assert "rollout undo deployment/webcheck-web --to-revision=7" in calls
    assert "rollout undo deployment/webcheck-worker --to-revision=4" in calls   # to where it is: no step back


def test_browser_workers_are_included_only_when_asked(stub):
    r, calls, _, _ = stub("--browser")
    assert r.returncode == 0
    assert any("-n webcheck-browser set image deployment/webcheck-browser-worker worker=" + WORKER in c
               for c in _set_images(calls))
    r, calls, _, _ = stub()
    assert "webcheck-browser" not in calls


def test_an_unreadable_running_version_is_not_taken_for_a_version(stub, tmp_path):
    """Re-review N2: the port-forward's failure message once became the 'previous version'."""
    r, calls, result, d = stub(fail="pf-first", verify="1,0")
    assert r.returncode == 1, r.stdout + r.stderr                # rolled back and verified, not "rollback failed"
    assert "rolled back to the recorded revisions and verified (version not known" in result
    assert (tmp_path / "record" / "previous-version.txt").read_text().strip() == "running version: unknown"
    v = (d / "verify-calls.log").read_text().splitlines()
    assert "--expect-version 2.0.0" in v[0] and "--expect-version" not in v[1]
