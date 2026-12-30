"""Review P3-17 (and UI-01/02/03): sandboxes of a worker that died are ended by the next sweep, by positive proof
only. Live runs, including a worker that is PID 1, and every unrelated process are left alone."""
import json
import os
import pwd
import shutil
import subprocess
import sys
import time

import pytest

from webcheck.browser.runner import OWNER_FILE, BrowserRunner, _start_time, sweep_orphans, write_owner

# the stand-in sandbox processes run as the browser user: use an interpreter that user can read (a virtualenv
# under a private home may not be)
PYBIN = next((p for p in ("/usr/bin/python3", "/usr/local/bin/python3") if os.access(p, os.X_OK)), sys.executable)

try:
    PW = pwd.getpwnam("wcbrowser")
except KeyError:
    PW = None
pytestmark = pytest.mark.skipif(os.geteuid() != 0 or PW is None or shutil.which("setpriv") is None,
                                reason="needs root, setpriv and the wcbrowser user")


def _run_dir(base, name, owner):
    d = base / name
    d.mkdir()
    os.chmod(d, 0o711)
    if owner == "self":
        write_owner(str(d))
    elif owner is not None:
        (d / OWNER_FILE).write_text(json.dumps(owner))
    return d


def _sandbox_like(run_dir):
    """A browser-user process that carries the run directory in its arguments, like unshare and the init."""
    return subprocess.Popen(["setpriv", f"--reuid={PW.pw_uid}", f"--regid={PW.pw_gid}", "--clear-groups",
                             PYBIN, "-c", "import time; time.sleep(300)", str(run_dir)])


def test_orphans_are_killed_live_runs_and_unrelated_processes_kept(tmp_path):
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()                                                  # a worker that existed and is gone
    from webcheck.browser.runner import _here
    here = _here()
    orphan_dir = _run_dir(tmp_path, "wcb-orphan", {"pid": dead.pid, "start": 1, **here})
    foreign = _run_dir(tmp_path, "wcb-foreign", {"pid": dead.pid, "start": 1, **here, "pidns": "0:0"})
    live_dir = _run_dir(tmp_path, "wcb-live", "self")            # this test process is the "worker"
    recycled = _run_dir(tmp_path, "wcb-recycled", {"pid": os.getpid(), "start": (_start_time(os.getpid()) or 0) + 1,
                                                   **here})
    rebooted = _run_dir(tmp_path, "wcb-rebooted", {"pid": os.getpid(), "start": _start_time(os.getpid()),
                                                   **here, "boot": "another-boot"})
    legacy_new = _run_dir(tmp_path, "wcb-legacy-new", None)
    legacy_old = _run_dir(tmp_path, "wcb-legacy-old", None)
    os.utime(legacy_old, (time.time() - 3600, time.time() - 3600))
    other = tmp_path / "not-a-run"
    other.mkdir()
    procs = {d: _sandbox_like(d) for d in (orphan_dir, live_dir, recycled, foreign)}
    unrelated = _sandbox_like(tmp_path / "elsewhere")             # browser user, but no run of ours
    time.sleep(0.5)
    try:
        out = sweep_orphans(PW.pw_uid, str(tmp_path), max_age=600)
        time.sleep(0.3)
        assert procs[orphan_dir].poll() is not None and procs[recycled].poll() is not None   # PID reused: orphan
        assert procs[live_dir].poll() is None and unrelated.poll() is None
        assert procs[foreign].poll() is None                    # another PID namespace's run: never judged (UI-08)
        assert sorted(out["dirs"]) == ["wcb-legacy-old", "wcb-orphan", "wcb-rebooted", "wcb-recycled"]
        assert live_dir.exists() and legacy_new.exists() and other.exists() and foreign.exists()
        assert not rebooted.exists()                            # recorded before a reboot: gone
    finally:
        for p in (*procs.values(), unrelated):
            p.kill()
            p.wait()


def test_a_worker_that_is_pid_1_keeps_its_runs(tmp_path):
    """Review UI-01: in a container the worker is PID 1. Simulated with a private PID namespace."""
    if shutil.which("unshare") is None:
        pytest.skip("unshare missing")
    script = f"""
import os, subprocess, sys, time
sys.path.insert(0, {os.getcwd()!r})
from webcheck.browser.runner import sweep_orphans, write_owner
assert os.getpid() == 1
d = {str(tmp_path / 'wcb-pid1')!r}
os.mkdir(d); write_owner(d)
p = subprocess.Popen(["setpriv", "--reuid={PW.pw_uid}", "--regid={PW.pw_gid}", "--clear-groups",
                      {PYBIN!r}, "-c", "import time; time.sleep(30)", d])
time.sleep(0.5)
out = sweep_orphans({PW.pw_uid}, {str(tmp_path)!r})
time.sleep(0.2)
print("ALIVE" if p.poll() is None else "KILLED", out)
p.kill()
"""
    r = subprocess.run(["unshare", "--pid", "--fork", "--mount-proc", sys.executable, "-c", script],
                       capture_output=True, text=True, timeout=60)
    assert "ALIVE" in r.stdout, (r.stdout, r.stderr)


def test_runner_sweep_needs_root_identity():
    assert set(BrowserRunner().sweep()) == {"processes", "dirs"}
