"""Review P3-17: sandboxes whose worker died are ended by the next sweep; live runs are left alone."""
import os
import pwd
import shutil
import subprocess
import time

import pytest

from webcheck.browser.runner import BrowserRunner, sweep_orphans

try:
    PW = pwd.getpwnam("wcbrowser")
except KeyError:
    PW = None
pytestmark = pytest.mark.skipif(os.geteuid() != 0 or PW is None or shutil.which("setpriv") is None,
                                reason="needs root, setpriv and the wcbrowser user")


def _as_browser(*cmd):
    return ["setpriv", f"--reuid={PW.pw_uid}", f"--regid={PW.pw_gid}", "--clear-groups", *cmd]


def _alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def test_orphaned_sessions_are_killed_and_live_ones_kept(tmp_path):
    marker = f"302.{os.getpid() % 1000:03d}317"
    live = subprocess.Popen(_as_browser("setsid", "sleep", "301"), start_new_session=False)
    # an orphan: the session leader exits at once, its background child is re-parented (as after a worker crash)
    subprocess.run(_as_browser("setsid", "sh", "-c", f"sleep {marker} & exit 0"), check=True)
    time.sleep(0.5)
    orphans = [int(p) for p in os.listdir("/proc") if p.isdigit() and marker in _cmd(p)]
    assert orphans, "the orphan did not start"
    old = tmp_path / "wcb-old"
    old.mkdir()
    os.utime(old, (time.time() - 3600, time.time() - 3600))
    fresh = tmp_path / "wcb-fresh"
    fresh.mkdir()
    other = tmp_path / "keep-me"
    other.mkdir()
    os.utime(other, (time.time() - 3600, time.time() - 3600))
    try:
        out = sweep_orphans(PW.pw_uid, str(tmp_path), max_age=600)
        time.sleep(0.3)
        assert all(not _alive(p) for p in orphans)
        assert live.poll() is None and _alive(live.pid)                   # a live run's sandbox is untouched
        assert out["dirs"] == ["wcb-old"] and fresh.exists() and other.exists()
    finally:
        live.kill()
        live.wait()


def _cmd(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def test_runner_sweep_needs_root_identity():
    assert set(BrowserRunner().sweep()) == {"processes", "dirs"}
