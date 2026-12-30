"""Start one isolated browser run and collect its results (Phase 3).

``BrowserRunner.run(job, policy)``:

1. a private run directory (mode 0700; owned by the browser user when we are root);
2. the egress proxy on a Unix socket in it, with the run's ``EgressPolicy``;
3. the sandbox: ``[setpriv to the browser user] unshare --user --map-root-user --net python -m
   webcheck.browser.sandbox RUN_DIR`` with a clean environment, a new session (process group), and
   resource limits (no core files, bounded open files and file size); a wall-clock timeout kills the
   whole group;
4. the results, read as **untrusted** input: JSON and evidence files only from inside the run directory,
   never through symbolic links, size-limited, names checked;
5. the proxy is stopped and the run directory removed, whatever happened.

Chromium refuses to run as root, and a browser worker should not: when the worker runs as root it drops
to ``browser_user`` (default ``wcbrowser``, a system account without a shell) before entering the
namespaces. Otherwise the worker's own unprivileged user is used.
"""
from __future__ import annotations

import json
import logging
import os
import pwd
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field

from webcheck.browser.proxy import EgressPolicy, EgressProxy, Limits

log = logging.getLogger("webcheck.browser")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CODE_PACKAGE = os.path.join(ROOT, "webcheck")      # the only part of the application the sandbox sees
MAX_RESULTS_BYTES = 20 * 1024 * 1024
MAX_FILE_BYTES = 10 * 1024 * 1024
_FILE = re.compile(r"^(page|shot)-\d{1,4}\.(html|png)$")


class BrowserUnavailable(RuntimeError):
    pass


@dataclass
class RunResult:
    ok: bool
    timed_out: bool
    exit_code: int | None
    data: dict
    files: dict[str, bytes] = field(default_factory=dict)
    egress: dict = field(default_factory=dict)
    seconds: float = 0.0
    stderr: str = ""                                  # last lines of the sandbox's stderr (untrusted, for logs)


def _children(pid: int) -> list[int]:
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as f:
            return [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return []


def _traversable(target: str) -> bool:
    path = os.path.realpath(target)
    while True:
        try:
            if not os.stat(path).st_mode & 0o001:
                return False
        except OSError:
            return False
        parent = os.path.dirname(path)
        if parent == path:
            return True
        path = parent


def _limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))


def _read_untrusted(path: str, limit: int, dir_fd: int | None = None) -> bytes:
    # O_NONBLOCK: opening a planted FIFO must not block the worker (review P3-12); then regular files only
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not os.path.stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("not a regular file within the size limit")
        import fcntl
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("file grew past the size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _proc_status(pid: int) -> dict | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            stat = f.read()
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace") as f:
            status = f.read()
    except OSError:
        return None
    rest = stat.rsplit(")", 1)[1].split()                    # fields after "(comm)": state, ppid, pgrp, session
    uid = next((int(line.split()[1]) for line in status.splitlines() if line.startswith("Uid:")), -1)
    return {"ppid": int(rest[1]), "sid": int(rest[3]), "uid": uid}


def sweep_orphans(uid: int, base_dir: str | None = None, max_age: float = 600.0) -> dict:
    """Review P3-17: end browser sandboxes whose worker died, and remove their run directories.

    Every process of the browser user descends from the worker that started its run. If that worker dies, the
    run's processes are re-parented to PID 1: a browser-user process whose first ancestor of another user is PID 1
    (or missing) is orphaned and killed. Live runs of other workers on the same host keep their worker as an
    ancestor and are never touched (a subreaper other than PID 1 also keeps them: the fail-safe direction). Run directories (``wcb-*``) older
    than ``max_age`` (longer than any run's time limit) are removed."""
    killed, removed = [], []
    procs = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            st = _proc_status(int(name))
            if st:
                procs[int(name)] = st
    for pid, st in procs.items():
        if st["uid"] != uid:
            continue
        # walk up through the browser user's own processes (the sandbox, Chromium's own sessions) to the first
        # process of another user: the worker that started the run, or PID 1 if that worker is gone
        cur, seen = pid, set()
        while cur in procs and procs[cur]["uid"] == uid and cur not in seen:
            seen.add(cur)
            cur = procs[cur]["ppid"]
        if cur > 1 and cur in procs:
            continue                                         # a live worker still owns this run
        try:
            os.kill(pid, signal.SIGKILL)
            killed.append(pid)
        except (ProcessLookupError, PermissionError):
            pass
    base = base_dir or tempfile.gettempdir()
    now = time.time()
    try:
        names = os.listdir(base)
    except OSError:
        names = []
    for name in names:
        path = os.path.join(base, name)
        if name.startswith("wcb-") and os.path.isdir(path) and not os.path.islink(path):
            try:
                if now - os.lstat(path).st_mtime > max_age:
                    shutil.rmtree(path, ignore_errors=True)
                    removed.append(name)
            except OSError:
                pass
    if killed or removed:
        log.warning("orphaned browser sandboxes cleaned up", extra={"event": "browser_sweep",
                                                                    "processes": len(killed), "dirs": len(removed)})
    return {"processes": killed, "dirs": removed}


class BrowserRunner:
    def __init__(self, browser_user: str = "wcbrowser", browsers_path: str | None = None,
                 timeout_seconds: float = 180.0, base_dir: str | None = None, limits: Limits | None = None):
        self.browser_user = browser_user
        # resolved here, from the worker's own environment: inside, HOME is the run directory
        self.browsers_path = (browsers_path or os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
                              or os.path.expanduser("~/.cache/ms-playwright"))
        self.timeout = timeout_seconds
        self.base_dir = base_dir
        self.limits = limits or Limits()

    def _identity(self) -> tuple[int, int] | None:
        if os.geteuid() != 0:
            return None
        try:
            pw = pwd.getpwnam(self.browser_user)
        except KeyError:
            raise BrowserUnavailable(f"running as root, but the browser user {self.browser_user!r} does not exist "
                                     "(create a system account without a shell, docs/OPERATIONS.md)") from None
        if pw.pw_uid == 0:
            raise BrowserUnavailable("the browser user must not be root")
        return pw.pw_uid, pw.pw_gid

    def sweep(self) -> dict:
        """Clean up after workers that died mid-run (P3-17); safe to call at any time from any worker."""
        ident = self._identity()
        if ident is None:
            return {"processes": [], "dirs": []}
        return sweep_orphans(ident[0], self.base_dir, max_age=self.timeout + 300)

    def available(self) -> str | None:
        """Why isolated browser runs cannot start here, or None."""
        for tool in ("unshare",) + (("setpriv",) if os.geteuid() == 0 else ()):
            if shutil.which(tool) is None:
                return f"{tool} (util-linux) is not installed"
        try:
            ident = self._identity()
        except BrowserUnavailable as exc:
            return str(exc)
        if not os.path.isdir(self.browsers_path):
            return f"no Playwright browsers at {self.browsers_path!r} (python -m playwright install chromium)"
        base = os.path.realpath(self.base_dir or tempfile.gettempdir())
        for ro in self.read_only_paths():                  # the new root shows these; run dirs must not be in them
            if base == ro or base.startswith(ro.rstrip("/") + "/"):
                return f"the run directory base {base!r} is inside {ro!r}, which every run can read"
        sockets = self._sockets_in_shown_paths()
        if sockets:
            return f"Unix sockets under paths the sandbox shows (it could connect to them): {', '.join(sockets[:5])}"
        if ident is not None:                         # these must be reachable by the browser user
            for target in (base, CODE_PACKAGE, self.browsers_path):
                if not _traversable(target):
                    return f"the browser user cannot reach {target!r} (a parent directory has no search permission for others)"
        try:
            import playwright  # noqa: F401
        except ImportError:
            return "Playwright is not installed"
        return None

    def read_only_paths(self) -> list[str]:
        """What the sandbox's minimal root shows (read-only) besides /usr, the merged-usr links, a few /etc files
        and the ``webcheck`` package: a fixed allowlist (the Python installation, its site-packages and the
        browsers). Never the application directory (reports, dotfiles: review P3-09) and nothing derived from
        ``sys.path`` (a script or PYTHONPATH directory would be exposed: review P3-10)."""
        import site
        paths = {self.browsers_path, sys.prefix, sys.base_prefix, os.path.dirname(os.path.realpath(sys.executable))}
        paths.update(site.getsitepackages())
        root_run = os.geteuid() == 0
        out = []
        for p in paths:
            rp = os.path.realpath(p)
            if os.path.isdir(rp) and rp not in ("/", "/usr") and not rp.startswith("/usr/") \
                    and (not root_run or _traversable(rp)):     # e.g. root's own ~/.local: not needed, not shown
                out.append(rp)
        out = sorted(set(out))
        out = [p for p in out if not any(p != q and p.startswith(q.rstrip("/") + "/") for q in out)]
        app = os.path.realpath(ROOT)                      # never a path that is, or contains, the app directory
        return [p for p in out if not (app == p or app.startswith(p.rstrip("/") + "/"))]

    def _sockets_in_shown_paths(self) -> list[str]:
        """Review P3-11/P3-19: a read-only mount does not stop connect(); no socket may live where the sandbox
        looks. Checked before every run (not cached), over every shown path except /usr, which only root can
        change and which is too large to walk per run."""
        from webcheck.browser.sandbox import ETC_FILES
        found = []
        for top in [CODE_PACKAGE, *self.read_only_paths(), *(os.path.join("/etc", f) for f in ETC_FILES)]:
            if not os.path.isdir(top) or os.path.islink(top):
                continue
            for dirpath, _dirs, filenames in os.walk(top):
                for name in filenames:
                    p = os.path.join(dirpath, name)
                    try:
                        if os.path.stat.S_ISSOCK(os.lstat(p).st_mode):
                            found.append(p)
                    except OSError:
                        continue
        return found

    def run(self, job: dict, policy: EgressPolicy, resolver=None, secret_input: dict | None = None) -> RunResult:
        """``secret_input``: a credential for the child, sent once over standard input (never on disk)."""
        problem = self.available()
        if problem:
            raise BrowserUnavailable(problem)
        ident = self._identity()
        started = time.monotonic()
        # run_dir: owned by us (0711), so the child cannot rename what is in it (review P3-14);
        # work/: the child's own directory (job, results, evidence)
        run_dir = tempfile.mkdtemp(prefix="wcb-", dir=self.base_dir)
        os.chmod(run_dir, 0o711)
        work = os.path.join(run_dir, "work")
        os.mkdir(work, 0o700)
        proxy = None
        proc = None
        timed_out = False
        try:
            if ident:
                os.chown(work, *ident)
            # the socket lives in a directory the browser user cannot change (review P3-02): nothing can swap it
            # for a link before the proxy sets its owner and mode
            ctl = os.path.join(run_dir, "ctl")
            os.mkdir(ctl, 0o711)
            os.chmod(ctl, 0o711)
            sock = os.path.join(ctl, "proxy.sock")
            proxy = EgressProxy(sock, policy, self.limits, resolver=resolver, socket_owner=ident)
            proxy.start()
            job = {**job, "socket": "ctl/proxy.sock", "stdin_secrets": secret_input is not None}
            job_path = os.path.join(work, "job.json")
            with open(job_path, "w", encoding="utf-8") as f:
                json.dump(job, f)
            os.chmod(job_path, 0o600)
            if ident:
                os.chown(job_path, *ident)
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": run_dir, "TMPDIR": run_dir, "LANG": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1"}
            if self.browsers_path:
                env["PLAYWRIGHT_BROWSERS_PATH"] = self.browsers_path
            # PID namespace: the sandbox is its PID 1, so every process of the run dies with it (review P3-01)
            cmd = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--kill-child",
                   sys.executable, "-E", "-s", "-m", "webcheck.browser.sandbox", run_dir, CODE_PACKAGE,
                   *self.read_only_paths()]
            if ident:
                cmd = ["setpriv", f"--reuid={ident[0]}", f"--regid={ident[1]}", "--clear-groups",
                       "--inh-caps=-all", "--bounding-set=-all", *cmd]
            proc = subprocess.Popen(cmd, cwd=ROOT, env=env,
                                    stdin=subprocess.PIPE if secret_input is not None else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                                    preexec_fn=_limits)
            payload = json.dumps({k: str(v) for k, v in secret_input.items()}).encode() if secret_input else None
            try:
                _, err = proc.communicate(input=payload, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _, err = b"", b""
                # kill the PID namespace's init first: the kernel then kills every process of the run, and
                # unshare reaps it and exits (killing unshare first left the init unreaped)
                for child in _children(proc.pid):
                    try:
                        os.kill(child, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    pass
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)          # backstop: whatever is left of the session
                except ProcessLookupError:
                    pass
                if proc.poll() is None:
                    proc.wait(10)
            data, files = self._collect(work)
            if not data and err:
                log.warning("browser run produced no results", extra={"event": "browser_no_results",
                                                                       "stderr": err.decode(errors="replace")[-500:]})
            return RunResult(ok=bool(data.get("ok")) and not timed_out, timed_out=timed_out,
                             exit_code=proc.returncode, data=data, files=files,
                             egress=proxy.summary(), seconds=round(time.monotonic() - started, 2),
                             stderr=(err or b"").decode(errors="replace")[-2000:])
        finally:
            if proxy is not None:
                proxy.stop()
            shutil.rmtree(run_dir, ignore_errors=True)

    @staticmethod
    def _collect(run_dir: str) -> tuple[dict, dict[str, bytes]]:
        """Every path component is opened relative to a directory handle without following links (review
        P3-03: O_NOFOLLOW alone protects only the last component, and the child owns the run directory)."""
        nofollow_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            root_fd = os.open(run_dir, nofollow_dir)
        except OSError:
            return {}, {}
        try:
            try:
                data = json.loads(_read_untrusted("results.json", MAX_RESULTS_BYTES, dir_fd=root_fd))
                if not isinstance(data, dict):
                    return {}, {}
            except (OSError, ValueError):
                return {}, {}
            files: dict[str, bytes] = {}
            try:
                out_fd = os.open("out", nofollow_dir, dir_fd=root_fd)
            except OSError:
                return data, files
            try:
                names = [p.get(k) for p in data.get("pages", []) if isinstance(p, dict) for k in ("html", "screenshot")]
                for name in names:
                    if isinstance(name, str) and _FILE.match(name) and name not in files:
                        try:
                            files[name] = _read_untrusted(name, MAX_FILE_BYTES, dir_fd=out_fd)
                        except (OSError, ValueError):
                            continue
            finally:
                os.close(out_fd)
            return data, files
        finally:
            os.close(root_fd)
