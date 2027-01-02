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


def _start_time(pid: int) -> int | None:
    """The process's start time (clock ticks since boot): with the PID, it identifies one process for good."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def _uid_of(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace") as f:
            return next((int(line.split()[1]) for line in f if line.startswith("Uid:")), None)
    except OSError:
        return None


def _argv(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
    except OSError:
        return []


OWNER_FILE = "owner.json"


def _here() -> dict:
    """This process's PID namespace and boot: a PID and start time mean something only within both (UI-08)."""
    try:
        ns = os.stat("/proc/self/ns/pid")
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return {"pidns": f"{ns.st_dev}:{ns.st_ino}", "boot": f.read().strip()}
    except OSError:
        return {}


def write_owner(run_dir: str) -> None:
    """Record which worker process owns a run (root-only file in the run directory, never mounted inside)."""
    start = _start_time(os.getpid())
    if start is None:                     # UI-10: no record (never swept as orphaned) rather than a wrong one
        return
    path = os.path.join(run_dir, OWNER_FILE)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"pid": os.getpid(), "start": start, **_here()}, f)


def _owner_alive(run_dir: str) -> bool | None:
    """True if the run's worker is still running, False if it is gone, None if the run has no owner record."""
    try:
        fd = os.open(os.path.join(run_dir, OWNER_FILE), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding="utf-8") as f:
            owner = json.load(f)
        pid, start = int(owner["pid"]), owner.get("start")
    except (OSError, ValueError, KeyError, TypeError):
        return None
    here = _here()
    if not here or owner.get("pidns") != here.get("pidns"):
        return True                       # another PID namespace's worker (or unknown): never judged from here
    if owner.get("boot") != here.get("boot"):
        return False                      # written before a reboot: that worker is certainly gone
    return start is not None and _start_time(pid) == start


def _kill_exact(pid: int, uid: int, run_dir: str) -> bool:
    """SIGKILL ``pid`` only if it is still the browser user's process of this run (pidfd: no PID-reuse race)."""
    try:
        fd = os.pidfd_open(pid)
    except (OSError, AttributeError):
        return False
    try:
        if _uid_of(pid) != uid or run_dir not in _argv(pid):         # checked after the pidfd pins the process
            return False
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def sweep_orphans(uid: int, base_dir: str | None = None, max_age: float = 600.0) -> dict:
    """Review P3-17: end browser sandboxes whose worker died, and remove their run directories.

    Positive proof only (reviews UI-01/02/03): every run directory records its worker (PID and start time). A run
    is orphaned only when that exact worker process no longer exists. Its sandbox processes are found by the run
    directory in their arguments (the outer ``unshare`` and the namespace's init carry it; killing the init ends
    every process in the run's PID namespace) and killed through a pidfd after re-checking user and arguments.
    Runs of live workers, including a worker that is PID 1 in a container, are never touched; no other process is
    ever signalled. Runs recorded by a worker in another PID namespace are never judged (UI-08). Run
    directories without an owner record (older versions) are removed after ``max_age``; a browser-user process
    that names a stale run directory in its arguments is killed with it."""
    killed, removed = [], []
    base = base_dir or tempfile.gettempdir()
    try:
        names = [n for n in os.listdir(base) if n.startswith("wcb-")]
    except OSError:
        names = []
    for name in names:
        path = os.path.join(base, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not os.path.isdir(path) or os.path.islink(path) or st.st_uid != os.geteuid():
            continue                                              # only run directories this account created
        alive = _owner_alive(path)
        if alive:
            continue
        if alive is None and time.time() - st.st_mtime <= max_age:
            continue
        for pid_name in os.listdir("/proc"):
            if pid_name.isdigit() and path in _argv(int(pid_name)) and _kill_exact(int(pid_name), uid, path):
                killed.append(int(pid_name))
        shutil.rmtree(path, ignore_errors=True)
        removed.append(name)
    if killed or removed:
        log.warning("orphaned browser sandboxes cleaned up", extra={"event": "browser_sweep",
                                                                    "processes": len(killed), "dirs": len(removed)})
    return {"processes": killed, "dirs": removed}


def _uid_map_is_identity(path: str = "/proc/self/uid_map") -> bool:
    """True when uid 0 here is uid 0 of the host (no user-namespace remapping)."""
    try:
        with open(path) as f:
            for line in f:
                inside, outside, _count = (int(x) for x in line.split())
                if inside == 0:
                    return outside == 0
    except (OSError, ValueError):
        return True                                        # unknown: assume the worst
    return False


def host_root_refusal(environ=None, euid: int | None = None, uid_map: str = "/proc/self/uid_map") -> str | None:
    """Independent review FR-06: the browser renders hostile pages, so its worker must not be the host's real root (a sandbox escape would then be host root). Allowed: a non-root worker, or root inside a
    user namespace (Docker userns-remap, rootless Docker, Kubernetes user namespaces). An operator who accepts the
    risk sets WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1 (logged at every refusal check)."""
    environ = os.environ if environ is None else environ
    # every environment (re-review of FR-06: production refuses real-site browser runs anyway, so a production-only
    # guard never ran where the browser does run)
    if (os.geteuid() if euid is None else euid) != 0 or not _uid_map_is_identity(uid_map):
        return None
    if environ.get("WEBCHECK_BROWSER_ALLOW_HOST_ROOT") == "1":
        log.warning("browser worker runs as the host's root (WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1)",
                    extra={"event": "browser_host_root"})
        return None
    return ("the browser worker runs as the host's root without a user namespace: run it as a non-root user or "
            "with user-namespace remapping (docs/DEPLOYMENT.md), or set WEBCHECK_BROWSER_ALLOW_HOST_ROOT=1 to "
            "accept the risk")


def signin_lock_for(job: dict, secret_input: dict | None) -> tuple[tuple[str, int] | None, str | None]:
    """Review SR-12/SR-13: a form-login run starts with the egress proxy allowing only the target origin; the child
    lifts that with a one-time token once its sign-in guard is lifted. Other credentials add nothing to a form."""
    if not secret_input or secret_input.get("kind") != "form_login":
        return None, None
    import secrets as _secrets
    from urllib.parse import urlsplit
    from webcheck.browser.proxy import normalise_host
    try:
        p = urlsplit(str(job.get("target_origin") or ""))
        # review SR-18: the same form the proxy compares with (IPv6 in its canonical form)
        raw = p.hostname or ""
        host = normalise_host(f"[{raw}]" if ":" in raw else raw) or ""
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        host, port = "", 0
    if not host:                                  # no target: nothing may be reached until the child unlocks
        host, port = "invalid.", 0
    return (host, port), _secrets.token_urlsafe(32)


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
        # as root the sandboxes run as the browser user; otherwise as this account (development and CI)
        uid = ident[0] if ident else os.geteuid()
        return sweep_orphans(uid, self.base_dir, max_age=self.timeout + 300)

    def available(self) -> str | None:
        """Why isolated browser runs cannot start here, or None."""
        refused = host_root_refusal()
        if refused:
            return refused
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
        from webcheck.browser.pin import check_environment
        # SEC-06: with WEBCHECK_BROWSER_MANIFEST set, only the recorded build runs (hashed once per process);
        # checked before anything else about Playwright, so a mismatch is reported whatever else is missing
        refused = check_environment(self.browsers_path)
        if refused:
            return refused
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
        write_owner(run_dir)                                          # P3-17: who owns this run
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
            lock, token = signin_lock_for(job, secret_input)
            proxy = EgressProxy(sock, policy, self.limits, resolver=resolver, socket_owner=ident,
                                signin_lock=lock, unlock_token=token)
            proxy.start()
            job = {**job, "socket": "ctl/proxy.sock", "stdin_secrets": secret_input is not None}
            if token:                                 # only the child reads job.json (0600); page content cannot
                job["egress_unlock_token"] = token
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
