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


def _limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))


def _read_untrusted(path: str, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not os.path.stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise ValueError("not a regular file within the size limit")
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


class BrowserRunner:
    def __init__(self, browser_user: str = "wcbrowser", browsers_path: str | None = None,
                 timeout_seconds: float = 180.0, base_dir: str | None = None, limits: Limits | None = None):
        self.browser_user = browser_user
        self.browsers_path = browsers_path or os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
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

    def available(self) -> str | None:
        """Why isolated browser runs cannot start here, or None."""
        for tool in ("unshare",) + (("setpriv",) if os.geteuid() == 0 else ()):
            if shutil.which(tool) is None:
                return f"{tool} (util-linux) is not installed"
        try:
            ident = self._identity()
        except BrowserUnavailable as exc:
            return str(exc)
        if ident is not None:                         # every parent of the run directories must be traversable
            path = os.path.abspath(self.base_dir or tempfile.gettempdir())
            while True:
                if not os.stat(path).st_mode & 0o001:
                    return f"the browser user cannot reach {path!r} (no search permission for others)"
                parent = os.path.dirname(path)
                if parent == path:
                    break
                path = parent
        try:
            import playwright  # noqa: F401
        except ImportError:
            return "Playwright is not installed"
        return None

    def run(self, job: dict, policy: EgressPolicy, resolver=None) -> RunResult:
        problem = self.available()
        if problem:
            raise BrowserUnavailable(problem)
        ident = self._identity()
        started = time.monotonic()
        run_dir = tempfile.mkdtemp(prefix="wcb-", dir=self.base_dir)
        os.chmod(run_dir, 0o700)
        proxy = None
        proc = None
        timed_out = False
        try:
            if ident:
                os.chown(run_dir, *ident)
            sock = os.path.join(run_dir, "proxy.sock")
            proxy = EgressProxy(sock, policy, self.limits, resolver=resolver, socket_owner=ident)
            proxy.start()
            job = {**job, "socket": os.path.basename(sock)}       # inside: relative to the mounted run dir
            job_path = os.path.join(run_dir, "job.json")
            with open(job_path, "w", encoding="utf-8") as f:
                json.dump(job, f)
            os.chmod(job_path, 0o600)
            if ident:
                os.chown(job_path, *ident)
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": run_dir, "TMPDIR": run_dir, "LANG": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1"}
            if self.browsers_path:
                env["PLAYWRIGHT_BROWSERS_PATH"] = self.browsers_path
            cmd = ["unshare", "--user", "--map-root-user", "--net", "--mount",
                   sys.executable, "-E", "-s", "-m", "webcheck.browser.sandbox", run_dir]
            if ident:
                cmd = ["setpriv", f"--reuid={ident[0]}", f"--regid={ident[1]}", "--clear-groups",
                       "--inh-caps=-all", "--bounding-set=-all", *cmd]
            proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True, preexec_fn=_limits)
            try:
                _, err = proc.communicate(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _, err = b"", b""
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)          # whatever is left of the whole run
                except ProcessLookupError:
                    pass
                if proc.poll() is None:
                    proc.wait(10)
            data, files = self._collect(run_dir)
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
        try:
            raw = _read_untrusted(os.path.join(run_dir, "results.json"), MAX_RESULTS_BYTES)
            data = json.loads(raw)
            if not isinstance(data, dict):
                return {}, {}
        except (OSError, ValueError):
            return {}, {}
        files: dict[str, bytes] = {}
        out = os.path.join(run_dir, "out")
        names = [p.get(k) for p in data.get("pages", []) if isinstance(p, dict) for k in ("html", "screenshot")]
        for name in names:
            if isinstance(name, str) and _FILE.match(name) and name not in files:
                try:
                    files[name] = _read_untrusted(os.path.join(out, name), MAX_FILE_BYTES)
                except (OSError, ValueError):
                    continue
        return data, files
