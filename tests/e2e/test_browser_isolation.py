"""Phase 3: a real Chromium in the sandbox cannot reach prohibited destinations.

Needs Playwright + Chromium and unprivileged user namespaces (util-linux ``unshare``). CI's browser job sets
WEBCHECK_E2E_REQUIRED=1 (and enables user namespaces), so missing isolation fails instead of skipping.
Every test runs against local synthetic services: an allowed fixture site and a "secret" service that
counts every connection it receives (it must stay at zero).
"""
import os
import socket
import socketserver
import threading
import time

import pytest

pytestmark = pytest.mark.e2e
REQUIRED = os.environ.get("WEBCHECK_E2E_REQUIRED") == "1"

from webcheck.browser.proxy import EgressPolicy  # noqa: E402
from webcheck.browser.runner import BrowserRunner  # noqa: E402

_problem = BrowserRunner().available()
if _problem:
    if REQUIRED:
        raise RuntimeError(f"isolated browser runs are required but unavailable: {_problem}")
    pytest.skip(f"isolated browser runs unavailable: {_problem}", allow_module_level=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, pages=None):
        self.hits = 0
        self.pages = pages or {}

        class H(socketserver.StreamRequestHandler):
            def handle(h):
                self.hits += 1
                line = h.rfile.readline().decode("latin-1")
                while h.rfile.readline() not in (b"\r\n", b""):
                    pass
                path = line.split(" ")[1] if " " in line else "/"
                status, headers, body = self.pages.get(path, (404, {}, b"not found"))
                if callable(body):
                    body = body()
                h.wfile.write(f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\nConnection: close\r\n".encode()
                              + b"".join(f"{k}: {v}\r\n".encode() for k, v in headers.items()) + b"\r\n" + body)
        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]


@pytest.fixture()
def world():
    secret = Server({"/": (200, {}, b"secret")})
    S = secret.port
    html = {"Content-Type": "text/html"}
    hostile = f"""<html><head><title>Hostile</title></head><body>
      <img src="http://127.0.0.1:{S}/img"><img src="http://169.254.169.254/latest/meta-data/">
      <iframe src="http://127.0.0.1:{S}/frame"></iframe><link rel="prefetch" href="http://127.0.0.1:{S}/prefetch">
      <script>
        fetch("http://127.0.0.1:{S}/fetch").catch(()=>{{}});
        fetch("http://[::1]:{S}/v6").catch(()=>{{}});
        fetch("http://10.0.0.1/internal").catch(()=>{{}});
        try {{ new WebSocket("ws://127.0.0.1:{S}/ws"); }} catch (e) {{}}
        navigator.sendBeacon("http://127.0.0.1:{S}/beacon", "x");
        if (!("serviceWorker" in navigator)) console.error("sw:unavailable");
        else navigator.serviceWorker.register("/sw.js").then(() => console.error("sw:registered"),
                                                             () => console.error("sw:refused"));
      </script></body></html>""".encode()
    site = Server({
        "/": (200, html, hostile),
        "/redirect": (302, {"Location": f"http://127.0.0.1:{S}/redirected"}, b""),
        "/sw.js": (200, {"Content-Type": "application/javascript"}, b"self.addEventListener('fetch', () => {});"),
        "/secret-text": (200, html, b"<html><body><p>Your key: tok-SECRET-1234</p></body></html>"),
        "/hang": (200, html, lambda: time.sleep(60) or b""),
    })
    policy = EgressPolicy(scope=("127.0.0.1",), dev_loopback={"127.0.0.1": {site.port}}, production=False)
    yield site, secret, policy
    for s in (site, secret):
        s.shutdown()
        s.server_close()


@pytest.fixture()
def tmp_path():
    """Run directories under a directory the (unprivileged) browser user can traverse."""
    import shutil
    import tempfile
    d = tempfile.mkdtemp(prefix="wcb-tests-")
    os.chmod(d, 0o711)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _runner(tmp_path, **kw):
    return BrowserRunner(browsers_path=os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or None, base_dir=str(tmp_path), **kw)


def _run_processes() -> list[str]:
    """Processes of a browser run still alive: the browser user's (when root), or the sandbox modules."""
    import re
    import subprocess
    lines = subprocess.run(["ps", "-eo", "user:20,args"], capture_output=True, text=True).stdout.splitlines()[1:]
    mine = re.compile(r"^\S+\s+\S*python\S*\s+(-\S+\s+)*-m\s+webcheck\.browser\.(child|sandbox)\b")
    return [ln for ln in lines if mine.match(ln) or (os.geteuid() == 0 and ln.split()[0] == "wcbrowser")]


def _host_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))                              # no packet is sent: picks the outgoing address
        return s.getsockname()[0]
    except OSError:
        return "192.0.2.1"
    finally:
        s.close()


def test_the_sandbox_has_no_network_but_its_own_loopback(world, tmp_path):
    site, secret, policy = world
    probes = [["1.1.1.1", 443], ["8.8.8.8", 53], ["10.0.0.1", 80], ["169.254.169.254", 80], ["127.0.0.1", secret.port],
              [_host_ip(), secret.port]]
    r = _runner(tmp_path).run({"pages": [], "direct_probes": probes}, policy)
    assert r.ok, (r.data, r.stderr)
    assert [p["connected"] for p in r.data["direct_probes"]] == [False] * len(probes), r.data["direct_probes"]
    assert r.data["interfaces"] == ["lo"] and r.data["uid"] != 0
    assert secret.hits == 0


def test_host_unix_sockets_and_shared_directories_are_hidden(world, tmp_path):
    """Phase 3 finding P3-00: a network namespace does not hide filesystem sockets. In testing the sandbox
    could reach PostgreSQL's socket in /tmp; private tmpfs mounts now hide /tmp, /var/tmp, /run, /dev/shm."""
    import glob
    site, secret, policy = world
    host_sockets = [p for p in glob.glob("/tmp/.s.PGSQL.*") + glob.glob("/run/**/*.sock", recursive=True)
                    + glob.glob("/var/run/postgresql/.s.PGSQL.*") + ["/var/run/docker.sock"]
                    if not p.endswith(".lock")]
    marker = os.path.join("/tmp", f"wcb-host-marker-{os.getpid()}")
    open(marker, "w").close()
    try:
        r = _runner(tmp_path).run({"pages": [], "socket_probes": host_sockets,
                                   "list_dirs": ["/tmp", "/var/tmp", "/dev/shm", "/run"]}, policy)
    finally:
        os.unlink(marker)
    assert r.ok, (r.data, r.stderr)
    assert not any(p["connected"] for p in r.data["socket_probes"]), r.data["socket_probes"]
    assert r.data["listings"]["/tmp"] == [] and os.path.basename(marker) not in str(r.data["listings"])
    assert r.data["listings"]["/run"] == ["webcheck-out", "webcheck-run"]


def test_the_sandbox_sees_a_minimal_read_only_root_and_only_its_own_processes(world, tmp_path):
    """Review P3-04 and P3-01: no host files outside the read-only essentials; a private PID namespace."""
    import subprocess
    site, secret, policy = world
    roots = [d for d in ("/tmp", "/run", "/var", "/home", "/root", "/srv", "/opt", "/mnt") if os.path.isdir(d)]
    try:                                       # where host services put sockets (a whole-disk find is too slow in CI)
        found = subprocess.run(["find", *roots, "-type", "s"], capture_output=True, text=True, timeout=180).stdout
    except subprocess.TimeoutExpired as exc:
        found = (exc.stdout or b"").decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
    host_sockets = [p for p in found.split() if not p.startswith("/proc")] or ["/tmp/.s.PGSQL.5432"]
    sensitive = ["/etc/shadow", "/etc/postgresql", "/root/.bashrc", "/var/lib/postgresql", "/home",
                 "/etc/ssh/sshd_config", "/var/log/syslog"]
    sensitive_files = [p for p in sensitive if os.path.isfile(p)]
    sensitive_files += [os.path.join(p, f) for p in sensitive if os.path.isdir(p) for f in os.listdir(p)[:3]
                        if os.path.isfile(os.path.join(p, f))]
    r = _runner(tmp_path).run({"pages": [], "socket_probes": host_sockets, "read_paths": sensitive_files}, policy)
    assert r.ok, (r.data, r.stderr)
    assert host_sockets and not any(p["connected"] for p in r.data["socket_probes"]), r.data["socket_probes"]
    assert not any(r.data["readable"].values()), r.data["readable"]
    assert set(r.data["root_entries"]) <= {"usr", "bin", "sbin", "lib", "lib64", "lib32", "libx32", "etc", "tmp",
                                            "dev", "proc", "run", "opt", "home", "root", "srv", "var", "mnt"}
    assert "home" not in r.data["root_entries"] or os.path.realpath(".").startswith("/home")
    assert r.data["write_root"] is False
    procs = r.data["processes"]
    assert len(procs) < 10 and not any("postgres" in p or "pytest" in p for p in procs), procs


def test_a_double_forked_process_cannot_outlive_its_run(world, tmp_path):
    """Review P3-01: a setsid, double-forked process used to survive killpg."""
    import uuid
    site, secret, policy = world
    token = f"wcb-escapee-{uuid.uuid4().hex}"
    r = _runner(tmp_path).run({"pages": [], "escapee": token}, policy)
    assert r.ok, (r.data, r.stderr)
    assert any(token in p for p in r.data["processes"])             # it was running inside the run ...
    time.sleep(1)
    import subprocess
    args = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout.splitlines()
    assert not [a for a in args if a.split()[-1:] == [token]]       # ... and died with it
    assert not _run_processes()


def test_a_hostile_page_cannot_reach_forbidden_destinations(world, tmp_path):
    site, secret, policy = world
    base = f"http://127.0.0.1:{site.port}"
    r = _runner(tmp_path).run({"pages": [f"{base}/", f"{base}/redirect"], "page_timeout_ms": 8000}, policy)
    assert r.ok, r.data
    assert secret.hits == 0                                      # the forbidden service never saw a connection
    refused = {(e.get("host"), e.get("port")) for e in r.egress["events"] if not e.get("allowed")}
    assert ("127.0.0.1", secret.port) in refused and ("169.254.169.254", 80) in refused
    assert all(e.get("host") == "127.0.0.1" and e.get("port") == site.port
               for e in r.egress["events"] if e.get("allowed"))
    hostile, redirected = r.data["pages"]
    assert hostile["status"] == 200 and hostile["title"] == "Hostile"
    assert any("sw:unavailable" in c["text"] for c in hostile["console"]), hostile["console"]
    # the redirect to the forbidden service got the proxy's refusal, never the service itself
    assert redirected["status"] == 403 and redirected.get("egress_refused") is True


def test_a_screenshot_is_withheld_when_a_registered_secret_is_visible(world, tmp_path):
    site, _, policy = world
    r = _runner(tmp_path).run({"pages": [f"http://127.0.0.1:{site.port}/secret-text"], "secrets": ["tok-SECRET-1234"]},
                              policy)
    page = r.data["pages"][0]
    assert page.get("screenshot_withheld") and "screenshot" not in page and not any(n.endswith(".png") for n in r.files)


def test_a_run_that_overstays_is_killed_and_leaves_nothing_behind(world, tmp_path):
    site, _, policy = world
    started = time.monotonic()
    r = _runner(tmp_path, timeout_seconds=8).run(
        {"pages": [f"http://127.0.0.1:{site.port}/hang"], "page_timeout_ms": 60000}, policy)
    assert r.timed_out and not r.ok and time.monotonic() - started < 30
    assert not [n for n in os.listdir(tmp_path) if n.startswith("wcb-")]       # run directory removed
    time.sleep(1)
    assert not _run_processes()



def test_the_application_directory_and_sys_path_are_not_exposed(world, tmp_path):
    """Review P3-09/P3-10: reports and dotfiles in the app directory, and sys.path directories, stay hidden."""
    import sys
    import tempfile

    from webcheck.browser import runner as rmod
    site, secret, policy = world
    planted = []
    # not a .pdf: every app start deletes leftover PDFs in reports/ (SEC-09/FR-08), so a planted .pdf could vanish
    # while another test process starts an app, and the "not readable" check would then prove nothing
    for rel in ("reports/wcb-planted-report.html", ".env-wcb-planted"):
        path = os.path.join(rmod.ROOT, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("DATABASE_URL=postgresql://app:FAKE@db/x")
        os.chmod(path, 0o644)
        planted.append(path)
    extra = tempfile.mkdtemp(prefix="wcb-syspath-")
    os.chmod(extra, 0o755)
    with open(os.path.join(extra, "notes.txt"), "w") as f:
        f.write("not for the sandbox")
    os.chmod(os.path.join(extra, "notes.txt"), 0o644)
    sys.path.insert(0, extra)
    try:
        assert extra not in _runner(tmp_path).read_only_paths()
        r = _runner(tmp_path).run({"pages": [], "read_paths": [*planted, os.path.join(extra, "notes.txt")],
                                   "rename_ctl": True}, policy)
    finally:
        sys.path.remove(extra)
        for p in planted:
            os.unlink(p)
        import shutil
        shutil.rmtree(extra, ignore_errors=True)
    assert r.ok, (r.data, r.stderr)
    assert not any(r.data["readable"].values()), r.data["readable"]
    assert r.data["ctl_renamed"] is False                              # review P3-14


def test_a_socket_where_the_sandbox_looks_refuses_the_run(tmp_path):
    """Review P3-11: a read-only mount does not stop connect()."""
    import socket as _s
    import tempfile
    browsers = tempfile.mkdtemp(prefix="wcb-browsers-")
    os.chmod(browsers, 0o755)
    sock = _s.socket(_s.AF_UNIX)
    sock.bind(os.path.join(browsers, "trap.sock"))
    try:
        problem = BrowserRunner(browsers_path=browsers, base_dir=str(tmp_path)).available()
        assert problem and "trap.sock" in problem
    finally:
        sock.close()
        import shutil
        shutil.rmtree(browsers, ignore_errors=True)


@pytest.mark.skipif(os.geteuid() != 0, reason="mounting a test submount needs root")
def test_submounts_inside_shown_paths_are_read_only_too(world, tmp_path):
    """Review P3-11: a plain remount only made the top mount read-only."""
    import subprocess
    site, secret, policy = world
    real = BrowserRunner().browsers_path
    sub = os.path.join(real, "wcb-submount-test")
    os.makedirs(sub, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=1777", "tmpfs", sub], check=True)
    try:
        r = _runner(tmp_path).run({"pages": [], "write_paths": [sub, real]}, policy)
        assert r.ok, (r.data, r.stderr)
        assert r.data["writable"] == {sub: False, real: False}
    finally:
        subprocess.run(["umount", sub], check=False)
        os.rmdir(sub)



def test_a_run_cannot_fill_the_host_disk(world, tmp_path):
    """Review P3-18: the run directory is read-only inside; output goes to a 64 MiB private tmpfs."""
    import shutil
    site, secret, policy = world
    free_before = shutil.disk_usage(tmp_path).free
    r = _runner(tmp_path).run({"pages": [], "fill_bytes": 300 * 1024 * 1024}, policy)
    assert r.ok, (r.data, r.stderr)
    assert r.data["filled"] <= 65 * 1024 * 1024, r.data["filled"]         # 0 on the run dir + at most the cap
    assert free_before - shutil.disk_usage(tmp_path).free < 32 * 1024 * 1024
