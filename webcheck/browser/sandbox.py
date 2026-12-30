"""Stage 1 inside the new namespaces: private mounts and loopback, then become an ordinary user.

``runner.py`` starts ``unshare --user --map-root-user --net --mount python -m webcheck.browser.sandbox
<run_dir>``. Here we are "root" only inside a fresh user namespace that owns fresh network and mount
namespaces. Two privileged steps, then we drop:

1. **Mounts.** A network namespace does not hide the filesystem, and filesystem Unix sockets ignore it:
   in testing, the sandbox could connect to PostgreSQL's socket in /tmp (Phase 3 finding P3-00). So every
   place host services put sockets or shared files gets an empty private tmpfs: ``/tmp``, ``/var/tmp``,
   ``/run`` (and ``/var/run``), ``/dev/shm``. The run directory is bind-mounted first to ``RUN_MOUNT`` (in
   the new /run), so the job, the results and the proxy's socket stay reachable, and nothing else does.
   Mount propagation is made private first, so nothing leaks back to the host.
2. **Loopback** raised (the namespace has no other interface and no route).

Then exec a second user namespace mapping us to uid 1000, so Chromium runs non-root with its own sandbox.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import fcntl
import os
import socket
import struct
import sys

SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
INNER_UID = INNER_GID = 1000
RUN_MOUNT = "/run/webcheck-run"
PRIVATE_TMPFS = ("/run", "/tmp", "/var/tmp", "/dev/shm")
MS_NOSUID, MS_NODEV, MS_BIND, MS_REC, MS_PRIVATE = 0x2, 0x4, 0x1000, 0x4000, 0x40000

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)


def _mount(source, target, fstype, flags, data=None) -> None:
    if _libc.mount(source and source.encode(), target.encode(), fstype and fstype.encode(), flags,
                   data and data.encode()) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {target}: {os.strerror(err)}")


def private_mounts(run_dir: str) -> str:
    _mount(None, "/", None, MS_REC | MS_PRIVATE)                    # nothing propagates back to the host
    keep = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY)           # the run dir, before /tmp is hidden
    try:
        _mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=1m")
        os.makedirs(RUN_MOUNT, exist_ok=True)
        _mount(f"/proc/self/fd/{keep}", RUN_MOUNT, None, MS_BIND)
    finally:
        os.close(keep)
    for path in PRIVATE_TMPFS[1:]:
        if os.path.isdir(path) and not os.path.islink(path):
            size = "512m" if path == "/dev/shm" else "256m"
            _mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, f"mode=1777,size={size}")
    return RUN_MOUNT


def loopback_up() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifr = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", flags | IFF_UP))


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m webcheck.browser.sandbox RUN_DIR", file=sys.stderr)
        return 2
    run_dir = private_mounts(argv[0])
    loopback_up()
    os.execvpe("unshare", ["unshare", "--user", f"--map-user={INNER_UID}", f"--map-group={INNER_GID}",
                           sys.executable, "-E", "-s", "-m", "webcheck.browser.child", run_dir],
               {**os.environ, "HOME": run_dir, "TMPDIR": "/tmp"})
    return 1                                                  # not reached


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
