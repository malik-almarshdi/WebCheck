"""Stage 1 inside the new namespaces: a minimal private root and loopback, then an ordinary user.

``runner.py`` starts ``unshare --user --map-root-user --net --mount --pid --fork --kill-child python -m
webcheck.browser.sandbox <run_dir> <ro_path>...``. We are "root" only inside a fresh user namespace that owns
fresh network, mount and PID namespaces, and this process is PID 1 of its PID namespace: when it ends, the
kernel kills every process of the run (setsid or double-forked ones included), and no run can see or signal
another (review P3-01).

1. **A minimal root (review P3-04, P3-00).** A network namespace hides neither the filesystem nor its Unix
   sockets (in testing the sandbox could reach PostgreSQL's socket and read host configuration). We build a
   new root on a private tmpfs that holds only, read-only and ``nosuid,nodev``: the system libraries and
   executables (``/usr`` and the merged-usr links), the Python installation and its packages, the browsers,
   the application code, and a short list of ``/etc`` files Chromium and Python need; plus a fresh ``/tmp``,
   ``/dev`` (null, zero, random, urandom; a private ``/dev/shm``), ``/proc`` for this PID namespace, and the
   run directory (read-write) at ``RUN_MOUNT``. Then ``pivot_root`` and detach the old root: nothing else of
   the host is reachable, and mount propagation is private so nothing leaks back.
2. **Loopback** raised (the namespace has no other interface and no route).

Then exec a second user namespace mapping us to uid 1000, so Chromium runs non-root with its own sandbox.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import fcntl
import os
import platform
import socket
import stat
import struct
import sys

SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
INNER_UID = INNER_GID = 1000
NEW_ROOT = "/run/webcheck-root"            # built on a private tmpfs over /run before pivoting
RUN_MOUNT = "/run/webcheck-run"            # the run directory, inside the new root
CODE_MOUNT = "/opt/webcheck-code"          # only the `webcheck` package is bound under it (review P3-09)
OUT_MOUNT = "/run/webcheck-out"            # the child's only writable output: a size-limited private tmpfs (P3-18)
OUT_SIZE, OUT_INODES = 64 * 1024 * 1024, 1024
_OUT_FILE = __import__("re").compile(r"^(page|shot)-\d{1,4}\.(html|png)$")
ETC_FILES = ("passwd", "group", "nsswitch.conf", "hosts", "localtime", "ld.so.cache", "ld.so.conf",
             # /etc/ssl/certs only, never /etc/ssl/private (security review SEC-11)
             "ld.so.conf.d", "fonts", "ssl/certs", "ssl/openssl.cnf", "ca-certificates", "alternatives", "mime.types", "os-release")
DEV_NODES = ("null", "zero", "full", "random", "urandom")
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 0x1, 0x2, 0x4, 0x20, 0x1000, 0x4000, 0x40000
MNT_DETACH = 2
SYS_PIVOT_ROOT = {"x86_64": 155, "aarch64": 41}.get(platform.machine())
SYS_MOUNT_SETATTR = 442                    # same number on x86_64 and aarch64 (Linux 5.12+)
AT_FDCWD, AT_RECURSIVE = -100, 0x8000
MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NODEV = 0x1, 0x2, 0x4


class _MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64), ("propagation", ctypes.c_uint64),
                ("userns_fd", ctypes.c_uint64)]

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)


def _check(rc: int, what: str) -> None:
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")


def _mount(source, target, fstype, flags, data=None) -> None:
    _check(_libc.mount(source and source.encode(), target.encode(), fstype and fstype.encode(), flags,
                       data and data.encode()), f"mount {target}")


def _bind(src: str, dst: str, readonly: bool = True) -> None:
    if os.path.isdir(src):
        os.makedirs(dst, exist_ok=True)
    else:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if not os.path.exists(dst):
            open(dst, "w").close()
    _mount(src, dst, None, MS_BIND | MS_REC)
    if readonly:
        _readonly_recursive(dst)


def _readonly_recursive(path: str) -> None:
    """Read-only, nosuid, nodev for the mount *and every submount under it* (review P3-11: a plain remount
    only changes the top mount, so a volume mounted inside a bound tree stayed writable)."""
    attr = _MountAttr(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV, 0, 0, 0)
    if _libc.syscall(SYS_MOUNT_SETATTR, AT_FDCWD, path.encode(), AT_RECURSIVE, ctypes.byref(attr),
                     ctypes.sizeof(attr)) == 0:
        return
    targets = [path]                                  # older kernels: every mount at or below path, top first
    with open("/proc/self/mountinfo") as f:
        for line in f:
            mp = line.split()[4]
            if mp.startswith(path.rstrip("/") + "/"):
                targets.append(mp)
    for t in sorted(targets, key=len):
        _mount(None, t, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)


def _place(src: str, newroot: str, readonly: bool = True) -> None:
    """Bind ``src`` at the same path in the new root (recreating symbolic links as links)."""
    if not os.path.lexists(src):
        return
    dst = newroot + src
    if os.path.islink(src):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if not os.path.lexists(dst):
            os.symlink(os.readlink(src), dst)
        _place(os.path.realpath(src), newroot, readonly)
        return
    if os.path.exists(dst) and os.path.ismount(dst):
        return
    _bind(src, dst, readonly)


def build_root(run_dir: str, ro_paths: list[str], code_package: str) -> None:
    _mount(None, "/", None, MS_REC | MS_PRIVATE)                      # nothing propagates back to the host
    keep = os.open(run_dir, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)    # no read permission needed (0711)
    try:
        _mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=4m")
        os.makedirs(NEW_ROOT)
        _mount("tmpfs", NEW_ROOT, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=16m")
        r = NEW_ROOT
        os.makedirs(r + "/tmp", exist_ok=True)        # before the binds, so nothing bound under /tmp is hidden (P3-16)
        _mount("tmpfs", r + "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=256m")
        for top in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"):
            _place(top, r)
        for f in ETC_FILES:
            _place(os.path.join("/etc", f), r)
        for p in sorted(set(ro_paths), key=len):
            _place(p, r)
        _bind(code_package, r + CODE_MOUNT + "/" + os.path.basename(code_package))   # the package, not the app dir
        os.makedirs(r + "/dev", exist_ok=True)
        _mount("tmpfs", r + "/dev", "tmpfs", MS_NOSUID, "mode=0755,size=1m")
        for node in DEV_NODES:
            _bind("/dev/" + node, r + "/dev/" + node, readonly=False)
        os.makedirs(r + "/dev/shm")
        _mount("tmpfs", r + "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=512m")
        os.makedirs(r + "/proc", exist_ok=True)
        _mount("proc", r + "/proc", "proc", MS_NOSUID | MS_NODEV)          # this PID namespace only
        os.makedirs(r + RUN_MOUNT, exist_ok=True)
        os.makedirs(r + OUT_MOUNT, exist_ok=True)          # mounted after the root becomes read-only
        _mount(f"/proc/self/fd/{keep}", r + RUN_MOUNT, None, MS_BIND)
    finally:
        os.close(keep)
    os.makedirs(r + "/.oldroot")
    if SYS_PIVOT_ROOT is None:
        raise OSError("pivot_root: unsupported architecture")
    _check(_libc.syscall(SYS_PIVOT_ROOT, r.encode(), (r + "/.oldroot").encode()), "pivot_root")
    os.chdir("/")
    _check(_libc.umount2(b"/.oldroot", MNT_DETACH), "umount old root")
    os.rmdir("/.oldroot")
    _mount(None, "/", None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)   # the root dir itself
    # review P3-18: the run directory (on the host's disk) is read-only while the child runs; the child writes
    # only to a private tmpfs capped in bytes and files, copied out with limits when it is done
    _mount(None, RUN_MOUNT, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)
    _mount("tmpfs", OUT_MOUNT, "tmpfs", MS_NOSUID | MS_NODEV, f"mode=0755,size={OUT_SIZE},nr_inodes={OUT_INODES}")


def _copy_untrusted(src_dir_fd: int, name: str, dst_dir: str, limit: int) -> int:
    """Copy one regular file the child wrote, never through a link, FIFO or device, within ``limit``."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src_dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return 0
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            return 0
    finally:
        os.close(fd)
    out = os.open(os.path.join(dst_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(out, data)
    finally:
        os.close(out)
    return len(data)


def copy_outputs(dst: str, total_limit: int = OUT_SIZE) -> None:
    """After the child exits: results.json and out/<page|shot>-N.<html|png> only, within the byte budget."""
    _mount(None, RUN_MOUNT, None, MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV)      # writable again, for us only
    nofollow_dir = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    src = os.open(OUT_MOUNT, nofollow_dir)
    budget = total_limit
    try:
        try:
            budget -= _copy_untrusted(src, "results.json", dst, min(20 * 1024 * 1024, budget))
        except OSError:
            return
        try:
            out_fd = os.open("out", nofollow_dir, dir_fd=src)
        except OSError:
            return
        try:
            os.makedirs(os.path.join(dst, "out"), mode=0o700, exist_ok=True)
            for name in sorted(os.listdir(out_fd))[:500]:
                if budget <= 0:
                    break
                if _OUT_FILE.match(name):
                    try:
                        budget -= _copy_untrusted(out_fd, name, os.path.join(dst, "out"), min(10 * 1024 * 1024, budget))
                    except OSError:
                        continue
        finally:
            os.close(out_fd)
    finally:
        os.close(src)


def loopback_up() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifr = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", flags | IFF_UP))


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: python -m webcheck.browser.sandbox RUN_DIR CODE_PACKAGE [READ_ONLY_PATH...]", file=sys.stderr)
        return 2
    build_root(argv[0], argv[2:], argv[1])
    os.chdir(CODE_MOUNT)                     # `python -m webcheck.browser.child` finds the package here only
    loopback_up()
    pid = os.fork()                          # PID 1 stays as the reaper; its exit ends the whole namespace
    if pid == 0:
        os.execvpe("unshare", ["unshare", "--user", f"--map-user={INNER_UID}", f"--map-group={INNER_GID}",
                               sys.executable, "-E", "-s", "-m", "webcheck.browser.child", RUN_MOUNT + "/work",
                               OUT_MOUNT],
                   {**os.environ, "HOME": "/tmp", "TMPDIR": "/tmp"})
    status = 0
    while True:                              # reap everything; return when the child is done
        try:
            done, st = os.wait()
        except ChildProcessError:
            break
        if done == pid:
            status = os.waitstatus_to_exitcode(st)
            break
    try:
        copy_outputs(RUN_MOUNT + "/work")
    except OSError:
        status = status or 1
    return status if status >= 0 else 1      # returning kills every remaining process of the run


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
