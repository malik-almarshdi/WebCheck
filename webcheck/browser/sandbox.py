"""Stage 1 inside the new namespaces: bring the private loopback up, then become an ordinary user.

``runner.py`` starts ``unshare --user --map-root-user --net python -m webcheck.browser.sandbox <run_dir>``.
Here we are "root" only inside a fresh user namespace that owns a fresh network namespace (no
interfaces but a down loopback, no routes). We raise the loopback (the only privileged step), then
exec a second user namespace that maps us to uid 1000, so Chromium runs non-root and can set up its
own sandbox. Nothing here can reach the host's network: the namespace has no route anywhere.
"""
from __future__ import annotations

import fcntl
import os
import socket
import struct
import sys

SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
INNER_UID = INNER_GID = 1000


def loopback_up() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifr = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", flags | IFF_UP))


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m webcheck.browser.sandbox RUN_DIR", file=sys.stderr)
        return 2
    loopback_up()
    os.execvp("unshare", ["unshare", "--user", f"--map-user={INNER_UID}", f"--map-group={INNER_GID}",
                          sys.executable, "-E", "-s", "-m", "webcheck.browser.child", argv[0]])
    return 1                                                  # not reached


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
