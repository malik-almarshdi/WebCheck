#!/usr/bin/env python3
"""Build deploy/seccomp/webcheck-browser-worker.json: Docker's default seccomp profile plus exactly the system calls
the isolated browser sandbox (webcheck/browser/sandbox.py) and Chromium's own namespace sandbox need.

Docker's default profile allows unshare/mount/umount2/setns and namespace-creating clone only to containers that
hold CAP_SYS_ADMIN, and pivot_root never. The browser worker must NOT get CAP_SYS_ADMIN (it would be valid in the
container's own namespaces); in a *new* user namespace the kernel grants these operations without any capability
in the container, so only the seccomp filter stands in the way. This adds one rule allowing:

    unshare, clone (namespace flags), mount, umount2, pivot_root, mount_setattr  -- webcheck.browser.sandbox
    chroot                                                                      -- Chromium's namespace sandbox

Everything else is exactly the default profile (keyctl, bpf, perf_event_open, ptrace below 4.8, ... stay
blocked). Reproduce:

    curl -sSfLo /tmp/moby-default.json \\
      https://raw.githubusercontent.com/moby/profiles/8c7b0d245fcc96dcb12ded02e1c2a976933cda90/seccomp/default.json
    sha256sum /tmp/moby-default.json   # 3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406
    python3 deploy/seccomp/make_worker_profile.py /tmp/moby-default.json deploy/seccomp/webcheck-browser-worker.json

The default profile is Apache-2.0 (moby/profiles); the generated file keeps that licence.
"""
from __future__ import annotations

import hashlib
import json
import sys

UPSTREAM_SHA256 = "3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406"
EXTRA = ["unshare", "clone", "mount", "umount2", "pivot_root", "mount_setattr", "chroot"]


def main(src: str, dst: str) -> int:
    raw = open(src, "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != UPSTREAM_SHA256:
        print(f"{src}: SHA-256 {digest} is not the reviewed upstream profile {UPSTREAM_SHA256}", file=sys.stderr)
        return 1
    profile = json.loads(raw)
    profile["syscalls"].append({
        "names": EXTRA,
        "action": "SCMP_ACT_ALLOW",
        "comment": "WebCheck browser sandbox: user/mount/PID/network namespaces without CAP_SYS_ADMIN "
                   "(deploy/seccomp/make_worker_profile.py)",
    })
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=1)
        f.write("\n")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: make_worker_profile.py MOBY_DEFAULT_JSON OUTPUT_JSON", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1], sys.argv[2]))
