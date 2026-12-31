"""The browser build manifest (security review SEC-06): which Playwright and which Chromium render hostile pages.

``requirements-worker-lock.txt`` pins Playwright and its dependencies by hash at *install* time. This module pins
what is on disk at *run* time: the Playwright version, its Node driver, and every file of the Chromium builds it
launches (the full browser and the headless shell of the revision the installed Playwright expects), each with
its SHA-256.

* ``python -m webcheck browser-manifest write PATH`` records them (on the build machine or in the image build,
  after ``python -m playwright install chromium``);
* ``python -m webcheck browser-manifest verify PATH`` recomputes everything and exits 1 listing every
  difference (exit 2: the manifest cannot be read or the arguments are wrong);
* with ``WEBCHECK_BROWSER_MANIFEST=PATH`` set, the browser runner refuses to start a run unless the installation
  matches (``check_environment``). The full hash is computed once per process; later runs only compare the
  ``stat`` of every recorded file and directory with what was verified (cheap), and hash again if anything
  changed.

The manifest is trusted input: keep it where the worker's account cannot write (root-owned, mode 0644, or a
read-only image layer / volume). A world-writable manifest is refused.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import stat
import sys
import threading
import time

ENV = "WEBCHECK_BROWSER_MANIFEST"
MANIFEST_VERSION = 1
# browsers.json name -> Playwright's directory prefix and the executable it starts, newest layout first
BROWSERS = {
    "chromium": ("chromium", ("chrome-linux64/chrome", "chrome-linux/chrome")),
    "chromium-headless-shell": ("chromium_headless_shell",
                                ("chrome-headless-shell-linux64/chrome-headless-shell",
                                 "chrome-headless-shell-linux/chrome-headless-shell")),
}
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_PROBLEMS_SHOWN = 10


class PinError(RuntimeError):
    """The manifest or the installation cannot be read (as opposed to: it was read and differs)."""


# -- what is installed ------------------------------------------------------------------------------------------
def browsers_path(explicit: str | None = None) -> str:
    """Where Playwright looks for browsers: the same resolution as ``BrowserRunner``."""
    return explicit or os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or os.path.expanduser("~/.cache/ms-playwright")


def _playwright_dir() -> str:
    spec = importlib.util.find_spec("playwright")
    if spec is None or not spec.submodule_search_locations:
        raise PinError("Playwright is not installed (pip install --require-hashes -r requirements-worker-lock.txt)")
    return os.path.realpath(list(spec.submodule_search_locations)[0])


def _playwright_version() -> str:
    try:
        return importlib.metadata.version("playwright")
    except importlib.metadata.PackageNotFoundError:
        raise PinError("Playwright's package metadata is missing") from None


def playwright_info() -> dict:
    """The installed Playwright's version and the browser revisions it will launch (its browsers.json)."""
    pkg = _playwright_dir()
    version = _playwright_version()
    path = os.path.join(pkg, "driver", "package", "browsers.json")
    try:
        with open(path, encoding="utf-8") as f:
            listed = {b.get("name"): b for b in json.load(f).get("browsers", []) if isinstance(b, dict)}
    except (OSError, ValueError) as exc:
        raise PinError(f"cannot read Playwright's browsers.json ({exc})") from None
    browsers = {}
    for name in BROWSERS:
        if name in listed and listed[name].get("revision"):
            browsers[name] = {"revision": str(listed[name]["revision"]),
                              "browser_version": str(listed[name].get("browserVersion") or "")}
    if "chromium" not in browsers:
        raise PinError("Playwright's browsers.json lists no Chromium build")
    return {"version": version, "driver_dir": os.path.join(pkg, "driver"), "browsers": browsers}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_tree(root: str) -> dict[str, dict]:
    """Every entry below ``root`` (sorted, relative, never following links): files with SHA-256 and size,
    links with their target, and any other kind of file recorded as such (it then never matches a file)."""
    out: dict[str, dict] = {}
    if not os.path.isdir(root) or os.path.islink(root):
        raise PinError(f"{root} is not a directory")
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = {"link": os.readlink(full)}
            elif stat.S_ISREG(st.st_mode):
                out[rel] = {"sha256": _sha256(full), "size": st.st_size,
                            "exec": bool(st.st_mode & 0o111)}
            elif not stat.S_ISDIR(st.st_mode):
                out[rel] = {"other": stat.S_IFMT(st.st_mode)}
    return out


def _browser_dir(bp: str, name: str, revision: str) -> str:
    return os.path.join(bp, f"{BROWSERS[name][0]}-{revision}")


def _executable(root: str, name: str) -> str | None:
    return next((rel for rel in BROWSERS[name][1] if os.path.isfile(os.path.join(root, rel))), None)


def build_manifest(bp: str | None = None) -> dict:
    """What is installed now, in manifest form."""
    bp = os.path.realpath(browsers_path(bp))
    info = playwright_info()
    browsers = {}
    for name, rev in sorted(info["browsers"].items()):
        root = _browser_dir(bp, name, rev["revision"])
        if not os.path.isdir(root):
            if name == "chromium":
                raise PinError(f"Chromium {rev['revision']} is not installed in {bp} "
                               "(python -m playwright install chromium)")
            continue                                     # e.g. an older Playwright without the headless shell
        exe = _executable(root, name)
        if exe is None:
            raise PinError(f"no {name} executable in {root}")
        files = hash_tree(root)
        browsers[name] = {**rev, "dir": os.path.basename(root), "executable": exe,
                          "executable_sha256": files[exe]["sha256"], "files": files}
    return {
        "manifest_version": MANIFEST_VERSION,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "machine": platform.machine(),
        "browsers_path": bp,                             # informational: the contents are compared, not the path
        "playwright": {"version": info["version"], "driver": hash_tree(info["driver_dir"])},
        "browsers": browsers,
    }


# -- comparing ---------------------------------------------------------------------------------------------------
def _compare_tree(label: str, want: dict, have: dict) -> list[str]:
    problems = []
    for rel in sorted(set(want) | set(have)):
        if rel not in have:
            problems.append(f"{label}/{rel}: missing")
        elif rel not in want:
            problems.append(f"{label}/{rel}: not in the manifest (added)")
        elif want[rel] != have[rel]:
            w, h = want[rel], have[rel]
            if "sha256" in w and "sha256" in h and w["sha256"] != h["sha256"]:
                problems.append(f"{label}/{rel}: SHA-256 {h['sha256'][:16]}… differs from the manifest's "
                                f"{w['sha256'][:16]}…")
            else:
                problems.append(f"{label}/{rel}: differs ({h} instead of {w})")
    return problems


def compare(expected: dict, actual: dict) -> list[str]:
    """Every difference between a manifest and the installation, as readable lines (empty: they match)."""
    problems = []
    if expected.get("manifest_version") != MANIFEST_VERSION:
        return [f"unsupported manifest version {expected.get('manifest_version')!r}"]
    want_pw, have_pw = expected.get("playwright") or {}, actual["playwright"]
    if want_pw.get("version") != have_pw["version"]:
        problems.append(f"Playwright {have_pw['version']} is installed; the manifest records {want_pw.get('version')}")
    problems += _compare_tree("playwright/driver", want_pw.get("driver") or {}, have_pw["driver"])
    want_b, have_b = expected.get("browsers") or {}, actual["browsers"]
    for name in sorted(set(want_b) | set(have_b)):
        w, h = want_b.get(name), have_b.get(name)
        if h is None:
            problems.append(f"{name} {w.get('revision')}: not installed")
            continue
        if w is None:
            problems.append(f"{name} {h['revision']}: installed but not in the manifest")
            continue
        for key in ("revision", "browser_version", "executable", "executable_sha256"):
            if w.get(key) != h.get(key):
                problems.append(f"{name}: {key} is {h.get(key)!r}; the manifest records {w.get(key)!r}")
        problems += _compare_tree(h["dir"], w.get("files") or {}, h["files"])
    return problems


def read_manifest(path: str) -> dict:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise PinError(f"cannot open the browser manifest {path} ({exc.strerror or exc})") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PinError(f"the browser manifest {path} is not a regular file")
        if st.st_mode & 0o002:
            raise PinError(f"the browser manifest {path} is writable by every user; make it root-owned, mode 0644")
        data = f.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise PinError(f"the browser manifest {path} is larger than {MAX_MANIFEST_BYTES} bytes")
    try:
        manifest = json.loads(data)
    except ValueError:
        raise PinError(f"the browser manifest {path} is not valid JSON") from None
    if not isinstance(manifest, dict):
        raise PinError(f"the browser manifest {path} is not a JSON object")
    return manifest


def write(path: str, bp: str | None = None) -> dict:
    manifest = build_manifest(bp)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return manifest


def verify(path: str, bp: str | None = None) -> list[str]:
    """Differences between the manifest at ``path`` and what is installed (raises PinError if unreadable)."""
    expected = read_manifest(path)
    try:
        actual = build_manifest(bp)
    except PinError as exc:
        return [str(exc)]
    return compare(expected, actual)


# -- the runner's check, cached per process ---------------------------------------------------------------------
_lock = threading.Lock()
_cache: dict[tuple[str, str], tuple[tuple, str | None]] = {}


def _snapshot(path: str, bp: str, manifest: dict | None) -> tuple:
    """stat() of the manifest and of every recorded file and directory: a cheap proof that nothing changed."""
    def st(p):
        try:
            s = os.lstat(p)
            return (p, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_ino, s.st_dev)
        except OSError:
            return (p, None)
    items = [st(path)]
    if manifest:
        try:
            driver = os.path.join(_playwright_dir(), "driver")
        except PinError:
            driver = None
        roots = [(driver, (manifest.get("playwright") or {}).get("driver") or {})] if driver else []
        roots += [(os.path.join(bp, b.get("dir", "")), b.get("files") or {})
                  for b in (manifest.get("browsers") or {}).values() if isinstance(b, dict)]
        for root, files in roots:
            items.append(st(root))
            dirs = {os.path.dirname(rel) for rel in files}
            items += [st(os.path.join(root, rel)) for rel in sorted(set(files) | dirs) if rel]
    return tuple(items)


def check_environment(bp: str | None = None, environ=None) -> str | None:
    """Why browser runs must not start (``WEBCHECK_BROWSER_MANIFEST`` is set and does not match), or None.
    Unset: no check (None)."""
    environ = os.environ if environ is None else environ
    path = (environ.get(ENV) or "").strip()
    if not path:
        return None
    path = os.path.abspath(path)
    bp = os.path.realpath(browsers_path(bp))
    key = (path, bp)
    with _lock:
        try:
            manifest = read_manifest(path)
        except PinError:
            manifest = None
        # taken BEFORE hashing: a change during the hash makes the next call's snapshot differ, so it hashes again
        snap = _snapshot(path, bp, manifest)
        cached = _cache.get(key)
        if cached is not None and cached[0] == snap:
            return cached[1]
        problem = _verify_message(path, bp)
        _cache[key] = (snap, problem)
        return problem


def _verify_message(path: str, bp: str) -> str | None:
    try:
        problems = verify(path, bp)
    except PinError as exc:
        return f"{ENV}: {exc}"
    if not problems:
        return None
    shown = "; ".join(problems[:MAX_PROBLEMS_SHOWN])
    more = f" (and {len(problems) - MAX_PROBLEMS_SHOWN} more)" if len(problems) > MAX_PROBLEMS_SHOWN else ""
    return (f"the installed browser does not match the manifest {path} ({ENV}): {shown}{more}. Reinstall the "
            "pinned build (requirements-worker-lock.txt, python -m playwright install chromium) or, after review, "
            "write a new manifest (python -m webcheck browser-manifest write)")


def clear_cache() -> None:
    with _lock:
        _cache.clear()


# -- command line ------------------------------------------------------------------------------------------------
USAGE = ("Usage: python -m webcheck browser-manifest write PATH [--browsers-path DIR]\n"
         "       python -m webcheck browser-manifest verify PATH [--browsers-path DIR]")


def cli(args: list[str]) -> int:
    bp = None
    if "--browsers-path" in args:
        i = args.index("--browsers-path")
        if i + 1 >= len(args):
            print(USAGE, file=sys.stderr)
            return 2
        bp = args[i + 1]
        args = args[:i] + args[i + 2:]
    if len(args) != 2 or args[0] not in ("write", "verify"):
        print(USAGE, file=sys.stderr)
        return 2
    action, path = args
    try:
        if action == "write":
            m = write(path, bp)
            for name, b in sorted(m["browsers"].items()):
                print(f"{name} {b['browser_version']} (revision {b['revision']}): {b['executable']} "
                      f"sha256 {b['executable_sha256']}, {len(b['files'])} entries")
            print(f"Playwright {m['playwright']['version']} ({len(m['playwright']['driver'])} driver entries). "
                  f"Wrote {path}.")
            return 0
        problems = verify(path, bp)
    except PinError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if problems:
        print(f"The installed browser does NOT match {path}:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    m = read_manifest(path)
    names = ", ".join(f"{n} {b.get('browser_version')} (revision {b.get('revision')})"
                      for n, b in sorted((m.get("browsers") or {}).items()))
    print(f"OK: Playwright {m['playwright']['version']}, {names} match {path}.")
    return 0
