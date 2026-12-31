"""SEC-06: the hash-locked worker requirements and the browser build manifest (webcheck/browser/pin.py)."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from webcheck.browser import pin
from webcheck.browser.runner import BrowserRunner, BrowserUnavailable

ROOT = Path(__file__).resolve().parent.parent
REVISION = "1243"


# -- the worker lock ---------------------------------------------------------------------------------------------
def _pins(name):
    out = {}
    for block in re.split(r"\n(?=[a-z0-9])", (ROOT / name).read_text()):
        m = re.match(r"([a-z0-9][a-z0-9._-]*)==([^\s\\]+)", block)
        if m:
            out[m.group(1)] = (m.group(2), frozenset(re.findall(r"--hash=sha256:([0-9a-f]{64})", block)))
    return out


def test_worker_lock_pins_playwright_with_hashes_and_matches_the_runtime_lock():
    worker, runtime = _pins("requirements-worker-lock.txt"), _pins("requirements-lock.txt")
    assert worker["playwright"][0] == "1.63.0" and worker["playwright"][1]
    assert {"pyee", "greenlet"} <= set(worker)
    for name, (_, hashes) in worker.items():
        assert hashes, name                                     # installable with --require-hashes
    for name, (version, hashes) in runtime.items():             # web app and workers run the same versions
        assert worker[name] == (version, hashes), name
    assert not {"pytest", "pypdf"} & set(worker)
    dev = (ROOT / "requirements-dev.txt").read_text()
    assert re.search(r"^playwright==1\.63\.0\b", dev, re.M), "requirements-dev.txt and the worker lock disagree"


# -- a fake Playwright and browser installation ---------------------------------------------------------------
@pytest.fixture()
def install(tmp_path, monkeypatch):
    pkg = tmp_path / "site" / "playwright"
    (pkg / "driver" / "package").mkdir(parents=True)
    (pkg / "driver" / "node").write_bytes(b"\x7fELF fake node")
    (pkg / "driver" / "package" / "cli.js").write_text("// driver\n")
    (pkg / "driver" / "package" / "browsers.json").write_text(json.dumps({"browsers": [
        {"name": "chromium", "revision": REVISION, "browserVersion": "153.0.8010.12"},
        {"name": "chromium-headless-shell", "revision": REVISION, "browserVersion": "153.0.8010.12"},
        {"name": "firefox", "revision": "1543"}]}))
    bp = tmp_path / "browsers"
    full = bp / f"chromium-{REVISION}" / "chrome-linux64"
    shell = bp / f"chromium_headless_shell-{REVISION}" / "chrome-headless-shell-linux64"
    for d in (full, shell):
        d.mkdir(parents=True)
    (full / "chrome").write_bytes(b"chrome binary v1")
    (full / "chrome").chmod(0o755)
    (full / "libEGL.so").write_bytes(b"lib")
    (full / "locales").symlink_to("../real-locales")
    (shell / "chrome-headless-shell").write_bytes(b"headless shell v1")
    (shell / "chrome-headless-shell").chmod(0o755)
    (bp / ".links").mkdir()                                      # Playwright's registry: not part of a build
    monkeypatch.setattr(pin, "_playwright_dir", lambda: str(pkg))
    monkeypatch.setattr(pin, "_playwright_version", lambda: "1.63.0")
    monkeypatch.delenv(pin.ENV, raising=False)
    monkeypatch.setattr(pin, "MIN_BROWSER_ENTRIES", 1)          # the fake builds have a few files only
    pin.clear_cache()
    yield {"bp": str(bp), "full": full, "shell": shell, "pkg": pkg, "manifest": str(tmp_path / "browser.json")}
    pin.clear_cache()


def _cli(*args):
    return pin.cli(list(args))


def test_write_then_verify(install, capsys):
    assert _cli("write", install["manifest"], "--browsers-path", install["bp"]) == 0
    m = json.loads(Path(install["manifest"]).read_text())
    assert m["playwright"]["version"] == "1.63.0"
    chromium = m["browsers"]["chromium"]
    assert chromium["revision"] == REVISION and chromium["browser_version"] == "153.0.8010.12"
    assert chromium["executable"] == "chrome-linux64/chrome"
    import hashlib
    assert chromium["executable_sha256"] == hashlib.sha256(b"chrome binary v1").hexdigest()
    assert chromium["files"]["chrome-linux64/locales"] == {"link": "../real-locales"}
    assert m["browsers"]["chromium-headless-shell"]["executable"].endswith("chrome-headless-shell")
    assert "firefox" not in m["browsers"]
    assert os.stat(install["manifest"]).st_mode & 0o777 == 0o644
    capsys.readouterr()
    assert _cli("verify", install["manifest"], "--browsers-path", install["bp"]) == 0
    assert "OK: Playwright 1.63.0" in capsys.readouterr().out
    (Path(install["bp"]) / ".links" / "x").write_text("other venv")       # registry changes are fine
    assert _cli("verify", install["manifest"], "--browsers-path", install["bp"]) == 0


def test_tampered_executable_is_detected(install, capsys):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    (install["shell"] / "chrome-headless-shell").write_bytes(b"headless shell, patched")
    capsys.readouterr()
    assert _cli("verify", install["manifest"], "--browsers-path", install["bp"]) == 1
    err = capsys.readouterr().err
    assert "does NOT match" in err
    assert "chrome-headless-shell-linux64/chrome-headless-shell: SHA-256" in err
    assert "executable_sha256" in err


@pytest.mark.parametrize("change, expect", [
    (lambda i: (i["full"] / "libEGL.so").unlink(), "libEGL.so: missing"),
    (lambda i: (i["full"] / "libinject.so").write_bytes(b"x"), "libinject.so: not in the manifest (added)"),
    (lambda i: ((i["full"] / "locales").unlink(), (i["full"] / "locales").symlink_to("/etc")), "locales: differs"),
    (lambda i: (i["full"] / "chrome").chmod(0o644), "chrome-linux64/chrome: differs"),
    (lambda i: (i["pkg"] / "driver" / "node").write_bytes(b"evil node"), "playwright/driver/node: SHA-256"),
])
def test_every_kind_of_change_is_detected(install, change, expect):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    change(install)
    problems = pin.verify(install["manifest"], install["bp"])
    assert any(expect in p for p in problems), problems


def test_other_playwright_or_revision_is_detected(install, monkeypatch):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    monkeypatch.setattr(pin, "_playwright_version", lambda: "1.64.0")
    assert any("Playwright 1.64.0 is installed; the manifest records 1.63.0" in p
               for p in pin.verify(install["manifest"], install["bp"]))
    monkeypatch.setattr(pin, "_playwright_version", lambda: "1.63.0")
    os.rename(Path(install["bp"]) / f"chromium-{REVISION}", Path(install["bp"]) / "chromium-1300")
    bj = install["pkg"] / "driver" / "package" / "browsers.json"
    bj.write_text(bj.read_text().replace(f'"chromium", "revision": "{REVISION}"', '"chromium", "revision": "1300"'))
    problems = pin.verify(install["manifest"], install["bp"])
    assert any("chromium: revision is '1300'; the manifest records '1243'" in p for p in problems), problems


def test_missing_browser_and_missing_manifest(install, capsys):
    assert _cli("verify", install["manifest"], "--browsers-path", install["bp"]) == 2     # no manifest yet
    assert "cannot open the browser manifest" in capsys.readouterr().err
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    import shutil
    shutil.rmtree(Path(install["bp"]) / f"chromium-{REVISION}")
    capsys.readouterr()
    assert _cli("verify", install["manifest"], "--browsers-path", install["bp"]) == 1
    assert "Chromium 1243 is not installed" in capsys.readouterr().err
    assert _cli("write", install["manifest"], "--browsers-path", install["bp"]) == 2       # nothing to record


def test_unsafe_or_invalid_manifests_are_refused(install):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    os.chmod(install["manifest"], 0o666)
    with pytest.raises(pin.PinError, match="writable by every user"):
        pin.verify(install["manifest"], install["bp"])
    os.chmod(install["manifest"], 0o644)
    link = install["manifest"] + ".link"
    os.symlink(install["manifest"], link)
    with pytest.raises(pin.PinError, match="cannot open"):
        pin.verify(link, install["bp"])
    Path(install["manifest"]).write_text("[]")
    with pytest.raises(pin.PinError, match="not a JSON object"):
        pin.verify(install["manifest"], install["bp"])
    Path(install["manifest"]).write_text(json.dumps({"manifest_version": 99}))
    assert pin.verify(install["manifest"], install["bp"]) == ["unsupported manifest version 99"]
    assert _cli("verify") == 2 and _cli("frobnicate", "x") == 2


# -- the runner refuses, and the check is cached per process ------------------------------------------------------
@pytest.fixture()
def runner(install, monkeypatch):
    import webcheck.browser.runner as runner_mod
    monkeypatch.setattr(runner_mod.shutil, "which", lambda tool: "/usr/bin/" + tool)
    monkeypatch.setattr(BrowserRunner, "_identity", lambda self: None)
    return BrowserRunner(browsers_path=install["bp"], base_dir=str(Path(install["manifest"]).parent))


def test_runner_refuses_a_tampered_browser(install, runner, monkeypatch):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    monkeypatch.setenv(pin.ENV, install["manifest"])
    assert "manifest" not in (runner.available() or "")               # matches: no refusal from the pin
    (install["full"] / "chrome").write_bytes(b"chrome binary, swapped")
    why = runner.available()
    assert why and "does not match the manifest" in why and "chrome-linux64/chrome: SHA-256" in why
    with pytest.raises(BrowserUnavailable, match="does not match the manifest"):
        runner.run({}, policy=None)
    monkeypatch.setenv(pin.ENV, install["manifest"] + ".missing")
    assert "cannot open the browser manifest" in runner.available()


def test_runner_without_the_setting_does_not_check(install, runner, monkeypatch):
    calls = []
    monkeypatch.setattr(pin, "_verify_message", lambda *a: calls.append(a) or "x")
    assert pin.check_environment(install["bp"]) is None
    assert "manifest" not in (runner.available() or "")
    assert calls == []


def test_verification_is_hashed_once_per_process_and_again_after_a_change(install, monkeypatch):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    env = {pin.ENV: install["manifest"]}
    hashed = []
    real = pin._sha256
    monkeypatch.setattr(pin, "_sha256", lambda p: hashed.append(p) or real(p))
    assert pin.check_environment(install["bp"], env) is None
    first = len(hashed)
    assert first >= 4
    for _ in range(5):
        assert pin.check_environment(install["bp"], env) is None
    assert len(hashed) == first                                          # cached: stat() only
    (install["full"] / "libEGL.so").write_bytes(b"LIB")                  # same size, new content
    why = pin.check_environment(install["bp"], env)
    assert why and "libEGL.so: SHA-256" in why and len(hashed) > first
    n = len(hashed)
    assert pin.check_environment(install["bp"], env) == why and len(hashed) == n     # the refusal is cached too
    (install["full"] / "libEGL.so").write_bytes(b"lib")                  # put back: verified again, accepted
    assert pin.check_environment(install["bp"], env) is None


# -- the real installation, when there is one ----------------------------------------------------------------------
def test_real_installation_round_trip(tmp_path):
    bp = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/pw-browsers")
    try:
        info = pin.playwright_info()
    except pin.PinError:
        pytest.skip("Playwright is not installed")
    if not os.path.isdir(os.path.join(bp, f"chromium-{info['browsers']['chromium']['revision']}")):
        pytest.skip("Playwright's Chromium is not installed")
    out = tmp_path / "m.json"
    env = {**os.environ, "PLAYWRIGHT_BROWSERS_PATH": bp}
    run = [sys.executable, "-m", "webcheck", "browser-manifest"]
    w = subprocess.run([*run, "write", str(out)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert w.returncode == 0, w.stderr
    v = subprocess.run([*run, "verify", str(out)], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert v.returncode == 0 and v.stdout.startswith("OK: Playwright"), v.stderr


def test_production_browser_worker_must_not_be_host_root(tmp_path):
    """Independent review FR-06."""
    from webcheck.browser.runner import host_root_refusal
    identity = tmp_path / "id_map"
    identity.write_text("         0          0 4294967295\n")
    remapped = tmp_path / "remap"
    remapped.write_text("         0     100000      65536\n")
    prod = {"WEBCHECK_ENV": "production"}
    assert host_root_refusal(prod, euid=0, uid_map=str(identity))
    assert host_root_refusal(prod, euid=0, uid_map=str(remapped)) is None
    assert host_root_refusal(prod, euid=1000, uid_map=str(identity)) is None
    assert host_root_refusal({"WEBCHECK_ENV": "development"}, euid=0, uid_map=str(identity))     # every environment
    assert host_root_refusal({**prod, "WEBCHECK_BROWSER_ALLOW_HOST_ROOT": "1"}, euid=0, uid_map=str(identity)) is None
    assert host_root_refusal(prod, euid=0, uid_map=str(tmp_path / "missing"))     # unknown: refused


# -- reviewing a recorded manifest: two builds compared, and the locked Playwright's expectation (IMAGE_BUILD) ---
def _second_build(install, tmp_path, change=None):
    """A second, independent recording of the same installation (optionally changed first)."""
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    if change:
        change(install)
    second = str(tmp_path / "second.json")
    _cli("write", second, "--browsers-path", install["bp"])
    return second


def test_two_identical_builds_compare_equal(install, tmp_path, capsys):
    second = _second_build(install, tmp_path)
    capsys.readouterr()
    assert _cli("compare", install["manifest"], second) == 0
    out = capsys.readouterr().out
    assert "identical" in out and out.count("content SHA-256") == 2
    digests = {line.rsplit(" ", 1)[1] for line in out.splitlines() if "content SHA-256" in line}
    assert len(digests) == 1                                        # same content digest for both


@pytest.mark.parametrize("change,expect", [
    (lambda i: (i["full"] / "libEGL.so").write_bytes(b"other lib"), "libEGL.so: SHA-256"),
    (lambda i: (i["full"] / "extra.so").write_bytes(b"x"), "extra.so: not in the manifest"),
    (lambda i: (i["shell"] / "chrome-headless-shell").write_bytes(b"headless shell v2"), "executable_sha256"),
    (lambda i: (i["pkg"] / "driver" / "package" / "cli.js").write_text("// other driver\n"), "driver/package/cli.js"),
])
def test_any_difference_between_two_builds_fails(install, tmp_path, capsys, change, expect):
    second = _second_build(install, tmp_path, change)
    assert _cli("compare", install["manifest"], second) == 1
    assert expect in capsys.readouterr().err


def test_compare_refuses_a_different_machine_or_bad_input(install, tmp_path, capsys):
    second = _second_build(install, tmp_path)
    m = json.loads(Path(second).read_text())
    m["machine"] = "aarch64"
    Path(second).write_text(json.dumps(m))
    assert _cli("compare", install["manifest"], second) == 1
    assert "machine" in capsys.readouterr().err
    assert _cli("compare", install["manifest"]) == 2
    assert _cli("compare", install["manifest"], str(tmp_path / "missing.json")) == 2


def _lock(tmp_path, version="1.63.0"):
    p = tmp_path / "lock.txt"
    p.write_text(f"greenlet==3.2.4 \\\n    --hash=sha256:aa\nplaywright=={version} \\\n    --hash=sha256:bb\n")
    return str(p)


def test_check_expected_accepts_the_locked_build(install, tmp_path, capsys):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    capsys.readouterr()
    assert _cli("check-expected", install["manifest"], "--lock", _lock(tmp_path)) == 0
    assert "OK: the manifest records the Playwright pinned in" in capsys.readouterr().out


def test_check_expected_refuses_another_playwright_or_revision(install, tmp_path, capsys, monkeypatch):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    assert _cli("check-expected", install["manifest"], "--lock", _lock(tmp_path, "1.64.0")) == 1
    assert "pins 1.64.0" in capsys.readouterr().err
    m = json.loads(Path(install["manifest"]).read_text())
    m["browsers"]["chromium"]["revision"] = "1200"                  # a build other than the locked package expects
    Path(install["manifest"]).write_text(json.dumps(m))
    assert _cli("check-expected", install["manifest"], "--lock", _lock(tmp_path)) == 1
    assert "expects '1243'" in capsys.readouterr().err
    m["browsers"]["chromium"]["revision"] = REVISION
    m["browsers"]["chromium"]["executable_sha256"] = "0" * 64       # summary hash not the file's
    Path(install["manifest"]).write_text(json.dumps(m))
    assert _cli("check-expected", install["manifest"], "--lock", _lock(tmp_path)) == 1
    assert "executable's SHA-256" in capsys.readouterr().err


def test_check_expected_against_the_repository_lock(install, capsys):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    assert _cli("check-expected", install["manifest"], "--lock", "requirements-worker-lock.txt") == 0


def test_check_expected_refuses_incomplete_manifests(install, tmp_path, capsys, monkeypatch):
    """Review IR-05: every build the locked Playwright uses, the installed driver, the expected directory, and a
    plausible number of files."""
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    good = json.loads(Path(install["manifest"]).read_text())
    lock = _lock(tmp_path)

    def check(m):
        Path(install["manifest"]).write_text(json.dumps(m))
        capsys.readouterr()
        rc = _cli("check-expected", install["manifest"], "--lock", lock)
        return rc, capsys.readouterr().err

    m = json.loads(json.dumps(good))
    del m["browsers"]["chromium-headless-shell"]
    rc, err = check(m)
    assert rc == 1 and "no chromium-headless-shell build" in err
    m = json.loads(json.dumps(good))
    m["playwright"]["driver"] = {}
    rc, err = check(m)
    assert rc == 1 and "no Playwright driver files" in err
    m = json.loads(json.dumps(good))
    m["playwright"]["driver"]["package/cli.js"]["sha256"] = "0" * 64     # not the installed wheel's driver
    rc, err = check(m)
    assert rc == 1 and "playwright/driver/package/cli.js" in err
    m = json.loads(json.dumps(good))
    m["browsers"]["chromium"]["dir"] = "chromium-9999"
    rc, err = check(m)
    assert rc == 1 and "directory" in err
    monkeypatch.setattr(pin, "MIN_BROWSER_ENTRIES", 50)
    rc, err = check(good)
    assert rc == 1 and "entries recorded" in err
    monkeypatch.setattr(pin, "MIN_BROWSER_ENTRIES", 1)
    assert check(good)[0] == 0


def test_compare_notices_any_other_difference(install, tmp_path):
    _cli("write", install["manifest"], "--browsers-path", install["bp"])
    a = json.loads(Path(install["manifest"]).read_text())
    b = json.loads(json.dumps(a))
    b["browsers"]["chromium"]["dir"] = "chromium-1200"
    assert any("directory" in p for p in pin.compare_manifests(a, b))
    c = json.loads(json.dumps(a))
    c["extra"] = "planted"
    assert pin.compare_manifests(a, c) == ["the manifests differ in a field not compared above"]
    d = json.loads(json.dumps(a))
    d["created_at"], d["browsers_path"] = "2030-01-01T00:00:00Z", "/elsewhere"
    assert pin.compare_manifests(a, d) == []
