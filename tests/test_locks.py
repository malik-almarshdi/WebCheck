"""Review R-13: the production lock holds runtime packages only, and agrees with the test lock."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_ONLY = {"pytest", "pypdf", "iniconfig", "pluggy", "pygments"}   # cryptography is runtime (Phase 4 vault)


def _pins(name):
    text = (ROOT / name).read_text()
    blocks = re.split(r"\n(?=[a-z0-9])", text)
    out = {}
    for b in blocks:
        m = re.match(r"([a-z0-9][a-z0-9._-]*)==([^\s\\]+)", b)
        if m:
            out[m.group(1)] = (m.group(2), frozenset(re.findall(r"--hash=sha256:([0-9a-f]{64})", b)))
    return out


def test_production_lock_has_no_test_packages():
    runtime = _pins("requirements-lock.txt")
    assert runtime and "flask" in runtime and "psycopg" in runtime
    assert not TEST_ONLY & set(runtime), TEST_ONLY & set(runtime)


def test_every_runtime_pin_is_identical_in_the_test_lock():
    runtime, test = _pins("requirements-lock.txt"), _pins("requirements-test-lock.txt")
    assert {"pytest", "pypdf", "cryptography"} <= set(test)
    for name, (version, hashes) in runtime.items():
        assert name in test, name
        assert test[name][0] == version, (name, version, test[name][0])
        assert hashes and test[name][1] == hashes, name


def test_every_locked_package_is_hashed():
    for f in ("requirements-lock.txt", "requirements-test-lock.txt"):
        for name, (_, hashes) in _pins(f).items():
            assert hashes, (f, name)
