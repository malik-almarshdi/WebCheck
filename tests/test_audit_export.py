"""audit-export: the audit trail as tamper-evident JSON Lines, incremental and crash-safe (webcheck/audit_export.py)."""
import io
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from webcheck.audit import AuditLog
from webcheck.audit_export import GENESIS, export, prepare_out, read_state, verify

LATER = datetime.now(timezone.utc) + timedelta(hours=1)      # "now" for the export: every event has settled


def _events(db, n, start=0):
    log = AuditLog(db)
    for i in range(start, start + n):
        assert log.record_now(action=f"test.event{i}", details={"i": i, "password": "hunter2", "url": "https://x.example/a?token=t"})


def _export(db, tmp_path, name="out.jsonl", **kw):
    buf = io.StringIO()
    n = export(db, buf, str(tmp_path / "state.json"), now=kw.pop("now", LATER), **kw)
    with open(tmp_path / name, "a", encoding="utf-8") as f:
        f.write(buf.getvalue())
    return n, buf.getvalue().splitlines()


def test_exports_in_order_with_an_intact_chain(db, tmp_path):
    _events(db, 5)
    n, lines = _export(db, tmp_path)
    assert n == 5
    ids = [json.loads(ln)["event"]["id"] for ln in lines]
    assert ids == sorted(ids) and len(set(ids)) == 5
    ok, count, msg = verify(str(tmp_path / "out.jsonl"))
    assert ok and count == 5, msg
    st = read_state(str(tmp_path / "state.json"))
    assert st["last_id"] == ids[-1] and st["chain"] == json.loads(lines[-1])["chain"] and st["gaps"] == {}


def test_secrets_stay_redacted_in_the_export(db, tmp_path):
    _events(db, 1)
    _, lines = _export(db, tmp_path)
    text = "\n".join(lines)
    assert "hunter2" not in text and "token=t" not in text
    assert json.loads(lines[0])["event"]["details"]["password"] == "[redacted]"


def test_incremental_runs_continue_the_chain(db, tmp_path):
    _events(db, 3)
    assert _export(db, tmp_path)[0] == 3
    assert _export(db, tmp_path)[0] == 0                     # nothing new: nothing written
    _events(db, 4, start=3)
    assert _export(db, tmp_path)[0] == 4
    ok, count, msg = verify(str(tmp_path / "out.jsonl"))     # the whole file, from the first chain
    assert ok and count == 7, msg


def test_events_still_settling_wait_for_the_next_run(db, tmp_path):
    _events(db, 2)
    n, _ = _export(db, tmp_path, now=datetime.now(timezone.utc), settle_seconds=3600)
    assert n == 0 and read_state(str(tmp_path / "state.json"))["last_id"] == 0
    assert _export(db, tmp_path)[0] == 2


def test_limit_and_batches(db, tmp_path):
    _events(db, 7)
    assert _export(db, tmp_path, limit=3)[0] == 3
    assert _export(db, tmp_path)[0] == 4
    assert verify(str(tmp_path / "out.jsonl"))[0]


@pytest.mark.parametrize("tamper", ["change", "remove", "reorder", "append_forged"])
def test_tampering_breaks_the_chain(db, tmp_path, tamper):
    _events(db, 4)
    _export(db, tmp_path)
    p = tmp_path / "out.jsonl"
    lines = p.read_text().splitlines()
    if tamper == "change":
        rec = json.loads(lines[1])
        rec["event"]["outcome"] = "denied"
        lines[1] = json.dumps(rec)
    elif tamper == "remove":
        del lines[1]
    elif tamper == "reorder":
        lines[1], lines[2] = lines[2], lines[1]
    else:                                                     # a new line with a made-up chain value
        rec = json.loads(lines[-1])
        rec["event"]["id"] += 1
        rec["chain"] = "f" * 64
        lines.append(json.dumps(rec))
    p.write_text("\n".join(lines) + "\n")
    ok, _, msg = verify(str(p))
    assert not ok and ("chain mismatch" in msg or "repeated" in msg), msg


def test_state_does_not_advance_when_writing_fails(db, tmp_path):
    _events(db, 2)

    class Broken(io.StringIO):
        def write(self, s):
            raise OSError("disk full")
    with pytest.raises(OSError):
        export(db, Broken(), str(tmp_path / "state.json"), now=LATER)
    st = read_state(str(tmp_path / "state.json"))
    assert st["last_id"] == 0 and st["chain"] == GENESIS


def _cli(*args, url=None):
    env = {**os.environ}
    env.pop("WEBCHECK_DATABASE_URL", None)
    if url:
        env["WEBCHECK_DATABASE_URL"] = url
    return subprocess.run([sys.executable, "-m", "webcheck", "audit-export", *args], capture_output=True, text=True,
                          env=env, timeout=60)


def test_command_line(db, tmp_path):
    _events(db, 2)
    state, out = str(tmp_path / "s.json"), str(tmp_path / "o.jsonl")
    r = _cli("--state", state, "--out", out, "--settle-seconds", "5", url=db.url)
    assert r.returncode == 0, r.stderr                        # the events are younger than 5 s: maybe 0 now
    r = _cli("--verify", out)                                 # verify needs no database
    assert r.returncode == 0 and r.stdout.startswith("OK:"), r.stdout + r.stderr
    assert _cli("--state", state, "--settle-seconds", "1", url=db.url).returncode == 2     # could skip events
    assert _cli("--state", state, "--gap-hours", "0.1", url=db.url).returncode == 2
    assert _cli("--state", state, "--state", state, url=db.url).returncode == 2           # duplicate option
    assert _cli("--bogus", "x", url=db.url).returncode == 2
    open(out, "a").write('{"event": {"id": 999999}, "chain": "' + "0" * 64 + '"}\n')
    r = _cli("--verify", out)
    assert r.returncode == 1 and "FAILED" in r.stdout


def test_an_event_committed_late_is_exported_on_the_next_run(db, tmp_path):
    """Review of 513fc5e, finding 6: an id taken in a long transaction commits after a higher id was exported."""
    log = AuditLog(db)
    with db.session() as s:                                   # the long transaction: id taken now, committed later
        log.record(s, action="test.late")
        s.flush()
        late_id = s.execute(text("SELECT max(id) FROM audit_events")).scalar()
        assert log.record_now(action="test.early")            # a higher id, committed first (its own transaction)
        n, lines = _export(db, tmp_path)
        assert n == 1 and json.loads(lines[0])["event"]["action"] == "test.early"
        assert str(late_id) in read_state(str(tmp_path / "state.json"))["gaps"]
    n, lines = _export(db, tmp_path)                          # the long transaction has committed
    assert n == 1 and json.loads(lines[0])["event"]["id"] == late_id
    assert read_state(str(tmp_path / "state.json"))["gaps"] == {}
    assert verify(str(tmp_path / "out.jsonl"))[0]


def test_a_gap_that_never_fills_is_reported_not_kept_forever(db, tmp_path):
    with db.session() as s:                                   # a transaction that rolls back leaves a gap
        AuditLog(db).record(s, action="test.rolled-back")
        s.flush()
        gap = s.execute(text("SELECT max(id) FROM audit_events")).scalar()
        s.rollback()
    _events(db, 1)
    _export(db, tmp_path)
    assert str(gap) in read_state(str(tmp_path / "state.json"))["gaps"]
    _export(db, tmp_path, now=LATER + timedelta(hours=25))
    st = read_state(str(tmp_path / "state.json"))
    assert st["gaps"] == {} and gap in st["abandoned"]


def test_a_truncated_or_rewritten_file_fails_against_the_kept_head(db, tmp_path):
    _events(db, 3)
    _export(db, tmp_path)
    head = read_state(str(tmp_path / "state.json"))["chain"]
    p = tmp_path / "out.jsonl"
    assert verify(str(p), expect_head=head)[0]
    p.write_text("".join(p.read_text().splitlines(keepends=True)[:2]))     # the last line cut off
    assert verify(str(p))[0]                                   # the chain alone cannot see this...
    ok, _, msg = verify(str(p), expect_head=head)             # ...the kept head can
    assert not ok and "expected head" in msg


def test_an_unacknowledged_batch_is_cut_before_it_is_written_again(db, tmp_path):
    _events(db, 2)
    out, state = tmp_path / "out.jsonl", tmp_path / "state.json"
    with open(out, "a", encoding="utf-8") as f:
        export(db, f, str(state), now=LATER, out_path=str(out))
    good = out.read_text()
    out.write_text(good + '{"event": {"id": 99}, "chain": "x"}\n')     # written, but the state never saved
    prepare_out(str(out), str(state))
    assert out.read_text() == good and verify(str(out))[0]
    out.write_text(good.splitlines(keepends=True)[0])         # shorter than recorded: rotated or truncated
    with pytest.raises(SystemExit):
        prepare_out(str(out), str(state))


def test_an_existing_archive_is_never_erased_without_its_state(db, tmp_path):
    """Re-review N1: a lost or mistyped --state must not truncate an existing output."""
    out = tmp_path / "archive.jsonl"
    out.write_text('{"event": {"id": 1}, "chain": "x"}\n')
    with pytest.raises(SystemExit):
        prepare_out(str(out), str(tmp_path / "missing-state.json"))
    assert out.read_text() == '{"event": {"id": 1}, "chain": "x"}\n'
    prepare_out(str(tmp_path / "new.jsonl"), str(tmp_path / "new-state.json"))   # a new output and state: fine


def test_abandoned_gaps_are_saved_when_only_late_events_were_exported(db, tmp_path):
    """Re-review N3."""
    log = AuditLog(db)
    with db.session() as s:                                   # a gap that never fills
        log.record(s, action="test.rolled-back")
        s.flush()
        gone = s.execute(text("SELECT max(id) FROM audit_events")).scalar()
        s.rollback()
    with db.session() as s:                                   # a gap filled later
        log.record(s, action="test.late")
        s.flush()
        late = s.execute(text("SELECT max(id) FROM audit_events")).scalar()
        assert log.record_now(action="test.after")
        _export(db, tmp_path)
    n, lines = _export(db, tmp_path, now=LATER + timedelta(hours=25))   # only the late event, and one abandoned gap
    assert n == 1 and json.loads(lines[0])["event"]["id"] == late
    st = read_state(str(tmp_path / "state.json"))
    assert st["gaps"] == {} and gone in st["abandoned"]


def test_one_exporter_per_state_file(db, tmp_path):
    import fcntl
    state = tmp_path / "s.json"
    with open(str(state) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = _cli("--state", str(state), "--out", str(tmp_path / "o.jsonl"), url=db.url)
    assert r.returncode == 1 and "another export holds" in r.stderr
