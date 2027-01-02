"""Export the audit trail for the company's log system or an archive (docs/ADMIN_GUIDE.md, "Audit trail").

``python -m webcheck audit-export --state FILE --out FILE [--settle-seconds 60] [--gap-hours 24] [--limit N]``
appends every audit event not exported yet as JSON Lines and remembers where it stopped in FILE, so a scheduled
job can ship new events to a SIEM, Cloud Logging or a bucket with a retention lock. Run it with the owner's URL (it
reads every project's events).

* **Complete, including late commits.** An event's id is taken when it is inserted, but it becomes visible only
  when its transaction commits, and its ``at`` is the transaction's start. An event can therefore appear after a
  higher id was exported. Every id skipped below the export point is remembered as a gap and looked up again on
  each run; an event that appears later is exported then (the file stays in chain order, ids unique but not
  always increasing). A gap still empty after ``--gap-hours`` (default 24) is almost always a rolled-back
  transaction; it is dropped from the state and reported on stderr and in the state file (``abandoned``).
  ``--settle-seconds`` only delays recent events, so most late commits are exported in order.
* **Tamper-evident, with limits.** Each line is ``{"event": {...}, "chain": <hex>}``, where chain = SHA-256 of the
  previous line's chain and the event's canonical JSON. ``--verify FILE`` recomputes the chain and names the
  first line that was changed, removed or reordered. The chain is not keyed: someone who can rewrite the whole file
  can recompute it, and cutting lines off the end leaves a valid chain. Both are caught only against a chain head
  kept elsewhere: every run prints the head to stderr, and ``--verify FILE --expect-head HEX`` checks it, so ship
  the printed heads to a separate system (the log system itself, or an object-lock bucket).
* **Nothing secret.** The events are the ones administrators see on the audit pages (``audit_public``): details
  were cleaned of secrets when they were written.
* **Crash-safe with --out.** After each batch the output is flushed and synced, then the state (chain, last id,
  gaps, and the output file's length) is written to a temporary file and renamed. On the next run, anything the
  output file holds beyond the recorded length (a batch whose state was never saved) is cut off before it is
  written again; a file SHORTER than recorded (rotated, truncated) is refused. Without --out (stdout) the state
  advances once the lines are handed to the pipe: use it to inspect, not to ship.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from webcheck.audit import audit_public
from webcheck.models import AuditEvent

GENESIS = "0" * 64
BATCH = 1000


def canonical(event: dict) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def next_chain(prev: str, event: dict) -> str:
    return hashlib.sha256((prev + canonical(event)).encode("utf-8")).hexdigest()


def read_state(path: str | None) -> dict:
    empty = {"last_id": 0, "chain": GENESIS, "gaps": {}, "abandoned": [], "out_offset": 0}
    if not path or not os.path.exists(path):
        return empty
    with open(path, encoding="utf-8") as f:
        s = json.load(f)
    if not isinstance(s.get("last_id"), int) or not isinstance(s.get("chain"), str) or len(s["chain"]) != 64:
        raise ValueError(f"{path} is not an audit-export state file")
    return {**empty, **s}


def write_state(path: str, state: dict) -> None:
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".audit-export-state.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def export(db, out, state_path: str | None = None, settle_seconds: float = 60.0, limit: int | None = None,
           now: datetime | None = None, gap_hours: float = 24.0, out_path: str | None = None) -> int:
    """Write the new (and late) events to ``out``; return how many. The state moves only after the data is written."""
    state = read_state(state_path)
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=settle_seconds)
    last_id, chain = state["last_id"], state["chain"]
    gaps = {int(k): v for k, v in state["gaps"].items()}
    abandoned = list(state["abandoned"])
    written, dirty = 0, False

    def emit(events):
        nonlocal chain, written
        for ev in events:
            chain = next_chain(chain, ev)
            out.write(json.dumps({"event": ev, "chain": chain}, ensure_ascii=False, default=str) + "\n")
        written += len(events)

    def commit():
        out.flush()
        offset = None
        if hasattr(out, "fileno"):
            try:
                os.fsync(out.fileno())
            except (OSError, ValueError):            # a pipe: nothing to sync
                pass
        if out_path:
            offset = os.path.getsize(out_path)
        if state_path:
            write_state(state_path, {"last_id": last_id, "chain": chain, "gaps": {str(k): v for k, v in gaps.items()},
                                     "abandoned": abandoned[-1000:], "out_offset": offset or 0,
                                     "exported_at": datetime.now(timezone.utc).isoformat()})

    # 1. late commits: ids skipped earlier that are visible now
    if gaps:
        with db.session() as s:
            late = [audit_public(e) for e in s.scalars(select(AuditEvent).where(AuditEvent.id.in_(list(gaps)))
                                                      .order_by(AuditEvent.id))]
        for ev in late:
            gaps.pop(ev["id"], None)
        if late:
            emit(late)
            commit()
    # gaps that stayed empty too long: almost always rolled back; reported, not silently dropped
    too_old = (now - timedelta(hours=gap_hours)).isoformat()
    for gid in sorted(g for g, seen in gaps.items() if seen < too_old):
        gaps.pop(gid)
        abandoned.append(gid)
        dirty = True
        print(f"audit-export: id {gid} never appeared within {gap_hours:g} h (a rolled-back transaction?); "
              "recorded in the state file as abandoned", file=sys.stderr)

    # 2. new events, oldest first; every id skipped on the way is remembered as a gap
    while limit is None or written < limit:
        n = BATCH if limit is None else min(BATCH, limit - written)
        with db.session() as s:
            events = [audit_public(e) for e in s.scalars(
                select(AuditEvent).where(AuditEvent.id > last_id, AuditEvent.at <= cutoff).order_by(AuditEvent.id).limit(n))]
        if not events:
            break
        seen = now.isoformat()
        for ev in events:
            for missing in range(last_id + 1, ev["id"]):
                gaps.setdefault(missing, seen)
            last_id = ev["id"]
        emit(events)
        commit()
        dirty = False
        if len(events) < n:
            break
    if state_path and dirty:
        commit()                                     # abandoned gaps are saved even when nothing new was written
    print(f"audit-export: head {chain} (last id {last_id}, {len(gaps)} open gap(s)): keep this head elsewhere",
          file=sys.stderr)
    return written


def prepare_out(out_path: str, state_path: str) -> None:
    """Cut off an unacknowledged batch; refuse a file shorter than the state records, and never touch an existing
    output that no state file describes (a lost or mistyped --state must not erase an archive)."""
    size = os.path.getsize(out_path) if os.path.exists(out_path) else 0
    if size and not os.path.exists(state_path):
        raise SystemExit(f"audit-export: {out_path} already holds {size} bytes but {state_path} does not exist. "
                         "Give the state file that belongs to it, or write to a new output file.")
    want = read_state(state_path)["out_offset"]
    if size < want:
        raise SystemExit(f"audit-export: {out_path} is shorter ({size} bytes) than the state records ({want}): it "
                         "was rotated or truncated. Restore it, or start a new output with a new state file.")
    if size > want:
        with open(out_path, "r+b") as f:
            f.truncate(want)
            f.flush()
            os.fsync(f.fileno())
        print(f"audit-export: removed {size - want} bytes written by a run whose state was not saved "
              "(they are exported again now)", file=sys.stderr)


def verify(path: str, start_chain: str = GENESIS, expect_head: str | None = None) -> tuple[bool, int, str]:
    """Recompute the chain of an export file: (ok, lines checked, message)."""
    chain, n, ids = start_chain, 0, set()
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                ev, got = rec["event"], rec["chain"]
            except (ValueError, KeyError, TypeError):
                return False, n, f"line {n}: not an audit-export record"
            if not isinstance(ev, dict) or not isinstance(ev.get("id"), int) or ev["id"] in ids:
                return False, n, f"line {n}: event id missing or repeated"
            ids.add(ev["id"])
            chain = next_chain(chain, ev)
            if chain != got:
                return False, n, f"line {n}: chain mismatch (the line or one before it was changed, removed or reordered)"
    if expect_head is not None and chain != expect_head:
        return False, n, (f"the file ends at chain {chain}, not the expected head {expect_head} "
                          "(lines cut off the end, or a rewritten file)")
    return True, n, f"{n} events, chain intact, head {chain}"


def cli(db, argv: list[str]) -> int:
    usage = ("Usage: python -m webcheck audit-export --state FILE --out FILE [--settle-seconds 60] [--gap-hours 24] [--limit N]\n"
             "       python -m webcheck audit-export --verify FILE [--start-chain HEX] [--expect-head HEX]")
    keys = argv[::2]
    allowed = ("--state", "--out", "--settle-seconds", "--limit", "--gap-hours", "--verify", "--start-chain", "--expect-head")
    if len(argv) % 2 or len(set(keys)) != len(keys) or any(k not in allowed for k in keys):
        print(usage, file=sys.stderr)
        return 2
    args = dict(zip(keys, argv[1::2], strict=True))
    if "--verify" in args:
        ok, _, msg = verify(args["--verify"], args.get("--start-chain", GENESIS), args.get("--expect-head"))
        print(("OK: " if ok else "FAILED: ") + msg)
        return 0 if ok else 1
    if "--state" not in args:
        print(usage, file=sys.stderr)
        return 2
    try:
        settle = float(args.get("--settle-seconds", "60"))
        gap_hours = float(args.get("--gap-hours", "24"))
        limit = int(args["--limit"]) if "--limit" in args else None
    except ValueError:
        print(usage, file=sys.stderr)
        return 2
    if settle < 5 or gap_hours < 1:
        print("--settle-seconds below 5 or --gap-hours below 1 would drop events still being committed", file=sys.stderr)
        return 2
    import fcntl
    with open(args["--state"] + ".lock", "w") as lock:          # one exporter per state file
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print(f"audit-export: another export holds {args['--state']}.lock", file=sys.stderr)
            return 1
        if "--out" in args:
            prepare_out(args["--out"], args["--state"])
            with open(args["--out"], "a", encoding="utf-8") as out:
                n = export(db, out, args["--state"], settle, limit, gap_hours=gap_hours, out_path=args["--out"])
        else:
            n = export(db, sys.stdout, args["--state"], settle, limit, gap_hours=gap_hours)
    print(f"audit-export: {n} events", file=sys.stderr)
    return 0
