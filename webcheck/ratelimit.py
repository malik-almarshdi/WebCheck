"""Rate limits shared by every application process, stored in PostgreSQL (M1 review).

No extra infrastructure: one small table, one atomic upsert per counted event.

Algorithm: sliding-window counter. Time is cut into windows of ``window``
seconds; each (bucket, window) row counts events. The effective count is

    hits in the current window + hits in the previous window × (share of the
    previous window still inside the sliding period)

which follows a true sliding window closely without storing every event.
The increment is ``INSERT … ON CONFLICT DO UPDATE SET hits = hits + 1
RETURNING hits``, so concurrent requests in any number of processes are all
counted, none lost.

Buckets never contain raw IP or e-mail addresses: keys are HMAC-SHA256 of
the value with the application's secret key (personal data stays out of the
table, and keys cannot be reversed by guessing).

Rows older than two windows are deleted by the maintenance thread.

That counter is an estimate, which is right for request rates but not for a
lockout threshold: failures that straddle a window boundary can be weighted
below the limit (issue #5). The sign-in lockout therefore uses
``FailureLock`` below: an exact count at one-second resolution, with each
attempt reserved before the password is checked.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import math
import time
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.exc import OperationalError

log = logging.getLogger("webcheck.ratelimit")

_UPSERT = text("""
    INSERT INTO rate_limits (bucket, window_start, hits) VALUES (:bucket, :start, 1)
    ON CONFLICT (bucket, window_start) DO UPDATE SET hits = rate_limits.hits + 1
    RETURNING hits
""")
_READ = text("SELECT window_start, hits FROM rate_limits WHERE bucket = :bucket AND window_start IN (:cur, :prev)")


class SharedRateLimiter:
    def __init__(self, db, secret: str, name: str, limit: int, window: int):
        self.db = db
        self._secret = (secret or "").encode() or b"webcheck"
        self.name = name
        self.limit = limit
        self.window = window

    def bucket(self, key: str) -> str:
        digest = hmac.new(self._secret, key.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{self.name}:{digest}"

    def _windows(self, now: float) -> tuple[int, int, float]:
        cur = int(now // self.window) * self.window
        return cur, cur - self.window, (now - cur) / self.window

    def _effective(self, cur_hits: int, prev_hits: int, elapsed: float) -> float:
        return cur_hits + prev_hits * (1.0 - elapsed)

    def hit(self, key: str, now: float | None = None, session=None) -> bool:
        """Count one event; True while the effective count stays within the limit.

        With ``session``, the count joins that transaction (a refused or failed caller rolls it back,
        and no second connection is needed while the caller holds locks: P1 queue)."""
        now = time.time() if now is None else now
        cur, prev, elapsed = self._windows(now)
        b = self.bucket(key)

        def count(s):
            cur_hits = s.execute(_UPSERT, {"bucket": b, "start": cur}).scalar_one()
            prev_hits = s.execute(text("SELECT hits FROM rate_limits WHERE bucket = :b AND window_start = :p"),
                                  {"b": b, "p": prev}).scalar() or 0
            return self._effective(cur_hits, prev_hits, elapsed) <= self.limit
        if session is not None:
            return count(session)
        with self.db.session() as s:
            return count(s)

    def count(self, key: str, now: float | None = None) -> float:
        """Effective count without counting a new event."""
        now = time.time() if now is None else now
        cur, prev, elapsed = self._windows(now)
        with self.db.session() as s:
            rows = dict(s.execute(_READ, {"bucket": self.bucket(key), "cur": cur, "prev": prev}).all())
        return self._effective(rows.get(cur, 0), rows.get(prev, 0), elapsed)

    def exceeded(self, key: str, now: float | None = None) -> bool:
        return self.count(key, now) >= self.limit

    def reset(self, key: str) -> None:
        with self.db.session() as s:
            s.execute(text("DELETE FROM rate_limits WHERE bucket = :b"), {"b": self.bucket(key)})


# pg_advisory_xact_lock(int, int) form: its key space is separate from the single-bigint form the
# scan queue uses (QUEUE_LOCK_KEY), so the two can never wait on each other.
_LOCK_CLASS = 0x57434C4B                      # "WCLK"
_LOCK_BUCKET = text("SELECT pg_advisory_xact_lock(:cls, hashtext(:b))")
_EXPIRE = text("DELETE FROM rate_limits WHERE bucket IN (:b, :p) AND window_start <= :cut")
_SUM = text("SELECT coalesce(sum(hits), 0) FROM rate_limits WHERE bucket IN (:b, :p) AND window_start > :cut")
_TAKE_PENDING = text("UPDATE rate_limits SET hits = hits - 1 "
                     "WHERE bucket = :p AND window_start = :s AND hits > 0 RETURNING hits")
_DROP_EMPTY = text("DELETE FROM rate_limits WHERE bucket = :p AND window_start = :s AND hits <= 0")
_DB_SECOND = text("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
# review I5-01: a reservation waits at most this long for another one on the same address, so waiting
# requests cannot hold pooled connections for long; a timeout is answered as "locked" (fail closed).
LOCK_WAIT = "2s"
_LOCK_WAIT = text(f"SET LOCAL lock_timeout = '{LOCK_WAIT}'")


@dataclass
class Reservation:
    """One attempt's place in the count, returned by ``FailureLock.reserve`` (always truthy).

    Single use: the first ``fail``/``succeed`` reports it; a repeated report changes nothing (entries of
    one second are counts, so a second report would otherwise move another attempt's entry)."""
    key: str
    second: int
    reported: bool = False

    def __bool__(self) -> bool:
        return True


class FailureLock:
    """Exact failure count per key over a sliding window, for the sign-in lockout (issue #5).

    Rows in ``rate_limits`` hold counts per whole second (``window_start`` = epoch second) in two
    buckets per key (each ``name`` + HMAC of the key, as above): *recorded* failures, and *pending*
    attempts whose password check is still running. An entry made in second ``t`` counts while the
    current second is below ``t + window``: exact to the second, the same on both sides of any boundary.
    The lock is ``recorded + pending >= limit``.

    The caller ``reserve``s before checking the password: in one transaction, under an advisory lock
    for this key only, it counts both buckets in the window and, if below ``limit``, adds one pending
    attempt and returns a ``Reservation`` (None if locked). Then exactly one of:

    * ``fail(reservation)`` moves that attempt from pending to recorded;
    * ``succeed(reservation)`` deletes the recorded failures and that attempt only. Other attempts
      still pending (concurrent guesses whose checks have not finished) stay counted, and are recorded
      when they fail (Phase 1, closing review I5-03: a success no longer frees their slots).

    So at most ``limit`` password checks per key can start in any window, however many requests arrive
    at once, in however many processes, and a success never makes room for guesses already in flight.
    An attempt that never reports (a crash) stays pending until the window passes: fail closed.

    A refused attempt records nothing, so a locked key unlocks ``window`` seconds after the failures
    that locked it; hammering it does not extend the lock.

    Time comes from the database (``clock_timestamp()``, review I5-02), so every process stamps and
    expires entries on one clock; ``clock`` (a callable returning epoch seconds) or ``now=`` replace it
    in tests. A step that waits longer than ``LOCK_WAIT`` for another on the same key gives up: a
    reservation is refused (as if locked, review I5-01), an outcome is left pending (fail closed).
    """

    def __init__(self, db, secret: str, name: str, limit: int, window: int, clock=None):
        if limit < 1 or window < 1:
            raise ValueError("limit and window must be at least 1")
        self._buckets = SharedRateLimiter(db, secret, name, limit, window)
        self._pending = SharedRateLimiter(db, secret, f"{name}-pending", limit, window)
        self.db, self.name, self.limit, self.window, self.clock = db, name, limit, window, clock

    def bucket(self, key: str) -> str:
        """The recorded-failures bucket."""
        return self._buckets.bucket(key)

    def pending_bucket(self, key: str) -> str:
        return self._pending.bucket(key)

    def _keys(self, key: str) -> dict:
        return {"b": self.bucket(key), "p": self.pending_bucket(key)}

    def _cut(self, s, now: float | None) -> tuple[int, int]:
        if now is None and self.clock is not None:
            now = self.clock()
        sec = math.floor(now) if now is not None else int(s.execute(_DB_SECOND).scalar_one())
        return sec, sec - self.window              # rows with window_start <= cut have expired

    def _locked_step(self, key: str, step, what: str, refused=None):
        k = self._keys(key)
        try:
            with self.db.session() as s:
                s.execute(_LOCK_WAIT)
                s.execute(_LOCK_BUCKET, {"cls": _LOCK_CLASS, "b": k["b"]})   # one step per key at a time
                return step(s, k)
        except OperationalError as e:
            if getattr(e.orig, "sqlstate", None) != "55P03":                 # lock_not_available only
                raise
            log.warning(f"sign-in lockout {what} timed out", extra={"event": "lockout_wait_timeout"})
            return refused

    def reserve(self, key: str, now: float | None = None) -> Reservation | None:
        """Count one attempt as pending if the key is not locked; None (nothing recorded) if it is."""
        def step(s, k):
            sec, cut = self._cut(s, now)                                     # time read after the wait
            s.execute(_EXPIRE, {**k, "cut": cut})                            # keeps each key's rows to the window
            if s.execute(_SUM, {**k, "cut": cut}).scalar_one() >= self.limit:
                return None
            s.execute(_UPSERT, {"bucket": k["p"], "start": sec})
            return Reservation(key, sec)
        return self._locked_step(key, step, "reservation")

    def _take_pending(self, s, k, r: Reservation) -> bool:
        taken = s.execute(_TAKE_PENDING, {"p": k["p"], "s": r.second}).first() is not None
        s.execute(_DROP_EMPTY, {"p": k["p"], "s": r.second})
        return taken

    def fail(self, r: Reservation) -> None:
        """The attempt failed: its pending entry becomes a recorded failure (same second)."""
        if r.reported:
            return
        r.reported = True

        def step(s, k):
            if self._take_pending(s, k, r):            # gone = expired or cleared by an operator: nothing to move
                s.execute(_UPSERT, {"bucket": k["b"], "start": r.second})
        self._locked_step(r.key, step, "failure")

    def succeed(self, r: Reservation) -> None:
        """The attempt succeeded: forget the recorded failures and this attempt, not others in flight."""
        if r.reported:
            return
        r.reported = True

        def step(s, k):
            s.execute(text("DELETE FROM rate_limits WHERE bucket = :b"), {"b": k["b"]})
            self._take_pending(s, k, r)
        self._locked_step(r.key, step, "success")

    def count(self, key: str, now: float | None = None) -> int:
        """Recorded failures plus pending attempts in the window."""
        with self.db.session() as s:
            sec, cut = self._cut(s, now)
            return int(s.execute(_SUM, {**self._keys(key), "cut": cut}).scalar_one())

    def pending(self, key: str, now: float | None = None) -> int:
        with self.db.session() as s:
            sec, cut = self._cut(s, now)
            return int(s.execute(_SUM, {"b": "", "p": self.pending_bucket(key), "cut": cut}).scalar_one())

    def locked(self, key: str, now: float | None = None) -> bool:
        return self.count(key, now) >= self.limit

    def reset(self, key: str, record=None, now: float | None = None) -> tuple[int, int, int] | None:
        """Operator unlock: forget the recorded failures; attempts still in flight are left alone.

        Pending entries belong to password checks that are still running and resolve within seconds
        (a failure is then recorded, a success clears it); a crashed attempt's entry expires with the
        window. Deleting them would let such an attempt's later outcome consume a *new* attempt's entry
        and free a slot (review P1A-01). ``record(session, before, after)`` runs in the same transaction
        (the audit event: if it fails, nothing is cleared; review P1A-02). Returns ``(before, after,
        pending)`` or None if another step held the key longer than ``LOCK_WAIT``."""
        def step(s, k):
            sec, cut = self._cut(s, now)
            before = int(s.execute(_SUM, {**k, "cut": cut}).scalar_one())
            s.execute(text("DELETE FROM rate_limits WHERE bucket = :b"), {"b": k["b"]})
            after = int(s.execute(_SUM, {**k, "cut": cut}).scalar_one())
            if record is not None:
                record(s, before, after)
            return before, after, after
        return self._locked_step(key, step, "reset")


def purge_old(db, older_than_seconds: int = 2 * 24 * 3600) -> int:
    """Delete counters whose window ended long ago (maintenance task)."""
    with db.session() as s:
        res = s.execute(text("DELETE FROM rate_limits WHERE window_start < :cut"),
                        {"cut": int(time.time()) - older_than_seconds})
        return res.rowcount or 0
