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
_EXPIRE = text("DELETE FROM rate_limits WHERE bucket = :b AND window_start <= :cut")
_SUM = text("SELECT coalesce(sum(hits), 0) FROM rate_limits WHERE bucket = :b AND window_start > :cut")
_DB_SECOND = text("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
# review I5-01: a reservation waits at most this long for another one on the same address, so waiting
# requests cannot hold pooled connections for long; a timeout is answered as "locked" (fail closed).
LOCK_WAIT = "2s"
_LOCK_WAIT = text(f"SET LOCAL lock_timeout = '{LOCK_WAIT}'")


class FailureLock:
    """Exact failure count per key over a sliding window, for the sign-in lockout (issue #5).

    Rows in ``rate_limits`` (bucket = name + HMAC of the key, as above) hold the number of failures
    recorded in each whole second (``window_start`` = epoch second). A failure recorded in second
    ``t`` counts while the current second is below ``t + window``: the window is exact to the
    second, the same on both sides of any boundary.

    ``reserve`` is the only way to record a failure, and it is taken *before* the password is
    checked: in one transaction, under an advisory lock for this key only, it counts the failures
    still in the window and, if there are fewer than ``limit``, records one more and returns True.
    The caller then checks the password and calls ``reset`` on success (which also removes this
    reservation); on failure the reservation stays as the recorded failure. So at most ``limit``
    password checks per key can start in any window, however many requests arrive at once, in
    however many processes.

    A refused attempt records nothing, so a locked key unlocks ``window`` seconds after the
    failures that locked it; hammering it does not extend the lock (no lock longer than
    ``window`` from a burst).

    Time comes from the database (``clock_timestamp()``, review I5-02), so every process stamps and
    expires failures on one clock; ``clock`` (a callable returning epoch seconds) or ``now=`` replace
    it in tests. A reservation that waits longer than ``LOCK_WAIT`` for another one on the same key
    is refused, as if the key were locked (review I5-01).
    """

    def __init__(self, db, secret: str, name: str, limit: int, window: int, clock=None):
        if limit < 1 or window < 1:
            raise ValueError("limit and window must be at least 1")
        self._buckets = SharedRateLimiter(db, secret, name, limit, window)
        self.db, self.name, self.limit, self.window, self.clock = db, name, limit, window, clock

    def bucket(self, key: str) -> str:
        return self._buckets.bucket(key)

    def _cut(self, s, now: float | None) -> tuple[int, int]:
        if now is None and self.clock is not None:
            now = self.clock()
        sec = math.floor(now) if now is not None else int(s.execute(_DB_SECOND).scalar_one())
        return sec, sec - self.window              # rows with window_start <= cut have expired

    def reserve(self, key: str, now: float | None = None) -> bool:
        """Record one attempt as a failure if the key is not locked; False (nothing recorded) if it is."""
        b = self.bucket(key)
        try:
            with self.db.session() as s:
                s.execute(_LOCK_WAIT)
                s.execute(_LOCK_BUCKET, {"cls": _LOCK_CLASS, "b": b})   # one reservation per key at a time
                sec, cut = self._cut(s, now)                             # time read after the wait
                s.execute(_EXPIRE, {"b": b, "cut": cut})                 # keeps each key's rows to the window
                if s.execute(_SUM, {"b": b, "cut": cut}).scalar_one() >= self.limit:
                    return False
                s.execute(_UPSERT, {"bucket": b, "start": sec})
                return True
        except OperationalError as e:
            if getattr(e.orig, "sqlstate", None) != "55P03":            # lock_not_available only
                raise
            log.warning("sign-in lockout reservation timed out", extra={"event": "lockout_wait_timeout"})
            return False

    def count(self, key: str, now: float | None = None) -> int:
        with self.db.session() as s:
            sec, cut = self._cut(s, now)
            return int(s.execute(_SUM, {"b": self.bucket(key), "cut": cut}).scalar_one())

    def locked(self, key: str, now: float | None = None) -> bool:
        return self.count(key, now) >= self.limit

    def reset(self, key: str) -> None:
        """Forget every recorded failure for the key (a successful sign-in).

        Also removes failures still in flight from concurrent attempts (review I5-03, accepted: at most
        ``limit - 1`` extra checks, and only at the moment the real user signs in)."""
        b = self.bucket(key)
        try:
            with self.db.session() as s:
                s.execute(_LOCK_WAIT)
                s.execute(_LOCK_BUCKET, {"cls": _LOCK_CLASS, "b": b})
                s.execute(text("DELETE FROM rate_limits WHERE bucket = :b"), {"b": b})
        except OperationalError as e:
            if getattr(e.orig, "sqlstate", None) != "55P03":
                raise
            # the sign-in itself succeeded; the failures stay and expire on their own (fail closed)
            log.warning("sign-in lockout reset timed out", extra={"event": "lockout_wait_timeout"})


def purge_old(db, older_than_seconds: int = 2 * 24 * 3600) -> int:
    """Delete counters whose window ended long ago (maintenance task)."""
    with db.session() as s:
        res = s.execute(text("DELETE FROM rate_limits WHERE window_start < :cut"),
                        {"cut": int(time.time()) - older_than_seconds})
        return res.rowcount or 0
