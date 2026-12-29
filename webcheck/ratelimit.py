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
"""
from __future__ import annotations

import hashlib
import hmac
import time

from sqlalchemy import text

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


def purge_old(db, older_than_seconds: int = 2 * 24 * 3600) -> int:
    """Delete counters whose window ended long ago (maintenance task)."""
    with db.session() as s:
        res = s.execute(text("DELETE FROM rate_limits WHERE window_start < :cut"),
                        {"cut": int(time.time()) - older_than_seconds})
        return res.rowcount or 0
