"""Issue #5: the sign-in lockout counts failures exactly, across window boundaries and under concurrency.

Every test fixes the clock (``FailureLock.clock`` / ``now=``): nothing here depends on wall time or sleeps.
"""
import threading

import pytest
from sqlalchemy import text

from test_auth import PASSWORD, login, make_app, register, signed_in, user_row
from webcheck import auth as auth_mod
from webcheck.ratelimit import FailureLock, SharedRateLimiter, purge_old

WINDOW = auth_mod.LOCK_MINUTES * 60                     # 900 s
LIMIT = auth_mod.MAX_FAILED                             # 10
BOUNDARY = 1_800_000_000 - 1_800_000_000 % WINDOW + WINDOW   # an exact multiple of the old 900 s window
WRONG = "wrong-password-123"


class Clock:
    def __init__(self, t):
        self.t = float(t)

    def __call__(self):
        return self.t


@pytest.fixture()
def app(db, tmp_path, monkeypatch):
    import types

    from webcheck import ratelimit
    a = make_app(db, tmp_path)
    a.clock = Clock(BOUNDARY - 100)
    a.extensions["webcheck_auth"].failures.clock = a.clock
    # review I5-04: the per-IP limiter (and the old lockout counter, if it came back) read time.time;
    # drive it with the same clock, so these app-level tests also fail on the old implementation
    monkeypatch.setattr(ratelimit, "time", types.SimpleNamespace(time=a.clock))
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def fail(app, email="ana@example.com", n=1):
    return [login(app.test_client(), email=email, password=WRONG).status_code for _ in range(n)]


def locked(app, email="ana@example.com", password=PASSWORD):
    r = login(app.test_client(), email=email, password=password)
    return r.status_code == 429 and "Too many failed sign-ins" in r.get_data(as_text=True)


# ---- root cause ------------------------------------------------------------------------------------------
def test_the_old_estimate_missed_the_threshold_at_a_boundary(db):
    """The CI failure, reproduced on the old counter: 6 failures before 00:30:00, 4 after, weighted 9.994."""
    old = SharedRateLimiter(db, "secret", "old-login-fail", LIMIT, WINDOW)
    for i in range(6):
        old.hit("a@example.com", now=BOUNDARY - 1.1 + i * 0.18)
    for i in range(4):
        old.hit("a@example.com", now=BOUNDARY + 0.03 + i * 0.18)
    assert not old.exceeded("a@example.com", now=BOUNDARY + 0.93)          # the defect
    new = FailureLock(db, "secret", "new-login-lock", LIMIT, WINDOW)
    for i in range(6):
        assert new.reserve("a@example.com", now=BOUNDARY - 1.1 + i * 0.18)
    for i in range(4):
        assert new.reserve("a@example.com", now=BOUNDARY + 0.03 + i * 0.18)
    assert new.locked("a@example.com", now=BOUNDARY + 0.93)
    assert not new.reserve("a@example.com", now=BOUNDARY + 0.93)


# ---- boundaries and the exact threshold ------------------------------------------------------------------
@pytest.mark.parametrize("before", range(LIMIT + 1))
def test_failures_either_side_of_a_15_minute_boundary_lock_at_exactly_the_threshold(app, before):
    register(app.test_client())
    app.clock.t = BOUNDARY - 0.5                        # `before` failures in the last second before it ...
    assert fail(app, n=before) == [401] * before
    app.clock.t = BOUNDARY + 0.25                       # ... the rest just after it
    assert fail(app, n=LIMIT - before) == [401] * (LIMIT - before)
    assert locked(app)                                  # the 11th, even with the right password


def test_one_below_the_threshold_still_signs_in_and_resets(app, db):
    register(app.test_client())
    assert fail(app, n=LIMIT - 1) == [401] * (LIMIT - 1)
    c = app.test_client()
    login(c)
    assert signed_in(c) and user_row(db, "ana@example.com").failed_logins == 0
    svc = app.extensions["webcheck_auth"]
    assert svc.failures.count("ana@example.com") == 0                # the success removed every failure
    assert fail(app, n=LIMIT - 1) == [401] * (LIMIT - 1)            # a fresh allowance, not 1 left
    c = app.test_client()
    login(c)
    assert signed_in(c)


def test_exactly_the_threshold_locks_even_the_right_password(app):
    register(app.test_client())
    assert fail(app, n=LIMIT) == [401] * LIMIT
    assert locked(app)
    assert fail(app, n=3) == [429] * 3


# ---- expiry, recovery and no lock extension --------------------------------------------------------------
def test_the_lock_expires_exactly_one_window_after_the_failures(app):
    register(app.test_client())
    t0 = BOUNDARY - 7.6
    app.clock.t = t0
    fail(app, n=LIMIT)                                  # all in second floor(t0)
    app.clock.t = t0 + WINDOW - 1                       # still inside the window
    assert locked(app)
    app.clock.t = float(int(t0) + WINDOW)               # the second those failures expire
    c = app.test_client()
    login(c)
    assert signed_in(c)


def test_spread_failures_expire_one_by_one(app):
    register(app.test_client())
    for i in range(LIMIT):                              # one failure per second
        app.clock.t = BOUNDARY - 5 + i
        fail(app)
    app.clock.t = BOUNDARY - 5 + WINDOW - 1
    assert locked(app)
    app.clock.t = BOUNDARY - 5 + WINDOW                 # the first has expired: exactly one more attempt
    assert fail(app) == [401]
    assert locked(app)                                  # which, failing, locks again


def test_hammering_a_locked_address_does_not_extend_or_grow_the_lock(app, db, monkeypatch):
    register(app.test_client())
    monkeypatch.setattr(app.extensions["webcheck_auth"].limiter, "limit", 1000)   # not the per-IP limit here
    app.clock.t = BOUNDARY
    fail(app, n=LIMIT)
    for k in range(1, 40):                              # refused attempts across the whole window
        app.clock.t = BOUNDARY + k * 20
        assert locked(app, password=WRONG)
    svc = app.extensions["webcheck_auth"]
    with db.session() as s:
        hits = s.scalar(text("select sum(hits) from rate_limits where bucket = :b"),
                        {"b": svc.failures.bucket("ana@example.com")})
    assert hits == LIMIT                                # refused attempts record nothing
    app.clock.t = BOUNDARY + WINDOW                     # unlocks on time despite the hammering
    c = app.test_client()
    login(c)
    assert signed_in(c)


# ---- concurrency -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("email", ["ana@example.com", "ghost@example.com"])
def test_concurrent_attempts_never_get_more_than_the_threshold_of_password_checks(app, db, monkeypatch, email):
    register(app.test_client())
    svc = app.extensions["webcheck_auth"]
    checks, lock = [], threading.Lock()
    real = auth_mod.check_password_hash

    def counting(h, p):
        with lock:
            checks.append(1)
        return real(h, p)
    monkeypatch.setattr(auth_mod, "check_password_hash", counting)
    n = 3 * LIMIT
    barrier, codes = threading.Barrier(n), []

    def attempt():
        barrier.wait()
        try:
            svc.authenticate(email, WRONG, "10.0.0.9")
            codes.append(200)
        except auth_mod.AuthError as e:
            codes.append(e.status)
    threads = [threading.Thread(target=attempt) for _ in range(n)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert not any(t.is_alive() for t in threads)
    assert sorted(codes) == [401] * LIMIT + [429] * (n - LIMIT)
    assert len(checks) == LIMIT                         # the old check-then-count let all 30 through
    assert svc.failures.count(email) == LIMIT
    if email == "ana@example.com":
        assert user_row(db, email).failed_logins == LIMIT


def test_the_count_is_shared_by_separate_app_instances(db, tmp_path):
    a1, a2 = make_app(db, tmp_path), make_app(db, tmp_path)
    clock = Clock(BOUNDARY)
    try:
        for a in (a1, a2):
            a.extensions["webcheck_auth"].failures.clock = clock
        register(a1.test_client())
        for i in range(LIMIT):
            assert login((a1 if i % 2 else a2).test_client(), password=WRONG).status_code == 401
        for a in (a1, a2):
            r = login(a.test_client())
            assert r.status_code == 429 and "Too many failed sign-ins" in r.get_data(as_text=True)
    finally:
        for a in (a1, a2):
            a.extensions["webcheck_jobs"].shutdown(timeout=30)
            a.extensions["webcheck_db"].dispose()


# ---- enumeration -----------------------------------------------------------------------------------------
def test_real_and_unknown_addresses_answer_identically_at_every_step(app):
    import re
    register(app.test_client(), email="real@example.com")

    def run(email):
        out = []
        for _ in range(LIMIT + 2):
            r = login(app.test_client(), email=email, password=WRONG)
            page = re.sub(r'name="csrf_token" value="[^"]+"', "X", r.get_data(as_text=True))
            out.append((r.status_code, page.replace(email, "EMAIL")))
        return out
    real, ghost = run("real@example.com"), run("ghost@example.com")
    assert real == ghost
    assert [c for c, _ in real] == [401] * LIMIT + [429, 429]


# ---- per-IP limit ----------------------------------------------------------------------------------------
def test_the_per_ip_limit_still_applies_first_and_records_no_address_failure(app, monkeypatch):
    register(app.test_client())
    svc = app.extensions["webcheck_auth"]
    monkeypatch.setattr(svc.limiter, "limit", 3)
    assert fail(app, n=3) == [401] * 3
    r = login(app.test_client(), password=WRONG)
    assert r.status_code == 429 and "Too many sign-in attempts" in r.get_data(as_text=True)
    assert svc.failures.count("ana@example.com") == 3   # the IP refusal did not reserve a failure


# ---- persistence, privacy, the app role, purge -----------------------------------------------------------
def test_the_lock_is_stored_hashed_survives_restart_and_is_purged(db, tmp_path):
    past = 1_700_000_100                                # 2023: old enough for the real-clock purge
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(past))
    for _ in range(LIMIT):
        r = lock.reserve("Victim@Example.com ")
        assert r
        lock.fail(r)
    again = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(past + 1))   # "restart"
    assert again.locked("victim@example.com") and not again.reserve("VICTIM@example.com")
    with db.session() as s:
        rows = s.execute(text("select bucket, window_start, hits from rate_limits")).all()
    assert rows == [(lock.bucket("victim@example.com"), past, LIMIT)]
    assert "victim" not in rows[0][0].lower()
    assert purge_old(db, older_than_seconds=0) == 1     # whole-second epoch rows: the existing purge works


def test_a_rolled_back_reservation_records_nothing(db, monkeypatch):
    lock = FailureLock(db, "secret", "login-lock", 1, WINDOW, clock=Clock(BOUNDARY))
    from webcheck import ratelimit
    monkeypatch.setattr(ratelimit, "_UPSERT", text("SELECT 1/0"))
    from sqlalchemy.exc import DataError
    with pytest.raises(DataError):                      # division by zero after the count was read
        lock.reserve("a@example.com")
    monkeypatch.undo()
    assert lock.count("a@example.com") == 0 and lock.reserve("a@example.com")


def test_the_app_role_can_reserve_and_reset(db, app_role_url):
    from webcheck.db import Database
    app_db = Database(app_role_url)
    try:
        lock = FailureLock(app_db, "secret", "login-lock", 2, WINDOW, clock=Clock(BOUNDARY))
        a, b = lock.reserve("a@example.com"), lock.reserve("a@example.com")
        assert a and b and not lock.reserve("a@example.com")
        lock.fail(a)
        lock.succeed(b)                                                # every step works as the app role
        lock.fail(lock.reserve("a@example.com"))
        assert lock.reset("a@example.com") == (1, 0, 0)
        assert lock.count("a@example.com") == 0
    finally:
        app_db.dispose()


def test_invalid_limits_are_refused(db):
    with pytest.raises(ValueError):
        FailureLock(db, "s", "x", 0, WINDOW)
    with pytest.raises(ValueError):
        FailureLock(db, "s", "x", 1, 0)


def test_count_and_locked_use_the_same_exact_window_as_reserve(db):
    lock = FailureLock(db, "secret", "login-lock", 2, WINDOW)
    lock.reserve("k", now=BOUNDARY + 0.9)
    lock.reserve("k", now=BOUNDARY + 0.1)               # both in second BOUNDARY
    assert lock.count("k", now=BOUNDARY + WINDOW - 0.01) == 2 and lock.locked("k", now=BOUNDARY + WINDOW - 0.01)
    assert lock.count("k", now=BOUNDARY + WINDOW) == 0 and not lock.locked("k", now=BOUNDARY + WINDOW)


def test_a_reservation_waits_for_one_in_progress_and_sees_its_failures(db):
    """Deterministic version of the race: without the per-address lock, the second reservation would read
    the count before the first commits and both would pass (two password checks for one remaining slot)."""
    import time as _t

    from webcheck import ratelimit
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    b = lock.bucket("a@example.com")
    holder = db.engine.connect()
    tx = holder.begin()
    holder.execute(ratelimit._LOCK_BUCKET, {"cls": ratelimit._LOCK_CLASS, "b": b})
    holder.execute(text("INSERT INTO rate_limits (bucket, window_start, hits) VALUES (:b, :s, :n)"),
                   {"b": b, "s": BOUNDARY, "n": LIMIT})              # a full window, not yet committed
    pid = holder.execute(text("select pg_backend_pid()")).scalar_one()
    result = []
    t = threading.Thread(target=lambda: result.append(lock.reserve("a@example.com")))
    t.start()
    try:
        deadline = _t.monotonic() + 20
        with db.engine.connect() as probe:
            while True:                                 # wait until PostgreSQL reports it blocked by us
                if probe.execute(text("select exists (select 1 from pg_stat_activity "
                                      "where :h = any(pg_blocking_pids(pid)))"), {"h": pid}).scalar_one():
                    break
                assert t.is_alive(), f"the reservation did not wait for the one in progress (got {result})"
                assert _t.monotonic() < deadline, "the reservation never blocked"
                probe.rollback()
        tx.commit()
    finally:
        if tx.is_active:
            tx.rollback()
        holder.close()
    t.join(20)
    assert result == [None]                             # it saw the committed failures and refused


# ---- review I5-02: one clock for every process -----------------------------------------------------------
def test_without_an_injected_clock_the_database_clock_is_used(db, monkeypatch):
    import types

    from webcheck import ratelimit
    monkeypatch.setattr(ratelimit, "time", types.SimpleNamespace(time=lambda: 4_000_000_000.0))  # skewed host
    lock = FailureLock(db, "secret", "login-lock", 2, WINDOW)
    assert lock.reserve("a@example.com")
    with db.session() as s:
        stamped = s.scalar(text("select window_start from rate_limits"))
        db_now = s.scalar(text("select floor(extract(epoch from clock_timestamp()))::bigint"))
    assert 0 <= db_now - stamped <= 5                   # the database's second, not the skewed host's
    assert lock.count("a@example.com") == 1


# ---- review I5-01: a bounded wait, answered as "locked" --------------------------------------------------
def _hold_address_lock(db, lock, key):
    from webcheck import ratelimit
    holder = db.engine.connect()
    tx = holder.begin()
    holder.execute(ratelimit._LOCK_BUCKET, {"cls": ratelimit._LOCK_CLASS, "b": lock.bucket(key)})
    return holder, tx


def test_a_reservation_that_waits_too_long_is_refused_as_locked(app, db):
    import time as _t
    register(app.test_client())
    svc = app.extensions["webcheck_auth"]
    holder, tx = _hold_address_lock(db, svc.failures, "ana@example.com")
    try:
        started = _t.monotonic()
        r = login(app.test_client())                    # the right password, while another attempt holds it
        waited = _t.monotonic() - started
    finally:
        tx.rollback()
        holder.close()
    assert r.status_code == 429 and "Too many failed sign-ins" in r.get_data(as_text=True)   # not a 500
    assert waited < 10
    with db.session() as s:
        assert s.scalar(text("select count(*) from audit_events where action = 'auth.login' "
                             "and details->>'reason' = 'locked'")) == 1
    c = app.test_client()                               # once released, the address works normally
    login(c)
    assert signed_in(c)


def test_a_reset_that_waits_too_long_does_not_fail_the_sign_in(db):
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    assert lock.reserve("a@example.com")
    holder, tx = _hold_address_lock(db, lock, "a@example.com")
    try:
        lock.reset("a@example.com")                     # returns (logged), the failure stays
    finally:
        tx.rollback()
        holder.close()
    assert lock.count("a@example.com") == 1


def test_other_database_errors_are_not_mistaken_for_a_lock(db, monkeypatch):
    from sqlalchemy.exc import ProgrammingError

    from webcheck import ratelimit
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    monkeypatch.setattr(ratelimit, "_SUM", text("SELECT * FROM no_such_table"))
    with pytest.raises(ProgrammingError):
        lock.reserve("a@example.com")


def test_only_a_lock_timeout_is_answered_as_locked(db, monkeypatch):
    """Re-review: a different OperationalError (here a statement timeout, 57014) must still raise."""
    from sqlalchemy.exc import OperationalError

    from webcheck import ratelimit
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    monkeypatch.setattr(ratelimit, "_LOCK_WAIT", text("SET LOCAL statement_timeout = '50ms'"))
    monkeypatch.setattr(ratelimit, "_SUM", text("SELECT count(*) FROM pg_sleep(5) WHERE :b <> '' AND :cut > 0"))
    with pytest.raises(OperationalError) as e:
        lock.reserve("a@example.com")
    assert e.value.orig.sqlstate == "57014"



# ---- Phase 1: a success no longer frees the slots of attempts still in flight (closes review I5-03) -----
def test_a_success_keeps_other_attempts_in_flight_counted(db):
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    recorded = [lock.reserve("a@example.com") for _ in range(3)]
    for r in recorded:
        lock.fail(r)
    in_flight = [lock.reserve("a@example.com") for _ in range(5)]      # checks still running
    mine = lock.reserve("a@example.com")
    assert lock.count("a@example.com") == 9 and lock.pending("a@example.com") == 6
    lock.succeed(mine)                                                 # the real user signs in
    assert lock.count("a@example.com") == 5 and lock.pending("a@example.com") == 5   # 3 recorded + mine gone
    for r in in_flight:
        lock.fail(r)                                                   # the guesses fail afterwards
    assert lock.count("a@example.com") == 5 and lock.pending("a@example.com") == 0


def test_a_success_during_a_burst_does_not_hand_the_attacker_new_checks(app, db, monkeypatch):
    """End to end: 9 wrong guesses are inside the password check when the real user signs in. Before
    Phase 1 the success cleared their reservations, so the attacker got 10 more checks in the window;
    now they stay counted, and the attacker gets exactly one more (10 in all)."""
    register(app.test_client())
    svc = app.extensions["webcheck_auth"]
    real = auth_mod.check_password_hash
    inside, go = threading.Semaphore(0), threading.Event()
    checks = []

    def gated(h, p):
        if p == WRONG:
            checks.append(1)
            inside.release()
            assert go.wait(30)
        return real(h, p)
    monkeypatch.setattr(auth_mod, "check_password_hash", gated)
    monkeypatch.setattr(svc.limiter, "limit", 1000)
    codes = []

    def guess():
        try:
            svc.authenticate("ana@example.com", WRONG, "10.0.0.9")
        except auth_mod.AuthError as e:
            codes.append(e.status)
    burst = [threading.Thread(target=guess) for _ in range(LIMIT - 1)]
    [t.start() for t in burst]
    for _ in range(LIMIT - 1):
        assert inside.acquire(timeout=30)                              # all 9 are inside the check
    assert svc.authenticate("ana@example.com", PASSWORD, "10.0.0.1")   # the real user, meanwhile
    go.set()
    [t.join(30) for t in burst]
    assert codes == [401] * (LIMIT - 1)
    assert svc.failures.count("ana@example.com") == LIMIT - 1          # the 9 still count
    with pytest.raises(auth_mod.AuthError):                            # one more check ...
        svc.authenticate("ana@example.com", WRONG, "10.0.0.9")
    with pytest.raises(auth_mod.AuthError) as e:                       # ... then locked
        svc.authenticate("ana@example.com", WRONG, "10.0.0.9")
    assert e.value.status == 429 and len(checks) == LIMIT


def test_an_attempt_that_never_reports_counts_until_the_window_passes(db):
    lock = FailureLock(db, "secret", "login-lock", 2, WINDOW)
    lock.reserve("k", now=BOUNDARY)                                    # e.g. the process died mid-check
    lock.reserve("k", now=BOUNDARY)
    assert lock.locked("k", now=BOUNDARY + WINDOW - 1)                 # fail closed
    assert not lock.locked("k", now=BOUNDARY + WINDOW)


def test_an_unlock_clears_recorded_failures_and_leaves_attempts_in_flight(db):
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    for _ in range(3):
        lock.fail(lock.reserve("k"))
    r = lock.reserve("k")                                              # a check still running
    assert lock.reset("k") == (4, 1, 1)
    lock.fail(r)                                                       # it fails after the unlock: counted
    assert lock.count("k") == 1 and lock.pending("k") == 0


def test_an_unlock_amid_a_sign_in_cannot_give_an_attacker_an_extra_check(db):
    """Review P1A-01: the unlock used to delete pending entries; the real user's later success then took a
    *new* guess's entry and freed a slot (11 checks in a window). Now the window allows exactly 10."""
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    for _ in range(LIMIT - 1):
        lock.fail(lock.reserve("k"))
    user = lock.reserve("k")                                           # the real user's check is running
    lock.reset("k")                                                    # operator unlock meanwhile
    checks = []
    while (r := lock.reserve("k")) is not None:
        checks.append(r)
    lock.succeed(user)                                                 # the user signs in
    while (r := lock.reserve("k")) is not None:
        checks.append(r)
    for r in checks:
        lock.fail(r)
    assert len(checks) == LIMIT and lock.locked("k")


def test_an_unlock_whose_audit_record_fails_changes_nothing(db):
    """Review P1A-02: the audit event is written in the reset's own transaction."""
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    for _ in range(LIMIT):
        lock.fail(lock.reserve("k"))

    def broken(s, before, after):
        raise RuntimeError("audit insert failed")
    with pytest.raises(RuntimeError):
        lock.reset("k", record=broken)
    assert lock.locked("k")


def test_each_outcome_moves_only_its_own_attempt(db):
    lock = FailureLock(db, "secret", "login-lock", LIMIT, WINDOW, clock=Clock(BOUNDARY))
    a, b = lock.reserve("k"), lock.reserve("k")
    lock.fail(a)
    lock.fail(a)                                                       # a duplicate report moves nothing more
    assert lock.count("k") == 2 and lock.pending("k") == 1
    lock.succeed(b)
    assert lock.count("k") == 0


# ---- Phase 1: equal work for real and unknown addresses (review I5-09) -----------------------------------
def test_real_and_unknown_failures_run_the_same_statements(app, db):
    from sqlalchemy import event
    register(app.test_client())
    svc = app.extensions["webcheck_auth"]
    engine = app.extensions["webcheck_db"].engine

    def statements(email):
        import threading
        seen, me = [], threading.get_ident()

        def record(conn, cursor, statement, *a):
            if threading.get_ident() == me:             # not the app's background worker threads
                seen.append(" ".join(statement.split()[:4]).upper())
        event.listen(engine, "before_cursor_execute", record)
        try:
            with pytest.raises(auth_mod.AuthError):
                svc.authenticate(email, WRONG, "10.0.0.9")
        finally:
            event.remove(engine, "before_cursor_execute", record)
        return seen
    real, ghost = statements("ana@example.com"), statements("ghost@example.com")
    assert real == ghost, (real, ghost)


# ---- Phase 1: operator unlock command ---------------------------------------------------------------------
def _cli(db, *args, secret="s" * 48):
    import os
    import subprocess
    import sys
    env = {**os.environ, "WEBCHECK_DATABASE_URL": db.url}
    env.pop("WEBCHECK_SECRET_KEY", None)
    if secret is not None:
        env["WEBCHECK_SECRET_KEY"] = secret
    return subprocess.run([sys.executable, "-m", "webcheck", *args], env=env, capture_output=True, text=True,
                          timeout=120, cwd=os.path.dirname(os.path.dirname(__file__)))


def test_the_unlock_command_clears_the_lock_and_is_audited(db):
    from test_auth import SECRET
    lock = FailureLock(db, SECRET, "login-lock", LIMIT, WINDOW)
    for _ in range(LIMIT):
        lock.fail(lock.reserve("Ana@Example.com"))
    lock.reserve("ana@example.com") or None                            # refused: locked
    pending = FailureLock(db, SECRET, "login-lock", LIMIT + 5, WINDOW).reserve("ana@example.com")  # in flight
    assert pending and lock.count("ana@example.com") == LIMIT + 1
    r = _cli(db, "unlock-signin", " ANA@example.com ", secret=SECRET)
    assert r.returncode == 0, r.stderr
    assert "10 recorded failed sign-in(s) cleared; 1 sign-in(s) still in progress" in r.stdout
    assert lock.count("ana@example.com") == 1 and not lock.locked("ana@example.com")
    with db.session() as s:
        row = s.execute(text("select details, client from audit_events where action = 'auth.unlock'")).one()
    assert row.client == "cli" and row.details["before"] == LIMIT + 1 and row.details["after"] == 1
    assert "ana@example.com" not in str(row.details).lower()


def test_the_unlock_command_needs_the_secret_and_warns_on_a_mismatch(db):
    from test_auth import SECRET
    lock = FailureLock(db, SECRET, "login-lock", LIMIT, WINDOW)
    for _ in range(LIMIT):
        lock.fail(lock.reserve("ana@example.com"))
    r = _cli(db, "unlock-signin", "ana@example.com", secret=None)
    assert r.returncode == 2 and "WEBCHECK_SECRET_KEY" in r.stderr
    r = _cli(db, "unlock-signin", "ana@example.com", secret="another-key-" * 4)
    assert r.returncode == 0 and "check that WEBCHECK_SECRET_KEY is the web app's" in r.stderr
    assert lock.locked("ana@example.com")                              # nothing cleared under a wrong key
