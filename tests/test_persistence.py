"""M1.2: persistent scan storage, restart survival, session isolation and recovery (PostgreSQL)."""
from _monitor import MONITORING_TOKEN  # noqa: E402,I001
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import OperationalError

import jobs
from config import load_settings
from webcheck.models import Finding, Scan
from webcheck.store import INTERRUPTED_ERROR, STALE_AFTER_SECONDS, fingerprint, normalise_url

SECRET = "s" * 48
OPTS = {"max_pages": 4, "max_depth": 1}


def _make_app(db, tmp_path, **env):
    from app import create_app
    a = create_app(load_settings({"WEBCHECK_ENV": "testing", "WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_MONITORING_TOKEN": MONITORING_TOKEN,
                                  "WEBCHECK_SECRET_KEY": SECRET, "WEBCHECK_DATABASE_URL": db.url, **env}),
                   start_background=False)
    a.config.update(TESTING=True, REPORTS_DIR=str(tmp_path / "reports"))
    return a


@pytest.fixture()
def apps(db, tmp_path):
    made = []

    def make(**env):
        a = _make_app(db, tmp_path, **env)
        made.append(a)
        return a

    yield make
    for a in made:
        a.extensions["webcheck_jobs"].shutdown(timeout=30)
        a.extensions["webcheck_db"].dispose()


def _wait_done(client, scan_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        scan = client.get(f"/api/scan/{scan_id}").get_json()["scan"]
        if scan["status"] not in ("queued", "running"):
            return scan
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def _run_scan(client, site, path="/"):
    r = client.post("/api/scan", json={"url": site + path, "options": OPTS})
    assert r.status_code == 202, r.get_json()
    return _wait_done(client, r.get_json()["scan"]["id"])


def _row(db, scan_id):
    with db.session() as s:
        return s.get(Scan, scan_id)


def _transfer_session(src, dst):
    cookie = src.get_cookie("session")
    dst.set_cookie("session", cookie.value)


# ---- the scan lifecycle is stored ------------------------------------------------------------
def test_completed_scan_is_stored_with_result_and_findings(apps, db, site):
    app = apps()
    c = app.test_client()
    scan = _run_scan(c, site)
    assert scan["status"] == "completed"
    row = _row(db, scan["id"])
    assert row.status == "completed" and row.trigger == "manual"
    assert row.result == scan["result"], "stored result differs from the live result"
    assert row.result_schema_version == 1
    assert row.pages_scanned == scan["result"]["summary"]["pages_scanned"]
    assert row.total_issues == scan["result"]["summary"]["total_issues"]
    assert row.availability_state == scan["result"]["availability"]["state"]
    assert row.started_at and row.finished_at and row.created_at <= row.started_at <= row.finished_at
    assert row.heartbeat_at is None
    rows = db_findings(db, scan["id"])
    assert len(rows) == len(scan["result"]["findings"]) > 0
    for r, f in zip(rows, scan["result"]["findings"], strict=True):
        assert (r.check_id, r.issue_type, r.severity, r.url) == (f["check_id"], f["issue_type"], f["severity"], f["url"])
        assert r.fingerprint == fingerprint(f) and len(r.fingerprint) == 64
        assert r.locations == f["locations"]


def db_findings(db, scan_id):
    with db.session() as s:
        return list(s.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.position)))


def test_scan_survives_a_restart_with_identical_api_and_pdf(apps, db, site):
    first = apps()
    c1 = first.test_client()
    scan = _run_scan(c1, site)
    pdf1 = c1.get(f"/api/scan/{scan['id']}/report.pdf")
    assert pdf1.status_code == 200

    restarted = apps()                                        # new process: empty memory, same database
    c2 = restarted.test_client()
    _transfer_session(c1, c2)
    again = c2.get(f"/api/scan/{scan['id']}").get_json()["scan"]
    assert again["status"] == "completed"
    assert again["result"] == scan["result"] and again["summary"] == scan["summary"]
    pdf2 = c2.get(f"/api/scan/{scan['id']}/report.pdf")
    assert pdf2.status_code == 200 and pdf2.data[:5] == b"%PDF-"
    assert pdf2.headers["Content-Disposition"] == pdf1.headers["Content-Disposition"]
    listed = c2.get("/api/scans").get_json()["scans"]
    assert [s["id"] for s in listed] == [scan["id"]] and "result" not in listed[0]


def test_scan_is_served_from_the_database(apps, db, site, monkeypatch):
    """P1: with the durable queue there is no in-memory copy to evict; the row is the scan."""
    app = apps()
    c = app.test_client()
    scan = _run_scan(c, site)
    got = c.get(f"/api/scan/{scan['id']}").get_json()["scan"]
    assert got["result"] == scan["result"]


def test_recent_scans_show_history_newest_first_and_live_progress(apps, db, site):
    app = apps()
    c = app.test_client()
    ids = [_run_scan(c, site)["id"] for _ in range(3)]
    listed = [s["id"] for s in c.get("/api/scans").get_json()["scans"]]
    assert listed == list(reversed(ids))


# ---- isolation -------------------------------------------------------------------------------
def test_another_session_cannot_see_stored_scans(apps, db, site):
    app = apps()
    owner, stranger = app.test_client(), app.test_client()
    scan = _run_scan(owner, site)
    stranger.get("/")                                         # has its own session
    assert stranger.get(f"/api/scan/{scan['id']}").status_code == 404
    assert stranger.get(f"/api/scan/{scan['id']}/report.pdf").status_code == 404
    assert stranger.get("/api/scans").get_json()["scans"] == []
    assert owner.get(f"/api/scan/{scan['id']}").status_code == 200


def test_unknown_or_malformed_ids_are_404(apps, db):
    c = apps().test_client()
    for sid in ["0" * 32, "not-hex", "A" * 32, "' OR 1=1 --"]:
        assert c.get(f"/api/scan/{sid}").status_code == 404


# ---- concurrency -----------------------------------------------------------------------------
def test_parallel_starts_from_one_session_store_exactly_one_scan(apps, db, site, monkeypatch):
    release = threading.Event()

    def slow_scan(url, options, progress=None, cancel_event=None):
        release.wait(10)
        return {"summary": {"pages_scanned": 0, "total_issues": 0, "requests_made": 0},
                "availability": {"state": "available"}, "findings": [], "final_url": url,
                "finished_at": "2026-01-01T00:00:00Z", "started_at": "2026-01-01T00:00:00Z", "cancelled": False}

    monkeypatch.setattr(jobs, "run_scan", slow_scan)
    app = apps()
    c = app.test_client()
    c.get("/")
    barrier = threading.Barrier(10)
    codes = []

    def go():
        cc = app.test_client()
        _transfer_session(c, cc)
        barrier.wait()
        codes.append(cc.post("/api/scan", json={"url": site + "/"}).status_code)

    threads = [threading.Thread(target=go) for _ in range(10)]
    [t.start() for t in threads]
    [t.join(10) for t in threads]
    release.set()
    assert sorted(codes) == [202] + [429] * 9
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 1


# ---- failures --------------------------------------------------------------------------------
def test_database_failure_at_start_returns_503_and_leaves_nothing_behind(apps, db, site, monkeypatch):
    app = apps()
    m = app.extensions["webcheck_jobs"]
    audit = app.extensions["webcheck_audit"]

    def failing_record(*a, **kw):                             # fails inside the enqueue transaction, after the
        raise OperationalError("INSERT", {}, Exception("connection refused"))   # INSERT and the rate-limit hit
    monkeypatch.setattr(audit, "record", failing_record)
    c = app.test_client()
    r = c.post("/api/scan", json={"url": site + "/"})
    assert r.status_code == 503 and "temporarily unavailable" in r.get_json()["error"]
    assert m.stored_count() == 0 and m.pending_count() == 0
    with db.session() as s:                                   # the rate-limit hit was rolled back with it
        assert s.scalar(text("select count(*) from rate_limits where bucket like 'scan-start:%'")) == 0


def test_a_save_error_after_the_scan_is_retried_not_lost(apps, db, site, monkeypatch):
    """P1: the result lives in the worker until saved; a failed save is retried by housekeeping."""
    app = apps()
    store = app.extensions["webcheck_store"]
    real_save, calls = store._save, {"n": 0}

    def failing_once(job):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("disk full")
        return real_save(job)
    monkeypatch.setattr(store, "_save", failing_once)
    c = app.test_client()
    sid = c.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    end = time.time() + 30
    while time.time() < end and not store.unsaved_ids():
        time.sleep(0.05)
    assert store.unsaved_ids() == [sid] and _row(db, sid).status == "running"   # not shown as finished
    app.extensions["webcheck_workers"].housekeeping()
    scan = c.get(f"/api/scan/{sid}").get_json()["scan"]
    assert scan["status"] == "completed" and scan["result"] and calls["n"] == 2


def test_cancelled_waiting_scan_is_stored_as_cancelled(apps, db, site, monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: release.wait(10) and None)
    app = apps()
    m = app.extensions["webcheck_jobs"]
    holders = [app.test_client() for _ in range(m.max_workers)]
    for h in holders:                                                  # occupy every worker
        assert h.post("/api/scan", json={"url": site + "/"}).status_code == 202
    c = app.test_client()
    sid = c.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    assert _row(db, sid).status == "queued"
    assert c.post(f"/api/scan/{sid}/cancel").status_code == 200
    row = _row(db, sid)
    assert row.status == "cancelled" and row.finished_at is not None
    release.set()


# ---- recovery after a crash or restart -------------------------------------------------------
def _insert(db, sid, status, heartbeat_age):
    hb = datetime.now(timezone.utc) - timedelta(seconds=heartbeat_age) if heartbeat_age is not None else None
    with db.session() as s:
        s.add(Scan(id=sid, url="https://example.com/", status=status, owner_session="x", heartbeat_at=hb))


def test_stale_scans_are_requeued_or_failed_and_fresh_ones_are_left_alone(apps, db):
    """P1: a running scan whose worker died goes back to the queue until MAX_ATTEMPTS, then fails.
    Queued scans wait in the database however long it takes (no heartbeat needed)."""
    from webcheck.queue import MAX_ATTEMPTS
    app = apps(WEBCHECK_EMBEDDED_WORKERS="0")                         # nobody claims during the test
    _insert(db, "1" * 32, "running", STALE_AFTER_SECONDS + 60)       # its worker died, first attempt
    _insert(db, "5" * 32, "running", STALE_AFTER_SECONDS + 60)       # ...on its last attempt
    _insert(db, "2" * 32, "queued", STALE_AFTER_SECONDS + 60)
    _insert(db, "3" * 32, "running", 10)                              # another live worker
    _insert(db, "4" * 32, "completed", STALE_AFTER_SECONDS + 999)
    with db.session() as s:
        s.execute(text("update scans set attempts = 1 where id = :a"), {"a": "1" * 32})
        s.execute(text("update scans set attempts = :m where id = :b"), {"m": MAX_ATTEMPTS, "b": "5" * 32})
    assert app.extensions["webcheck_jobs"].requeue_stale() == {"requeued": 1, "failed": 1}
    assert _row(db, "1" * 32).status == "queued" and _row(db, "1" * 32).lease_owner is None
    assert _row(db, "5" * 32).status == "failed" and _row(db, "5" * 32).error == INTERRUPTED_ERROR
    assert _row(db, "2" * 32).status == "queued"
    assert _row(db, "3" * 32).status == "running"
    assert _row(db, "4" * 32).status == "completed"


def test_a_long_wait_in_this_process_is_not_mistaken_for_a_crash(apps, db, site, monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: release.wait(10) and None)
    app = apps()
    m = app.extensions["webcheck_jobs"]
    for _ in range(m.max_workers + 1):
        assert app.test_client().post("/api/scan", json={"url": site + "/"}).status_code == 202
    with db.engine.begin() as conn:                                   # pretend they waited 10 minutes
        conn.execute(update(Scan.__table__).values(heartbeat_at=func.now() - text("interval '10 minutes'")))
    app.extensions["webcheck_maintenance"].tick()                     # heartbeat first, then recovery
    with db.session() as s:
        statuses = sorted(s.scalars(select(Scan.status)))
    assert statuses == ["queued"] + ["running"] * m.max_workers
    release.set()


def test_maintenance_errors_are_contained(apps, db, monkeypatch):
    app = apps()
    mt = app.extensions["webcheck_maintenance"]
    calls = []
    monkeypatch.setattr(mt.store, "touch", lambda ids: (_ for _ in ()).throw(RuntimeError("db down")))
    mt.add_task("probe", lambda: calls.append(1))
    mt.tick()                                                         # does not raise; later steps still run
    assert calls == [1]


def test_healthz_reports_the_database(apps, db, monkeypatch):
    app = apps()
    c = app.test_client()
    from _monitor import AUTH
    assert c.get("/healthz/details", headers=AUTH).get_json()["database"] == "ok"
    assert c.get("/healthz").get_json() == {"ok": True, "status": "ok"}          # SEC-12: nothing more in public
    monkeypatch.setattr(app.extensions["webcheck_db"], "ping", lambda: False)
    r = c.get("/healthz")
    assert r.status_code == 503 and r.get_json() == {"ok": False, "status": "unavailable"}
    r = c.get("/healthz/details", headers=AUTH)
    assert r.status_code == 503 and r.get_json() == {"ok": False, "version": r.get_json()["version"],
                                                     "database": "unavailable"}


# ---- fingerprints (no database needed) --------------------------------------------------------
def _f(**kw):
    base = {"check_id": "alt_text", "issue_type": "Images missing alt attribute", "url": "https://Ex.com/a/",
            "locations": [{"page": "https://ex.com/a", "line": 12, "snippet": '<img  src="x.png">'}]}
    base.update(kw)
    return base


def test_fingerprint_ignores_line_numbers_case_and_whitespace():
    a = fingerprint(_f())
    assert a == fingerprint(_f(locations=[{"page": "https://EX.com:443/a/", "line": 99,
                                           "snippet": '<img src="x.png">'}]))
    assert a == fingerprint(_f(url="https://ex.com/a#top"))


def test_fingerprint_separates_different_problems():
    a = fingerprint(_f())
    assert a != fingerprint(_f(issue_type="Broken image"))
    assert a != fingerprint(_f(url="https://ex.com/b"))
    assert a != fingerprint(_f(locations=[{"page": "https://ex.com/a", "snippet": '<img src="y.png">'}]))


def test_normalise_url():
    assert normalise_url("HTTPS://Example.COM:443/Path/?q=1#frag") == "https://example.com/Path?q=1"
    assert normalise_url("http://example.com:8080") == "http://example.com:8080/"
    assert normalise_url("") == ""


def test_a_finished_scan_is_already_stored_when_it_shows_as_finished(apps, db, site, monkeypatch):
    """Regression (CI, Python 3.12): memory said "completed" a moment before the result was saved."""
    app = apps()
    store = app.extensions["webcheck_store"]
    real = store.job_finished

    def slow_save(job):
        time.sleep(0.5)                                       # make the old race window wide
        real(job)

    monkeypatch.setattr(store, "job_finished", slow_save)
    c = app.test_client()
    sid = c.post("/api/scan", json={"url": site + "/", "options": OPTS}).get_json()["scan"]["id"]
    m = app.extensions["webcheck_jobs"]
    end = time.time() + 60
    while time.time() < end:
        if m.peek(sid).status not in ("queued", "running"):
            break
        time.sleep(0.01)
    row = _row(db, sid)
    assert row.status == "completed" and row.result is not None, "status was published before the save"
