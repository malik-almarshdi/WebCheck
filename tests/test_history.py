"""M1.6: stored health scores, new / resolved / recurring issues and trends (PostgreSQL)."""
import time
import uuid

import pytest
from sqlalchemy import update

import jobs
from test_auth import make_app, register
from webcheck.models import Scan

CHECKS = [{"check_id": c, "category": k, "status": "passed"} for c, k in [
    ("availability", "Availability"), ("response_time", "Availability"), ("page_title", "SEO"),
    ("alt_text", "Accessibility"), ("header_csp", "Security"), ("broken_links", "Links"),
    ("broken_images", "Images")]]

TITLE = {"check_id": "page_title", "issue_type": "Missing page title", "category": "SEO", "severity": "medium",
         "url": "https://e.com/a", "description": "d", "solution": "s", "locations": [{"page": "https://e.com/a", "line": 3}]}
LINK = {"check_id": "broken_links", "issue_type": "Broken internal link", "category": "Links", "severity": "high",
        "url": "https://e.com/missing", "description": "d", "solution": "s",
        "locations": [{"page": "https://e.com/", "line": 10, "snippet": '<a href="/missing">x</a>'}]}
ALT = {"check_id": "alt_text", "issue_type": "Images missing alt attribute", "category": "Accessibility",
       "severity": "low", "url": "https://e.com/b", "description": "d", "solution": "s", "locations": []}
NOTE = {"check_id": "broken_links", "issue_type": "Link check limit reached", "category": "Links", "severity": "info",
        "url": "https://e.com/", "description": "d", "solution": "s", "locations": []}


class Script:
    """Each scan returns the next prepared list of findings."""

    def __init__(self):
        self.queue = []

    def __call__(self, url, options, progress=None, cancel_event=None):
        findings, state = self.queue.pop(0)
        return {"target_url": url, "final_url": url, "started_at": "2026-01-01T00:00:00+00:00",
                "finished_at": "2026-01-01T00:00:01+00:00", "cancelled": False,
                "availability": {"state": state, "state_label": state},
                "summary": {"pages_scanned": 3, "total_issues": sum(1 for f in findings if f["severity"] != "info"),
                            "requests_made": 5, "severity_counts": {}},
                "checks": CHECKS if state == "available" else CHECKS[:1], "findings": findings, "pages": []}


@pytest.fixture()
def script(monkeypatch):
    s = Script()
    monkeypatch.setattr(jobs, "run_scan", s)
    return s


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


@pytest.fixture()
def ana(app):
    c = app.test_client()
    register(c)
    return c


def new_site(client, site, path="/"):
    return client.post("/api/websites", json={"url": site + path}).get_json()["website"]["id"]


def run(client, db, wid, script, findings, state="available", line_shift=0):
    if line_shift:   # same problems, different line numbers (content above changed)
        findings = [{**f, "locations": [{**loc, "line": (loc.get("line") or 0) + line_shift}
                                        for loc in f["locations"]]} for f in findings]
    script.queue.append((findings, state))
    sid = client.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    end = time.time() + 20
    while time.time() < end:
        if client.get(f"/api/scan/{sid}").get_json()["scan"]["status"] not in ("queued", "running"):
            break
        time.sleep(0.02)
    with db.session() as s:                    # keep created_at strictly increasing for ordering
        s.execute(update(Scan).where(Scan.id == sid).values(created_at=Scan.created_at))
    time.sleep(0.01)
    return sid


def test_score_is_stored_with_each_completed_scan(ana, db, site, script):
    wid = new_site(ana, site)
    sid = run(ana, db, wid, script, [TITLE])
    with db.session() as s:
        row = s.get(Scan, sid)
    assert row.health_score == round((85 * 100 + 15 * 90) / 100) and row.score_version == 2
    assert row.score_breakdown["grade"] == "Excellent"
    assert ana.get(f"/api/scan/{sid}").get_json()["scan"]["health_score"] == row.health_score


def test_first_scan_has_nothing_to_compare(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE, LINK])
    h = ana.get(f"/api/websites/{wid}/health").get_json()
    assert h["changes"]["previous_scan_id"] is None
    assert h["changes"]["counts"] == {"new": 2, "resolved": 0, "recurring": 0, "open": 2}


def test_new_resolved_and_recurring_issues(ana, db, site, script):
    wid = new_site(ana, site)
    first = run(ana, db, wid, script, [TITLE, LINK, NOTE])
    second = run(ana, db, wid, script, [LINK, ALT, NOTE], line_shift=7)          # title fixed, alt new
    ch = ana.get(f"/api/websites/{wid}/scans/{second}/changes").get_json()["changes"]
    assert ch["previous_scan_id"] == first
    assert [i["issue_type"] for i in ch["new"]] == ["Images missing alt attribute"]
    assert [i["issue_type"] for i in ch["resolved"]] == ["Missing page title"]
    assert [i["issue_type"] for i in ch["recurring"]] == ["Broken internal link"]   # despite moved lines
    assert ch["recurring"][0]["seen_in"] == 2 and ch["recurring"][0]["first_seen"]
    assert ch["counts"] == {"new": 1, "resolved": 1, "recurring": 1, "open": 2}     # notes are not issues
    assert ch["score_change"] == ch["score"] - ch["previous_score"]


def test_first_seen_tracks_the_oldest_scan(ana, db, site, script):
    wid = new_site(ana, site)
    ids = [run(ana, db, wid, script, [LINK]) for _ in range(3)]
    ch = ana.get(f"/api/websites/{wid}/scans/{ids[-1]}/changes").get_json()["changes"]
    with db.session() as s:
        oldest = s.get(Scan, ids[0]).created_at.isoformat()
    assert ch["recurring"][0]["seen_in"] == 3 and ch["recurring"][0]["first_seen"] == oldest


def test_failed_and_unavailable_scans(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [LINK])
    down = run(ana, db, wid, script, [{**LINK, "check_id": "availability", "category": "Availability",
                                       "issue_type": "Website unreachable", "severity": "critical"}],
               state="connection_failure")
    with db.session() as s:
        row = s.get(Scan, down)
    assert row.health_score == 0 and row.availability_state == "connection_failure"
    trend = ana.get(f"/api/websites/{wid}/health").get_json()["trend"]
    assert [t["score"] for t in trend] == [74, 0]          # a high link finding: capped at 74 (score version 2)
    assert trend[-1]["availability"] == "connection_failure"


def test_trend_is_oldest_first_with_category_scores(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE, LINK])
    run(ana, db, wid, script, [LINK])
    run(ana, db, wid, script, [])
    trend = ana.get(f"/api/websites/{wid}/health").get_json()["trend"]
    assert [t["score"] for t in trend] == sorted(t["score"] for t in trend)       # improving
    assert trend[-1]["score"] == 100 and trend[0]["categories"]["seo"] == 90
    assert [t["issues"] for t in trend] == [2, 1, 0]


def test_only_completed_scans_of_the_same_website_are_compared(ana, db, site, script):
    w1, w2 = new_site(ana, site, "/one"), new_site(ana, site, "/two")
    run(ana, db, w1, script, [TITLE])
    s2 = run(ana, db, w2, script, [LINK])
    ch = ana.get(f"/api/websites/{w2}/scans/{s2}/changes").get_json()["changes"]
    assert ch["previous_scan_id"] is None
    assert ana.get(f"/api/websites/{w1}/scans/{s2}/changes").status_code == 404       # scan of another site


def test_history_is_private(app, ana, db, site, script):
    wid = new_site(ana, site)
    sid = run(ana, db, wid, script, [TITLE])
    bob = app.test_client()
    register(bob, email="bob@example.com")
    assert bob.get(f"/api/websites/{wid}/health").status_code == 404
    assert bob.get(f"/api/websites/{wid}/scans/{sid}/changes").status_code == 404
    assert bob.get(f"/api/websites/{uuid.uuid4()}/health").status_code == 404


def test_website_page_shows_score_breakdown_changes_and_trend(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE, LINK])
    run(ana, db, wid, script, [LINK, ALT])
    html = ana.get(f"/websites/{wid}").get_data(as_text=True)
    assert 'id="healthScore"' in html and 'id="scoreBreakdown"' in html
    assert "1 new" in html and "1 resolved" in html and "1 recurring" in html
    assert 'id="trendChart"' in html and 'id="trendData"' in html
    assert "Not measured" not in html


def test_scoring_errors_never_lose_the_scan(ana, db, site, script, monkeypatch):
    import webcheck.store as store_mod
    monkeypatch.setattr(store_mod, "compute_score", lambda r: 1 / 0)
    wid = new_site(ana, site)
    sid = run(ana, db, wid, script, [TITLE])
    with db.session() as s:
        row = s.get(Scan, sid)
    assert row.status == "completed" and row.result is not None and row.health_score is None
