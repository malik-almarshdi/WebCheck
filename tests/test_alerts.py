"""M1.7: recommendations and notifications (PostgreSQL unless noted)."""
import threading
from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from test_auth import make_app, register, token
from test_history import ALT, LINK, NOTE, TITLE, Script, new_site, run
from webcheck.models import AlertedIssue, Notification, Scan
from webcheck.recommendations import recommendations
from webcheck.scoring import compute

CRIT = {**LINK, "issue_type": "Broken internal link (server error)", "severity": "critical",
        "url": "https://e.com/boom", "locations": [{"page": "https://e.com/", "snippet": "<a href=/boom>"}]}
DOWN = {**LINK, "check_id": "availability", "category": "Availability", "issue_type": "Website unreachable",
        "severity": "critical"}


@pytest.fixture()
def script(monkeypatch):
    import jobs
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


def notes(client, **params):
    return client.get("/api/notifications", query_string=params).get_json()


# ---- recommendations (pure) ------------------------------------------------------------------
def _result(findings):
    return {
        "availability": {"state": "available"}, "cancelled": False, "findings": findings,
        "checks": [{"check_id": c, "category": k, "status": "passed"} for c, k in [
            ("availability", "Availability"), ("response_time", "Availability"), ("page_title", "SEO"),
            ("alt_text", "Accessibility"), ("header_csp", "Security"), ("broken_links", "Links")]]}


def test_recommendations_are_grouped_ranked_by_score_gain_and_deterministic():
    many_alt = [{**ALT, "url": f"https://e.com/p{i}"} for i in range(9)]
    r = _result([TITLE, LINK, NOTE, *many_alt])
    recs = recommendations(r)
    assert [x["issue_type"] for x in recs] == ["Broken internal link", "Missing page title",
                                               "Images missing alt attribute"]
    assert [x["priority"] for x in recs] == [1, 2, 3]
    assert recs == recommendations(r)                                     # same input, same output
    alt = recs[2]
    assert alt["count"] == 9 and len(alt["urls"]) == 5 and alt["more_urls"] == 4
    assert all(x["how"] and x["what"] for x in recs)
    base = compute(r)["score"]
    for x in recs:                                                        # the gain is the real re-score
        after = compute({**r, "findings": [f for f in r["findings"] if f["issue_type"] != x["issue_type"]]})
        assert x["score_gain"] == after["score"] - base


def test_informational_notes_are_not_recommendations():
    assert recommendations(_result([NOTE])) == []
    assert recommendations({}) == []


def test_real_fixture_scan_recommendations(scan_result):
    recs = recommendations(scan_result)
    assert recs and recs[0]["score_gain"] >= recs[-1]["score_gain"]
    types = {f["issue_type"] for f in scan_result["findings"] if f["severity"] != "info"}
    assert {x["issue_type"] for x in recs} == types


# ---- recommendations through the app --------------------------------------------------------
def test_website_recommendations_api_and_page(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE])
    run(ana, db, wid, script, [TITLE, LINK])
    recs = ana.get(f"/api/websites/{wid}/recommendations").get_json()["recommendations"]
    assert [(x["issue_type"], x["is_new"]) for x in recs] == [("Broken internal link", True),
                                                              ("Missing page title", False)]
    html = ana.get(f"/websites/{wid}").get_data(as_text=True)
    assert 'id="recommendationsPanel"' in html
    assert recs[0]["score_gain"] > 0 and f"+{recs[0]['score_gain']} points" in html
    bob = ana.application.test_client()
    register(bob, email="bob@example.com")
    assert bob.get(f"/api/websites/{wid}/recommendations").status_code == 404


# ---- notifications ------------------------------------------------------------------------------
def test_new_critical_and_high_issues_are_alerted_once(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE, LINK])                              # first scan: LINK is high -> alert
    n = notes(ana)
    assert n["unread"] == 1 and n["notifications"][0]["kind"] == "new_issues"
    assert "1 new high-severity issue" in n["notifications"][0]["title"]
    run(ana, db, wid, script, [TITLE, LINK])                              # unchanged: no new alert
    run(ana, db, wid, script, [TITLE, LINK, CRIT])                        # new critical
    n = notes(ana)
    assert n["unread"] == 2
    latest = n["notifications"][0]
    assert latest["severity"] == "critical" and "Broken internal link (server error)" in latest["body"]
    assert latest["details"]["items"][0]["url"] == "https://e.com/boom"


def test_medium_and_low_issues_do_not_alert(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE, ALT])
    assert notes(ana)["notifications"] == []


def test_an_issue_that_flaps_is_not_realerted_within_a_week(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [LINK])
    run(ana, db, wid, script, [])                                         # fixed
    run(ana, db, wid, script, [LINK])                                     # back again
    assert notes(ana)["unread"] == 1
    with db.session() as s:                                               # a week passes
        s.execute(update(AlertedIssue).values(last_alerted_at=func.now() - timedelta(days=8)))
    run(ana, db, wid, script, [])
    run(ana, db, wid, script, [LINK])
    assert notes(ana)["unread"] == 2


def test_down_and_recovered_are_alerted_on_change_only(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [])
    run(ana, db, wid, script, [DOWN], state="connection_failure")
    run(ana, db, wid, script, [DOWN], state="connection_failure")         # still down: no repeat
    run(ana, db, wid, script, [])
    kinds = [n["kind"] for n in notes(ana)["notifications"]]
    assert kinds == ["site_recovered", "site_down"]
    down = notes(ana)["notifications"][1]
    assert down["severity"] == "critical" and "is not available" in down["title"]


def test_a_site_down_on_its_first_scan_is_alerted(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [DOWN], state="timeout")
    assert [n["kind"] for n in notes(ana)["notifications"]] == ["site_down"]


def test_no_duplicates_when_a_scan_is_saved_again(app, ana, db, site, script):
    wid = new_site(ana, site)
    sid = run(ana, db, wid, script, [LINK])
    store = app.extensions["webcheck_store"]
    job = app.extensions["webcheck_jobs"].peek(sid)
    barrier = threading.Barrier(4)

    def resave():
        barrier.wait()
        store.job_finished(job)

    threads = [threading.Thread(target=resave) for _ in range(4)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(Notification)) == 1


def test_anonymous_and_quick_scans_never_alert(app, db, site, script):
    c = app.test_client()
    register(c)
    script.queue.append(([LINK], "available"))
    c.post("/api/scan", json={"url": site + "/"})                         # not a website scan
    app.extensions["webcheck_jobs"].shutdown(timeout=10)
    assert notes(c)["notifications"] == []


def test_notifications_are_private_and_can_be_marked_read(app, ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [LINK])
    nid = notes(ana)["notifications"][0]["id"]
    bob = app.test_client()
    register(bob, email="bob@example.com")
    assert notes(bob)["notifications"] == [] and notes(bob)["unread"] == 0
    assert bob.post(f"/api/notifications/{nid}/read").status_code == 404
    assert notes(ana)["notifications"][0]["read"] is False
    assert ana.post(f"/api/notifications/{nid}/read").status_code == 200
    assert notes(ana)["unread"] == 0 and notes(ana, unread="1")["notifications"] == []
    assert ana.post("/api/notifications/not-a-number/read").status_code == 404
    assert app.test_client().get("/api/notifications").status_code == 401


def test_notification_page_badge_and_mark_all(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [LINK])
    run(ana, db, wid, script, [DOWN], state="dns_failure")
    html = ana.get("/websites").get_data(as_text=True)
    assert 'id="unreadBadge">2<' in html
    page = ana.get("/notifications").get_data(as_text=True)
    assert page.count('class="notif notif-unread"') == 2
    ana.post("/notifications/read-all", data={"csrf_token": token(ana, "/notifications")})
    assert 'id="unreadBadge"' not in ana.get("/websites").get_data(as_text=True)


def test_a_notification_failure_never_loses_the_scan(app, ana, db, site, script, monkeypatch):
    svc = app.extensions["webcheck_notifications"]
    monkeypatch.setattr(svc, "_evaluate", lambda s, scan_id: (_ for _ in ()).throw(RuntimeError("bug")))
    wid = new_site(ana, site)
    sid = run(ana, db, wid, script, [LINK])
    with db.session() as s:
        row = s.get(Scan, sid)
        assert row.status == "completed" and row.health_score is not None
        assert s.scalar(select(func.count()).select_from(Notification)) == 0


def test_deleting_a_website_removes_its_notifications(ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [LINK])
    ana.delete(f"/api/websites/{wid}")
    assert notes(ana)["notifications"] == []
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(AlertedIssue)) == 0
