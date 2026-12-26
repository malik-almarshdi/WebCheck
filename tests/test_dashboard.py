"""M1.8: the signed-in dashboard: figures, isolation, trend and page (PostgreSQL)."""
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from test_alerts import CRIT, DOWN
from test_auth import make_app, register
from test_history import ALT, LINK, TITLE, Script, new_site, run
from webcheck.models import Scan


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


def dash(client):
    r = client.get("/api/dashboard")
    assert r.status_code == 200
    return r.get_json()


def test_figures_match_their_definitions(ana, db, site, script):
    good = new_site(ana, site, "/good")
    down = new_site(ana, site, "/down")
    new_site(ana, site, "/never")
    run(ana, db, good, script, [TITLE, LINK])                       # 2 open
    s2 = run(ana, db, good, script, [LINK, ALT, CRIT])              # +ALT +CRIT, -TITLE -> 3 open
    run(ana, db, down, script, [])
    s4 = run(ana, db, down, script, [DOWN], state="connection_failure")
    ana.patch(f"/api/websites/{good}", json={"monitoring": {"enabled": True}})
    d = dash(ana)
    with db.session() as s:
        g, dn = s.get(Scan, s2), s.get(Scan, s4)
    sm = d["summary"]
    assert sm["websites"] == 3 and sm["scanned"] == 2 and sm["monitored"] == 1
    assert sm["health_score"] == round((g.health_score + dn.health_score) / 2) and dn.health_score == 0
    assert sm["available"] == 1
    assert sm["open_issues"] == g.total_issues + dn.total_issues == 3 + 1
    assert sm["new_issues"] == 2 + 1                                # good: ALT, CRIT; down: unreachable
    assert sm["resolved_issues"] == 1                               # good: TITLE
    by_url = {r["url"].rsplit("/", 1)[1]: r for r in d["websites"]}
    assert by_url["good"]["available"] is True and by_url["good"]["new_issues"] == 2
    assert by_url["down"]["available"] is False and by_url["down"]["score"] == 0
    assert by_url["never"]["score"] is None and by_url["never"]["available"] is None
    assert by_url["good"]["monitoring"]["enabled"] is True
    recent = [r["id"] for r in d["recent_scans"]]
    assert len(recent) == 4 and recent[0] == s4 and recent.index(s4) < recent.index(s2)   # newest first
    assert {n["kind"] for n in d["notifications"]} == {"new_issues", "site_down"}


def test_trend_is_the_daily_average(ana, db, site, script):
    w1, w2 = new_site(ana, site, "/a"), new_site(ana, site, "/b")
    a = run(ana, db, w1, script, [])                                # 100
    b = run(ana, db, w2, script, [TITLE])                           # 99 (SEO 90 * 15%)
    c = run(ana, db, w1, script, [LINK])
    with db.session() as s:
        s.execute(update(Scan).where(Scan.id.in_([a, b])).values(created_at=Scan.created_at - timedelta(days=2)))
        scores = dict(s.execute(select(Scan.id, Scan.health_score)).all())
    trend = dash(ana)["trend"]
    assert len(trend) == 2
    assert trend[0]["scans"] == 2 and trend[0]["score"] == round((scores[a] + scores[b]) / 2)
    assert trend[1]["score"] == scores[c] and trend[1]["scans"] == 1 and trend[0]["day"] < trend[1]["day"]


def test_dashboard_is_private(app, ana, db, site, script):
    wid = new_site(ana, site)
    run(ana, db, wid, script, [LINK])
    bob = app.test_client()
    register(bob, email="bob@example.com")
    d = dash(bob)
    assert d["websites"] == [] and d["recent_scans"] == [] and d["notifications"] == []
    assert d["summary"]["health_score"] is None and d["summary"]["open_issues"] == 0
    assert app.test_client().get("/api/dashboard").status_code == 401
    r = app.test_client().get("/overview")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_quick_scans_appear_in_recent_scans_but_not_in_figures(app, ana, db, site, script):
    script.queue.append(([LINK], "available"))
    sid = ana.post("/api/scan", json={"url": site + "/"}).get_json()["scan"]["id"]
    app.extensions["webcheck_jobs"].shutdown(timeout=10)
    d = dash(ana)
    assert [r["id"] for r in d["recent_scans"]] == [sid] and d["recent_scans"][0]["website"] is None
    assert d["summary"]["websites"] == 0 and d["summary"]["open_issues"] == 0


def test_page_renders_and_sign_in_lands_on_it(app, ana, db, site, script):
    r = ana.get("/overview")
    assert "Add your first website" in r.get_data(as_text=True)
    wid = new_site(ana, site)
    run(ana, db, wid, script, [TITLE])
    run(ana, db, wid, script, [TITLE, LINK])
    html = ana.get("/overview").get_data(as_text=True)
    for marker in ('id="kpis"', 'id="kpiScore"', 'id="overviewTable"', 'id="recentScans"', 'id="overviewAlerts"'):
        assert marker in html, marker
    c = app.test_client()
    from test_auth import login
    assert login(c).headers["Location"] == "/overview"
