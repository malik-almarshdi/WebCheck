"""M1.4: multi-website management, ownership and website scans (PostgreSQL)."""
import re
import threading
import time
import uuid

import pytest
from sqlalchemy import func, select

import jobs
from test_auth import login, make_app, register, token
from webcheck.models import Finding, Scan, Website
from webcheck.store import ScanAlreadyActive
from webcheck.websites import MAX_WEBSITES_PER_PROJECT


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


@pytest.fixture()
def bob(app):
    c = app.test_client()
    register(c, email="bob@example.com")
    return c


def add(client, url, name=None):
    return client.post("/api/websites", json={"url": url, **({"name": name} if name else {})})


def wait_done(client, sid, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        s = client.get(f"/api/scan/{sid}").get_json()["scan"]
        if s["status"] not in ("queued", "running"):
            return s
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


# ---- CRUD ----------------------------------------------------------------------------------------
def test_add_list_rename_and_delete(ana, site):
    r = add(ana, site + "/", "Fixture site")
    assert r.status_code == 201
    w = r.get_json()["website"]
    assert w["name"] == "Fixture site" and w["url"] == site + "/" and w["latest_scan"] is None
    assert [x["id"] for x in ana.get("/api/websites").get_json()["websites"]] == [w["id"]]
    r = ana.patch(f"/api/websites/{w['id']}", json={"name": "  Renamed   site "})
    assert r.get_json()["website"]["name"] == "Renamed site"
    assert ana.delete(f"/api/websites/{w['id']}").status_code == 200
    assert ana.get("/api/websites").get_json()["websites"] == []
    assert ana.get(f"/api/websites/{w['id']}").status_code == 404


def test_name_defaults_to_the_host(ana, site):
    assert add(ana, site).get_json()["website"]["name"] == "127.0.0.1"


def test_same_site_cannot_be_added_twice(ana, site):
    assert add(ana, site + "/").status_code == 201
    r = add(ana, site.replace("http://", "HTTP://") + "#top")
    assert r.status_code == 400 and "already in the project" in r.get_json()["error"]


@pytest.mark.parametrize("url, message", [
    ("", "Enter the website's address"),
    ("ftp://example.com/", "http"),
    ("http://10.0.0.1/", "private"),
    ("http://169.254.169.254/latest/meta-data/", ""),
    ("https://user:pw@example.com/", "credentials"),
])
def test_unsafe_or_invalid_urls_are_rejected(ana, url, message):
    r = add(ana, url)
    assert r.status_code == 400
    assert message.lower() in r.get_json()["error"].lower()


def test_long_names_are_rejected(ana, site):
    assert add(ana, site, "x" * 101).status_code == 400


def test_website_limit_per_project(ana, app, db, site, monkeypatch):
    import webcheck.websites as w
    monkeypatch.setattr(w, "MAX_WEBSITES_PER_PROJECT", 2)
    assert add(ana, site + "/a").status_code == 201
    assert add(ana, site + "/b").status_code == 201
    r = add(ana, site + "/c")
    assert r.status_code == 400 and "up to 2 websites" in r.get_json()["error"]
    assert MAX_WEBSITES_PER_PROJECT == 50


def test_websites_need_sign_in(app, site):
    c = app.test_client()
    assert c.get("/api/websites").status_code == 401
    assert c.post("/api/websites", json={"url": site}).status_code == 401
    r = c.get("/websites")
    assert r.status_code == 302 and "/login?next=/websites" in r.headers["Location"]


# ---- isolation -----------------------------------------------------------------------------------
def test_other_users_cannot_see_or_touch_a_website(ana, bob, site):
    wid = add(ana, site, "Ana's").get_json()["website"]["id"]
    assert bob.get("/api/websites").get_json()["websites"] == []
    for call in (lambda: bob.get(f"/api/websites/{wid}"),
                 lambda: bob.patch(f"/api/websites/{wid}", json={"name": "pwned"}),
                 lambda: bob.delete(f"/api/websites/{wid}"),
                 lambda: bob.post(f"/api/websites/{wid}/scan"),
                 lambda: bob.get(f"/api/websites/{wid}/scans"),
                 lambda: bob.get(f"/websites/{wid}")):
        assert call().status_code == 404
    tok = token(bob, "/websites")
    for path in (f"/websites/{wid}/edit", f"/websites/{wid}/delete", f"/websites/{wid}/scan"):
        assert bob.post(path, data={"csrf_token": tok, "name": "x"}).status_code == 404
    assert ana.get(f"/api/websites/{wid}").get_json()["website"]["name"] == "Ana's"


def test_two_users_may_add_the_same_site(ana, bob, site):
    assert add(ana, site).status_code == 201 and add(bob, site).status_code == 201


@pytest.mark.parametrize("wid", ["not-a-uuid", "0" * 32, str(uuid.uuid4()), "1; DROP TABLE websites"])
def test_unknown_ids_are_404(ana, wid):
    assert ana.get(f"/api/websites/{wid}").status_code == 404


# ---- scanning a website ---------------------------------------------------------------------------
def test_scan_a_website_and_see_its_history(ana, db, site):
    wid = add(ana, site + "/").get_json()["website"]["id"]
    r = ana.post(f"/api/websites/{wid}/scan")
    assert r.status_code == 202
    sid = r.get_json()["scan"]["id"]
    done = wait_done(ana, sid)
    assert done["status"] == "completed"
    with db.session() as s:
        row = s.get(Scan, sid)
        assert str(row.website_id) == wid and row.trigger == "manual" and row.owner_session is None
    hist = ana.get(f"/api/websites/{wid}/scans").get_json()["scans"]
    assert [h["id"] for h in hist] == [sid]
    assert ana.get(f"/api/websites/{wid}").get_json()["website"]["latest_scan"]["id"] == sid
    assert sid in [s["id"] for s in ana.get("/api/scans").get_json()["scans"]]
    assert ana.get(f"/api/scan/{sid}/report.pdf").status_code == 200


def test_one_active_scan_per_website(ana, site, monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(jobs, "run_scan", lambda *a, **k: release.wait(10) and None)
    w1 = add(ana, site + "/one").get_json()["website"]["id"]
    w2 = add(ana, site + "/two").get_json()["website"]["id"]
    try:
        assert ana.post(f"/api/websites/{w1}/scan").status_code == 202
        r = ana.post(f"/api/websites/{w1}/scan")
        assert r.status_code == 429 and "already running" in r.get_json()["error"]
        assert ana.post(f"/api/websites/{w2}/scan").status_code == 202      # other websites are independent
    finally:
        release.set()


def test_database_blocks_overlapping_scans_from_another_process(ana, app, db, site):
    """Even if this process has no record of it, a queued row elsewhere blocks a second scan."""
    wid = add(ana, site).get_json()["website"]["id"]
    with db.session() as s:
        w = s.get(Website, uuid.UUID(wid))
        s.add(Scan(id="e" * 32, url=w.url, status="running", user_id=w.user_id, website_id=w.id,
                   heartbeat_at=func.now()))
    r = ana.post(f"/api/websites/{wid}/scan")
    assert r.status_code == 429 and "already running" in r.get_json()["error"]
    m = app.extensions["webcheck_jobs"]
    assert m.active_count() == 1 and m.pending_count() == 0       # only the other process's row
    assert issubclass(ScanAlreadyActive, jobs.JobLimitError)


def test_deleting_a_website_deletes_its_scans_and_findings(ana, db, site):
    wid = add(ana, site + "/").get_json()["website"]["id"]
    sid = ana.post(f"/api/websites/{wid}/scan").get_json()["scan"]["id"]
    wait_done(ana, sid)
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == sid)) > 0
    ana.delete(f"/api/websites/{wid}")
    with db.session() as s:
        assert s.get(Scan, sid) is None
        assert s.scalar(select(func.count()).select_from(Finding)) == 0
    assert ana.get(f"/api/scan/{sid}").status_code in (200, 404)  # may still be in memory for the owner only


def test_a_website_whose_dns_now_points_inside_is_not_scanned(ana, app, db, site, monkeypatch):
    wid = add(ana, site).get_json()["website"]["id"]
    import webcheck.websites as w
    from scanner import UnsafeURLError

    def now_private(url):
        raise UnsafeURLError("The address resolves to a private or internal network address.")

    monkeypatch.setattr(w, "prepare_url", now_private)
    r = ana.post(f"/api/websites/{wid}/scan")
    assert r.status_code == 400 and "private" in r.get_json()["error"]


# ---- HTML pages --------------------------------------------------------------------------------
def test_pages_add_scan_rename_delete(ana, db, site):
    tok = token(ana, "/websites")
    r = ana.post("/websites", data={"csrf_token": tok, "name": "Site <b>bold</b>", "url": site + "/"})
    assert r.status_code == 302
    detail_url = r.headers["Location"]
    wid = detail_url.rsplit("/", 1)[1]
    page = ana.get(detail_url).get_data(as_text=True)
    assert "Site &lt;b&gt;bold&lt;/b&gt;" in page and "<b>bold</b>" not in page      # escaped
    listing = ana.get("/websites").get_data(as_text=True)
    assert "Never scanned" in listing
    r = ana.post(f"/websites/{wid}/scan", data={"csrf_token": tok})
    assert r.status_code == 302 and re.search(r"/\?scan=[0-9a-f]{32}$", r.headers["Location"])
    wait_done(ana, r.headers["Location"].rsplit("=", 1)[1])
    assert "Completed" in ana.get(detail_url).get_data(as_text=True)
    ana.post(f"/websites/{wid}/edit", data={"csrf_token": tok, "name": "New name", "url": site + "/"})
    assert "New name" in ana.get(detail_url).get_data(as_text=True)
    r = ana.post(f"/websites/{wid}/delete", data={"csrf_token": tok})
    assert r.status_code == 302 and ana.get(detail_url).status_code == 404


def test_page_forms_need_csrf(ana, site):
    assert ana.post("/websites", data={"url": site}).status_code == 400
    assert ana.get("/api/websites").get_json()["websites"] == []


def test_add_errors_are_shown_on_the_page(ana):
    tok = token(ana, "/websites")
    r = ana.post("/websites", data={"csrf_token": tok, "url": "http://10.1.2.3/"}, follow_redirects=True)
    assert "flash-error" in r.get_data(as_text=True)


def test_login_redirects_back_to_websites(app, site):
    register(app.test_client())
    c = app.test_client()
    nxt = c.get("/websites").headers["Location"]
    assert nxt.endswith("/login?next=/websites")
    r = login(c, next="/websites")
    assert r.headers["Location"] == "/websites"
