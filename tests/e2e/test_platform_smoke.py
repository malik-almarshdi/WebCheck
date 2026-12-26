"""Browser smoke test of the M1 platform: sign up, add a website, scan it, read its health and the dashboard.

Needs Playwright + Chromium (like test_ui_smoke.py) and PostgreSQL
(WEBCHECK_TEST_DATABASE_URL). CI sets WEBCHECK_E2E_REQUIRED=1 and
WEBCHECK_DB_REQUIRED=1, so a missing browser or database fails instead of skipping.
"""
import os
import re
import threading

import pytest

pytestmark = pytest.mark.e2e
REQUIRED = os.environ.get("WEBCHECK_E2E_REQUIRED") == "1"

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover
    if REQUIRED:
        raise
    pytest.skip("Playwright is not installed (pip install -r requirements-dev.txt)", allow_module_level=True)


@pytest.fixture()
def platform_url(db, tmp_path):
    from werkzeug.serving import make_server

    from app import create_app
    from config import load_settings
    app = create_app(load_settings({"WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_LOG_LEVEL": "WARNING",
                                    "WEBCHECK_DATABASE_URL": db.url}), start_background=False)
    app.config["REPORTS_DIR"] = str(tmp_path / "reports")
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    app.extensions["webcheck_jobs"].shutdown(timeout=30)
    app.extensions["webcheck_db"].dispose()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:
            if REQUIRED:
                raise
            pytest.skip(f"Chromium is not available: {exc}")
        yield b
        b.close()


@pytest.fixture()
def page(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" else None)
    yield pg
    ctx.close()


def _no_overflow(pg):
    return pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def _scan_and_wait(page, base, website_url):
    page.goto(website_url)
    page.click("form[action$='/scan'] button")
    page.wait_for_url(re.compile(r"/\?scan=[0-9a-f]{32}$"))
    expect(page.locator("#results")).to_be_visible(timeout=60_000)      # the v1.1 results view, reused


def test_sign_up_add_scan_and_read_health(page, platform_url, site):
    base = platform_url
    page.goto(base + "/register")
    page.fill("#email", "qa@example.com")
    page.fill("#password", "a-long-test-password")
    page.fill("#password_confirm", "a-long-test-password")
    page.click("button[type=submit]")
    page.wait_for_url(base + "/overview")
    expect(page.get_by_text("Add your first website")).to_be_visible()

    page.goto(base + "/websites")
    page.fill("#name", "Fixture site")
    page.fill("#url", site + "/")
    page.click("form[action='/websites'] button[type=submit]")
    page.wait_for_url(re.compile(r"/websites/[0-9a-f-]{36}$"))
    website_url = page.url

    _scan_and_wait(page, base, website_url)
    _scan_and_wait(page, base, website_url)                                  # two scans: comparison + trend

    page.goto(website_url)
    expect(page.locator("#healthScore")).to_have_text(re.compile(r"^\d{1,3}$"))
    expect(page.locator("#scoreBreakdown tbody tr")).to_have_count(6)
    expect(page.locator("#changesPanel")).to_be_visible()
    expect(page.locator("#recommendationsPanel .reco").first).to_be_visible()
    page.wait_for_function("() => window.Chart && Chart.getChart(document.getElementById('trendChart'))")
    assert _no_overflow(page)

    page.check("#monEnabled")
    page.click("#monitoringPanel button[type=submit]")
    expect(page.locator("#monitoringPanel")).to_contain_text("Next scan:")

    page.goto(base + "/overview")
    expect(page.locator("#kpiScore")).to_have_text(re.compile(r"^\d{1,3}$"))
    expect(page.locator("#overviewTable tbody tr")).to_have_count(1)
    expect(page.locator("#kpiMonitored")).to_contain_text("1")
    expect(page.locator("#recentScans li")).to_have_count(2)
    assert _no_overflow(page)

    page.goto(base + "/notifications")
    expect(page.locator("#notificationList .notif").first).to_be_visible()   # the fixture has high issues
    assert page.errors == [], page.errors                                   # no JS or CSP errors anywhere


def test_mobile_layouts_do_not_overflow(browser, platform_url, site):
    ctx = browser.new_context(viewport={"width": 390, "height": 844})
    pg = ctx.new_page()
    try:
        pg.goto(platform_url + "/register")
        pg.fill("#email", "m@example.com")
        pg.fill("#password", "a-long-test-password")
        pg.fill("#password_confirm", "a-long-test-password")
        pg.click("button[type=submit]")
        pg.wait_for_url(platform_url + "/overview")
        for path in ("/overview", "/websites", "/notifications"):
            pg.goto(platform_url + path)
            assert _no_overflow(pg), path
    finally:
        ctx.close()
