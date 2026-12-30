"""Browser smoke test of the dashboard (Playwright + Chromium).

Runs the real app and the local fixture site in background threads and drives
the main workflow in headless Chromium. Skipped when Playwright or Chromium is
not installed; set WEBCHECK_E2E_REQUIRED=1 (as CI does) to make that a failure.

    pip install -r requirements-dev.txt && python -m playwright install chromium
    python -m pytest -m e2e
"""
import os
import threading

import pytest

pytestmark = pytest.mark.e2e
REQUIRED = os.environ.get("WEBCHECK_E2E_REQUIRED") == "1"

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover - depends on the environment
    if REQUIRED:
        raise
    pytest.skip("Playwright is not installed (pip install -r requirements-dev.txt)", allow_module_level=True)


@pytest.fixture(scope="module")
def app_url():
    from werkzeug.serving import make_server

    from app import create_app
    from config import load_settings
    app = create_app(load_settings({"WEBCHECK_DEV_ALLOW_HOSTS": "127.0.0.1", "WEBCHECK_LOG_LEVEL": "WARNING"}))
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as exc:  # Chromium binary missing
            if REQUIRED:
                raise
            pytest.skip(f"Chromium is not available: {exc}")
        yield b
        b.close()


@pytest.fixture()
def page(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" and "status of 400" not in m.text else None)
    yield pg
    ctx.close()


def _no_horizontal_overflow(pg):
    return pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def test_dashboard_loads_cleanly(page, app_url):
    page.goto(app_url)
    expect(page.locator("#emptyState")).to_be_visible()
    expect(page.locator("#urlInput")).to_be_visible()
    assert page.evaluate("document.fonts.check('16px Inter')")
    assert _no_horizontal_overflow(page)
    assert page.errors == []


def test_validation_and_server_side_ssrf_block(page, app_url):
    page.goto(app_url)
    page.click("#startBtn")
    expect(page.locator("#urlFeedback")).to_contain_text("Please enter")
    page.fill("#urlInput", "http://10.0.0.1/")
    page.click("#startBtn")
    expect(page.locator("#urlFeedback")).to_contain_text("Private")
    assert page.errors == []


def test_full_scan_workflow(page, app_url, site, tmp_path):
    page.goto(app_url)
    page.fill("#urlInput", site + "/")
    page.click("#startBtn")
    expect(page.locator("#results")).to_be_visible(timeout=60_000)
    assert page.locator("#sPages").inner_text() == "7"
    assert int(page.locator("#sIssues").inner_text()) > 0
    expect(page.locator("#resStatusBadge")).to_contain_text("Online")

    # exact location of a broken link
    page.fill("#searchInput", "missing-page")
    # wait for the filter to re-render the table first: clicking earlier expanded a row the filter then replaced
    # (seen once under heavy load)
    expect(page.locator(".finding-row").first).to_contain_text("missing-page")
    page.locator(".finding-row").first.click()
    detail = page.locator(".detail-row:not(.d-none)").first
    expect(detail).to_contain_text("Why it matters")
    expect(detail.locator(".loc-snippet")).to_have_text('<a href="/missing-page">Missing</a>')

    # PDF export
    with page.expect_download() as dl:
        page.click("#pdfBtn")
    path = tmp_path / "report.pdf"
    dl.value.save_as(path)
    assert path.read_bytes()[:5] == b"%PDF-"

    # recent scans list
    expect(page.locator(".recent-item")).to_have_count(1)
    assert page.errors == []


@pytest.mark.parametrize("width", [1440, 1680, 1920])
def test_stat_labels_are_not_truncated(page, app_url, site, width):
    """Regression for W16: labels such as 'Pages scanned' were cut to 'Pages scann…'."""
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(app_url)
    page.fill("#urlInput", site + "/about")
    page.click("#startBtn")
    expect(page.locator("#results")).to_be_visible(timeout=60_000)
    clipped = page.evaluate("""[...document.querySelectorAll('.stat-label')]
        .filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.textContent)""")
    assert clipped == []
    heights = page.evaluate("[...document.querySelectorAll('.stat-card')].map(e => e.getBoundingClientRect().height)")
    assert max(heights) - min(heights) < 2           # cards in the row stay the same height


def test_mobile_layout_has_no_horizontal_overflow(browser, app_url):
    ctx = browser.new_context(viewport={"width": 390, "height": 844})
    pg = ctx.new_page()
    pg.goto(app_url)
    assert _no_horizontal_overflow(pg)
    pg.click(".navbar-toggler")
    expect(pg.locator("#nav")).to_be_visible()
    ctx.close()
