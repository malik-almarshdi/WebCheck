"""The complete product through its pages, in a real browser, against the synthetic demo shop.

Owner signs up → creates a project → adds a teammate (tester) → stores a test login in the vault → adds the
demo shop to the project → saves the test profile (API document, restricted path, probes) → scans → reads the
coverage, findings and evidence → opens the HTML report → the tester reviews a finding and retests. Also the
administration page for a platform administrator. Every result comes from a real scan of the demo shop.
"""
import importlib.util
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
    pytest.skip("Playwright is not installed", allow_module_level=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PASSWORD = "Owner-pw-7Hq2-long"


@pytest.fixture()
def demo():
    from werkzeug.serving import make_server
    spec = importlib.util.spec_from_file_location("webcheck_demo_ui", os.path.join(ROOT, "demo", "demo_app.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    server = make_server("127.0.0.1", 0, mod.app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture()
def platform(db, tmp_path):
    from werkzeug.serving import make_server

    from test_auth import make_app
    app = make_app(db, tmp_path, WEBCHECK_LOG_LEVEL="WARNING")
    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", app
    server.shutdown()
    app.extensions["webcheck_jobs"].shutdown(timeout=60)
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


def _page(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" and "favicon" not in m.text else None)
    return ctx, pg


def _register(pg, base, email):
    pg.goto(base + "/register")
    pg.fill("#email", email)
    pg.fill("#password", PASSWORD)
    pg.fill("#password_confirm", PASSWORD)
    pg.click("form button[type=submit]")
    pg.wait_for_load_state("load")


def test_complete_workflow_through_the_pages(browser, platform, demo, db):
    base, app = platform
    owner_ctx, pg = _page(browser)
    tester_ctx, tp = _page(browser)
    try:
        _register(tp, base, "tess@example.com")
        _register(pg, base, "olivia@example.com")
        # 1. project
        pg.goto(base + "/projects")
        pg.fill("#pname", "Demo QA")
        pg.click("#newProjectForm button")
        pg.wait_for_url(re.compile(r"/projects/[0-9a-f-]{36}$"))
        project_url = pg.url
        expect(pg.locator("h1")).to_have_text("Demo QA")
        # members
        pg.fill("#memail", "tess@example.com")
        pg.select_option("#mrole", "tester")
        pg.click("#addMemberForm button")
        # SEC-04: an invitation; without e-mail its one-time link is shown to the inviter, who passes it on
        notice = pg.locator("#manageAlert")
        expect(notice).to_contain_text("/invitations/")
        link = re.search(r"(/invitations/[\w-]+)", notice.inner_text()).group(1)
        tp.goto(base + link)
        expect(tp.locator("h1")).to_have_text("Join the project")
        tp.click("form[action*='/invitations/'] button[type=submit]")
        tp.wait_for_url(re.compile(r"/projects/[0-9a-f-]{36}$"))
        pg.reload()
        expect(pg.locator("#projectMembers")).to_contain_text("tess@example.com")
        # 3. a test login in the vault (form sign-in for the demo shop)
        pg.fill("#cname", "Demo shopper")
        pg.select_option("#ckind", "form_login")
        pg.fill("#c-form_login-origin", demo)
        pg.fill("#c-form_login-username", "demo@example.test")
        pg.fill("#c-form_login-password", "demo-not-used-here")
        pg.click("#newCredentialForm button[type=submit]")
        expect(pg.locator("#credentialsTable")).to_contain_text("Demo shopper")
        assert "demo-not-used-here" not in pg.content()
        # 2. the website, in this project
        pg.click("text=Add a website")
        pg.fill("#url", demo + "/")
        pg.fill("#name", "Demo Shop")
        assert pg.locator("#project_id option:checked").inner_text().startswith("Demo QA")
        pg.click("form[action$='/websites'] button[type=submit]")
        pg.wait_for_url(re.compile(r"/websites/[0-9a-f-]{36}$"))
        site_url = pg.url
        # test profile
        pg.check("#tpProbes")
        pg.fill("#tpSpec", demo + "/api/openapi.json")
        pg.fill("#tpPaths", "/admin")
        pg.click("#testProfilePanel button[type=submit]")
        expect(pg.locator(".alert-success, .flash-success, [role=alert]").first).to_contain_text("Test profile saved")
        # 4-7. scan, results, evidence
        pg.click("form[action$='/scan'] button")
        pg.wait_for_url(re.compile(r"/\?scan=[0-9a-f]{32}$"))
        expect(pg.locator("#results")).to_be_visible(timeout=120_000)
        pg.goto(site_url)
        expect(pg.locator("#coverageTable")).to_contain_text("API status codes and response schemas")
        expect(pg.locator("#findingsPanel")).to_contain_text("Protected operation answers without credentials")
        expect(pg.locator("#evidencePanel")).to_contain_text("API requests and responses")
        # 8. the HTML report
        with pg.expect_popup() as pop:
            pg.click("text=HTML report")
        report = pop.value
        report.wait_for_load_state("load")
        expect(report.locator("#executive-summary")).to_be_visible()
        expect(report.locator("body")).to_contain_text("not certified")
        # 9. the tester reviews and retests
        tp.goto(site_url)
        assert tp.locator("#testProfilePanel button[type=submit]").count() == 0      # read-only for testers
        item = tp.locator("details.finding", has_text="Protected operation answers without credentials").first
        item.locator("summary").click()
        item.locator("select[name=status]").select_option("confirmed")
        item.locator("button[type=submit]").click()
        tp.wait_for_load_state("load")
        expect(tp.locator("#findingsPanel")).to_contain_text("Confirmed")
        tp.click("#findingsPanel button:has-text('Retest')")
        tp.wait_for_url(re.compile(r"/\?scan=[0-9a-f]{32}$"))
        expect(tp.locator("#results")).to_be_visible(timeout=120_000)
        tp.goto(site_url)
        expect(tp.locator("#changesPanel")).to_contain_text("recurring")
        # the audit trail on the project page
        pg.goto(project_url)
        expect(pg.locator("#projectAudit")).to_contain_text("website.test_profile")
        expect(pg.locator("#projectAudit")).to_contain_text("finding.review")
        assert pg.errors == [] and tp.errors == [], (pg.errors, tp.errors)
    finally:
        owner_ctx.close()
        tester_ctx.close()


def test_admin_page_for_platform_administrators_only(browser, platform, db):
    from sqlalchemy import text
    base, _ = platform
    ctx, pg = _page(browser)
    try:
        _register(pg, base, "root@example.com")
        assert pg.goto(base + "/admin").status == 403
        pg.errors.clear()                                   # the browser logs the expected 403
        with db.engine.begin() as c:
            c.execute(text("UPDATE users SET is_platform_admin = true WHERE email = 'root@example.com'"))
        pg.goto(base + "/admin")
        expect(pg.locator("#adminUsers")).to_contain_text("root@example.com")
        expect(pg.locator("nav")).to_contain_text("Admin")
        assert pg.errors == []
    finally:
        ctx.close()
