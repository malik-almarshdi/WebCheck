import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Allow the local fixture site (127.0.0.1) ONLY for the test-suite.
os.environ["WEBCHECK_DEV_ALLOW_HOSTS"] = "127.0.0.1"

import fixture_site  # noqa: E402


@pytest.fixture(scope="session")
def site():
    server = fixture_site.start(0)
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(scope="session")
def scan_result(site):
    from scanner import ScanOptions, prepare_url, run_scan
    return run_scan(prepare_url(site + "/"), ScanOptions.from_dict({"max_pages": 20, "max_depth": 3}))


@pytest.fixture()
def client(tmp_path):
    from app import create_app
    app = create_app()
    app.config["TESTING"] = True
    app.config["REPORTS_DIR"] = str(tmp_path / "reports")  # keep the project's reports/ folder clean
    return app.test_client()
