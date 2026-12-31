"""Production readiness: large reports and races on the new identity flows (PostgreSQL where needed)."""
import copy
import io
import threading
import time
from urllib.parse import urlsplit

import pytest
from pypdf import PdfReader
from sqlalchemy import func, select

from scanner import ScanOptions, prepare_url, run_scan
from test_auth import PASSWORD, login, make_app, register, token


@pytest.fixture()
def app(db, tmp_path):
    a = make_app(db, tmp_path)
    yield a
    a.extensions["webcheck_jobs"].shutdown(timeout=30)
    a.extensions["webcheck_db"].dispose()


def test_a_report_with_thousands_of_findings_stays_bounded(site):
    """A large site (3,000 findings) still gives an HTML report and a PDF in reasonable time and size."""
    from reporting.context import report_context
    from reporting.pdf_report import generate_pdf
    r = run_scan(prepare_url(site + "/"), ScanOptions.from_dict({"max_pages": 3}))
    base = r["findings"]
    assert base, "the fixture site has findings"
    big = copy.deepcopy(r)
    big["findings"] = [dict(base[i % len(base)], url=f"{site}/page-{i}", source_page=f"{site}/page-{i}")
                       for i in range(3000)]
    started = time.monotonic()
    ctx = report_context(big)
    from flask import Flask, render_template
    flask_app = Flask(__name__, template_folder="../templates")
    with flask_app.test_request_context():
        flask_app.jinja_env.globals.update(csrf_token=lambda: "", url_for=lambda *a, **k: "#")
        html = render_template("report.html", **ctx)
    buf = io.BytesIO()
    generate_pdf(big, buf)
    elapsed = time.monotonic() - started
    pdf = buf.getvalue()
    assert elapsed < 120, f"report took {elapsed:.0f} s"
    assert pdf[:5] == b"%PDF-" and len(pdf) < 25 * 1024 * 1024
    assert len(PdfReader(io.BytesIO(pdf)).pages) >= 2 and len(html) < 40 * 1024 * 1024


def test_two_acceptances_of_one_invitation_make_one_membership(app, db):
    from webcheck.models import ProjectMember, User
    ana = app.test_client()
    register(ana, email="ana@example.com")
    pid = ana.post("/api/projects", json={"name": "Team"}).get_json()["project"]["id"]
    bob1, bob2 = app.test_client(), app.test_client()
    register(bob1, email="bob@example.com")
    login(bob2, email="bob@example.com")
    link = ana.post(f"/api/projects/{pid}/members", json={"email": "bob@example.com", "role": "viewer"}
                    ).get_json()["invitation"]["link"]
    path = urlsplit(link).path
    tokens = {c: token(c, path) for c in (bob1, bob2)}
    codes, gate = [], threading.Barrier(2)

    def accept(c):
        gate.wait()
        codes.append(c.post(path, data={"csrf_token": tokens[c]}).status_code)
    threads = [threading.Thread(target=accept, args=(c,)) for c in (bob1, bob2)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    with db.session() as s:
        n = s.scalar(select(func.count()).select_from(ProjectMember).join(User, User.id == ProjectMember.user_id)
                     .where(User.email == "bob@example.com", ProjectMember.project_id == pid))
    assert n == 1 and sorted(codes)[0] == 302 and all(c in (302, 400, 404) for c in codes), codes


def test_one_totp_code_signs_in_once_even_when_sent_twice_at_once(app, db):
    import re

    from webcheck.identity import totp_at
    c = app.test_client()
    register(c, email="ana@example.com")
    page = c.get("/account/security").get_data(as_text=True)
    secret = re.search(r'<code class="d-block[^"]*">([A-Z2-7]+)</code>', page).group(1)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    assert c.post("/account/mfa/enable", data={"csrf_token": csrf, "password": PASSWORD,
                                               "code": totp_at(secret, int(time.time() // 30))}).status_code == 200
    clients = [app.test_client() for _ in range(4)]
    for x in clients:
        login(x)
    code = totp_at(secret, int(time.time() // 30) + 1)
    toks = {x: token(x, "/login/mfa") for x in clients}
    codes, gate = [], threading.Barrier(len(clients))

    def submit(x):
        gate.wait()
        codes.append(x.post("/login/mfa", data={"csrf_token": toks[x], "code": code}).status_code)
    threads = [threading.Thread(target=submit, args=(x,)) for x in clients]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert sorted(codes) == [302, 401, 401, 401], codes

