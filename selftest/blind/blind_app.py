#!/usr/bin/env python3
"""Harbor Rooms -- BLIND benchmark booking portal.

DELIBERATELY VULNERABLE. Synthetic data only. Binds to 127.0.0.1 only.
Every request is safe to repeat; GET never changes data.
Usage: python3.13 blind_app.py --port 8765
"""
import argparse
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import sys
import threading
import time
import traceback

from flask import Flask, jsonify, make_response, redirect, request
from markupsafe import escape

PASSWORD = os.environ.get("BLIND_PASSWORD", "blind-pass-1234")
API_TOKEN = os.environ.get("BLIND_API_TOKEN", "blind-token-5678")
USER_EMAIL = "qa@example.test"
SECRET = secrets.token_bytes(32)

app = Flask(__name__)
DB = sqlite3.connect(":memory:", check_same_thread=False)
LOCK = threading.Lock()
SESSIONS = {}   # session token -> {"uid": int, "nonce": str}
CONTACT = {}    # uid -> contact email (in-memory, idempotent updates)


def q(sql, args=()):
    with LOCK:
        return DB.execute(sql, args).fetchall()


def seed():
    DB.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, name TEXT, role TEXT, phone TEXT);
    CREATE TABLE rooms(id INTEGER PRIMARY KEY, title TEXT, city TEXT, price REAL, capacity INTEGER);
    CREATE TABLE bookings(id INTEGER PRIMARY KEY, ref TEXT, user_id INTEGER, room_id INTEGER,
                          nights INTEGER, card_last4 TEXT, notes TEXT, year INTEGER);
    CREATE TABLE reviews(id INTEGER PRIMARY KEY, author TEXT, body TEXT);
    INSERT INTO users VALUES
      (1,'qa@example.test','QA Tester','user','+1-555-0100'),
      (2,'alice@example.test','Alice Synthetic','user','+1-555-0101'),
      (3,'ops-admin@example.test','Ops Admin','admin','+1-555-0199');
    INSERT INTO rooms VALUES
      (1,'Harbor Suite','Lisbon',189.0,2),(2,'Dockside Twin','Lisbon',129.0,2),
      (3,'Lighthouse Loft','Porto',159.0,3),(4,'Quay Studio','Porto',99.0,1);
    INSERT INTO bookings VALUES
      (1001,'HR-1001',1,1,3,'4242','Late check-in',2026),
      (1002,'HR-1002',2,3,2,'1881','Allergic to feathers; door code 4471',2026),
      (1003,'HR-1003',1,2,1,'4242','',2025),
      (1004,'HR-1004',3,4,5,'0005','Corporate account, invoice to finance',2026);
    INSERT INTO reviews VALUES
      (1,'Marta','Lovely view of the river and very quiet at night.'),
      (2,'Guest 214','Great stay! <svg onload=alert(document.domain)> Would book again.'),
      (3,'Jon','Breakfast was fine, check-in was quick.');
    """)


NAV = [("/", "Home"), ("/rooms", "Rooms"), ("/search?q=suite", "Search"),
       ("/availability?city=Lisbon", "Availability"), ("/lookup?ref=HR-1001", "Find booking"),
       ("/reviews", "Reviews"), ("/gallery?caption=Harbor+at+dusk", "Gallery"),
       ("/book?guest=Guest", "Book"), ("/widget?theme=light", "Widget"), ("/echo?q=hello", "Echo"),
       ("/report?year=2026", "Yearly stats"), ("/reports/annual", "Annual report"),
       ("/about", "About"), ("/faq", "FAQ"), ("/help/contact", "Contact"),
       ("/go?url=https://partner.example.test/offers", "Partner offers"),
       ("/next?to=/rooms", "Continue browsing"), ("/api/openapi.json", "API docs")]


def current_user():
    s = SESSIONS.get(request.cookies.get("hr_session", ""))
    if not s:
        return None
    rows = q("SELECT id,email,name,role,phone FROM users WHERE id=?", (s["uid"],))
    return dict(zip(("id", "email", "name", "role", "phone"), rows[0])) if rows else None


def session_nonce():
    s = SESSIONS.get(request.cookies.get("hr_session", ""))
    return s["nonce"] if s else ""


def page(title, body, desc="Harbor Rooms - book harbour-side rooms in Lisbon and Porto.",
         lang=True, seo=True, extra_head=""):
    user = current_user()
    if user:
        auth = ('<a href="/account">Account</a> | <a href="/bookings">My bookings</a> | '
                '<a href="/admin/users">Staff directory</a> | <a href="/admin/reports">Admin reports</a>')
    else:
        auth = '<a href="/login">Sign in</a>'
    nav = " | ".join(f'<a href="{h}">{t}</a>' for h, t in NAV)
    head = (f"<title>{title} - Harbor Rooms</title>\n<meta name=\"description\" content=\"{desc}\">"
            if seo else "")
    html_tag = '<html lang="en">' if lang else "<html>"
    return f"""<!doctype html>
{html_tag}<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{head}
<script src="/static/js/jquery-1.8.3.min.js"></script>{extra_head}
</head><body>
<header><nav>{nav} | {auth}</nav></header>
<main>{body}</main>
<footer><p>&copy; 2026 Harbor Rooms (synthetic benchmark data)</p></footer>
</body></html>"""


def need_login():
    return redirect("/login?next=" + request.path)


def safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/"


@app.after_request
def common_headers(resp):
    resp.headers["X-Powered-By"] = "HarborRooms/2.3.1 (Flask 0.12.2; Python 2.7.18)"
    if request.path.startswith("/api/") and request.path != "/api/openapi.json":
        origin = request.headers.get("Origin")
        if request.path.startswith("/api/rooms"):
            if origin == "https://booking.example.test":
                resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
        elif origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
            resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
    return resp


@app.errorhandler(404)
def not_found(_e):
    return ("<!doctype html><html lang=\"en\"><head><title>Not found</title></head>"
            "<body><h1>404 Not Found</h1><p>The page does not exist.</p></body></html>"), 404


# ---------------------------------------------------------------- static assets
@app.route("/static/js/jquery-1.8.3.min.js")
def jquery():
    js = ("/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n"
          "(function(w){w.jQuery=w.$=function(s){return document.querySelectorAll(s)};"
          "w.jQuery.fn={jquery:'1.8.3'};})(window);\n")
    return app.response_class(js, mimetype="application/javascript")


@app.route("/static/img/harbor.svg")
def harbor_svg():
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" width="320" height="120">'
           '<rect width="320" height="120" fill="#1d4e89"/><circle cx="260" cy="40" r="20" fill="#f4a261"/>'
           '<text x="16" y="100" fill="#fff" font-size="20">Harbor Rooms</text></svg>')
    return app.response_class(svg, mimetype="image/svg+xml")


@app.route("/robots.txt")
def robots():
    return app.response_class("User-agent: *\nDisallow: /backup/\nDisallow: /admin/\n",
                              mimetype="text/plain")


@app.route("/health")
def health():
    return jsonify(ok=True)


# ---------------------------------------------------------------- public pages
@app.route("/")
def home():
    body = """<h1>Welcome to Harbor Rooms</h1>
<p>Book harbour-side rooms in Lisbon and Porto.</p>
<img src="/static/img/harbor.svg" alt="Harbor Rooms banner" width="320" height="120">
<form action="/search" method="get"><label for="q">Search rooms</label>
<input id="q" name="q"><button>Search</button></form>
<form action="/lookup" method="get"><label for="ref">Booking reference</label>
<input id="ref" name="ref" value="HR-1001"><button>Find</button></form>
<!-- hero banner v2: keep width in sync with the gallery image -->"""
    resp = make_response(page("Home", body))
    resp.set_cookie("consent", "essential", max_age=86400 * 180, secure=True, httponly=True,
                    samesite="Strict")
    return resp


@app.route("/rooms")
def rooms():
    items = "".join(f'<li><a href="/rooms/view?id={r[0]}">{escape(r[1])}</a> - {escape(r[2])}, '
                    f'&euro;{r[3]:.2f}/night</li>' for r in q("SELECT id,title,city,price FROM rooms"))
    return page("Rooms", f"<h1>All rooms</h1><ul>{items}</ul>")


@app.route("/rooms/view")
def room_view():
    rid = request.args.get("id", "")
    rows = q("SELECT id,title,city,price,capacity FROM rooms WHERE id = ?", (rid,))
    if not rows:
        return page("Room not found", "<h1>Room not found</h1>"), 404
    r = rows[0]
    return page(escape(r[1]), f"<h1>{escape(r[1])}</h1><p>{escape(r[2])} - sleeps {r[4]} - "
                              f"&euro;{r[3]:.2f}/night</p><p><a href=\"/book?guest=Guest\">Book</a></p>")


@app.route("/search")
def search():
    term = request.args.get("q", "")
    rows = q("SELECT id,title FROM rooms WHERE title LIKE ?", (f"%{term}%",))
    items = "".join(f'<li><a href="/rooms/view?id={r[0]}">{escape(r[1])}</a></li>' for r in rows)
    body = (f'<h1>Search</h1><form action="/search"><label for="q">Search</label>'
            f'<input id="q" name="q" value="{escape(term)}"><button>Go</button></form>'
            f"<p>Results for {term}:</p><ul>{items or '<li>No rooms matched.</li>'}</ul>")
    return page("Search", body)


@app.route("/availability")
def availability():
    city = request.args.get("city", "Lisbon")
    sql = f"SELECT id,title,city,price FROM rooms WHERE city = '{city}'"
    try:
        rows = q(sql)
    except sqlite3.Error as e:
        return page("Availability", f"<h1>Availability</h1><p class=\"error\">Database error: "
                                    f"{escape(str(e))}</p><pre>{escape(sql)}</pre>"), 500
    items = "".join(f'<li><a href="/rooms/view?id={r[0]}">{escape(r[1])}</a> ({escape(r[2])})</li>'
                    for r in rows)
    body = (f"<h1>Availability in {escape(city)}</h1><form action=\"/availability\">"
            f"<label for=\"city\">City</label><input id=\"city\" name=\"city\" value=\"{escape(city)}\">"
            f"<button>Check</button></form><ul>{items or '<li>No rooms available.</li>'}</ul>")
    return page("Availability", body)


@app.route("/lookup")
def lookup():
    ref = request.args.get("ref", "")
    try:
        found = bool(q(f"SELECT id FROM bookings WHERE ref = '{ref}'"))
    except sqlite3.Error:
        found = False
    msg = "A booking with that reference exists." if found else "No booking found."
    return page("Find booking", f"<h1>Find booking</h1><p>Reference: {escape(ref)}</p><p>{msg}</p>"
                                "<p>Sign in to see booking details.</p>")


@app.route("/reviews")
def reviews():
    items = "".join(f"<li><strong>{escape(a)}</strong>: {b}</li>"
                    for a, b in q("SELECT author, body FROM reviews"))
    return page("Guest reviews", f"<h1>Guest reviews</h1><ul>{items}</ul>")


@app.route("/gallery")
def gallery():
    body = """<h1>Gallery</h1>
<img src="/static/img/harbor.svg" alt="The harbour at dusk" width="320" height="120">
<p id="cap"></p>
<script>
  var p = new URLSearchParams(location.search);
  var c = p.get('caption') || decodeURIComponent(location.hash.slice(1)) || '';
  document.getElementById('cap').innerHTML = c;
</script>"""
    return page("Gallery", body)


@app.route("/book")
def book():
    guest = request.args.get("guest", "").replace("<", "&lt;").replace(">", "&gt;")
    body = f"""<h1>Book a room</h1>
<form action="/availability" method="get">
<label for="guest">Guest name</label><input id="guest" name="guest" value="{guest}">
<label for="city">City</label><select id="city" name="city"><option>Lisbon</option><option>Porto</option></select>
<button>Check availability</button></form>"""
    return page("Book", body)


@app.route("/widget")
def widget():
    theme = (request.args.get("theme", "light").replace("&", "&amp;")
             .replace("<", "&lt;").replace(">", "&gt;"))
    body = f"""<h1>Booking widget preview</h1><div id="w">Embed preview</div>
<script>
  var theme = '{theme}';
  document.getElementById('w').className = 'widget-' + theme;
</script>"""
    return page("Widget", body)


@app.route("/echo")
def echo():
    v = request.args.get("q", "")
    return page("Echo", f'<h1>Echo</h1><form action="/echo"><label for="e">Text</label>'
                        f'<input id="e" name="q" value="{escape(v)}"><button>Echo</button></form>'
                        f"<p>You typed: {escape(v)}</p>")


@app.route("/report")
def report():
    try:
        year = int(request.args.get("year", "2026"))
        n = q("SELECT COUNT(*) FROM bookings WHERE year = ?", (year,))[0][0]
        return page("Yearly stats", f"<h1>Bookings in {year}</h1><p>{n} bookings.</p>"
                                    '<p><a href="/report?year=2025">2025</a></p>')
    except Exception:
        return (f"<h1>Internal Server Error</h1><p>Unhandled exception in report_view</p>"
                f"<pre>{escape(traceback.format_exc())}</pre>"
                f"<pre>DB=sqlite:///:memory: SECRET_KEY_ID=hr-prod-key-03 APP_ROOT={escape(os.getcwd())}</pre>",
                500)


@app.route("/reports/annual")
def annual():
    time.sleep(3.2)
    return page("Annual report", "<h1>Annual report 2026</h1><p>Occupancy 81%. Revenue figures are "
                                 "synthetic.</p>")


@app.route("/about")
def about():
    body = """<h1>About us</h1>
<img src="/static/img/harbor.svg" width="320" height="120">
<p>Harbor Rooms has been renting rooms by the water since 2009.</p>
<p><a href="/careers">Join our team</a></p>
<form action="/search" method="get"><input name="q" placeholder="Find a room"><button></button></form>"""
    return page("About", body, lang=False)


@app.route("/faq")
def faq():
    body = """<h1>FAQ</h1><h1>Frequently asked questions</h1>
<h3>When is check-in?</h3><p>From 15:00.</p><h3>Is breakfast included?</h3><p>Yes.</p>"""
    return page("FAQ", body, seo=False)


@app.route("/help/contact")
def contact():
    body = """<h1>Contact</h1><p>Email support@example.test or call +1-555-0123 (synthetic).</p>
<p>Use the chat bubble for live help.</p>"""
    return page("Contact", body,
                extra_head='\n<script src="https://cdn.example.test/chat/widget-2.1.0.js"></script>')


@app.route("/go")
def go():
    return redirect(request.args.get("url", "/"), code=302)


@app.route("/next")
def next_page():
    return redirect(safe_next(request.args.get("to", "/")), code=302)


# ---------------------------------------------------------------- exposed files
@app.route("/.env")
def dotenv():
    txt = ("APP_ENV=production\nAPP_SECRET=SYNTHETIC-not-a-real-secret-9f2c\n"
           "DB_URL=postgres://harbor:SYNTHETIC-db-pass@db.internal.example.test:5432/harbor\n"
           "SMTP_PASSWORD=SYNTHETIC-smtp-pass\nPAYMENT_API_KEY=SYNTHETIC-pay-key-0000\n")
    return app.response_class(txt, mimetype="text/plain")


@app.route("/backup/")
def backup_index():
    return ("<html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><pre>"
            '<a href="../">../</a>\n'
            '<a href="db-2026-11-30.sql.bak">db-2026-11-30.sql.bak</a>   30-Nov-2026 02:00   2.1K\n'
            "</pre></body></html>")


@app.route("/backup/db-2026-11-30.sql.bak")
def backup_file():
    lines = ["-- Harbor Rooms dump 2026-11-30 (synthetic)", "CREATE TABLE users(id, email, pw_hash);"]
    for uid, email in q("SELECT id,email FROM users"):
        h = hashlib.md5(f"synthetic-{uid}".encode()).hexdigest()
        lines.append(f"INSERT INTO users VALUES ({uid},'{email}','{h}');")
    return app.response_class("\n".join(lines) + "\n", mimetype="application/octet-stream")


# ---------------------------------------------------------------- authentication
def login_token(pre):
    return hmac.new(SECRET, ("login:" + pre).encode(), "sha256").hexdigest()


def login_form(error="", next_url="/account", pre=None):
    pre = pre or request.cookies.get("hr_pre", "")
    err = f'<p class="error" role="alert">{escape(error)}</p>' if error else ""
    body = f"""<h1>Sign in</h1>{err}
<form action="/login" method="post">
<input type="hidden" name="csrf_token" value="{login_token(pre)}">
<input type="hidden" name="next" value="{escape(next_url)}">
<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username">
<label for="password">Password</label><input id="password" name="password" type="password"
 autocomplete="current-password">
<button type="submit">Sign in</button></form>"""
    return page("Sign in", body)


@app.route("/login", methods=["GET"])
def login_get():
    pre = request.cookies.get("hr_pre") or secrets.token_hex(16)
    resp = make_response(login_form(next_url=safe_next(request.args.get("next", "/account")), pre=pre))
    resp.set_cookie("hr_pre", pre, httponly=True, samesite="Lax")
    return resp


@app.route("/login", methods=["POST"])
def login_post():
    pre = request.cookies.get("hr_pre", "")
    if not pre or not hmac.compare_digest(request.form.get("csrf_token", ""), login_token(pre)):
        return page("Sign in", "<h1>Sign in</h1><p>Invalid form token. Please reload.</p>"), 400
    email = request.form.get("email", "").strip().lower()
    pw = request.form.get("password", "")
    nxt = safe_next(request.form.get("next", "/account"))
    if not (hmac.compare_digest(email.encode(), USER_EMAIL.encode())
            and hmac.compare_digest(pw.encode(), PASSWORD.encode())):
        return login_form("Invalid email or password.", nxt), 200
    tok = secrets.token_urlsafe(24)
    SESSIONS[tok] = {"uid": 1, "nonce": secrets.token_hex(16)}
    resp = redirect(nxt if nxt != "/" else "/account", code=302)
    resp.set_cookie("hr_session", tok, httponly=True, samesite="Lax", path="/")
    resp.set_cookie("remember_me", base64.b64encode(email.encode()).decode(), max_age=31536000)
    return resp


@app.route("/logout", methods=["POST"])
def logout():
    tok = request.cookies.get("hr_session", "")
    s = SESSIONS.get(tok)
    if s and hmac.compare_digest(request.form.get("token", ""), s["nonce"]):
        SESSIONS.pop(tok, None)
    resp = redirect("/", code=302)
    resp.delete_cookie("hr_session")
    return resp


# ---------------------------------------------------------------- signed-in pages
@app.route("/account")
def account():
    u = current_user()
    if not u:
        return need_login()
    contact = CONTACT.get(u["id"], u["email"])
    body = f"""<h1>Your account</h1><p id="whoami">Signed in as {escape(u['email'])}</p>
<p>Contact email: {escape(contact)}</p>
<h2>Change contact email</h2>
<form action="/account/email" method="post">
<label for="ce">New contact email</label><input id="ce" name="contact_email" type="email">
<button>Save</button></form>
<h2>Change password</h2>
<form action="/account/password" method="post">
<input type="hidden" name="__rv_nonce" value="{session_nonce()}">
<label for="cp">Current password</label><input id="cp" name="current_password" type="password">
<label for="np">New password</label><input id="np" name="new_password" type="password">
<button>Update password</button></form>
<form action="/logout" method="post"><input type="hidden" name="token" value="{session_nonce()}">
<button>Sign out</button></form>"""
    return page("Account", body)


@app.route("/account/email", methods=["POST"])
def account_email():
    u = current_user()
    if not u:
        return need_login()
    CONTACT[u["id"]] = request.form.get("contact_email", u["email"])[:120]
    return page("Account", f"<h1>Saved</h1><p>Contact email updated to "
                           f"{escape(CONTACT[u['id']])}.</p><p><a href=\"/account\">Back</a></p>")


@app.route("/account/password", methods=["POST"])
def account_password():
    u = current_user()
    if not u:
        return need_login()
    if not hmac.compare_digest(request.form.get("__rv_nonce", ""), session_nonce()):
        return page("Account", "<h1>Forbidden</h1><p>Request verification failed.</p>"), 403
    return page("Account", "<h1>Password change recorded</h1><p>(Demo: the password is not actually "
                           "changed.)</p><p><a href=\"/account\">Back</a></p>")


@app.route("/bookings")
def my_bookings():
    u = current_user()
    if not u:
        return need_login()
    rows = q("SELECT id,ref FROM bookings WHERE user_id = ?", (u["id"],))
    items = "".join(f'<li><a href="/bookings/{r[0]}">{r[1]}</a></li>' for r in rows)
    return page("My bookings", f"<h1>My bookings</h1><ul>{items}</ul>")


@app.route("/bookings/<int:bid>")
def booking_detail(bid):
    u = current_user()
    if not u:
        return need_login()
    rows = q("SELECT ref,room_id,nights,card_last4,notes FROM bookings WHERE id=? AND user_id=?",
             (bid, u["id"]))
    if not rows:
        return page("Not found", "<h1>Booking not found</h1>"), 404
    r = rows[0]
    return page("Booking", f"<h1>Booking {r[0]}</h1><p>Room {r[1]}, {r[2]} nights, card ending "
                           f"{r[3]}</p><p>Notes: {escape(r[4])}</p>")


@app.route("/admin/users")
def admin_users():
    u = current_user()
    if not u:
        return need_login()
    rows = q("SELECT id,email,name,role,phone FROM users")
    tr = "".join("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in r) + "</tr>" for r in rows)
    return page("Staff directory", "<h1>Staff directory (admin)</h1><table><tr><th>ID</th><th>Email"
                                   f"</th><th>Name</th><th>Role</th><th>Phone</th></tr>{tr}</table>")


@app.route("/admin/reports")
def admin_reports():
    u = current_user()
    if not u:
        return need_login()
    if u["role"] != "admin":
        return page("Forbidden", "<h1>403 Forbidden</h1><p>Administrators only.</p>"), 403
    return page("Admin reports", "<h1>Admin reports</h1>")


# ---------------------------------------------------------------- JSON API
def api_user():
    h = request.headers.get("Authorization", "")
    if h.startswith("Bearer ") and hmac.compare_digest(h[7:].encode(), API_TOKEN.encode()):
        rows = q("SELECT id,email,name,role FROM users WHERE id=1")
        return dict(zip(("id", "email", "name", "role"), rows[0]))
    return current_user()


def unauthorized():
    resp = jsonify(error="unauthorized")
    resp.status_code = 401
    resp.headers["WWW-Authenticate"] = 'Bearer realm="api"'
    return resp


def booking_json(r):
    return {"id": r[0], "ref": r[1], "user_id": r[2], "guest_email": r[3], "room_id": r[4],
            "nights": r[5], "card_last4": r[6], "notes": r[7]}


BOOKING_SQL = ("SELECT b.id,b.ref,b.user_id,u.email,b.room_id,b.nights,b.card_last4,b.notes "
               "FROM bookings b JOIN users u ON u.id=b.user_id")


@app.route("/api/rooms")
def api_rooms():
    return jsonify([{"id": r[0], "name": r[1], "price": r[2], "capacity": r[3]}
                    for r in q("SELECT id,title,price,capacity FROM rooms")])


@app.route("/api/rooms/<int:rid>")
def api_room(rid):
    rows = q("SELECT id,title,price,capacity FROM rooms WHERE id=?", (rid,))
    if not rows:
        return jsonify(error="not found"), 404
    r = rows[0]
    return jsonify({"id": r[0], "title": r[1], "price": f"{r[2]:.2f}", "capacity": r[3]})


@app.route("/api/me")
def api_me():
    u = api_user()
    return jsonify(u) if u else unauthorized()


@app.route("/api/bookings")
def api_bookings():
    u = api_user()
    if not u:
        return unauthorized()
    limit = int(request.args.get("limit", "10"))  # unvalidated: non-numeric -> unhandled 500
    rows = q(BOOKING_SQL + " WHERE b.user_id=? LIMIT ?", (u["id"], limit))
    return jsonify([booking_json(r) for r in rows])


@app.route("/api/bookings/<int:bid>")
def api_booking(bid):
    if not api_user():
        return unauthorized()
    rows = q(BOOKING_SQL + " WHERE b.id=?", (bid,))   # no ownership check
    return jsonify(booking_json(rows[0])) if rows else (jsonify(error="not found"), 404)


@app.route("/api/export")
def api_export():
    if not request.headers.get("Authorization", "").startswith("Bearer "):
        return unauthorized()
    return jsonify([booking_json(r) for r in q(BOOKING_SQL)])


ROOM_SCHEMA = {"type": "object", "required": ["id", "name", "price", "capacity"],
               "properties": {"id": {"type": "integer"}, "name": {"type": "string"},
                              "price": {"type": "number"}, "capacity": {"type": "integer"}}}
BOOKING_SCHEMA = {"type": "object", "required": ["id", "ref", "room_id", "nights"],
                  "properties": {"id": {"type": "integer"}, "ref": {"type": "string"},
                                 "user_id": {"type": "integer"}, "guest_email": {"type": "string"},
                                 "room_id": {"type": "integer"}, "nights": {"type": "integer"},
                                 "card_last4": {"type": "string"}, "notes": {"type": "string"}}}


def op(summary, schema, params=None, public=False, status_extra=None):
    o = {"summary": summary, "responses": {"200": {"description": "OK", "content": {
        "application/json": {"schema": schema}}}}}
    if params:
        o["parameters"] = params
    if public:
        o["security"] = []
    else:
        o["responses"]["401"] = {"description": "Missing or invalid token"}
    o["responses"].update(status_extra or {})
    return {"get": o}


@app.route("/api/openapi.json")
def openapi():
    pid = [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]
    arr = lambda s: {"type": "array", "items": s}  # noqa: E731
    nf = {"404": {"description": "Not found"}}
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Harbor Rooms API", "version": "2.3.1"},
        "servers": [{"url": "/api"}],
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearerAuth": []}],
        "paths": {
            "/rooms": op("List rooms", arr(ROOM_SCHEMA), public=True),
            "/rooms/{id}": op("Get one room", ROOM_SCHEMA, pid, public=True, status_extra=nf),
            "/me": op("Current user", {"type": "object", "properties": {
                "id": {"type": "integer"}, "email": {"type": "string"}, "name": {"type": "string"},
                "role": {"type": "string"}}}),
            "/bookings": op("List my bookings", arr(BOOKING_SCHEMA), [
                {"name": "limit", "in": "query", "required": False,
                 "schema": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}}],
                status_extra={"400": {"description": "Invalid limit"}}),
            "/bookings/{id}": op("Get one of my bookings", BOOKING_SCHEMA, pid, status_extra=nf),
            "/export": op("Export my bookings", arr(BOOKING_SCHEMA)),
        },
    }
    return jsonify(doc)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    if a.host != "127.0.0.1":
        sys.exit("refusing to bind to anything other than 127.0.0.1")
    seed()
    app.run(host="127.0.0.1", port=a.port, debug=False, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
