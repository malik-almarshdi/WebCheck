"""WebCheck demonstration target: a small, deliberately flawed, SYNTHETIC web application.

Run it on loopback only (it refuses any other address) and scan it with WebCheck to see every engine
produce real results. All data is invented; the flaws are planted so each check has something to find:

* a broken link, a missing image, a page with a console error and a failing script request;
* missing security headers, a version banner, a session cookie without HttpOnly;
* a search page that reflects input unencoded (XSS indicator) and an item page that shows a real SQLite
  syntax error when given a quote (in-memory database, read-only queries);
* a sign-in form (synthetic account ``demo@example.test`` / password printed at start-up) and an
  ``/admin`` page that ordinary users can open (access-control flaw);
* a POST form without an anti-CSRF token;
* "jquery-3.4.1.min.js": a tiny stand-in that only reports that version string (it is not jQuery);
* an OpenAPI 3 API with one schema mismatch, an operation that declares security but does not enforce it,
  a slow endpoint, a 500 on malformed input, and a data-changing POST that WebCheck does not call by default.

    python demo/demo_app.py [--port 8800]
"""
from __future__ import annotations

import argparse
import html
import os
import secrets
import sqlite3
import sys
import time

from flask import Flask, jsonify, make_response, redirect, request

DEMO_USER = "demo@example.test"
DEMO_PASSWORD = os.environ.get("WEBCHECK_DEMO_PASSWORD") or "demo-" + secrets.token_hex(6)
SESSIONS: dict[str, str] = {}
# "Deploy a fix" to see a retest verify it: WEBCHECK_DEMO_FIXES=private_orders (or set it here)
FIXES = {"private_orders": "private_orders" in (os.environ.get("WEBCHECK_DEMO_FIXES") or "").split(",")}
ITEMS = [{"id": 1, "name": "Sample widget", "price": 9.5}, {"id": 2, "name": "Sample gadget", "price": 12.0}]

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
db.executemany("INSERT INTO items VALUES (?, ?)", [(i["id"], i["name"]) for i in ITEMS])

app = Flask(__name__)


def page(title: str, body: str, user: str | None = None) -> str:
    nav = '<a href="/">Home</a> · <a href="/products">Products</a> · <a href="/search?q=widget">Search</a> · ' \
          '<a href="/item?id=1">Item</a> · <a href="/contact">Contact</a> · <a href="/old-page">Archive</a> · ' \
          + ('<a href="/account">Account</a>' if user else '<a href="/login">Sign in</a>')
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{title}</title>"
            '<script src="/static/jquery-3.4.1.min.js"></script></head>'
            f"<body><nav>{nav}</nav><h1>{title}</h1>{body}"
            "<footer><p>Demo Shop — synthetic demonstration data</p></footer></body></html>")


def current_user():
    return SESSIONS.get(request.cookies.get("demo_session", ""))


@app.after_request
def banner(resp):
    resp.headers["Server"] = "DemoServer/1.2.3"          # version disclosure (planted)
    return resp


@app.get("/static/jquery-3.4.1.min.js")
def fake_jquery():
    js = "/* WebCheck demo stand-in: not jQuery; reports a version only */\n" \
         "window.jQuery = {fn: {jquery: '3.4.1'}};"
    return make_response(js, 200, {"Content-Type": "application/javascript"})


@app.get("/")
def home():
    return page("Demo Shop", '<p>Welcome to the demonstration shop.</p><img src="/static/logo.png" alt="Logo">'
                '<p><a href="/products">Browse products</a></p>', current_user())


@app.get("/products")
def products():
    rows = "".join(f'<li><a href="/item?id={i["id"]}">{i["name"]}</a></li>' for i in ITEMS)
    return page("Products", f"<ul>{rows}</ul><img src='/static/missing.png'>"
                "<script>window.addEventListener('load', () => { undefinedFunctionCall(); });</script>"
                "<script src='/static/analytics.js'></script>", current_user())


@app.get("/search")
def search():
    q = request.args.get("q", "")
    return page("Search", f"<p>Results for: {q}</p>"                                  # reflected unencoded (planted)
                '<form method="get" action="/search"><input name="q"><button>Search</button></form>',
                current_user())


@app.get("/item")
def item():
    raw = request.args.get("id", "1")
    try:
        row = db.execute(f"SELECT id, name FROM items WHERE id = {raw}").fetchone()   # planted: string-built SQL
    except sqlite3.Error as exc:
        return make_response(page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>"), 500)
    return page("Item", f"<p>{html.escape(row[1]) if row else 'Not found'}</p>", current_user())


@app.get("/contact")
def contact():
    return page("Contact", '<form method="post" action="/contact"><input name="email" type="email">'
                '<textarea name="message"></textarea><button type="submit">Send</button></form>', current_user())


@app.post("/contact")
def contact_post():
    return page("Thanks", "<p>Message received (not stored).</p>", current_user())


@app.get("/login")
def login_page():
    return page("Sign in", '<form method="post" action="/login"><input name="email" type="email" aria-label="Email">'
                '<input name="password" type="password" aria-label="Password">'
                '<button type="submit">Sign in</button></form>')


@app.post("/login")
def login():
    if request.form.get("email") == DEMO_USER and request.form.get("password") == DEMO_PASSWORD:
        sid = secrets.token_hex(16)
        SESSIONS[sid] = DEMO_USER
        resp = redirect("/account")
        resp.set_cookie("demo_session", sid, samesite="Lax")    # planted: no HttpOnly
        return resp
    return make_response(page("Sign in", "<p>Wrong email or password.</p>"
                              '<form method="post" action="/login"><input name="email"><input name="password" '
                              'type="password"><button type="submit">Sign in</button></form>'), 401)


@app.get("/account")
def account():
    user = current_user()
    if not user:
        return redirect("/login")
    return page("Your account", f"<p id=welcome>Signed in as {html.escape(user)}.</p>", user)


@app.get("/admin")
def admin():
    if not current_user():                      # planted: any signed-in user, not only admins
        return redirect("/login")
    return page("Administration", "<p>Admin dashboard: 2 orders, 1 user.</p>", current_user())


# ---- API -------------------------------------------------------------------------------------------
OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Demo Shop API", "version": "1.0.0"},
    "servers": [{"url": "/api"}],
    "components": {
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "schemas": {"Item": {"type": "object", "required": ["id", "name", "price"],
                             "properties": {"id": {"type": "integer"}, "name": {"type": "string"},
                                            "price": {"type": "number"}}}}},
    "paths": {
        "/items": {"get": {"responses": {"200": {"description": "Items", "content": {"application/json": {
            "schema": {"type": "array", "items": {"$ref": "#/components/schemas/Item"}}}}}}},
                   "post": {"requestBody": {"content": {"application/json": {"schema": {
                       "$ref": "#/components/schemas/Item"}}}},
                            "responses": {"201": {"description": "Created"}}}},
        "/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True,
                                                "schema": {"type": "integer", "example": 1}}],
                                "responses": {"200": {"description": "One item", "content": {"application/json": {
                                    "schema": {"$ref": "#/components/schemas/Item"}}}},
                                              "404": {"description": "Not found"}}}},
        "/private/orders": {"get": {"security": [{"bearer": []}],
                                    "responses": {"200": {"description": "Orders"},
                                                  "401": {"description": "Unauthorised"}}}},
        "/reports/slow": {"get": {"responses": {"200": {"description": "A slow report"}}}},
    },
}


@app.get("/api/openapi.json")
def openapi():
    return jsonify(OPENAPI)


@app.get("/api/items")
def api_items():
    return jsonify(ITEMS)


@app.post("/api/items")
def api_items_create():                           # data-changing: WebCheck never calls it by default
    ITEMS.append({"id": len(ITEMS) + 1, "name": "created", "price": 1.0})
    return jsonify(ITEMS[-1]), 201


@app.get("/api/items/<raw>")
def api_item(raw):
    try:
        i = int(raw)
    except ValueError:
        raise RuntimeError("unparsed id") from None       # planted: malformed input → 500
    for it in ITEMS:
        if it["id"] == i:
            return jsonify({**it, "price": str(it["price"])})   # planted: price is a string (schema mismatch)
    return jsonify({"error": "not found"}), 404


@app.get("/api/private/orders")
def api_orders():                                  # planted: declares bearer security, does not enforce it
    if FIXES["private_orders"] and not request.headers.get("Authorization", "").startswith("Bearer "):
        return jsonify({"error": "unauthorised"}), 401
    return jsonify([{"order": 1, "total": 21.5}])


@app.get("/api/reports/slow")
def api_slow():
    time.sleep(1.7)
    return jsonify({"rows": 0})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8800)
    args = ap.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("The demo application only listens on loopback.", file=sys.stderr)
        return 2
    print(f"Demo Shop on http://{args.host}:{args.port}/  (synthetic sign-in: {DEMO_USER} / {DEMO_PASSWORD})",
          flush=True)
    app.run(host=args.host, port=args.port, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
