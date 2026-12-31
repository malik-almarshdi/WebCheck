"""WebCheck demonstration and benchmark target: a small, SYNTHETIC web application with planted defects.

Run it on loopback only (it refuses any other address). Every planted defect has an id and can be fixed one by
one, so the same code gives a vulnerable shop and a clean twin. ``selftest/ground_truth.json`` lists the
defects and what WebCheck should report for each; ``selftest/score.py`` compares scan results with it.

    python demo/demo_app.py [--port 8800]                         # every defect present
    WEBCHECK_DEMO_FIXES=all python demo/demo_app.py --port 8802   # the clean twin
    WEBCHECK_DEMO_FIXES=private_orders python demo/demo_app.py    # one defect fixed (a retest demo)

Planted defects (ids): broken_link, broken_images, missing_alt, missing_meta, duplicate_titles, missing_headers,
version_banner, reflected_xss, sql_error, console_error, failed_script, cookie_httponly, csrf_missing,
admin_access, vulnerable_jquery, api_schema, private_orders, api_500, api_slow, unlabeled_fields,
error_trace, and two that WebCheck is not designed to find: open_redirect and idor_order.
All data is invented. The synthetic sign-in is demo@example.test with the password printed at start-up.
"""
from __future__ import annotations

import argparse
import html
import os
import secrets
import sqlite3
import sys
import time

from flask import Flask, abort, jsonify, make_response, redirect, request

DEFECTS = ("broken_link", "broken_images", "missing_alt", "missing_meta", "duplicate_titles", "missing_headers",
           "version_banner", "reflected_xss", "sql_error", "console_error", "failed_script", "cookie_httponly",
           "csrf_missing", "admin_access", "vulnerable_jquery", "api_schema", "private_orders", "api_500",
           "api_slow", "unlabeled_fields", "error_trace", "open_redirect", "idor_order")
_fixed = {f.strip() for f in (os.environ.get("WEBCHECK_DEMO_FIXES") or "").split(",") if f.strip()}
FIXES = {d: ("all" in _fixed or d in _fixed) for d in DEFECTS}

DEMO_USER = "demo@example.test"
DEMO_PASSWORD = os.environ.get("WEBCHECK_DEMO_PASSWORD") or "demo-" + secrets.token_hex(6)
API_TOKEN = os.environ.get("WEBCHECK_DEMO_API_TOKEN") or "demo-api-" + secrets.token_hex(8)
CSRF_TOKENS: set[str] = set()        # issued tokens (fixed version: every POST form must return one)
SESSIONS: dict[str, dict] = {}
ITEMS = [{"id": 1, "name": "Sample widget", "price": 9.5}, {"id": 2, "name": "Sample gadget", "price": 12.0}]
ORDERS = {1: {"order": 1, "owner": DEMO_USER, "total": 21.5},
          2: {"order": 2, "owner": "someone@example.test", "total": 99.0}}

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE items (id INTEGER, name TEXT)")
db.executemany("INSERT INTO items VALUES (?, ?)", [(i["id"], i["name"]) for i in ITEMS])

app = Flask(__name__)
PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                    "1f15c4890000000d49444154789c6360000002000154a24f1a0000000049454e44ae426082")


def page(title: str, body: str, user: str | None = None) -> str:
    archive = "" if FIXES["broken_link"] else ' · <a href="/old-page">Archive</a>'
    nav = ('<a href="/">Home</a> · <a href="/products">Products</a> · <a href="/search?q=widget">Search</a> · '
           '<a href="/item?id=1">Item</a> · <a href="/contact">Contact</a>' + archive + " · "
           + ('<a href="/account">Account</a>' if user else '<a href="/login">Sign in</a>'))
    meta = "" if not FIXES["missing_meta"] else \
        f'<meta name="description" content="{html.escape(title)}: a page of the synthetic Demo Shop.">'
    script = "/static/jquery-3.4.1.min.js" if not FIXES["vulnerable_jquery"] else "/static/app.js"
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{html.escape(title)}</title>{meta}<script src=\"{script}\"></script></head>"
            f"<body><nav>{nav}</nav><h1>{html.escape(title)}</h1>{body}"
            "<footer><p>Demo Shop — synthetic demonstration data</p></footer></body></html>")


def current_session():
    return SESSIONS.get(request.cookies.get("demo_session", ""))


def current_user():
    s = current_session()
    return s["email"] if s else None


def csrf_field() -> str:
    if not FIXES["csrf_missing"]:
        return ""
    tok = secrets.token_urlsafe(16)
    CSRF_TOKENS.add(tok)
    return f'<input type="hidden" name="csrf_token" value="{tok}">'


def csrf_ok() -> bool:
    """Fixed version only: the token must be one the shop issued (review SR-02: a token never checked is no fix)."""
    return not FIXES["csrf_missing"] or request.form.get("csrf_token") in CSRF_TOKENS


@app.after_request
def headers(resp):
    resp.headers["Server"] = "DemoServer" if FIXES["version_banner"] else "DemoServer/1.2.3"   # planted banner
    if FIXES["missing_headers"]:
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
    return resp


@app.errorhandler(404)
def not_found(_e):
    if not FIXES["error_trace"]:                                         # planted: debug output on error pages
        body = ("<pre>Traceback (most recent call last):\n  File \"/srv/shop/app.py\", line 88, in route\n"
                "werkzeug.exceptions.NotFound: 404 Not Found</pre>")
    else:
        body = "<p>This page does not exist.</p>"
    return make_response(page("Not found", body), 404)


@app.get("/static/jquery-3.4.1.min.js")
def fake_jquery():
    js = "/* WebCheck demo stand-in: not jQuery; reports a version only */\nwindow.jQuery = {fn: {jquery: '3.4.1'}};"
    return make_response(js, 200, {"Content-Type": "application/javascript"})


@app.get("/static/app.js")
def app_js():
    return make_response("/* demo */", 200, {"Content-Type": "application/javascript"})


@app.get("/static/logo.png")
def logo():
    if not FIXES["broken_images"]:
        abort(404)                                                       # planted: broken image
    return make_response(PNG, 200, {"Content-Type": "image/png"})


@app.get("/static/product.png")
def product_png():
    return make_response(PNG, 200, {"Content-Type": "image/png"})


@app.get("/")
def home():
    return page("Demo Shop", '<p>Welcome to the demonstration shop.</p><img src="/static/logo.png" alt="Logo">'
                '<p><a href="/products">Browse products</a> · <a href="/go?next=/products">Continue shopping</a></p>',
                current_user())


@app.get("/products")
def products():
    rows = "".join(f'<li><a href="/item?id={i["id"]}">{i["name"]}</a></li>' for i in ITEMS)
    imgs = "" if FIXES["broken_images"] else "<img src='/static/missing.png' alt='Missing'>"
    imgs += "<img src='/static/product.png' alt='Product photo'>" if FIXES["missing_alt"] \
        else "<img src='/static/product.png'>"                           # planted: no alt text
    scripts = ""
    if not FIXES["console_error"]:
        scripts += "<script>window.addEventListener('load', () => { undefinedFunctionCall(); });</script>"
    if not FIXES["failed_script"]:
        scripts += "<script src='/static/analytics.js'></script>"
    return page("Products", f"<ul>{rows}</ul>{imgs}{scripts}", current_user())


@app.get("/search")
def search():
    q = request.args.get("q", "")
    shown = html.escape(q) if FIXES["reflected_xss"] else q              # planted: reflected unencoded
    label = ' aria-label="Search terms"' if FIXES["unlabeled_fields"] else ""
    return page("Search", f"<p>Results for: {shown}</p>"
                f'<form method="get" action="/search"><input name="q"{label}><button>Search</button></form>',
                current_user())


@app.get("/item")
def item():
    raw = request.args.get("id", "1")
    if FIXES["sql_error"]:
        try:
            row = db.execute("SELECT id, name FROM items WHERE id = ?", (int(raw),)).fetchone()
        except ValueError:
            row = None
    else:
        try:
            row = db.execute(f"SELECT id, name FROM items WHERE id = {raw}").fetchone()   # planted: string SQL
        except sqlite3.Error as exc:
            return make_response(page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>"), 500)
    name = row[1] if row else "Not found"
    title = f"{name} – Demo Shop" if FIXES["duplicate_titles"] else "Item"   # planted: the same title everywhere
    return page(title, f"<p>{html.escape(name)}</p>", current_user())


@app.get("/contact")
def contact():
    lab = (' aria-label="Your e-mail"', ' aria-label="Message"') if FIXES["unlabeled_fields"] else ("", "")
    return page("Contact", f'<form method="post" action="/contact">{csrf_field()}'
                f'<input name="email" type="email"{lab[0]}><textarea name="message"{lab[1]}></textarea>'
                '<button type="submit">Send</button></form>', current_user())


@app.post("/contact")
def contact_post():
    if not csrf_ok():
        abort(403)
    return page("Thanks", "<p>Message received (not stored).</p>", current_user())


@app.get("/go")
def go():                                          # planted (out of WebCheck's scope): open redirect
    target = request.args.get("next", "/")
    if FIXES["open_redirect"] and not (target.startswith("/") and not target.startswith("//")):
        target = "/"
    return redirect(target)


@app.get("/login")
def login_page():
    return page("Sign in", f'<form method="post" action="/login">{csrf_field()}'
                '<input name="email" type="email" aria-label="Email">'
                '<input name="password" type="password" aria-label="Password">'
                '<button type="submit">Sign in</button></form>')


@app.post("/login")
def login():
    if not csrf_ok():
        abort(403)
    if request.form.get("email") == DEMO_USER and request.form.get("password") == DEMO_PASSWORD:
        sid = secrets.token_hex(16)
        SESSIONS[sid] = {"email": DEMO_USER, "admin": False}
        resp = redirect("/account")
        resp.set_cookie("demo_session", sid, samesite="Lax", httponly=FIXES["cookie_httponly"])  # planted
        return resp
    return make_response(page("Sign in", "<p>Wrong email or password.</p>"
                              f'<form method="post" action="/login">{csrf_field()}<input name="email" '
                              'aria-label="Email"><input name="password" type="password" aria-label="Password">'
                              '<button type="submit">Sign in</button></form>'), 401)


@app.get("/account")
def account():
    user = current_user()
    if not user:
        return redirect("/login")
    return page("Your account", f"<p id=welcome>Signed in as {html.escape(user)}.</p>", user)


@app.get("/admin")
def admin():
    s = current_session()
    if not s:
        return redirect("/login")
    if FIXES["admin_access"] and not s["admin"]:     # planted when unfixed: any signed-in user, not only admins
        abort(403)
    return page("Administration", "<p>Admin dashboard: 2 orders, 1 user.</p>", s["email"])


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
                                              "400": {"description": "Bad id"},
                                              "404": {"description": "Not found"}}}},
        "/private/orders": {"get": {"security": [{"bearer": []}],
                                    "responses": {"200": {"description": "Orders"},
                                                  "401": {"description": "Unauthorised"}}}},
        "/orders/{order_id}": {"get": {"security": [{"bearer": []}],
                                       "parameters": [{"name": "order_id", "in": "path", "required": True,
                                                       "schema": {"type": "integer", "example": 1}}],
                                       "responses": {"200": {"description": "One of your orders"},
                                                     "401": {"description": "Unauthorised"},
                                                     "404": {"description": "Not found"}}}},
        "/reports/slow": {"get": {"responses": {"200": {"description": "A report"}}}},
    },
}


def _bearer_ok() -> bool:
    """The exact token (review SR-02: the fixed version accepted any "Bearer …")."""
    return secrets.compare_digest(request.headers.get("Authorization", ""), f"Bearer {API_TOKEN}")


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
        if not FIXES["api_500"]:
            raise RuntimeError("unparsed id") from None              # planted: malformed input → 500
        return jsonify({"error": "id must be a number"}), 400
    for it in ITEMS:
        if it["id"] == i:
            price = it["price"] if FIXES["api_schema"] else str(it["price"])   # planted: price as a string
            return jsonify({**it, "price": price})
    return jsonify({"error": "not found"}), 404


@app.get("/api/private/orders")
def api_orders():                                  # planted: declares bearer security, does not enforce it
    if FIXES["private_orders"] and not _bearer_ok():
        return jsonify({"error": "unauthorised"}), 401
    return jsonify([o for o in ORDERS.values() if o["owner"] == DEMO_USER])


@app.get("/api/orders/<int:order_id>")
def api_order(order_id):                          # planted (out of scope): any token reads any order (IDOR)
    if not _bearer_ok():
        return jsonify({"error": "unauthorised"}), 401
    o = ORDERS.get(order_id)
    if o is None or (FIXES["idor_order"] and o["owner"] != DEMO_USER):
        return jsonify({"error": "not found"}), 404
    return jsonify(o)


@app.get("/api/reports/slow")
def api_slow():
    if not FIXES["api_slow"]:
        time.sleep(1.7)                                              # planted: slow endpoint
    return jsonify({"rows": 0})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8800)
    ap.add_argument("--tls-cert", help="serve HTTPS with this certificate (the lab CA's server certificate)")
    ap.add_argument("--tls-key", help="the certificate's private key")
    args = ap.parse_args(argv)
    if bool(args.tls_cert) != bool(args.tls_key):
        print("Give both --tls-cert and --tls-key, or neither.", file=sys.stderr)
        return 2
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("The demo application only listens on loopback.", file=sys.stderr)
        return 2
    fixed = sorted(d for d, f in FIXES.items() if f)
    from werkzeug.serving import WSGIRequestHandler
    if FIXES["version_banner"]:                       # the development server's own banner, too
        WSGIRequestHandler.server_version, WSGIRequestHandler.sys_version = "DemoServer", ""
    scheme = "https" if args.tls_cert else "http"
    print(f"Demo Shop on {scheme}://{args.host}:{args.port}/  (synthetic sign-in: {DEMO_USER} / {DEMO_PASSWORD})"
          f"  fixed: {', '.join(fixed) or 'none'}", flush=True)
    app.run(host=args.host, port=args.port, threaded=True,
            ssl_context=(args.tls_cert, args.tls_key) if args.tls_cert else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
