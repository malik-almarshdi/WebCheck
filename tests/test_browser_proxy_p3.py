"""Phase 3: the browser egress proxy refuses every prohibited destination (no browser needed).

Every refusal is proven twice: by the proxy's decision log and, where a real service exists, by that
service never receiving a connection. Resolvers are injected, so DNS answers (including rebinding) are
deterministic and nothing leaves the machine.
"""
import os
import socket
import socketserver
import threading
import time

import pytest

from webcheck.browser.proxy import EgressPolicy, EgressProxy, Limits, normalise_host, split_authority


class Counting(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.hits = 0

        class H(socketserver.BaseRequestHandler):
            def handle(h):
                self.hits += 1
                data = h.request.recv(65536)
                if data.startswith(b"GET") or data.startswith(b"POST"):
                    h.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                      + (b"|" + data.split(b"\r\n\r\n")[0] if b"X-Echo" in data else b""))
        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]


@pytest.fixture()
def services():
    allowed, secret = Counting(), Counting()
    yield allowed, secret
    for s in (allowed, secret):
        s.shutdown()
        s.server_close()


def _resolver(table):
    async def resolve(host, port):
        answer = table.get(host)
        if callable(answer):
            return answer()
        if answer is None:
            try:
                socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
                return [host]
            except OSError:
                raise OSError("no such host") from None
        return answer
    return resolve


@pytest.fixture()
def proxy_for(tmp_path):
    made = []

    def make(policy, resolver=None, limits=None):
        p = EgressProxy(str(tmp_path / f"p{len(made)}.sock"), policy, limits, resolver=resolver)
        p.start()
        made.append(p)
        return p
    yield make
    for p in made:
        p.stop()


def _send(proxy, raw: bytes, read=True) -> bytes:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(proxy.socket_path)
    s.sendall(raw)
    out = b""
    if read:
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                out += chunk
                if out.startswith(b"HTTP/1.1 200 Connection established"):
                    break
        except socket.timeout:
            pass
    s.close()
    return out


def _status(resp: bytes) -> int:
    return int(resp.split(b" ", 2)[1]) if resp.startswith(b"HTTP/") else 0


def _dev(allowed_port, scope=("fixture.test",), **kw):
    return EgressPolicy(scope=scope, dev_loopback={"fixture.test": {allowed_port}, "127.0.0.1": {allowed_port}},
                        production=False, **kw)


# ---- the allowed path works, and only the checked address is used ---------------------------------------
def test_an_allowed_fixture_is_reached_through_connect_and_plain_http(services, proxy_for):
    allowed, secret = services
    p = proxy_for(_dev(allowed.port), _resolver({"fixture.test": ["127.0.0.1"]}))
    assert _status(_send(p, f"CONNECT fixture.test:{allowed.port} HTTP/1.1\r\n\r\n".encode())) == 200
    r = _send(p, f"GET http://fixture.test:{allowed.port}/a?b=1 HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic Zm9v\r\n"
                 f"X-Echo: 1\r\n\r\n".encode())
    assert _status(r) == 200 and b"Proxy-Authorization" not in r and b"GET /a?b=1 HTTP/1.1" in r
    assert allowed.hits == 2 and secret.hits == 0


@pytest.mark.parametrize("target", [
    "169.254.169.254:80", "metadata.google.internal:80", "metadata.goog:80", "[fd00:ec2::254]:80",
    "10.0.0.5:443", "192.168.1.1:443", "172.16.0.1:80", "100.64.0.1:80", "[::1]:80", "[::ffff:127.0.0.1]:80",
    "[64:ff9b::a9fe:a9fe]:80", "[64:ff9b::7f00:1]:80", "0.0.0.0:80", "[fe80::1]:80", "224.0.0.1:80",
    "255.255.255.255:80", "127.0.0.2:80",
])
def test_internal_metadata_and_special_addresses_are_refused(services, proxy_for, target):
    allowed, _ = services
    p = proxy_for(_dev(allowed.port, scope=("*.test", "fixture.test")), _resolver({}))
    r = _send(p, f"CONNECT {target} HTTP/1.1\r\n\r\n".encode())
    assert _status(r) == 403 and b"X-WebCheck-Egress: refused" in r, (target, r[:80])
    assert p.summary()["refused"] >= 1 and p.summary()["allowed"] == 0


def test_loopback_on_another_port_is_refused_and_never_connected(services, proxy_for):
    allowed, secret = services
    p = proxy_for(_dev(allowed.port), _resolver({"fixture.test": ["127.0.0.1"]}))
    for raw in (f"CONNECT 127.0.0.1:{secret.port} HTTP/1.1\r\n\r\n",
                f"CONNECT fixture.test:{secret.port} HTTP/1.1\r\n\r\n",
                f"GET http://127.0.0.1:{secret.port}/ HTTP/1.1\r\n\r\n",
                f"GET http://localhost:{secret.port}/ HTTP/1.1\r\n\r\n"):
        assert _status(_send(p, raw.encode())) == 403, raw
    assert secret.hits == 0


def test_dns_rebinding_cannot_reach_a_private_address(services, proxy_for):
    """First answer public-looking, then loopback: every connection is a new check, and an answer with
    any private address is refused outright (all addresses must pass)."""
    allowed, secret = services
    answers = iter([["93.184.216.34"], ["127.0.0.1"], ["93.184.216.34", "127.0.0.1"]])
    p = proxy_for(EgressPolicy(scope=("rebind.example",), production=True),
                  _resolver({"rebind.example": lambda: next(answers)}))
    _send(p, f"CONNECT rebind.example:{secret.port} HTTP/1.1\r\n\r\n".encode())     # non-standard port: refused
    assert _status(_send(p, b"CONNECT rebind.example:443 HTTP/1.1\r\n\r\n")) == 403  # now resolves to loopback
    assert _status(_send(p, b"CONNECT rebind.example:443 HTTP/1.1\r\n\r\n")) == 403  # mixed answer
    reasons = [e["reason"] for e in p.summary()["events"]]
    assert reasons[1:] == ["metadata, loopback and link-local addresses are never allowed"] * 2
    assert secret.hits == 0


def test_the_connection_goes_to_the_checked_address_not_a_new_lookup(services, proxy_for):
    allowed, secret = services
    calls = []

    def answer():
        calls.append(1)
        return ["127.0.0.1"]
    p = proxy_for(_dev(allowed.port), _resolver({"fixture.test": answer}))
    assert _status(_send(p, f"CONNECT fixture.test:{allowed.port} HTTP/1.1\r\n\r\n".encode())) == 200
    assert calls == [1]                                              # resolved once, then connected to it


def test_scope_and_third_party_rules(services, proxy_for):
    allowed, _ = services
    block = proxy_for(EgressPolicy(scope=("app.example",), third_party="block", production=True),
                      _resolver({"cdn.example": ["93.184.216.34"], "app.example": ["93.184.216.35"]}))
    assert _status(_send(block, b"CONNECT cdn.example:443 HTTP/1.1\r\n\r\n")) == 403
    assert block.summary()["events"][0]["reason"] == "outside the authorised scope"
    pol = EgressPolicy(scope=("*.example.com", "app.example"), production=True)
    assert pol.in_scope("a.example.com") and pol.in_scope("app.example")
    assert not pol.in_scope("example.com") and not pol.in_scope("evilexample.com") and not pol.in_scope("app.example.x")


def test_public_hosts_still_follow_the_public_rules(proxy_for):
    p = proxy_for(EgressPolicy(scope=("app.example",), production=True),
                  _resolver({"app.example": ["93.184.216.34"], "intranet": ["93.184.216.34"]}))
    assert _status(_send(p, b"CONNECT app.example:22 HTTP/1.1\r\n\r\n")) == 403       # non-standard port
    assert _status(_send(p, b"CONNECT intranet:443 HTTP/1.1\r\n\r\n")) == 403         # not fully qualified
    assert [e["reason"] for e in p.summary()["events"]] == ["non-standard port", "not a fully qualified host name"]


@pytest.mark.parametrize("raw", [
    b"CONNECT user:pw@app.example:443 HTTP/1.1\r\n\r\n", b"CONNECT app.example HTTP/1.1\r\n\r\n",
    b"CONNECT app.example:99999 HTTP/1.1\r\n\r\n", b"CONNECT app..example:443 HTTP/1.1\r\n\r\n",
    b"GET /relative HTTP/1.1\r\nHost: app.example\r\n\r\n", b"GET ftp://app.example/ HTTP/1.1\r\n\r\n",
    b"GET http://user:pw@app.example/ HTTP/1.1\r\n\r\n", b"BOGUS\r\n\r\n",
])
def test_malformed_and_disguised_requests_are_refused(proxy_for, raw):
    p = proxy_for(EgressPolicy(scope=("app.example",), production=True), _resolver({"app.example": ["93.184.216.34"]}))
    assert _status(_send(p, raw)) in (400, 403), raw
    assert p.summary()["allowed"] == 0


def test_an_unresolvable_host_is_refused(proxy_for):
    p = proxy_for(EgressPolicy(scope=("nx.example",), production=True), _resolver({}))
    assert _status(_send(p, b"CONNECT nx.example:443 HTTP/1.1\r\n\r\n")) == 403
    assert p.summary()["events"][0]["reason"] == "the host did not resolve"


def test_request_connection_and_byte_limits(services, proxy_for):
    allowed, _ = services
    p = proxy_for(_dev(allowed.port), _resolver({"fixture.test": ["127.0.0.1"]}), Limits(max_requests=2))
    for _ in range(2):
        _send(p, f"GET http://fixture.test:{allowed.port}/ HTTP/1.1\r\n\r\n".encode())
    assert _status(_send(p, f"GET http://fixture.test:{allowed.port}/ HTTP/1.1\r\n\r\n".encode())) == 429
    p2 = proxy_for(_dev(allowed.port), _resolver({"fixture.test": ["127.0.0.1"]}), Limits(max_connections=1))
    hold = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    hold.connect(p2.socket_path)                                     # one connection open, headers unsent
    time.sleep(0.2)
    try:
        try:                                                          # over the limit: closed at once (P3-06)
            assert _status(_send(p2, f"GET http://fixture.test:{allowed.port}/ HTTP/1.1\r\n\r\n".encode())) == 0
        except (ConnectionResetError, BrokenPipeError):               # closed before or while we sent
            pass
        assert p2.summary()["events"][-1]["reason"] == "too many connections at once"
    finally:
        hold.close()


def test_one_plain_http_connection_carries_exactly_one_request(services, proxy_for):
    """Review P3-05: a pipelined second request (another host, with a cookie) must never be forwarded."""
    allowed, secret = services
    p = proxy_for(_dev(allowed.port), _resolver({"fixture.test": ["127.0.0.1"]}))
    raw = (f"POST http://fixture.test:{allowed.port}/one HTTP/1.1\r\nContent-Length: 3\r\nX-Echo: 1\r\n\r\nabc"
           f"GET http://other.test/secret HTTP/1.1\r\nCookie: s=1\r\n\r\n").encode()
    r = _send(p, raw)
    assert _status(r) == 200 and b"other.test" not in r and allowed.hits == 1
    assert [e["host"] for e in p.summary()["events"]] == ["fixture.test"]
    assert _status(_send(p, f"POST http://fixture.test:{allowed.port}/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                            "0\r\n\r\n".encode())) == 411


def test_the_test_only_loopback_allowance_cannot_exist_in_production():
    with pytest.raises(ValueError):
        EgressPolicy(scope=("x",), dev_loopback={"127.0.0.1": {80}}, production=True)
    with pytest.raises(ValueError):
        EgressPolicy(scope=("x",), third_party="anything")


def test_the_socket_is_not_world_accessible(proxy_for):
    p = proxy_for(EgressPolicy(scope=("x.example",), production=True))
    assert oct(os.stat(p.socket_path).st_mode & 0o777) == "0o660"


@pytest.mark.parametrize("raw,expected", [
    ("App.Example.", "app.example"), ("[::1]", "::1"), ("127.0.0.1", "127.0.0.1"), ("a_b.example", None),
    ("-a.example", None), ("", None), ("x" * 64 + ".example", None)])
def test_host_normalisation(raw, expected):
    assert normalise_host(raw) == expected


def test_authority_parsing():
    assert split_authority("app.example:443") == ("app.example", 443)
    assert split_authority("[::1]:8443") == ("::1", 8443)
    assert split_authority("a@b:1") == (None, None)
    assert split_authority("a:b:c") == (None, None)


# ---- the runner treats the sandbox's output as untrusted ----------------------------------------------
def test_results_are_read_without_following_links_and_within_limits(tmp_path):
    import json

    from webcheck.browser import runner
    out = tmp_path / "out"
    out.mkdir()
    secret = tmp_path / "outside.txt"
    secret.write_text("host secret")
    (out / "page-0.html").symlink_to(secret)                         # a compromised child plants a link
    (out / "shot-0.png").write_bytes(b"\x89PNG" + b"x" * 10)
    (out / "page-1.html").write_bytes(b"x" * (runner.MAX_FILE_BYTES + 1))
    pages = [{"html": "page-0.html", "screenshot": "shot-0.png"}, {"html": "page-1.html"},
             {"html": "../outside.txt"}, {"screenshot": "/etc/passwd"}]
    (tmp_path / "results.json").write_text(json.dumps({"ok": True, "pages": pages}))
    data, files = runner.BrowserRunner._collect(str(tmp_path))
    assert data["ok"] is True and set(files) == {"shot-0.png"}
    (tmp_path / "results.json").unlink()
    (tmp_path / "results.json").symlink_to(secret)
    assert runner.BrowserRunner._collect(str(tmp_path)) == ({}, {})


def test_an_out_directory_link_is_not_followed(tmp_path):
    """Review P3-03: O_NOFOLLOW protects only the last component; `out` itself may be a planted link."""
    import json

    from webcheck.browser import runner
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "page-0.html").write_text("ROOT-ONLY CONTENT")
    run = tmp_path / "run"
    run.mkdir()
    (run / "out").symlink_to(elsewhere)
    (run / "results.json").write_text(json.dumps({"ok": True, "pages": [{"html": "page-0.html"}]}))
    data, files = runner.BrowserRunner._collect(str(run))
    assert data["ok"] is True and files == {}
    (run / "results.json").unlink()
    link = tmp_path / "linked-run"
    link.symlink_to(run)
    assert runner.BrowserRunner._collect(str(link)) == ({}, {})



def test_a_fifo_result_does_not_block_the_worker(tmp_path):
    """Review P3-12: opening a planted FIFO blocked forever."""
    import time as _t

    from webcheck.browser import runner
    os.mkfifo(tmp_path / "results.json")
    started = _t.monotonic()
    assert runner.BrowserRunner._collect(str(tmp_path)) == ({}, {})
    assert _t.monotonic() - started < 2


@pytest.mark.parametrize("raw,status", [
    (b"POST http://fixture.test:{p}/ HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 39\r\n\r\n", 400),
    (b"POST http://fixture.test:{p}/ HTTP/1.1\r\nX: y\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
    (b"POST http://fixture.test:{p}/ HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n", 413),
    (b"POST http://fixture.test:{p}/ HTTP/1.1\r\nContent-Length: -5\r\n\r\n", 400),
    ("POST http://fixture.test:{p}/ HTTP/1.1\r\nContent-Length: \u00b2\r\n\r\n".encode("latin-1", "replace"), 400),
    (b"GET http://fixture.test:{p}/ HTTP/1.1\r\nX-A: a\x00b\r\n\r\n", 400),
])
def test_request_framing_is_strict(services, proxy_for, raw, status):
    """Review P3-15/P3-13: duplicate lengths, bare LF, oversized and negative bodies are refused."""
    allowed, _ = services
    p = proxy_for(_dev(allowed.port), _resolver({"fixture.test": ["127.0.0.1"]}))
    assert _status(_send(p, raw.replace(b"{p}", str(allowed.port).encode()))) == status
    assert allowed.hits == 0


# ---- review SR-03: no DNS lookup for a name the scope refuses ------------------------------------------------
def test_out_of_scope_names_are_refused_before_any_dns_lookup(proxy_for):
    asked = []

    async def resolve(host, port):
        asked.append(host)
        return ["93.184.216.34"]
    p = proxy_for(EgressPolicy(scope=("app.example",), third_party="block", production=True), resolve)
    leak = "70772d736563726574.attacker.example"          # a page can build a name from a secret
    r = _send(p, f"CONNECT {leak}:443 HTTP/1.1\r\n\r\n".encode())
    assert _status(r) == 403 and b"X-WebCheck-Egress: refused" in r
    r = _send(p, f"GET http://{leak}/ HTTP/1.1\r\nHost: {leak}\r\n\r\n".encode())
    assert _status(r) == 403
    assert asked == [], asked                             # the name never reached a resolver
    assert [e["reason"] for e in p.summary()["events"]] == ["outside the authorised scope"] * 2


def test_in_scope_and_public_third_party_names_are_still_resolved(proxy_for):
    asked = []

    async def resolve(host, port):
        asked.append(host)
        return ["93.184.216.34"]
    p = proxy_for(EgressPolicy(scope=("app.example",), third_party="block", production=True), resolve)
    _send(p, b"CONNECT app.example:443 HTTP/1.1\r\n\r\n", read=False)
    q = proxy_for(EgressPolicy(scope=("app.example",), third_party="public", production=True), resolve)
    _send(q, b"CONNECT cdn.example:443 HTTP/1.1\r\n\r\n", read=False)
    import time
    for _ in range(50):
        if {"app.example", "cdn.example"} <= set(asked):
            break
        time.sleep(0.05)
    assert {"app.example", "cdn.example"} <= set(asked), asked


# ---- review SR-12/SR-13: the sign-in lock -----------------------------------------------------------------------
def test_signin_lock_allows_only_the_target_until_unlocked(proxy_for, tmp_path):
    asked = []

    async def resolve(host, port):
        asked.append(host)
        return ["93.184.216.34"]
    token = "t" * 40
    p = EgressProxy(str(tmp_path / "lock.sock"), EgressPolicy(scope=("app.example",), third_party="public",
                                                              production=True),
                    resolver=resolve, signin_lock=("app.example", 443), unlock_token=token)
    p.start()
    try:
        r = _send(p, b"CONNECT cdn.example:443 HTTP/1.1\r\n\r\n")          # public third party: refused while locked
        assert _status(r) == 403 and asked == []
        r = _send(p, b"CONNECT app.example:8443 HTTP/1.1\r\n\r\n")         # the target host on another port
        assert _status(r) == 403 and asked == []
        r = _send(p, b"POST http://cdn.example/beacon HTTP/1.1\r\nHost: cdn.example\r\nContent-Length: 2\r\n\r\npw")
        assert _status(r) == 403 and asked == []                          # plain HTTP too
        assert _status(_send(p, b"WEBCHECK-UNLOCK /signin HTTP/1.1\r\nX-WebCheck-Token: wrong\r\n\r\n")) == 403
        assert _status(_send(p, b"WEBCHECK-UNLOCK /signin HTTP/1.1\r\n\r\n")) == 403
        assert _status(_send(p, b"CONNECT cdn.example:443 HTTP/1.1\r\n\r\n")) == 403   # still locked
        _send(p, b"CONNECT app.example:443 HTTP/1.1\r\n\r\n", read=False)             # the target is resolved
        assert _status(_send(p, f"WEBCHECK-UNLOCK /signin HTTP/1.1\r\nX-WebCheck-Token: {token}\r\n\r\n"
                             .encode())) == 200
        _send(p, b"CONNECT cdn.example:443 HTTP/1.1\r\n\r\n", read=False)             # unlocked: policy decides
        import time
        for _ in range(50):
            if "cdn.example" in asked:
                break
            time.sleep(0.05)
        assert asked[:1] == ["app.example"] and "cdn.example" in asked, asked
        reasons = [e["reason"] for e in p.summary()["events"]]
        assert reasons.count("a sign-in is in progress: only the target origin may be reached") == 4
        assert "sign-in unlock refused: wrong token" in reasons and "sign-in lock lifted" in reasons
        assert token not in repr(p.summary())
    finally:
        p.stop()


def test_a_signin_lock_needs_a_strong_token(tmp_path):
    with pytest.raises(ValueError):
        EgressProxy(str(tmp_path / "x.sock"), EgressPolicy(scope=("a.example",)), signin_lock=("a.example", 443),
                    unlock_token="short")


def test_only_form_logins_get_a_lock():
    from webcheck.browser.runner import signin_lock_for
    job = {"target_origin": "https://App.example:8443"}
    lock, token = signin_lock_for(job, {"kind": "form_login", "password": "x"})
    assert lock == ("app.example", 8443) and len(token) >= 32
    assert signin_lock_for(job, {"kind": "bearer_token", "token": "x"}) == (None, None)
    assert signin_lock_for(job, None) == (None, None)
    assert signin_lock_for({}, {"kind": "form_login"})[0] == ("invalid.", 0)
    # review SR-18: the proxy's canonical form
    assert signin_lock_for({"target_origin": "http://[0:0::1]:8080"}, {"kind": "form_login"})[0] == ("::1", 8080)
    assert signin_lock_for({"target_origin": "https://App.Example./"}, {"kind": "form_login"})[0] == ("app.example", 443)
