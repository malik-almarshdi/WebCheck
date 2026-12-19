"""NAT64 handling, private-address blocking and DNS-rebinding protection (IP pinning)."""
import ipaddress
import socket

import pytest

import fixture_site
from scanner import pinned_connection, url_safety
from scanner.engine import prepare_url
from scanner.http_client import RateLimiter, SafeHttpClient
from scanner.url_safety import (BlockedDestinationError, UnsafeURLError, embedded_ipv4, is_public_ip,
                                resolve_public_addresses, validate_url)

RENDER_HOST = "emergency-crisis-management-platform.onrender.com"
# What the user's NAT64/DNS64 network returned for that host.
RENDER_ANSWER = ["216.24.57.16", "216.24.57.18", "64:ff9b::d818:3912", "64:ff9b::d818:3910"]

_real_getaddrinfo = socket.getaddrinfo


@pytest.fixture()
def fake_dns(monkeypatch):
    """Map host names to answers. A value may be a list (always returned) or a
    list of lists (returned in turn, to simulate DNS rebinding)."""
    table: dict = {}
    calls: list = []

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        key = str(host).lower().rstrip(".")
        if key not in table:
            return _real_getaddrinfo(host, port, family, type, proto, flags)
        calls.append(key)
        answer = table[key]
        if answer and isinstance(answer[0], list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        out = []
        for addr in answer:
            if ":" in addr:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, port or 0, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port or 0)))
        return out

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    table["__calls__"] = calls
    return table


@pytest.fixture()
def connects(monkeypatch):
    """Record every (ip, port) the pinned connection layer actually connects to."""
    seen = []
    real = pinned_connection.create_connection

    def spy(address, *a, **kw):
        seen.append(address)
        return real(address, *a, **kw)

    monkeypatch.setattr(pinned_connection, "create_connection", spy)
    return seen


@pytest.fixture()
def fixture_port(site, monkeypatch):
    port = int(site.rsplit(":", 1)[1])
    # let fake public host names use the fixture's random port
    monkeypatch.setattr(url_safety, "ALLOWED_PORTS", url_safety.ALLOWED_PORTS | {port})
    return port


def _client():
    return SafeHttpClient(rate_limiter=RateLimiter(0))


# ---------------------------------------------------------------- classification
@pytest.mark.parametrize("addr,v4", [
    ("64:ff9b::d818:3912", "216.24.57.18"),
    ("64:ff9b::d818:3910", "216.24.57.16"),
    ("64:ff9b::808:808", "8.8.8.8"),
    ("64:ff9b::7f00:1", "127.0.0.1"),
    ("::ffff:10.0.0.1", "10.0.0.1"),
    ("2002:0a00:0001::1", "10.0.0.1"),
])
def test_embedded_ipv4_extraction(addr, v4):
    assert str(embedded_ipv4(ipaddress.IPv6Address(addr))) == v4


def test_python_marks_nat64_reserved_which_caused_the_bug():
    # Root cause: 64:ff9b::/96 sits inside ::/8, so ipaddress reports is_reserved.
    assert ipaddress.ip_address("64:ff9b::d818:3912").is_reserved


@pytest.mark.parametrize("addr", RENDER_ANSWER + [
    "64:ff9b::808:808", "64:ff9b::1.1.1.1", "64:FF9B::D818:3912", "2606:4700:4700::1111",
])
def test_nat64_with_public_ipv4_is_allowed(addr):
    assert is_public_ip(addr)


@pytest.mark.parametrize("addr", [
    "64:ff9b::7f00:1",        # 127.0.0.1 loopback
    "64:ff9b::a00:1",         # 10.0.0.1
    "64:ff9b::ac10:1",        # 172.16.0.1
    "64:ff9b::c0a8:101",      # 192.168.1.1
    "64:ff9b::a9fe:a9fe",     # 169.254.169.254 cloud metadata
    "64:ff9b::6440:1",        # 100.64.0.1 CGNAT
    "64:ff9b::",              # 0.0.0.0
    "64:ff9b::e000:1",        # 224.0.0.1 multicast
    "64:ff9b::ffff:ffff",     # 255.255.255.255 broadcast
    "64:ff9b::f000:1",        # 240.0.0.1 reserved
    "64:ff9b::c000:201",      # 192.0.2.1 documentation
    "64:ff9b:1::d818:3912",   # RFC 8215 local-use NAT64 prefix, never global
    "64:ff9b::1:d818:3912",   # outside the /96 – not a valid well-known NAT64 address
    "::ffff:169.254.169.254", "::ffff:127.0.0.1", "::1", "::", "fe80::1", "fe80::1%eth0",
    "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    "127.0.0.1", "10.1.2.3", "172.31.255.255", "192.168.0.1", "169.254.169.254", "100.100.100.200",
    "0.0.0.0", "not-an-ip", "",
])
def test_private_reserved_and_metadata_addresses_blocked(addr):
    assert not is_public_ip(addr)


# ---------------------------------------------------------------- validate_url
def test_reported_render_host_is_accepted_on_nat64_network(fake_dns):
    fake_dns[RENDER_HOST] = RENDER_ANSWER
    safe = validate_url(f"https://{RENDER_HOST}/")
    assert set(safe.addresses) == set(RENDER_ANSWER)
    assert prepare_url(f"{RENDER_HOST}/") == f"https://{RENDER_HOST}/"


def test_nat64_only_answer_is_accepted(fake_dns):
    fake_dns["v6only.example.com"] = ["64:ff9b::d818:3912"]
    assert validate_url("https://v6only.example.com/").addresses == ("64:ff9b::d818:3912",)


@pytest.mark.parametrize("answer", [
    ["64:ff9b::a9fe:a9fe"],                       # NAT64-wrapped metadata IP
    ["64:ff9b::7f00:1"],                          # NAT64-wrapped loopback
    ["216.24.57.16", "64:ff9b::a00:1"],           # one bad NAT64 answer poisons the set
    ["216.24.57.16", "127.0.0.1"],
    ["64:ff9b::d818:3912", "fd00::5"],
    ["64:ff9b:1::d818:3912"],
])
def test_any_non_public_answer_blocks_the_host(fake_dns, answer):
    fake_dns["mixed.example.com"] = answer
    with pytest.raises(UnsafeURLError, match="private or internal"):
        validate_url("https://mixed.example.com/")


@pytest.mark.parametrize("url", [
    "http://[64:ff9b::7f00:1]/", "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
    "http://[64:ff9b::a00:1]/", "http://[64:ff9b:1::d818:3912]/", "http://[::ffff:a9fe:a9fe]/",
])
def test_literal_nat64_private_urls_blocked(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolve=False)


def test_literal_nat64_public_url_allowed():
    assert validate_url("https://[64:ff9b::d818:3912]/", resolve=False).host == "64:ff9b::d818:3912"


def test_api_rejects_nat64_internal_host(client, fake_dns):
    fake_dns["nat64-internal.example.com"] = ["64:ff9b::a00:7"]
    r = client.post("/api/scan", json={"url": "https://nat64-internal.example.com/"})
    assert r.status_code == 400 and "private or internal" in r.get_json()["error"]


# ---------------------------------------------------------------- pinning / rebinding
def test_dns_rebinding_is_blocked_at_connect_time(fake_dns, connects, fixture_port):
    host = "rebind.example.com"
    # 1st lookup (validation) -> public, 2nd lookup (connection) -> loopback
    fake_dns[host] = [["93.184.216.34"], ["127.0.0.1"]]
    url = f"http://{host}:{fixture_port}/"
    assert prepare_url(url)  # validation saw a public address
    before = len(fixture_site.REQUEST_LOG)

    res = _client().fetch(url)
    assert res.error_kind == "blocked", res.error
    assert connects == []                             # never even opened a socket
    assert len(fixture_site.REQUEST_LOG) == before    # local service never contacted


def test_connection_uses_the_validated_ip_and_keeps_host_header(fake_dns, connects, fixture_port, monkeypatch):
    host = "pinned.example.com"
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", f"127.0.0.1,{host}")
    fake_dns[host] = ["127.0.0.1"]
    res = _client().fetch(f"http://{host}:{fixture_port}/about")
    assert res.status_code == 200 and res.error is None
    assert connects == [("127.0.0.1", fixture_port)]  # socket went to the resolved, validated IP
    assert fixture_site.REQUEST_LOG[-1] == ("GET", "/about", f"{host}:{fixture_port}")
    assert fake_dns["__calls__"].count(host) == 1     # resolved exactly once for the connection


def test_peer_address_is_verified_after_connect(fake_dns, monkeypatch, fixture_port):
    """Even if the socket somehow lands on a private address, it is closed before any request."""
    host = "peer.example.com"
    fake_dns[host] = ["8.8.8.8"]
    real = pinned_connection.create_connection
    monkeypatch.setattr(pinned_connection, "create_connection",
                        lambda address, *a, **kw: real(("127.0.0.1", fixture_port), *a, **kw))
    before = len(fixture_site.REQUEST_LOG)
    res = _client().fetch(f"http://{host}:{fixture_port}/")
    assert res.error_kind == "blocked"
    assert "closed" in res.error
    assert len(fixture_site.REQUEST_LOG) == before


def test_every_answer_is_checked_before_connecting(fake_dns, connects, fixture_port):
    fake_dns["multi.example.com"] = ["8.8.8.8", "64:ff9b::7f00:1"]
    res = _client().fetch(f"http://multi.example.com:{fixture_port}/")
    assert res.error_kind == "blocked"
    assert connects == []


def test_redirect_to_hostname_that_resolves_private_is_blocked(site, fake_dns, connects, fixture_port):
    fake_dns["internal.example.com"] = ["10.0.0.7"]
    res = _client().fetch(f"{site}/redirect?to=http://internal.example.com:{fixture_port}/admin")
    assert res.error_kind == "blocked"
    assert "Redirect" in res.error
    assert all(addr[0] != "10.0.0.7" for addr in connects)


def test_redirect_to_nat64_metadata_literal_is_blocked(site, connects):
    res = _client().fetch(f"{site}/redirect?to=http://[64:ff9b::a9fe:a9fe]/latest/meta-data/")
    assert res.error_kind == "blocked"
    assert all("64:ff9b" not in addr[0] for addr in connects)


def test_link_checker_head_requests_are_pinned_too(fake_dns, connects, fixture_port):
    fake_dns["rebind2.example.com"] = ["169.254.169.254"]
    res = _client().check(f"http://rebind2.example.com:{fixture_port}/img/ok.png")
    assert res.error_kind == "blocked" and connects == []


def test_environment_proxies_are_ignored(site, monkeypatch):
    # A proxy would resolve DNS on our behalf and defeat pinning, so it must not be used.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")
    res = _client().fetch(site + "/about")
    assert res.status_code == 200


def test_resolution_failure_is_reported_as_dns_error(fake_dns, fixture_port):
    res = _client().fetch(f"http://does-not-exist.invalid:{fixture_port}/")
    assert res.error_kind == "dns"
    assert "DNS resolution failed" in res.error


@pytest.mark.parametrize("host", ["10.0.0.1", "localhost", "64:ff9b::a9fe:a9fe", "127.0.0.2"])
def test_resolve_public_addresses_raises_for_private(host):
    # (127.0.0.1 itself is allowlisted for the fixture site in this test-suite)
    with pytest.raises(BlockedDestinationError):
        resolve_public_addresses(host, 80)


# ---------------------------------------------------------------- TLS with pinning
@pytest.fixture(scope="module")
def tls_site(tmp_path_factory):
    """Local HTTPS server with a certificate for secure.example.com, signed by a throwaway CA."""
    import datetime
    import ssl
    import threading
    from http.server import ThreadingHTTPServer

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError as exc:  # e.g. no wheel yet for a pre-release Python
        pytest.skip(f"'cryptography' is not usable on this Python version: {exc}")

    d = tmp_path_factory.mktemp("tls")
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WebCheck Test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "secure.example.com")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("secure.example.com")]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    server = ThreadingHTTPServer(("127.0.0.1", 0), fixture_site.Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "cert.pem", d / "key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], str(d / "ca.pem")
    server.shutdown()


def _tls_client(ca):
    c = SafeHttpClient(rate_limiter=RateLimiter(0), use_system_trust=False)
    c._session().verify = ca
    return c


def test_https_pinned_connection_verifies_certificate_for_hostname(tls_site, fake_dns, connects, monkeypatch):
    port, ca = tls_site
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1,secure.example.com,wrong.example.com")
    monkeypatch.setattr(url_safety, "ALLOWED_PORTS", url_safety.ALLOWED_PORTS | {port})
    fake_dns["secure.example.com"] = ["127.0.0.1"]
    res = _tls_client(ca).fetch(f"https://secure.example.com:{port}/about")
    assert res.status_code == 200, res.error
    assert connects == [("127.0.0.1", port)]   # pinned to the IP, while TLS validated the host name

    # Same IP, but a name the certificate does not cover -> must fail verification.
    fake_dns["wrong.example.com"] = ["127.0.0.1"]
    res = _tls_client(ca).fetch(f"https://wrong.example.com:{port}/about")
    assert res.error_kind == "ssl"


def test_system_trust_store_still_rejects_untrusted_certificates(tls_site, fake_dns, monkeypatch):
    """The OS trust store (truststore) is used by default and must still verify:
    a certificate from an unknown CA is rejected."""
    from scanner.pinned_connection import system_trust_context
    port, _ca = tls_site
    monkeypatch.setenv("WEBCHECK_DEV_ALLOW_HOSTS", "127.0.0.1,secure.example.com")
    monkeypatch.setattr(url_safety, "ALLOWED_PORTS", url_safety.ALLOWED_PORTS | {port})
    fake_dns["secure.example.com"] = ["127.0.0.1"]
    res = _client().fetch(f"https://secure.example.com:{port}/about")   # default client: system trust
    assert res.error_kind == "ssl"
    ctx = system_trust_context()
    if ctx is not None:                                                  # truststore installed
        import truststore
        assert isinstance(ctx, truststore.SSLContext)


def test_adapter_injects_system_trust_only_for_default_verification():
    import requests
    from scanner.pinned_connection import PinnedHTTPAdapter, system_trust_context
    if system_trust_context() is None:
        pytest.skip("truststore not installed")
    a = PinnedHTTPAdapter()
    req = requests.Request("GET", "https://example.com/").prepare()
    _, kw = a.build_connection_pool_key_attributes(req, True)
    assert kw.get("ssl_context") is system_trust_context()
    _, kw = a.build_connection_pool_key_attributes(req, "/some/ca.pem")
    assert "ssl_context" not in kw
    _, kw = PinnedHTTPAdapter(use_system_trust=False).build_connection_pool_key_attributes(req, True)
    assert "ssl_context" not in kw
