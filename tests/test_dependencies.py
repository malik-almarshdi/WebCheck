"""Guard tests for the library internals WebCheck's DNS pinning relies on (audit W10).

scanner/pinned_connection.py extends urllib3 2.x connection classes and a
requests adapter hook. If an upgrade removes them, these tests fail with a clear
message instead of the pinning silently breaking.
"""
import inspect

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection


def test_urllib3_major_version_is_2():
    assert urllib3.__version__.split(".")[0] == "2", (
        f"urllib3 {urllib3.__version__}: pinned_connection.py is written for urllib3 2.x")


def test_urllib3_connection_hook_exists():
    for cls in (HTTPConnection, HTTPSConnection):
        assert callable(getattr(cls, "_new_conn", None)), f"{cls.__name__}._new_conn is gone"
    params = inspect.signature(urllib3.util.connection.create_connection).parameters
    assert {"address", "timeout", "source_address", "socket_options"} <= set(params)


def test_requests_adapter_hooks_exist():
    assert tuple(int(x) for x in requests.__version__.split(".")[:2]) >= (2, 32)
    assert callable(getattr(HTTPAdapter, "build_connection_pool_key_attributes", None))
    assert callable(getattr(HTTPAdapter, "cert_verify", None))
