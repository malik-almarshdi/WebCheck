"""Registrable domains from the Public Suffix List (review RV-02).

The list (https://publicsuffix.org, Mozilla Public License 2.0) is vendored at ``webcheck/data/public_suffix_list.dat``
and pinned by SHA-256 below: a changed file is refused rather than silently used. Both the ICANN and the private
sections are used, so shared hosting (``*.github.io``, ``*.s3.amazonaws.com``) counts as a public suffix too.

To update: copy ``public_suffix_list.dat`` and ``tests/test_psl.txt`` unchanged (kept here as ``tests/data_test_psl.txt``) from one upstream commit
(``https://raw.githubusercontent.com/publicsuffix/list/<commit>/...``), update ``LIST_SHA256`` and ``LIST_VERSION``,
and run ``tests/test_public_suffix.py`` (which replays the official test vectors).

Matching follows the list's published algorithm: normal rules, ``*`` wildcards and ``!`` exceptions; the
prevailing rule is an exception if one matches, otherwise the matching rule with the most labels, otherwise ``*``.
"""
from __future__ import annotations

import hashlib
import os
from functools import lru_cache

LIST_PATH = os.path.join(os.path.dirname(__file__), "data", "public_suffix_list.dat")
LIST_SHA256 = "7ecd6f01abce58910eafb7c4c6995ef2110c2bb1c492e25744cc0c9f4546d041"
LIST_VERSION = "upstream commit fb7b2f6c14cfb03225337305b59adbc9a0fadc1e (published 2026-12-23)"


class PublicSuffixListError(RuntimeError):
    pass


def _to_ascii(rule: str) -> str | None:
    try:
        return ".".join(lbl if lbl in ("*",) or lbl.isascii() else lbl.encode("idna").decode("ascii")
                        for lbl in rule.split("."))
    except UnicodeError:
        return None


@lru_cache(maxsize=1)
def _rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """(normal rules, wildcard bases, exceptions), all lower-case ASCII (IDN rules also in A-label form)."""
    try:
        with open(LIST_PATH, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise PublicSuffixListError(f"The public suffix list is missing ({LIST_PATH}).") from exc
    digest = hashlib.sha256(data).hexdigest()
    if digest != LIST_SHA256:
        raise PublicSuffixListError(f"The public suffix list does not match its pinned SHA-256 ({digest}).")
    normal: set[str] = set()
    wild: set[str] = set()
    exc_: set[str] = set()
    for line in data.decode("utf-8").splitlines():
        rule = line.split()[0].lower() if line.strip() else ""
        if not rule or rule.startswith("//"):
            continue
        forms = {rule}
        ascii_form = _to_ascii(rule.lstrip("!"))
        if ascii_form:
            forms.add(("!" if rule.startswith("!") else "") + ascii_form)
        for r in forms:
            if r.startswith("!"):
                exc_.add(r[1:])
            elif r.startswith("*."):
                wild.add(r[2:])
            else:
                normal.add(r)
    if len(normal) < 5000 or not exc_ or not wild:
        raise PublicSuffixListError("The public suffix list looks truncated.")
    return frozenset(normal), frozenset(wild), frozenset(exc_)


@lru_cache(maxsize=1)
def _parents() -> frozenset[str]:
    """Every name with a public suffix strictly below it (``kawasaki.jp`` for ``*.kawasaki.jp``, ``fastly.net``
    for ``global.ssl.fastly.net``): a wildcard over such a name would also cover other owners' domains."""
    normal, wild, exceptions = _rules()
    out: set[str] = set(wild)
    for rule in normal | wild | exceptions:
        labels = rule.split(".")
        out.update(".".join(labels[i:]) for i in range(1, len(labels)))
    return frozenset(out)


def has_suffix_below(host: str) -> bool:
    """True if some public suffix lies strictly below ``host`` (review IR-01)."""
    return host.lower().rstrip(".") in _parents()


def public_suffix(host: str) -> str:
    """The public suffix of a host name (``www.example.co.uk`` -> ``co.uk``)."""
    labels = [x for x in host.lower().rstrip(".").split(".") if x]
    if not labels:
        return ""
    normal, wild, exceptions = _rules()
    best = 1                                    # the implicit "*" rule
    for n in range(len(labels), 0, -1):
        cand = ".".join(labels[-n:])
        if cand in exceptions:
            return ".".join(labels[-(n - 1):]) if n > 1 else ""
        if n > best and (cand in normal or (n > 1 and ".".join(labels[-(n - 1):]) in wild)):
            best = n
    return ".".join(labels[-best:])


def is_public_suffix(host: str) -> bool:
    h = host.lower().rstrip(".")
    return bool(h) and public_suffix(h) == h


def registrable_domain(host: str) -> str:
    """The suffix plus one label (``a.b.example.co.uk`` -> ``example.co.uk``). A host that is itself a public
    suffix is returned unchanged: nothing below it belongs to one owner."""
    labels = [x for x in host.lower().rstrip(".").split(".") if x]
    suffix = public_suffix(host)
    n = len(suffix.split(".")) if suffix else 0
    if len(labels) <= n:
        return ".".join(labels)
    return ".".join(labels[-(n + 1):])
