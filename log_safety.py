"""Sanitising URLs and free text before they are written to logs.

Logs are kept longer and read by more people than the data they describe, so
WebCheck never writes values that may grant access:

* credentials in URLs (``https://user:pass@host``)
* query strings and fragments (``?token=…``, ``#access_token=…``)
* path segments that carry secrets: password-reset and invitation links,
  API keys, JWTs, UUIDs, long hex or random-looking identifiers, e-mail
  addresses, ``;jsessionid=…`` parameters, and any segment that follows a
  keyword such as ``token``, ``reset`` or ``invite``
* ``Authorization``-style values (``Bearer …``) and ``password=…`` pairs in
  messages and exception text

Redacted parts are replaced by ``[redacted]`` so the shape of the URL stays
readable (``https://shop.example/reset/[redacted]?[redacted]``). The functions
are pure and idempotent; ``logging_config`` applies ``scrub_text`` to every
message, string field and traceback as a last line of defence.
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

REDACTED = "[redacted]"

# A segment that follows one of these is treated as a secret (e.g. /reset/<token>).
SENSITIVE_KEYWORDS = frozenset({
    "token", "tokens", "access-token", "access_token", "auth", "oauth", "authorize", "callback",
    "reset", "reset-password", "password-reset", "password", "passwd", "pwd",
    "secret", "secrets", "key", "keys", "apikey", "api-key", "api_key",
    "session", "sessions", "sid", "signature", "sig", "otp", "code",
    "invite", "invites", "invitation", "invitations", "confirm", "confirmation",
    "verify", "verification", "activate", "activation", "magic", "magic-link", "unsubscribe",
    "credential", "credentials", "private", "share", "shared",
})

_UUID = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*)?$")
_DOTTED_TOKEN = re.compile(r"^[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(\.[A-Za-z0-9_-]{8,})?$")
_TOKEN_CHARS = re.compile(r"^[A-Za-z0-9_~+=.-]+$")


def looks_secret(segment: str) -> bool:
    """Heuristic: does this single path segment look like a credential or private identifier?"""
    s = unquote(segment)
    if not s or s == REDACTED:
        return False
    if len(s) > 64:
        return True
    if any(c in s for c in "@=:;"):                   # e-mail, key=value, matrix params
        return True
    if _UUID.match(s) or _HEX.match(s) or _JWT.match(s) or _DOTTED_TOKEN.match(s):
        return True
    if not _TOKEN_CHARS.match(s):
        return False
    digits = sum(c.isdigit() for c in s)
    has_upper = any(c.isupper() for c in s)
    has_lower = any(c.islower() for c in s)
    if len(s) >= 16 and digits and has_upper and has_lower:          # mixed-case random token
        return True
    if len(s) >= 20 and digits / len(s) >= 0.25 and (has_upper or has_lower):  # lower/upper + many digits
        return True
    return False


def redact_path(path: str) -> str:
    """Return ``path`` with secret-looking segments replaced. Query strings are dropped."""
    if not path:
        return path
    path = path.split("#", 1)[0]
    had_query = "?" in path
    path = path.split("?", 1)[0]
    out: list[str] = []
    after_keyword = False
    for seg in path.split("/"):
        if seg == "":
            out.append(seg)
            continue
        if after_keyword or looks_secret(seg):
            out.append(REDACTED)
        else:
            out.append(seg)
        after_keyword = unquote(seg).lower() in SENSITIVE_KEYWORDS
    result = "/".join(out)
    return result + ("?" + REDACTED if had_query else "")


def redact_url(url: str) -> str:
    """Return ``url`` without credentials, query string, fragment or secret path segments."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:                      # unparsable: keep nothing that could be sensitive
        return REDACTED
    if not parts.scheme or not host:
        return redact_path(url)
    if ":" in host:                         # IPv6 literal
        host = f"[{host}]"
    netloc = host + (f":{port}" if port else "")
    path = redact_path(parts.path or "")
    query = "?" + REDACTED if parts.query else ""
    return f"{parts.scheme}://{netloc}{path}{query}"


# ---- free text (messages, exception text, third-party log lines) -----------------------
_URL_IN_TEXT = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s'\"<>(){}|\\^`]+")   # [] kept: IPv6, [redacted]
_URL_LABEL_PATH = re.compile(r"(?i)(\burl[:=]\s*)(/[^\s'\"<>()]*)")        # urllib3: "with url: /p?q"
_PATH_WITH_QUERY = re.compile(r"(?<![\w/:\]])(/[^\s'\"<>?]*)\?[^\s'\"<>]*")    # werkzeug: "GET /p?q HTTP/1.1"
_REQUEST_LINE = re.compile(r"\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)(\s+)(/[^\s'\"]*)(\s+HTTP/)")
_AUTH_SCHEME = re.compile(r"(?i)\b(bearer|basic|token|digest)(\s+)[A-Za-z0-9._~+/=-]{6,}")
_SECRET_PAIR = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|token|access_token|refresh_token|id_token|api[_-]?key|apikey|secret|"
    r"client_secret|session|sessionid|session_id|jsessionid|phpsessid|sid|auth|authorization|signature|sig|"
    r"cookie|set-cookie|x-api-key|otp)([\"']?\s*[=:]\s*)(?!\[redacted\])(\"[^\"]*\"|'[^']*'|[^\s&'\",;]+)")


# Phase 4: values a running scan opened from the credential vault. Every log line is checked against them
# (scrub_text), in plain and common encoded forms, for as long as the run holds them.
_REGISTERED: dict[str, int] = {}
_REGISTERED_LOCK = __import__("threading").Lock()
MIN_REGISTERED = 4


def _encodings(value: str) -> set[str]:
    import base64
    from urllib.parse import quote, quote_plus
    raw = value.encode()
    forms = {value, quote(value, safe=""), quote_plus(value), base64.b64encode(raw).decode(),
             base64.urlsafe_b64encode(raw).decode().rstrip("=")}
    return {f for f in forms if len(f) >= MIN_REGISTERED}


def register_secret(value: str) -> None:
    if isinstance(value, str) and len(value) >= MIN_REGISTERED:
        with _REGISTERED_LOCK:
            for form in _encodings(str.__str__(value)):
                _REGISTERED[form] = _REGISTERED.get(form, 0) + 1


def forget_secret(value: str) -> None:
    if isinstance(value, str) and len(value) >= MIN_REGISTERED:
        with _REGISTERED_LOCK:
            for form in _encodings(str.__str__(value)):
                n = _REGISTERED.get(form, 0) - 1
                if n > 0:
                    _REGISTERED[form] = n
                else:
                    _REGISTERED.pop(form, None)


def _redact_registered(text: str) -> str:
    with _REGISTERED_LOCK:
        forms = sorted(_REGISTERED, key=len, reverse=True)
    for form in forms:
        if form in text:
            text = text.replace(form, REDACTED)
    return text


def scrub_text(text: str) -> str:
    """Redact registered secrets, URLs, query strings, auth values and secret pairs inside free text."""
    if not text or not isinstance(text, str):
        return text
    text = _redact_registered(text)
    text = _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)), text)
    text = _URL_LABEL_PATH.sub(lambda m: m.group(1) + redact_path(m.group(2)), text)
    text = _REQUEST_LINE.sub(lambda m: m.group(1) + m.group(2) + redact_path(m.group(3)) + m.group(4), text)
    text = _PATH_WITH_QUERY.sub(lambda m: redact_path(m.group(1)) + "?" + REDACTED, text)
    text = _AUTH_SCHEME.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    text = _SECRET_PAIR.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    return text
