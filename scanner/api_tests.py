"""API testing from an OpenAPI 3 (or Swagger 2) JSON document (Phase 6).

Non-destructive by default: only GET, HEAD and OPTIONS operations are called. POST/PUT/PATCH/DELETE run only
when the website's test profile has ``allow_unsafe_api`` (set by a project admin, audited) and even then
only with bodies built from the specification's own examples or schemas.

Every request goes through the SSRF-safe client (validated, pinned, redirects re-checked), and the API's
server must be the website's own host: a specification cannot point the scan somewhere else.

Checks:
* ``api_spec``: the document loads, parses and has operations.
* ``api_contract``: each status code is one the specification declares; JSON bodies match the declared schema
  (types, required properties, enums, arrays, ``$ref``/``allOf``).
* ``api_auth``: operations that declare security are called without credentials; success is a finding.
* ``api_errors``: an unknown path and malformed parameters must give 4xx, never 5xx or stack traces.
* ``api_performance``: response times (slow responses are findings).
"""
from __future__ import annotations

import json
import secrets
import time
from urllib.parse import quote, urljoin, urlsplit

from .findings import HIGH, INFO, LOW, MEDIUM, CheckResult, Finding, status_from_findings
from .security_extra import STACK_TRACE

SAFE = ("get", "head", "options")
UNSAFE = ("post", "put", "patch", "delete")
MAX_OPERATIONS = 60
SLOW_MS, VERY_SLOW_MS = 1500, 4000


class SpecError(ValueError):
    pass


def load_spec(client, spec_url: str) -> dict:
    res = client.fetch(spec_url)
    if res.error:
        raise SpecError(f"The API specification could not be fetched: {res.error}")
    if res.status_code != 200:
        raise SpecError(f"The API specification URL answered {res.status_code}.")
    try:
        doc = json.loads(res.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SpecError("The API specification is not valid JSON (YAML is not supported yet).") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise SpecError("The document has no 'paths' object, so it is not an OpenAPI specification.")
    if not (str(doc.get("openapi", "")).startswith("3") or str(doc.get("swagger", "")) == "2.0"):
        raise SpecError("Only OpenAPI 3.x and Swagger 2.0 documents are supported.")
    return doc


def base_url(doc: dict, spec_url: str) -> str:
    if str(doc.get("swagger", "")) == "2.0":
        p = urlsplit(spec_url)
        scheme = (doc.get("schemes") or [p.scheme])[0]
        return f"{scheme}://{doc.get('host') or p.netloc}{doc.get('basePath', '')}".rstrip("/")
    servers = doc.get("servers") or [{"url": "/"}]
    url = servers[0].get("url", "/") if isinstance(servers[0], dict) else "/"
    for name, var in ((servers[0].get("variables") or {}).items() if isinstance(servers[0], dict) else []):
        url = url.replace("{" + name + "}", str((var or {}).get("default", "")))
    return urljoin(spec_url, url).rstrip("/")


class Resolver:
    def __init__(self, doc: dict):
        self.doc = doc

    def __call__(self, schema, depth: int = 0):
        while isinstance(schema, dict) and "$ref" in schema and depth < 20:
            ref = schema["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#/"):
                return {}
            node = self.doc
            for part in ref[2:].split("/"):
                node = node.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(node, dict) else {}
            schema, depth = node, depth + 1
        return schema if isinstance(schema, dict) else {}


TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}


def validate(value, schema: dict, resolve, path: str = "$", errors: list | None = None, depth: int = 0) -> list[str]:
    """A small JSON Schema subset, enough to catch contract drift. Returns readable error strings."""
    errors = [] if errors is None else errors
    schema = resolve(schema)
    if depth > 30 or len(errors) >= 20 or not schema:
        return errors
    for sub in schema.get("allOf", []) or []:
        validate(value, sub, resolve, path, errors, depth + 1)
    for key in ("oneOf", "anyOf"):
        options = schema.get(key)
        if options and not any(not validate(value, o, resolve, path, [], depth + 1) for o in options):
            errors.append(f"{path}: matches none of the {key} alternatives")
    if value is None and (schema.get("nullable") or schema.get("type") == "null"):
        return errors
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), None) if value is not None else None
    if t in TYPES:
        ok = isinstance(value, TYPES[t]) and not (t in ("integer", "number") and isinstance(value, bool))
        if t == "integer" and isinstance(value, float) and value.is_integer():
            ok = True
        if not ok:
            errors.append(f"{path}: expected {t}, got {type(value).__name__}")
            return errors
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum'][:10]}")
    if isinstance(value, dict):
        for req in schema.get("required", []) or []:
            if req not in value:
                errors.append(f"{path}: missing required property '{req}'")
        for name, sub in (schema.get("properties") or {}).items():
            if name in value:
                validate(value[name], sub, resolve, f"{path}.{name}", errors, depth + 1)
    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        for i, item in enumerate(value[:50]):
            validate(item, schema["items"], resolve, f"{path}[{i}]", errors, depth + 1)
    return errors


def example_for(schema: dict, resolve, depth: int = 0):
    schema = resolve(schema)
    if depth > 8:
        return None
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    t = schema.get("type")
    if t == "object" or "properties" in schema:
        return {k: example_for(v, resolve, depth + 1) for k, v in (schema.get("properties") or {}).items()
                if k in (schema.get("required") or []) or depth == 0}
    return {"array": [], "integer": 1, "number": 1, "boolean": True}.get(t, "webcheck-test")


def _param_value(p: dict, resolve):
    p = resolve(p)
    for key in ("example",):
        if key in p:
            return p[key]
    return example_for(p.get("schema") or {"type": p.get("type", "string")}, resolve)


MAX_PATHS = 500                      # paths read from a specification; the rest are listed as not read (FR-09)
MAX_UNREAD_LISTED = 3500             # unread operations listed one by one (500 paths × 7 methods); the rest only
                                     # counted, so a huge specification cannot make the API log too big to keep (N-1)


def operations(doc: dict):
    resolve = Resolver(doc)
    for path, item in list(doc["paths"].items())[:MAX_PATHS]:
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method in (*SAFE, *UNSAFE):
            op = item.get(method)
            if isinstance(op, dict):
                params = [resolve(p) for p in (shared + (op.get("parameters") or []))]
                yield path, method, op, params


def build_request(base: str, path: str, params: list[dict], resolve, override: dict | None = None
                  ) -> tuple[str, dict]:
    url_path, query, headers = path, [], {}
    override = override or {}
    for p in params:
        value = override.get(p.get("name"), _param_value(p, resolve))
        where = p.get("in")
        if where == "path":
            url_path = url_path.replace("{" + p.get("name", "") + "}", quote(str(value), safe=""))
        elif where == "query" and (p.get("required") or p.get("name") in override):
            query.append(f"{quote(p['name'])}={quote(str(value))}")
        elif where == "header" and p.get("required") and str(p.get("name", "")).lower() not in FORBIDDEN_HEADERS \
                and not str(p.get("name", "")).lower().startswith("x-forwarded-") \
                and str(p.get("name", "")).isascii() and str(p.get("name", "")).replace("-", "").isalnum():
            headers[p["name"]] = str(value)
    url = base + url_path + (("?" + "&".join(query)) if query else "")
    return url, headers


def _declared(op: dict, status: int):
    responses = op.get("responses") or {}
    for key in (str(status), f"{str(status)[0]}XX", f"{str(status)[0]}xx", "default"):
        if key in responses:
            return responses[key]
    return None


def _json_schema(response: dict, resolve):
    response = resolve(response)
    content = response.get("content") or {}
    for ctype, media in content.items():
        if "json" in ctype and isinstance(media, dict):
            return resolve(media.get("schema") or {})
    return resolve(response.get("schema") or {}) or None


def origin_of(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    scheme = (p.scheme or "").lower()
    try:
        port = p.port or {"http": 80, "https": 443}.get(scheme, 0)
    except ValueError:
        port = -1
    return scheme, (p.hostname or "").lower().rstrip("."), port       # review SR-07: no trailing dot


FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te",
                     "trailer", "proxy-authorization", "proxy-connection", "authorization", "cookie", "expect",
                     # routing hints that can steer a reverse proxy to another backend (review R2-03)
                     "forwarded", "x-original-url", "x-rewrite-url", "x-host", "x-real-ip", "x-http-method-override",
                     "x-http-method", "x-method-override"}


def safe_path(path) -> bool:
    """An OpenAPI path key that can only extend the server URL's path (review P5R-03)."""
    return isinstance(path, str) and path.startswith("/") and not any(x in path for x in ("@", "\\", "//", "#", "?")) \
        and all(c.isprintable() and not c.isspace() for c in path)


def _shape(v, depth=0):
    """A JSON value's structure, ignoring values that change between requests (ids, times): keys and types."""
    if depth > 6:
        return "…"
    if isinstance(v, dict):
        return {k: _shape(x, depth + 1) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return ["non-empty", _shape(v[0], depth + 1)] if v else ["empty"]
    return type(v).__name__


def _same_data(anon: bytes | None, authed: bytes | None) -> bool:
    """Review SR-07: the anonymous answer exposes the protected data if it has the same non-empty content, or (for
    JSON) the same structure with the same non-empty collections; a timestamp or request id must not hide it."""
    a, b = (anon or b"").strip(), (authed or b"").strip()
    if not b.strip(b"[]{} \n"):
        return False
    if a == b:
        return True
    try:
        ja, jb = json.loads(a), json.loads(b)
    except ValueError:
        return False

    def has_data(v):
        return bool(v) if isinstance(v, list) else any(has_data(x) for x in v.values()) if isinstance(v, dict) \
            else v not in (None, "", 0, False)
    return _shape(ja) == _shape(jb) and has_data(ja)


OWNER_KEYS = ("user_id", "userid", "owner", "owner_id", "account_id", "customer_id", "member_id", "created_by",
              "guest_id", "guest")


def _owner(value):
    """An owner field of a JSON object (top level or under "data"), if there is one."""
    for obj in (value, value.get("data") if isinstance(value, dict) else None):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower().replace("-", "_") in OWNER_KEYS and isinstance(v, (int, str)):
                    return f"{k}={v}"
    return None


def _json(res):
    try:
        return json.loads((res.body or b"").decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _neighbour_objects(call, base, path, params, resolve, examples, extra, auth_headers, res, label, site,
                       standard_account=False):
    """The same GET for the neighbouring integer ids, with this credential; a neighbour that answers with data is
    retried without credentials (public data is not an IDOR). High when both objects name different owners,
    otherwise a candidate to verify. Read-only: at most two neighbours."""
    out = []
    for p in params:
        schema = resolve(p.get("schema") or {"type": p.get("type")})
        if p.get("in") != "path" or schema.get("type") != "integer":
            continue
        own_url, _ = build_request(base, path, params, resolve, examples)
        try:
            own_id = int(dict(examples or {}).get(p.get("name")) or _param_value(p, resolve))
        except (TypeError, ValueError):
            continue
        own = _json(res)
        for nid in [n for n in (own_id + 1, own_id - 1) if n > 0]:
            url, _ = build_request(base, path, params, resolve, {**(examples or {}), p.get("name"): str(nid)})
            if origin_of(url) != site:
                return out
            r2, _ = call("get", url, {**extra, **auth_headers})
            val = _json(r2) if r2.error is None and r2.status_code == 200 else None
            if val in (None, {}, []) or (isinstance(val, dict) and val.get("data") in ({}, [])):
                continue
            anon, _ = call("get", url, extra)
            if anon.error is None and anon.status_code is not None and anon.status_code < 400:
                continue                                       # public: readable without any credential
            mine, theirs = _owner(own), _owner(val)
            if mine and theirs and mine == theirs:
                continue
            if mine and theirs:
                out.append(Finding("idor", "API returns another user's object (IDOR)", "API",
                                   HIGH if standard_account else MEDIUM, url,
                                   f"{label} with id {nid} answered 200 with an object owned by {theirs}; the "
                                   f"credential's own object ({own_url}) is owned by {mine}.",
                                   "Check object ownership on the server for every request by id.",
                                   evidence=f"own {mine}; id {nid}: {theirs}; anonymous HTTP {anon.status_code}"))
            else:
                out.append(Finding("idor", "Neighbouring API object readable (possible IDOR)", "API", MEDIUM, url,
                                   f"{label} with id {nid} (not the example id) answered 200 with data to this "
                                   f"credential and {anon.status_code} without one. Whether it belongs to someone "
                                   "else could not be told from the answer: verify manually.",
                                   "Check object ownership on the server for every request by id.",
                                   evidence=f"id {nid}: HTTP 200 (JSON); anonymous HTTP {anon.status_code}"))
            return out
        return out
    return out


def run_api_tests(client, spec_url: str, site_origin: str, auth_headers: dict | None = None,
                  allow_unsafe: bool = False, stop=None, anon_client=None,
                  examples: dict | None = None, standard_account: bool = False) -> tuple[list[CheckResult], dict]:
    """Returns the checks and an exchange log (for evidence; header values of auth are never recorded).

    ``site_origin`` is the authorised website's origin (scheme, host and port): every request's final URL must
    have exactly that origin. ``anon_client`` (default: a fresh client) makes the "without credentials" calls,
    so no cookie from an authenticated answer is sent back (review P5R-05)."""
    if anon_client is None:
        from .http_client import SafeHttpClient
        anon_client = SafeHttpClient()
    site = origin_of(site_origin)
    log: dict = {"spec_url": spec_url, "requests": [], "operations": []}
    spec_check = CheckResult("api_spec", "API specification", "API", "passed", "", [])
    try:
        doc = load_spec(client, spec_url)
    except SpecError as exc:
        spec_check.findings.append(Finding("api_spec", "API specification unusable", "API", MEDIUM, spec_url, str(exc),
                                           "Publish a valid OpenAPI 3 JSON document at the configured URL."))
        spec_check.status, spec_check.summary = "failed", "Not loaded"
        return [spec_check], log
    base = base_url(doc, spec_url)
    if origin_of(base) != site or "@" in urlsplit(base).netloc:
        spec_check.findings.append(Finding(
            "api_spec", "API server is not the website's host", "API", INFO, spec_url,
            f"The specification's server ({base[:200]}) is not the registered website's origin (scheme, host and "
            "port), so it was not tested: only the authorised website is ever called.",
            "Register that host as its own website (with authorisation) to test it."))
        spec_check.status, spec_check.summary = "warning", "Server out of scope"
        return [spec_check], log
    resolve = Resolver(doc)
    ops = list(operations(doc))
    # operations under paths beyond the first MAX_PATHS are not read; they are counted and listed as not executed
    # instead of disappearing from the report (independent review FR-09)
    unread = [(path, m) for path, item in list(doc["paths"].items())[MAX_PATHS:] if isinstance(item, dict)
              for m in (*SAFE, *UNSAFE) if isinstance(item.get(m), dict)]
    documented = len(ops) + len(unread)
    spec_check.summary = f"{documented} operation(s) in {doc.get('info', {}).get('title', 'the API')!s:.80}" + \
        (f"; {len(unread)} under paths beyond the first {MAX_PATHS} not read" if unread else "")
    if not ops and not unread:
        spec_check.findings.append(Finding("api_spec", "Specification has no operations", "API", LOW, spec_url,
                                           "No operations were found under 'paths'.", "Document the API's operations."))
    # the status follows the findings (FR-09: a Low "no operations" finding had left the check "passed")
    spec_check.status = status_from_findings(spec_check.findings)
    global_security = doc.get("security") or []
    contract, auth, errors, perf = ([] for _ in range(4))
    timings, called, skipped_unsafe = [], 0, 0
    auth_headers = dict(auth_headers or {})

    cors_probes = 0
    idor_probes = 0
    auth_probes = error_probes = 0

    def op_record(path, method, executed, status=None, reason=None):
        """Every documented operation, executed or not, with the reason when not (final verification pass:
        a report must tell tested endpoints from operations that were never called)."""
        log["operations"].append({"operation": f"{method.upper()} {path}"[:200], "executed": executed,
                                  "status": status, "reason": reason})

    def call(method, url, headers=None, body=None, record=True, forced_anon=False):
        if origin_of(url) != site:                         # never anywhere but the authorised origin (P5R-03)
            raise SpecError(f"refused: {url[:200]} is not on the website's origin")
        started = time.perf_counter()
        hdrs = {"Accept": "application/json", **(headers or {})}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        authed = any(k in hdrs for k in auth_headers) and not forced_anon
        res = (client if authed else anon_client).api_request(
            url, method.upper(), body=json.dumps(body).encode() if body is not None else None,
            extra_headers=hdrs, allow_unsafe=allow_unsafe)
        ms = round((time.perf_counter() - started) * 1000, 1)
        if record and len(log["requests"]) < 300:
            log["requests"].append({"method": method.upper(), "url": url, "status": res.status_code,
                                    "ms": ms, "error": res.error,
                                    "authenticated": authed})
        return res, ms

    for n_op, (path, method, op, params) in enumerate(ops[:MAX_OPERATIONS]):
        if stop is not None and stop.is_set():
            for p2, m2, _o, _q in ops[n_op:MAX_OPERATIONS]:
                op_record(p2, m2, False, reason="the scan was stopped")
            break
        if method in UNSAFE and not allow_unsafe:
            skipped_unsafe += 1
            op_record(path, method, False, reason="data-changing; not authorised for this website")
            continue
        if not safe_path(path):
            contract.append(Finding("api_contract", "Unsafe path in the specification", "API", LOW, spec_url,
                                    f"The path {path[:120]!r} could change the request's host; it was not called.",
                                    "Use paths that start with '/' and contain no '//', '@' or '\\'."))
            op_record(path, method, False, reason="unsafe path in the specification")
            continue
        url, extra = build_request(base, path, params, resolve, examples)
        if origin_of(url) != site:
            op_record(path, method, False, reason="would leave the website's origin")
            continue
        body = None
        if method in UNSAFE:
            rb = resolve(op.get("requestBody") or {})
            schema = _json_schema(rb, resolve) if rb else None
            body = example_for(schema, resolve) if schema else None
        res, ms = call(method, url, {**extra, **auth_headers}, body)
        called += 1
        # examples are given per parameter name; one meant for another operation's "id" can name an object this
        # operation does not have (the blind API's booking id on /rooms/{id}, QA round js3). On a 404 the
        # operation is tried once more with its own documented example.
        used = {p.get("name") for p in params if p.get("in") == "path"} & set(examples or {})
        effective = dict(examples or {})
        if used and method in SAFE and res.error is None and res.status_code == 404:
            effective = {k: v for k, v in (examples or {}).items() if k not in used}
            url2, extra2 = build_request(base, path, params, resolve, effective)
            if origin_of(url2) == site and url2 != url:
                res, ms = call(method, url2, {**extra2, **auth_headers}, body)
                url, extra = url2, extra2
        label = f"{method.upper()} {path}"
        # a request that got no answer was attempted, not tested
        op_record(path, method, res.error is None, res.status_code,
                  f"attempted, no response: {res.error}"[:120] if res.error else None)
        if res.error:
            contract.append(Finding("api_contract", "API request failed", "API", MEDIUM, url,
                                    f"{label} could not be completed: {res.error}", "Check that the API is reachable."))
            continue
        timings.append(ms)
        if ms >= SLOW_MS:
            perf.append(Finding("api_performance", "Slow API response", "API", MEDIUM if ms >= VERY_SLOW_MS else LOW,
                                url, f"{label} took {ms:.0f} ms.", "Profile the endpoint; add caching or indexes.",
                                evidence=f"{ms:.0f} ms"))
        if res.status_code >= 500:
            errors.append(Finding("api_errors", "API server error", "API", HIGH, url,
                                  f"{label} answered {res.status_code} to a request built from its own specification.",
                                  "Fix the server error; valid requests must not fail.",
                                  evidence=f"HTTP {res.status_code}"))
            continue
        declared = _declared(op, res.status_code)
        if declared is None:
            contract.append(Finding("api_contract", "Undocumented status code", "API", LOW, url,
                                    f"{label} answered {res.status_code}, which the specification does not declare.",
                                    "Document every status code the operation can return.",
                                    evidence=f"Declared: {', '.join(map(str, (op.get('responses') or {}).keys()))}"))
        elif method != "head" and res.body:
            schema = _json_schema(declared, resolve)
            if schema:
                try:
                    payload = json.loads(res.body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    contract.append(Finding("api_contract", "Response is not valid JSON", "API", MEDIUM, url,
                                            f"{label} declares a JSON body but returned something else.",
                                            "Return the documented JSON (and Content-Type: application/json).",
                                            evidence=(res.content_type or "no Content-Type")[:80]))
                else:
                    problems = validate(payload, schema, resolve)
                    if problems:
                        contract.append(Finding(
                            "api_contract", "Response does not match its schema", "API", MEDIUM, url,
                            f"{label}: {len(problems)} schema mismatch(es); first: {problems[0]}",
                            "Bring the implementation and the specification back in line.",
                            evidence="; ".join(problems[:5])[:500]))
        secured = op.get("security", global_security)
        optional = isinstance(secured, list) and any(s == {} for s in secured)     # "{}" = anonymous allowed
        if secured and not optional and method in SAFE and res.status_code < 400:
            anon, _ = call(method, url, extra)
            auth_probes += anon.error is None and anon.status_code is not None
            if anon.error is None and anon.status_code is not None and anon.status_code < 400:
                same = _same_data(anon.body, res.body)
                if same:
                    auth.append(Finding(
                        "api_auth", "Protected operation answers without credentials", "API", HIGH, url,
                        f"{label} declares a security requirement but answered {anon.status_code} with the same "
                        "data to a request without any credentials.",
                        "Enforce authentication on every operation that declares it.",
                        evidence=f"Without credentials: HTTP {anon.status_code}, identical body"))
                else:
                    auth.append(Finding(
                        "api_auth", "Protected operation also answers without credentials", "API", MEDIUM, url,
                        f"{label} declares a security requirement but answered {anon.status_code} to a request "
                        "without credentials (with different data). Either the operation is meant to be public "
                        "(then document it) or authentication is missing.",
                        "Enforce authentication, or declare anonymous access in the specification (security: [{}]).",
                        evidence=f"Without credentials: HTTP {anon.status_code}, different body"))
        # a deliberately wrong credential must be refused as well (a check that only looks at the header's form
        # accepts it: blind benchmark, round 4)
        if secured and not optional and method in SAFE and res.status_code < 400 and auth_headers and not any(
                fi.url == url for fi in auth):
            wrong = {k: ("Bearer webcheck-invalid-credential" if v.lower().startswith("bearer ")
                         else "Basic d2ViY2hlY2s6aW52YWxpZA==" if v.lower().startswith("basic ")
                         else "session=webcheck-invalid" if k.lower() == "cookie" else "webcheck-invalid-credential")
                     for k, v in auth_headers.items()}
            bad, _ = call(method, url, {**extra, **wrong}, record=True, forced_anon=True)
            auth_probes += bad.error is None and bad.status_code is not None
            if bad.error is None and bad.status_code is not None and bad.status_code < 400 and \
                    _same_data(bad.body, res.body):
                auth.append(Finding("api_auth", "Protected operation accepts an invalid credential", "API", HIGH, url,
                                    f"{label} answered {bad.status_code} with the protected data to a request with a "
                                    "made-up credential, so the credential is not really checked.",
                                    "Verify the credential's value (signature or exact match), not only its presence.",
                                    evidence=f"Invalid credential: HTTP {bad.status_code}, same data"))
        if secured and not optional and method in SAFE and res.status_code < 400 and cors_probes < 5 and not any(
                fi.check_id == "cors" for fi in auth):
            cors_probes += 1
            from .security_extra import CORS_PROBE_ORIGIN
            cr, _ = call(method, url, {**extra, **auth_headers, "Origin": CORS_PROBE_ORIGIN})
            auth_probes += cr.error is None and cr.status_code is not None
            h = {k.lower(): v for k, v in (cr.headers or {}).items()} if cr.error is None else {}
            if h.get("access-control-allow-origin") == CORS_PROBE_ORIGIN:
                creds = h.get("access-control-allow-credentials", "").lower() == "true"
                auth.append(Finding("cors", "API reflects any origin" + (" with credentials" if creds else ""), "API",
                                    HIGH if creds else MEDIUM, url,
                                    f"{label} echoed an arbitrary Origin in Access-Control-Allow-Origin"
                                    + (" and allows credentials: any website can read signed-in API answers."
                                       if creds else "."),
                                    "Allow only known origins; never reflect the request's Origin.",
                                    evidence=f"Origin: {CORS_PROBE_ORIGIN} → ACAO {h.get('access-control-allow-origin')}; "
                                             f"credentials {h.get('access-control-allow-credentials', 'absent')}"))
        # object-level authorisation (QA phase; blind benchmark D10, the shop's private orders): an integer id in the
        # path, with this credential, for the neighbouring ids; once more without credentials for any that answer
        if auth_headers and method == "get" and res.status_code == 200 and idor_probes < 6 and \
                not any(fi.check_id == "idor" and fi.url.startswith(base + path.split("{", 1)[0]) for fi in auth):
            auth += _neighbour_objects(call, base, path, params, resolve, effective, extra, auth_headers, res, label,
                                       site, standard_account)
            idor_probes += 1
        # malformed parameters: integers given text
        for p in params:
            schema = resolve(p.get("schema") or {"type": p.get("type")})
            if p.get("in") in ("query", "path") and schema.get("type") in ("integer", "number") and method in SAFE:
                bad, _ = build_request(base, path, params, resolve, {**(examples or {}), p.get("name"): "not-a-number"})
                if origin_of(bad) != site:
                    break
                r2, _ = call(method, bad, {**extra, **auth_headers})
                error_probes += r2.error is None and r2.status_code is not None
                if r2.error is None and r2.status_code is not None and r2.status_code >= 500:
                    errors.append(Finding("api_errors", "Malformed input causes a server error", "API", MEDIUM, bad,
                                          f"{label}: parameter '{p.get('name')}' given text instead of a number "
                                          f"answered {r2.status_code}.",
                                          "Validate input and answer 400 with a clear message.",
                                          evidence=f"HTTP {r2.status_code}"))
                break
    for path, method, _op, _p in ops[MAX_OPERATIONS:]:           # after the ones that ran, in specification order
        op_record(path, method, False, reason=f"over the limit of {MAX_OPERATIONS} operations per scan")
    for path, method in unread[:MAX_UNREAD_LISTED]:
        op_record(path, method, False, reason=f"under a path beyond the first {MAX_PATHS} of the specification; "
                                              "not read")
    log["operations_documented"] = documented
    log["operations_unread_not_listed"] = max(0, len(unread) - MAX_UNREAD_LISTED)       # counted, not listed
    # unknown path
    probe = f"{base}/webcheck-nonexistent-{secrets.token_hex(4)}"
    r404, _ = call("get", probe, auth_headers)
    if r404.error is None:
        error_probes += 1
        text = (r404.body or b"")[:100_000].decode("utf-8", "replace")
        if r404.status_code is not None and r404.status_code >= 500:
            errors.append(Finding("api_errors", "Unknown API path causes a server error", "API", MEDIUM, probe,
                                  f"An unknown path answered {r404.status_code} instead of 404.",
                                  "Answer 404 for unknown routes.", evidence=f"HTTP {r404.status_code}"))
        elif r404.status_code is not None and r404.status_code < 400:
            errors.append(Finding("api_errors", "Unknown API path answers success", "API", LOW, probe,
                                  f"An unknown path answered {r404.status_code}.", "Answer 404 for unknown routes.",
                                  evidence=f"HTTP {r404.status_code}"))
        m = STACK_TRACE.search(text)
        if m:
            errors.append(Finding("api_errors", "API error exposes a stack trace", "API", MEDIUM, probe,
                                  "An error response contains a stack trace or debug output.",
                                  "Return generic error bodies; log details server-side.", evidence=m.group(0)[:120]))
    log["skipped_unsafe"] = skipped_unsafe
    not_run = sum(1 for o in log["operations"] if not o["executed"]) + log["operations_unread_not_listed"]
    other = not_run - skipped_unsafe                     # includes requests that got no answer
    executed = sum(1 for o in log["operations"] if o["executed"])
    note = f"{executed} of {documented} documented operation(s) called" + \
        (f"; {skipped_unsafe} data-changing operation(s) not run (not authorised)" if skipped_unsafe else "") + \
        (f"; {other} other operation(s) not executed (see the API log)" if other else "")
    avg = round(sum(timings) / len(timings)) if timings else 0
    checks = [spec_check,
              CheckResult("api_contract", "API status codes and response schemas", "API",
                          status_from_findings(contract), note, contract, tested=executed),
              CheckResult("api_auth", "API authentication and authorisation", "API", status_from_findings(auth),
                          "Protected operations retried without credentials", auth, tested=auth_probes),
              CheckResult("api_errors", "API error handling and input validation", "API",
                          status_from_findings(errors), "Unknown paths and malformed parameters", errors, tested=error_probes),
              CheckResult("api_performance", "API response times", "API", status_from_findings(perf),
                          f"Average {avg} ms over {len(timings)} call(s)" if timings else "No timings", perf, tested=len(timings))]
    return checks, log

