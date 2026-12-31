"""WebCheck's own OpenAPI 3 document (read-only endpoints), served at ``/api/openapi.json``.

It describes the JSON API's GET operations with the response shapes the code returns, so any OpenAPI tool,
including WebCheck's own API engine, can test a WebCheck instance. Data-changing endpoints are left out on
purpose: the document is for safe, non-destructive testing. Every operation needs a signed-in session
(the ``session`` cookie; ``__Host-session`` with secure cookies) except ``/healthz``.
"""
from __future__ import annotations

from version import __version__

S, INT, B = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}
NS = {"type": "string", "nullable": True}
NI = {"type": "integer", "nullable": True}
OBJ = {"type": "object"}


def _obj(required, **props):
    return {"type": "object", "required": list(required), "properties": props}


def _ok(**props):
    return _obj(["ok", *props], ok=B, **props)


def _arr(ref):
    return {"type": "array", "items": {"$ref": f"#/components/schemas/{ref}"}}


def _ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


SCHEMAS = {
    "Error": _obj(["ok", "error"], ok=B, error=S),
    "Project": _obj(["id", "name", "personal", "role", "retention_days"], id=S, name=S, personal=B,
                    role={"type": "string", "enum": ["viewer", "tester", "admin", "owner"]}, created_at=NS,
                    retention_days=INT),
    "Member": _obj(["user_id", "email", "role"], user_id=S, email=S, role=S, added_at=NS),
    "Environment": _obj(["id", "project_id", "name", "kind"], id=S, project_id=S, name=S, kind=S,
                        description=NS, created_at=NS, websites=INT),
    "Credential": _obj(["id", "project_id", "name", "kind", "fields"], id=S, project_id=S, name=S, kind=S,
                       fields={"type": "array", "items": S}, key_id=S, version=INT, created_at=NS, rotated_at=NS,
                       last_used_at=NS),
    "AuditEvent": _obj(["id", "action", "outcome"], id=INT, at=NS, action=S, outcome=S, actor_id=NS,
                       actor_email=NS, project_id=NS, target_type=NS, target_id=NS, client=NS, request_id=NS,
                       details={"type": "object", "nullable": True}),
    "Target": _obj(["id", "project_id", "hostname", "status"], id=S, project_id=S, hostname=S,
                   networks={"type": "array", "items": S}, ports={"type": "array", "items": INT}, reason=S,
                   status=S, requested_days=NI),
    "BrowserAuthorization": _obj(["id", "project_id", "website_id", "origin", "scope", "status"], id=S, project_id=S,
                                 website_id=S, origin=S, scope={"type": "array", "items": S}, third_party=S,
                                 intrusive_allowed=B, owner_name=S, owner_contact=S, evidence_ref=S, reason=S,
                                 status=S, requested_days=NI, expires_at=NS,
                                 outside_domain={"type": "array", "items": S}),
    "Website": _obj(["id", "name", "url", "project_id", "monitoring"], id=S, name=S, url=S, project_id=NS,
                    created_at=NS, monitoring=_obj(["enabled", "frequency"], enabled=B, frequency=S,
                                                   next_scan_at=NS),
                    test_profile=OBJ, latest_scan={"type": "object", "nullable": True}),
    "ScanSummary": _obj(["id", "url", "status"], id=S, url=S,
                        status={"type": "string", "enum": ["queued", "running", "completed", "failed",
                                                           "cancelled"]},
                        progress=OBJ, error=NS, website_id=NS, health_score=NI),
    "Session": _obj(["id", "current"], id=S, created_at=NS, last_seen_at=NS, expires_at=NS, client=NS,
                    user_agent=NS, current=B),
    "Evidence": _obj(["id", "scan_id", "kind", "name", "sha256", "size_bytes", "download_url"], id=INT, scan_id=S,
                     kind=S, name=S, content_type=S, sha256=S, size_bytes=INT, created_at=NS, download_url=S),
    "User": _obj(["id", "email", "active"], id=S, email=S, active=B, platform_admin=B, created_at=NS,
                 last_login_at=NS, failed_logins=INT, sign_in_locked=B),
}

_P = {
    "project_id": {"name": "project_id", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
    "website_id": {"name": "website_id", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
    "scan_id": {"name": "scan_id", "in": "path", "required": True, "schema": {"type": "string",
                                                                              "pattern": "^[0-9a-f]{32}$"}},
    "limit": {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 1}},
    "evidence_id": {"name": "evidence_id", "in": "path", "required": True, "schema": {"type": "integer"}},
}
_DENIED = {"401": {"description": "Not signed in", "content": {"application/json": {"schema": _ref("Error")}}},
           "404": {"description": "Not found or not visible to this account",
                   "content": {"application/json": {"schema": _ref("Error")}}}}
_FORBIDDEN = {"403": {"description": "The role does not allow this",
                      "content": {"application/json": {"schema": _ref("Error")}}}}


def _get(summary, schema, params=(), forbidden=False, tag="api"):
    responses = {"200": {"description": "OK", "content": {"application/json": {"schema": schema}}}, **_DENIED}
    if forbidden:
        responses.update(_FORBIDDEN)
    return {"get": {"summary": summary, "tags": [tag], "parameters": [_P[p] for p in params],
                    "responses": responses}}


ANONYMOUS_SCAN_PATHS = ("/api/scans", "/api/scan/{scan_id}", "/api/scan/{scan_id}/evidence")


# GET routes deliberately not described (not JSON): the route-coverage test keeps this list honest
NOT_DESCRIBED = {"/healthz/details": "monitoring only (bearer token, docs/MONITORING.md)",
                 "/metrics": "Prometheus text for monitoring (bearer token)",
                 "/api/openapi.json": "this document", "/api/scan/{scan_id}/report.pdf": "a PDF file",
                 "/api/evidence/{evidence_id}/download": "a file download (sandboxed attachment)"}


def document(server_url: str = "/", anonymous_scans: bool = False, cookie_name: str = "session") -> dict:
    """``anonymous_scans``: this instance lets visitors who are not signed in run quick scans
    (WEBCHECK_REQUIRE_LOGIN=0); then the scan endpoints answer them too, with their own scans only."""
    paths = {
        "/api/projects": _get("Projects the account belongs to", _ok(projects=_arr("Project"))),
        "/api/projects/{project_id}": _get("One project", _ok(project=_ref("Project")), ["project_id"]),
        "/api/projects/{project_id}/members": _get("Members", _ok(members=_arr("Member")), ["project_id"], True),
        "/api/projects/{project_id}/invitations": _get(
            "Open invitations (project managers)", _ok(invitations={"type": "array", "items": _obj(
                ["id", "email", "role", "expires_at"], id=S, email=S, role=S, created_at=S, expires_at=S,
                expired=B)}), ["project_id"], True),
        "/api/projects/{project_id}/environments": _get("Environments", _ok(environments=_arr("Environment")),
                                                        ["project_id"]),
        "/api/projects/{project_id}/retention": _get("Retention period", _ok(retention_days=INT), ["project_id"]),
        "/api/projects/{project_id}/credentials": _get("Stored test logins (metadata only)",
                                                       _ok(credentials=_arr("Credential")), ["project_id"], True),
        "/api/projects/{project_id}/audit": _get("Project audit trail", _ok(events=_arr("AuditEvent")),
                                                 ["project_id", "limit"], True),
        "/api/projects/{project_id}/targets": _get("Internal target requests (admins)", _ok(targets=_arr("Target")),
                                                   ["project_id"], True),
        "/api/projects/{project_id}/browser-authorizations": _get(
            "Browser testing authorisations from the websites' owners (admins)",
            _ok(authorizations=_arr("BrowserAuthorization")), ["project_id"], True),
        "/api/websites": _get("Websites the account can see", _ok(websites=_arr("Website"))),
        "/api/websites/{website_id}": _get("One website", _ok(website=_ref("Website")), ["website_id"]),
        "/api/websites/{website_id}/scans": _get("Scan history", _ok(scans=_arr("ScanSummary")),
                                                 ["website_id", "limit"]),
        "/api/websites/{website_id}/health": _get("Health score, changes and trend", _obj(
            ["ok", "website_id", "trend", "recommendations"], ok=B, website_id=S, latest_scan_id=NS,
            health={"type": "object", "nullable": True}, availability=NS, changes={"type": "object", "nullable": True},
            trend={"type": "array", "items": OBJ}, recommendations={"type": "array", "items": OBJ}), ["website_id"]),
        "/api/websites/{website_id}/recommendations": _get("Recommendations", _obj(
            ["ok", "recommendations"], ok=B, scan_id=NS, recommendations={"type": "array", "items": OBJ}),
            ["website_id"]),
        "/api/websites/{website_id}/test-profile": _get("Test profile", _ok(profile=OBJ), ["website_id"]),
        "/api/websites/{website_id}/reviews": _get("Finding reviews", _ok(reviews=OBJ), ["website_id"]),
        "/api/scans": _get("Recent scans", _ok(scans=_arr("ScanSummary"))),
        "/api/scan/{scan_id}": _get("One scan with its result", _ok(scan=_ref("ScanSummary")), ["scan_id"]),
        "/api/scan/{scan_id}/evidence": _get("Evidence of a scan (signed-in scans: testers and above, SEC-03)",
                                             _ok(evidence=_arr("Evidence")), ["scan_id"], True),
        "/api/evidence/{evidence_id}": _get("One evidence item (metadata)", _ok(evidence=_ref("Evidence")),
                                            ["evidence_id"], True),
        "/api/websites/{website_id}/scans/{scan_id}/changes": _get(
            "Changes compared with the previous scan", _ok(changes=_obj(
                ["scan_id", "counts"], scan_id=S, previous_scan_id=NS, counts=OBJ, new={"type": "array", "items": OBJ},
                resolved={"type": "array", "items": OBJ}, recurring={"type": "array", "items": OBJ})),
            ["website_id", "scan_id"]),
        "/api/notifications": _get("Notifications", _obj(["ok", "unread", "notifications"], ok=B, unread=INT,
                                                         notifications={"type": "array", "items": OBJ})),
        "/api/dashboard": _get("Dashboard summary", _obj(["ok", "summary", "websites"], ok=B, summary=OBJ,
                                                         websites={"type": "array", "items": OBJ})),
        "/api/account/sessions": _get("The account's sessions", _ok(sessions=_arr("Session"))),
        "/api/admin/users": _get("Accounts (platform administrators)", _obj(["ok", "users"], ok=B, total=INT,
                                                                            users=_arr("User")), forbidden=True),
        "/api/admin/audit": _get("Full audit trail (platform administrators)", _ok(events=_arr("AuditEvent")),
                                 ["limit"], True),
        "/api/admin/targets": _get("All internal target requests (platform administrators)",
                                   _ok(targets=_arr("Target")), forbidden=True),
        "/api/admin/browser-authorizations": _get("All browser testing authorisations (platform administrators)",
                                                  _ok(authorizations=_arr("BrowserAuthorization")), forbidden=True),
        "/healthz": {"get": {"summary": "Liveness and readiness (SEC-12: no details in public)", "security": [],
                             "tags": ["ops"],
                             "responses": {"200": {"description": "Healthy", "content": {"application/json": {
                                 "schema": _obj(["ok", "status"], ok=B, status=S)}}},
                                 "503": {"description": "Database unavailable", "content": {"application/json": {
                                     "schema": _obj(["ok", "status"], ok=B, status=S)}}}}}},
    }
    if anonymous_scans:
        for path in ANONYMOUS_SCAN_PATHS:
            op = paths[path]["get"]
            op["security"] = [{}, {"session": []}]
            op["description"] = ("Also answers visitors who are not signed in (quick scans are open on this "
                                 "instance), with the scans of their own browser session only.")
    return {
        "openapi": "3.0.3",
        "info": {"title": "WebCheck API (read-only operations)", "version": __version__,
                 "description": "Read-only JSON API of this WebCheck instance. Every operation needs a signed-in "
                                "session except /healthz. Data-changing operations are not listed."},
        "servers": [{"url": server_url}],
        "components": {"schemas": SCHEMAS, "securitySchemes": {
            "session": {"type": "apiKey", "in": "cookie", "name": cookie_name}}},
        "security": [{"session": []}],
        "paths": paths,
    }
