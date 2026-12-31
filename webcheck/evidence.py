"""Evidence storage (Phase 2): what a scan saw, kept with the scan, never with a secret in it.

Writers (the scan workers, as the worker role) call ``EvidenceWriter.add``. Before anything is stored:

* every value the run registered as secret (credentials it injected, session cookies it received) is
  replaced, in its plain, URL-encoded and base64 forms, by ``[redacted]``;
* in structured network logs, the values of credential-bearing headers (Authorization, Cookie,
  Set-Cookie, Proxy-Authorization, X-API-Key and the like) are replaced;
* ``password=…``/``token=…`` pairs and ``Bearer …`` values are replaced (the log sanitiser's patterns).

Binary evidence (screenshots) cannot be redacted after the fact: the browser engine masks password and
other sensitive fields *before* it takes a screenshot (webcheck/browser), and refuses to store one if a
registered secret is visible in the page's text at that moment.

Readers (the web app, as the app role) see evidence only for scans they can see: the application
checks the scan first, and row-level security on ``evidence`` (through its scan) enforces it again.
Downloads are served as attachments with ``nosniff`` and a sandboxing CSP, so stored HTML can never
run in WebCheck's origin.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from urllib.parse import quote, quote_plus

from sqlalchemy import and_, select

from log_safety import _AUTH_SCHEME, _SECRET_PAIR, REDACTED
from webcheck.models import EVIDENCE_KINDS, MAX_EVIDENCE_BYTES, Evidence, ProjectMember, Scan, Website

RESTRICTED = "restricted"       # the scan used a credential and this role may not open its evidence (SEC-03)

log = logging.getLogger("webcheck.evidence")

TEXT_KINDS = frozenset({"html", "console", "network", "har", "json", "text"})
CONTENT_TYPES = {"screenshot": "image/png", "html": "text/html; charset=utf-8", "console": "application/json",
                 "network": "application/json", "har": "application/json", "json": "application/json",
                 "text": "text/plain; charset=utf-8"}
SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
                               "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token"})
MIN_SECRET_LENGTH = 4                         # shorter values would redact ordinary text
_NAME = re.compile(r"[^A-Za-z0-9._ -]+")


class EvidenceError(ValueError):
    pass


def _forms(secret: str) -> set[str]:
    out = {secret, quote(secret, safe=""), quote_plus(secret)}
    raw = secret.encode()
    out |= {base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("=")}
    return {f for f in out if len(f) >= MIN_SECRET_LENGTH}


def redact_text(text: str, secrets=()) -> str:
    """Replace registered secrets (all encodings), auth values and secret pairs."""
    for secret in sorted({s for s in secrets if isinstance(s, str) and len(s) >= MIN_SECRET_LENGTH},
                         key=len, reverse=True):
        for form in sorted(_forms(secret), key=len, reverse=True):
            text = text.replace(form, REDACTED)
    text = _AUTH_SCHEME.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    return _SECRET_PAIR.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)


def _redact_structure(value, secrets):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in SENSITIVE_HEADERS and v not in (None, ""):
                out[k] = REDACTED
            elif (isinstance(k, str) and k.lower() in ("name",) and isinstance(v, str)
                  and v.lower() in SENSITIVE_HEADERS and "value" in value):
                out[k] = v                                    # {"name": "Cookie", "value": ...} (HAR style)
            else:
                out[k] = _redact_structure(v, secrets)
        if isinstance(out.get("name"), str) and out["name"].lower() in SENSITIVE_HEADERS and "value" in out:
            out["value"] = REDACTED
        return out
    if isinstance(value, list):
        return [_redact_structure(v, secrets) for v in value]
    if isinstance(value, str):
        return redact_text(value, secrets)
    return value


def prepare(kind: str, data, secrets=()) -> bytes:
    """The bytes to store: redacted text or JSON, or a PNG as given (already masked by the browser)."""
    if kind not in EVIDENCE_KINDS:
        raise EvidenceError(f"Unknown evidence kind {kind!r}.")
    if kind in ("console", "network", "har", "json"):
        if isinstance(data, (bytes, str)):
            try:
                data = json.loads(data)
            except ValueError:
                raise EvidenceError(f"{kind} evidence must be JSON.") from None
        body = json.dumps(_redact_structure(data, secrets), ensure_ascii=False, sort_keys=True).encode()
    elif kind in TEXT_KINDS:
        text = data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)
        body = redact_text(text, secrets).encode()
    else:                                                  # screenshot
        if not isinstance(data, bytes) or not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise EvidenceError("Screenshots must be PNG images.")
        body = data
    if len(body) > MAX_EVIDENCE_BYTES:
        raise EvidenceError(f"Evidence is limited to {MAX_EVIDENCE_BYTES // (1024 * 1024)} MiB per item.")
    return body


def clean_name(name: str) -> str:
    name = _NAME.sub("_", str(name or "evidence")).strip(" .")[:200]
    return name or "evidence"


class EvidenceWriter:
    """Used by scan workers (worker role)."""

    def __init__(self, db):
        self.db = db

    def add(self, scan_id: str, kind: str, name: str, data, secrets=(), session=None) -> int:
        body = prepare(kind, data, secrets)
        row = Evidence(scan_id=scan_id, kind=kind, name=clean_name(name), content_type=CONTENT_TYPES[kind],
                       sha256=hashlib.sha256(body).hexdigest(), size_bytes=len(body), data=body)
        if session is not None:
            session.add(row)
            session.flush()
            return row.id
        with self.db.session() as s:
            s.add(row)
            s.flush()
            return row.id


def evidence_public(e: Evidence) -> dict:
    return {"id": e.id, "scan_id": e.scan_id, "kind": e.kind, "name": e.name, "content_type": e.content_type,
            "sha256": e.sha256, "size_bytes": e.size_bytes,
            "created_at": e.created_at.isoformat() if e.created_at else None,
            "download_url": f"/api/evidence/{e.id}/download"}


class EvidenceReader:
    """Used by the web app (app role): only evidence of scans the user can see."""

    def __init__(self, db):
        self.db = db

    def _visible_scan(self, s, scan_id, user_id):
        from webcheck.store import ScanStore
        return s.scalar(select(Scan.id).where(Scan.id == scan_id, ScanStore.visible_to(user_id, None)))

    def access(self, s, scan_id, user_id):
        """None (not visible), RESTRICTED, or a dict with the scan's project and whether it was signed in.

        SEC-03: a scan that was given a credential (``options.credential_id``, set when it was queued, so this
        holds even if the sign-in later failed) produced evidence from signed-in pages; only roles with
        ``evidence.view_authenticated`` (tester and above) may open it. Anonymous scans without a website
        belong to one person and stay theirs."""
        from webcheck.policy import allows
        from webcheck.store import ScanStore
        row = s.execute(select(Scan.id, Scan.website_id, Scan.options)
                        .where(Scan.id == scan_id, ScanStore.visible_to(user_id, None))).first()
        if row is None:
            return None
        signed_in = bool((row.options or {}).get("credential_id"))
        project_id, role = None, None
        if row.website_id is not None:
            found = s.execute(select(Website.project_id, ProjectMember.role)
                              .join(ProjectMember, and_(ProjectMember.project_id == Website.project_id,
                                                        ProjectMember.user_id == user_id), isouter=True)
                              .where(Website.id == row.website_id)).first()
            if found is not None:
                project_id, role = found.project_id, found.role
        if signed_in and row.website_id is not None and not allows(role, "evidence.view_authenticated"):
            return RESTRICTED
        return {"project_id": project_id, "signed_in": signed_in}

    def list(self, scan_id: str, user_id) -> list[dict] | None | str:
        with self.db.session() as s:
            acc = self.access(s, scan_id, user_id)
            if acc is None or acc == RESTRICTED:
                return acc
            rows = s.scalars(select(Evidence).where(Evidence.scan_id == scan_id).order_by(Evidence.id)).all()
            return [evidence_public(e) for e in rows]

    def get(self, evidence_id, user_id):
        """The evidence row (body loaded), None if not visible, or RESTRICTED (SEC-03). The row carries
        ``project_id`` and ``signed_in`` attributes for the audit trail (SEC-10)."""
        try:
            eid = int(evidence_id)
        except (TypeError, ValueError):
            return None
        with self.db.session() as s:
            row = s.scalar(select(Evidence).where(Evidence.id == eid))
            if row is None:
                return None
            acc = self.access(s, row.scan_id, user_id)
            if acc is None or acc == RESTRICTED:
                return acc
            _ = row.data                                       # load the deferred body inside the session
            s.expunge(row)
            row.project_id, row.signed_in = acc["project_id"], acc["signed_in"]
            return row


RESTRICTED_TEXT = "[restricted: captured while signed in — testers and above can see it]"


def redact_signed_in(result: dict) -> dict:
    """Independent review FR-08 (SEC-03): what a viewer gets of a signed-in scan's result. Findings keep their
    type, severity, page, description and fix; evidence excerpts and code snippets are removed (they can show what
    the credential sees), and the browser and API details are reduced to their counts."""
    import copy
    out = copy.deepcopy(result)
    for f in out.get("findings") or []:
        if f.get("evidence"):
            f["evidence"] = RESTRICTED_TEXT
        f["locations"] = [{"page": loc.get("page")} for loc in (f.get("locations") or []) if isinstance(loc, dict)]
    ext = out.get("extended") or {}
    if isinstance(ext.get("browser"), dict):
        b = ext["browser"]
        ext["browser"] = {k: b.get(k) for k in ("ran", "pages", "reason", "egress") if k in b}
    if isinstance(ext.get("api"), dict):
        a = ext["api"]
        ext["api"] = {k: a.get(k) for k in ("spec_url", "requests", "skipped_unsafe", "unsafe_allowed",
                                            "operations_documented", "operations_executed") if k in a}
    if isinstance(ext.get("assets"), dict):              # components and hosts seen on signed-in pages: counts only
        a = ext["assets"]
        ext["assets"] = {k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in a.items()}
    out["restricted_view"] = True
    return out
