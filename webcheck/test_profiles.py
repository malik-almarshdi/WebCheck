"""Website test profiles (Phase 5): what a scan of this website does beyond the HTTP checks.

Fields (all optional):
* ``browser``: run the isolated browser (only where the server allows it: WEBCHECK_BROWSER_TESTING).
* ``credential_id``: a credential **of the same project** to sign in with; ``login_url`` on the website's host.
* ``restricted_paths``: paths this credential must not reach (role-specific access checks).
* ``api_spec_url``: an OpenAPI JSON document on the website's host.
* ``allow_unsafe_api``: run POST/PUT/PATCH/DELETE operations (they can change data). Needs an explicit
  ``confirm_unsafe: true`` in the same request, and is audited.
* ``security_probes``: safe GET/OPTIONS security probes (default on for profiled websites).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import select, update

from webcheck.models import Credential, Website
from webcheck.policy import require

FIELDS = ("browser", "credential_id", "login_url", "restricted_paths", "api_spec_url", "allow_unsafe_api",
          "security_probes", "api_examples", "rate_limit_probe", "standard_account")


class ProfileError(ValueError):
    pass


def _same_host(url: str, site_url: str, what: str) -> str:
    """Same origin as the website: scheme, host and port (review P5R-08), and no user name in the URL."""
    from scanner.api_tests import origin_of
    p, s = urlsplit(url), urlsplit(site_url)
    if p.scheme not in ("http", "https") or not p.hostname or "@" in p.netloc:
        raise ProfileError(f"{what} must be an http(s) URL.")
    if origin_of(url) != origin_of(site_url):
        raise ProfileError(f"{what} must be on the website's own origin ({s.scheme}://{s.netloc}).")
    if len(url) > 2048:
        raise ProfileError(f"{what} is too long.")
    return url


def normalise(data: dict, site: Website) -> dict:
    if not isinstance(data, dict):
        raise ProfileError("Send the test profile as a JSON object.")
    unknown = set(data) - set(FIELDS) - {"confirm_unsafe"}
    if unknown:
        raise ProfileError(f"Unknown field(s): {', '.join(sorted(unknown))}.")
    out: dict = {}
    # rate_limit_probe: up to 15 failed sign-ins with a made-up user name on the HTML sign-in form (no account is
    # locked), to see whether sign-in is rate-limited. Off unless asked for: it can raise the site's own alarms.
    # standard_account: the credential belongs to an ordinary user (not an administrator or support account), so
    # reading another user's object is a real IDOR (High); otherwise such a finding is Medium, to verify (QA-04)
    for key in ("browser", "allow_unsafe_api", "security_probes", "rate_limit_probe", "standard_account"):
        if key in data:
            if not isinstance(data[key], bool):
                raise ProfileError(f"'{key}' must be true or false.")
            out[key] = data[key]
    out.setdefault("security_probes", True)
    if out.get("allow_unsafe_api") and data.get("confirm_unsafe") is not True:
        raise ProfileError("Data-changing API tests can modify or delete data on the website. To allow them, "
                           "also send \"confirm_unsafe\": true (use a disposable test environment).")
    for key, what in (("login_url", "The sign-in URL"), ("api_spec_url", "The API specification URL")):
        if data.get(key):
            if not isinstance(data[key], str):
                raise ProfileError(f"{what} must be a string.")
            out[key] = _same_host(data[key].strip(), site.url, what)
    paths = data.get("restricted_paths") or []
    if not isinstance(paths, list) or len(paths) > 20 or not all(
            isinstance(p, str) and p.startswith("/") and 0 < len(p) <= 300 and "\n" not in p for p in paths):
        raise ProfileError("'restricted_paths' must be a list of up to 20 paths starting with '/'.")
    if paths:
        out["restricted_paths"] = paths
    ex = data.get("api_examples")
    if ex:
        import re
        if not isinstance(ex, dict) or len(ex) > 20 or not all(
                isinstance(k, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", k) and isinstance(v, str)
                and 0 < len(v) <= 200 and v.isprintable() for k, v in ex.items()):
            raise ProfileError("'api_examples' must map up to 20 parameter names to short text values.")
        out["api_examples"] = dict(ex)
    if data.get("credential_id"):
        try:
            out["credential_id"] = str(uuid.UUID(str(data["credential_id"])))
        except ValueError:
            raise ProfileError("'credential_id' is not a valid id.") from None
    return out


class TestProfileService:
    __test__ = False                                     # not a pytest class

    def __init__(self, db, websites, audit=None):
        self.db, self.websites, self.audit = db, websites, audit

    def get(self, user_id, website_id) -> dict:
        site = self.websites.authorize(user_id, website_id, "website.view")
        return dict(site.test_profile or {})

    def set(self, user_id, website_id, data) -> dict:
        found = self.websites.get_with_role(user_id, website_id)
        if found is None:
            raise LookupError("website not found")
        site, role = found
        require(role, "website.test_profile")             # authorisation before validation
        profile = normalise(data, site)
        with self.db.session() as s:
            if profile.get("credential_id"):
                cred = s.scalar(select(Credential.id).where(Credential.id == uuid.UUID(profile["credential_id"]),
                                                            Credential.project_id == site.project_id))
                if cred is None:
                    raise ProfileError("That credential is not in this website's project.")
            row = self.websites._lock_site(s, user_id, site.id, "website.test_profile")   # re-checked (R-02)
            before = dict(row.test_profile or {})
            s.execute(update(Website).where(Website.id == site.id).values(
                test_profile=profile, updated_at=datetime.now(timezone.utc)))
            if self.audit is not None and before != profile:
                self.audit.record(s, actor_id=user_id, action="website.test_profile", project_id=site.project_id,
                                  target_type="website", target_id=site.id,
                                  details={"before": before, "after": profile,
                                           "unsafe_api_enabled": bool(profile.get("allow_unsafe_api"))})
        return profile


def scan_options_for(site: Website):
    """The scan options a website's test profile asks for (used by manual and scheduled scans)."""
    from scanner import ScanOptions
    profile = dict(site.test_profile or {})
    if not profile:
        return ScanOptions()
    profile.pop("project_id", None)                          # always the website's own project
    profile.pop("site_url", None)
    return ScanOptions.from_dict({**profile, "project_id": str(site.project_id), "site_url": site.url}, extended=True)
